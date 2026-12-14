//! DecoupledSocketAdapter 事件收割与 accept 分发热路径。
// ============================================================================
// DecoupledSocketAdapter 事件收割与 accept 分发热路径（Adapter Dispatch）
//
// 自 decouple_adapter.zig 拆分（2026-12-05）：waitOn 主入口、底层事件收割、
// 休眠唤醒竞态防护与事件路由。2026-12-05 二次拆分：accept 批量分发 →
// decouple_adapter_accept.zig，出站队列推进 → decouple_adapter_outgoing.zig；
// 本文件保留编排与门面转发，调用方零改动。
// ============================================================================
const std = @import("std");
const zabi = @import("zlcore").zabi;
const socket_traits = @import("zlcore").traits.socket;
const zlcore = @import("zlcore");
const SocketApiAdapter = zlcore.impl.socket;
const PosixNet = zlcore.impl.posix_socket;
const decouple_queues = @import("decouple_queues.zig");
const decouple_state = @import("decouple_state.zig");
const decouple_route = @import("decouple_route.zig");
const decouple_events = @import("decouple_events.zig");
const swallowed = @import("swallowed.zig");

const accept = @import("decouple_adapter_accept.zig");
const outgoing = @import("decouple_adapter_outgoing.zig");

const HandoffEvent = decouple_queues.HandoffEvent;

// 门面兼容 re-export（decouple_adapter.zig 直接经 dispatch 引用这些符号）。
pub const consumeBudget = accept.consumeBudget;
pub const shouldProbeKnownListeners = accept.shouldProbeKnownListeners;
pub const shardMaskBit = accept.shardMaskBit;

pub noinline fn waitOn(worker_id: u16, timeout_ms: i32) anyerror!usize {
    _ = decouple_state.event_path_diag.control_rounds.fetchAdd(1, .monotonic);

    // Multi-I/O 对等 Reactor: 每个 Worker 分区驱动对应的网络 Shard
    if (decouple_state.zlstack_shards_count > 0) {
        const shard_idx: u16 = @intCast(worker_id % decouple_state.zlstack_shards_count);
        // P0-3 CPU-OPT 2026-09-03: timeout 透传给 zlcore epoll_wait。
        // 空闲时 worker 阻塞在内核 epoll_wait（真睡眠，0 CPU），eventfd
        // （accept_ready/recv_ready/uds 控制面）写入即唤醒，无需 futex 轮询。
        // 原实现写死 0：worker 每 1ms 从 futex 醒来做一次非阻塞 poll，
        // 实测 7 worker × ~600/s × (epoll_wait+drainEventfd+drainRxRing)
        // 使空闲 CPU 达 ~470%（3.8 核），全部浪费在空轮询。
        // 仅 timeout>0（worker.zig 空闲退避分支）时置 sleeping 标记，
        // 供 pushIncomingEvent 定向 eventfd 唤醒；wait(0) 预检不置位，
        // 避免瞬时标记造成无谓 eventfd 写。
        if (timeout_ms > 0) {
            // P1 自适应轮询：浅空闲（<=1ms，仍处突发窗口）才自旋并做 POSIX 非阻塞预检；
            // 深空闲（>=5ms，worker 已连续多轮无事件）跳过重复自旋和多余的 waitOn(0)，
            // 直接进入内核睡眠。队列/accept 的廉价原子检查与置位后二次检查仍然保留。
            // 前提：posix epoll fd 已挂载到本 worker 的 epoll；唤醒后由
            // drainPosixAfterWake 补拉，若将来取消挂载需恢复深空闲的 POSIX 预检。
            const active_window = timeout_ms <= 1;
            if (active_window) {
                // 自适应轮询：陷入内核睡眠前轻量自旋，消除连续并发请求的唤醒延迟抖动。
                if (spinForLocalEvents(worker_id)) |pending| return pending;
                // 竞态防护：本地队列、pending accepts 或 POSIX 就绪事件任一非空即可继续。
                if (hasImmediateEvents(worker_id, true)) return 1;
            } else if (hasImmediateEvents(worker_id, false)) {
                return 1;
            }
            setWorkerSleeping(worker_id, true);
            // 置位后二次检查：pushIncomingEvent 可能在 check 与 store 之间
            // swap(false) 拿到旧值（false）而跳过 eventfd 唤醒，导致事件
            // 滞留队列却无人唤醒本 worker，睡满整个退避超时（最长 100ms）。
            // 置位后重查队列即可消除该丢失唤醒窗口。
            const pending_after_sleep = localEventCount(worker_id);
            if (pending_after_sleep > 0) {
                setWorkerSleeping(worker_id, false);
                return pending_after_sleep;
            }
        }
        _ = SocketApiAdapter.waitOn(worker_id, timeout_ms) catch 0;
        if (timeout_ms > 0) setWorkerSleeping(worker_id, false);

        // Plan v2.2 Scheme A: 若底层 ws.epoll_fd 因挂载的 posix_epoll_fd 触发而唤醒，
        // 立即驱动非阻塞 PosixNet.waitOn(0) 填充当前 Worker 的 tl_events
        drainPosixAfterWake(worker_id);

        // 1. 先收割当前 Worker 对应的底层事件（拉取最新 accept_ready/recv_ready 并入队）
        reapStackEvents(worker_id);

        // 2. 并发处理 pending listener 的 accept 并向所有 Worker 均匀分发
        accept.acceptPendingBatch();

        // 3. 处理当前 Shard 的待处理队列与出站队列
        outgoing.drainOutgoingQueues(shard_idx);
    }

    // 4. 检查当前 Worker 本地事件队列
    // P0-3 CPU-OPT: 空闲等待已由 zlcore epoll_wait(timeout_ms) 内核睡眠承担
    //（eventfd 写入即时唤醒，accept_ready 广播写全部 worker 的 queue_eventfd）。
    // 移除原 1024 自旋 + futex(1ms) 轮询：实测空闲 CPU ~470% 全部浪费在
    // futex 每 1ms 醒来重做非阻塞 poll。内核 epoll 阻塞 0 CPU。
    return localEventCount(worker_id);
}

/// 读取当前 Worker 的本地事件队列长度。
inline fn localEventCount(worker_id: u16) usize {
    return decouple_state.incoming_event_queues[worker_id].len();
}

/// 自适应轮询（Adaptive Polling）：陷入 epoll_wait 睡眠前轻量自旋检查，
/// 消除连续并发请求陷入内核态睡眠与唤醒的延迟抖动（P99 < 10ms）。
fn spinForLocalEvents(worker_id: u16) ?usize {
    var spin_count: usize = 0;
    const max_spins = decouple_state.adaptive_spin_count;
    while (spin_count < max_spins) : (spin_count += 1) {
        const pending = localEventCount(worker_id);
        if (pending > 0) return pending;
        std.atomic.spinLoopHint();
    }
    return null;
}

/// 进入阻塞前的竞态防护：本地队列、pending accepts 或本地 POSIX 就绪事件任一非空即返回 true。
/// check_posix=false 时跳过 PosixNet.waitOn(0) 系统调用（深空闲路径）。
fn hasImmediateEvents(worker_id: u16, check_posix: bool) bool {
    const posix_pending = if (!check_posix)
        0
    else if (comptime @hasDecl(PosixNet, "hasActiveSockets"))
        (if (PosixNet.hasActiveSockets()) PosixNet.waitOn(worker_id, 0) catch 0 else 0)
    else
        PosixNet.waitOn(worker_id, 0) catch 0;
    return posix_pending > 0 or
        localEventCount(worker_id) > 0 or
        decouple_state.pending_accept_listeners.len() > 0 or
        (if (comptime @hasDecl(SocketApiAdapter, "hasPendingAccepts")) SocketApiAdapter.hasPendingAccepts() else false);
}

/// 维护 worker_is_sleeping 标记；worker_id 越界时静默忽略。
/// 置位用 seq_cst：与 pushIncomingEvent 的 swap 构成完整 Dekker 配对，
/// 防止 x86 StoreLoad 重排让「置位后二次检查」读到空队列却漏掉唤醒。
fn setWorkerSleeping(worker_id: u16, sleeping: bool) void {
    if (worker_id < decouple_state.worker_is_sleeping.len) {
        decouple_state.worker_is_sleeping[worker_id].store(sleeping, .seq_cst);
    }
}

/// Plan v2.2 Scheme A: 若底层 ws.epoll_fd 因挂载的 posix_epoll_fd 触发而唤醒，
/// 立即驱动非阻塞 PosixNet.waitOn(0) 填充当前 Worker 的 tl_events。
fn drainPosixAfterWake(worker_id: u16) void {
    if (comptime @hasDecl(PosixNet, "hasActiveSockets")) {
        if (PosixNet.hasActiveSockets()) {
            _ = PosixNet.waitOn(worker_id, 0) catch 0;
        }
    } else {
        _ = PosixNet.waitOn(worker_id, 0) catch 0;
    }
}

/// 单批 reap 容量：配置值至少为 1，且不超过调用方缓冲区。
pub fn reapBatchCap(configured: usize, buf_len: usize) usize {
    return @min(buf_len, @max(configured, 1));
}

/// 先收割当前 Worker 对应的底层事件（拉取最新 accept_ready/recv_ready 并入队）。
fn reapStackEvents(worker_id: u16) void {
    var per_worker_budget: usize = decouple_state.control_reap_budget;
    var batch_events: [512]socket_traits.SocketEvent = undefined;
    const single_reap_cap = reapBatchCap(decouple_state.reap_batch_size, batch_events.len);
    while (per_worker_budget > 0) {
        const fetch_count = @min(single_reap_cap, per_worker_budget);
        const n = if (comptime @hasDecl(SocketApiAdapter, "reapOnBatch"))
            SocketApiAdapter.reapOnBatch(worker_id, batch_events[0..fetch_count])
        else blk: {
            const ev = SocketApiAdapter.reapOn(worker_id) orelse break;
            batch_events[0] = ev;
            break :blk @as(usize, 1);
        };
        if (n == 0) break;
        for (batch_events[0..n]) |ev| {
            handleIncomingStackEvent(worker_id, ev);
        }
        if (n >= per_worker_budget) break;
        per_worker_budget -= n;
    }
}

fn handleIncomingStackEvent(worker_id: u16, ev: socket_traits.SocketEvent) void {
    _ = worker_id;
    _ = decouple_state.event_path_diag.physical_events.fetchAdd(1, .monotonic);
    const typ = ev.typ;
    if (typ == .accept_ready) {
        _ = decouple_state.event_path_diag.accept_ready_events.fetchAdd(1, .monotonic);
        if (ev.listener_id) |listener_id| {
            decouple_state.recordKnownListener(listener_id);
            decouple_state.burst_reap_rounds.store(decouple_state.burst_reap_rounds_target, .release);
            if (!decouple_state.pending_accept_listeners.push(listener_id)) {
                _ = decouple_state.event_path_diag.accept_ready_queue_drops.fetchAdd(1, .monotonic);
            }
        } else {
            decouple_state.burst_reap_rounds.store(decouple_state.burst_reap_rounds_target, .release);
            const k_count = decouple_state.known_listener_count.load(.acquire);
            for (0..k_count) |k_i| {
                const l_id = decouple_state.known_listeners[k_i];
                if (l_id != 0) {
                    _ = decouple_state.pending_accept_listeners.push(l_id);
                }
            }
        }
        // P0-3 CPU-OPT: accept_ready 广播到达说明有新连接可 accept。
        // 唤醒休眠中的 worker，避免空闲退避（最长 100ms）延迟建连。
        decouple_events.wakeSleepingWorkers();
        return;
    }

    const conn_id = ev.conn_id orelse return;

    // 解析 owner；若尚未设置，则查询 getConnWorker 或立即分配
    const owner: u16 = blk: {
        if (decouple_route.getOwner(conn_id)) |o| break :blk o;
        _ = decouple_state.event_path_diag.owner_misses.fetchAdd(1, .monotonic);
        if (comptime @hasDecl(SocketApiAdapter, "getConnWorker")) {
            if (SocketApiAdapter.getConnWorker(conn_id)) |w| {
                decouple_route.setOwner(conn_id, w);
                break :blk w;
            }
        }
        if (isOrphanSocketEvent(typ)) {
            // 孤儿事件（连接已关闭或从未由 Worker 接受），立即终止底层套接字，防止死循环
            SocketApiAdapter.close(conn_id) catch {
                swallowed.note(.close_adapter);
            };
            return;
        }
        // 路由尚未建立（新连接先收到事件），立即分配 Worker 并建立路由，防止放入 pending 队列后因快速轮询超时误杀
        const assigned: u16 = @intCast(decouple_state.round_robin_worker.fetchAdd(1, .monotonic) % decouple_state.zlwebserver_workers_count);
        decouple_route.setOwner(conn_id, assigned);
        if (comptime @hasDecl(SocketApiAdapter, "setConnWorker")) {
            SocketApiAdapter.setConnWorker(conn_id, assigned);
        }
        break :blk assigned;
    };

    if (typ == .send_ready) {
        // P3-MEM 2026-10-06: 用 peekRoute 替代 getRoute，避免为不存在的连接
        // 惰性创建 ConnRoute（每个 ConnRoute 含 2×1024 容量的 MutexRingBuffer）。
        if (decouple_route.peekRoute(conn_id)) |route| {
            outgoing.flushRouteOutgoing(conn_id, route);
        }
    }

    // P0-PERF: recv_ready 不再由 Worker 0 读取数据并分发（O(n) 数据拷贝瓶颈）。
    // 改为直接转发事件给 owner worker，由 owner worker 自行调用 recv/recvZcTcp。
    // recvZcTcp 使用 per-connection mutex，多个 worker 可并行调用。
    decouple_events.pushIncomingEvent(owner, HandoffEvent{
        .typ = typ,
        .conn_id = conn_id,
        .listener_id = ev.listener_id,
    });
}

/// 无 owner 的连接类事件中，send_ready/closed/reset/err 属于孤儿事件（连接已不可恢复），需立即关闭。
pub fn isOrphanSocketEvent(typ: zabi.EventType) bool {
    return typ == .send_ready or typ == .closed or typ == .reset or typ == .err;
}
