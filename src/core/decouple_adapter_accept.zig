//! DecoupledSocketAdapter 的 accept 批量分发。
// ============================================================================
// DecoupledSocketAdapter accept 批量分发（Adapter Accept）
//
// 自 decouple_adapter_dispatch.zig 拆分（2026-12-05）：pending listener 批量
// accept、known listener 节流探测、无 acceptBatch 后端回退、新连接 owner
// 分配与跨 shard 事件投递。函数体逐行原样搬运，dispatch 保留门面转发。
// ============================================================================
const std = @import("std");
const zabi = @import("zlcore").zabi;
const zlcore = @import("zlcore");
const SocketApiAdapter = zlcore.impl.socket;
const decouple_queues = @import("decouple_queues.zig");
const decouple_state = @import("decouple_state.zig");
const decouple_route = @import("decouple_route.zig");
const decouple_events = @import("decouple_events.zig");

const HandoffEvent = decouple_queues.HandoffEvent;
const routeQueueIndex = decouple_state.routeQueueIndex;

/// 扣减 accept 预算；批量可能超过剩余预算，最低归零。
pub fn consumeBudget(budget: *usize, used: usize) void {
    if (used >= budget.*) {
        budget.* = 0;
    } else {
        budget.* -= used;
    }
}

/// 2. 并发处理 pending listener 的 accept（批量，优先入队 accept_ready）。
/// 原实现逐连接 SocketApiAdapter.accept，（P0-PERF 2026-09-01）
/// 每次 IPC 往返只取 1 个连接，10k 并发建连时 accept 串行链成为
/// 上限。改为 acceptBatch 一次 IPC 往返取至多 ACCEPT_BATCH_MAX
/// 个连接（daemon accept_conn_batch handler 已支持批量，满批后
/// 会 re-notify）。并发 worker 对同一 listener 的批量取由 daemon
/// 侧 per-IpcConnection mutex 串行化，语义与逐连接一致。
/// 后端无 acceptBatch（如 posix）时回退逐连接 accept。
/// 使用 accept_batch_in_progress CAS 确保只有一个 Worker 负责批量收割并 round-robin 分发，（P0-FIX）
/// 防止多 Worker 并发调用 popAcceptBatch 破坏底层 SPSC ring buffer 并产生重复 conn_id。
pub fn acceptPendingBatch() void {
    if (decouple_state.accept_batch_in_progress.cmpxchgStrong(false, true, .acquire, .monotonic) != null) return;
    defer decouple_state.accept_batch_in_progress.store(false, .release);

    var accept_budget: usize = decouple_state.control_accept_budget;
    if (comptime @hasDecl(SocketApiAdapter, "acceptBatch")) {
        const burst_remaining = decouple_state.burst_reap_rounds.load(.monotonic);
        if (burst_remaining > 0) {
            _ = decouple_state.burst_reap_rounds.fetchSub(1, .monotonic);
        }
        var batch_buf: [zabi.ipc.ACCEPT_BATCH_MAX]u64 = undefined;
        acceptPendingListenersBatch(&accept_budget, &batch_buf);
        probeKnownListeners(&accept_budget, &batch_buf, burst_remaining);
    } else {
        acceptPendingListenersFallback(&accept_budget);
    }
}

/// 阶段 1: 优先消费 pending_accept_listeners 队列。
fn acceptPendingListenersBatch(accept_budget: *usize, batch_buf: *[zabi.ipc.ACCEPT_BATCH_MAX]u64) void {
    while (accept_budget.* > 0) {
        const listener_id = decouple_state.pending_accept_listeners.pop() orelse break;
        _ = decouple_state.event_path_diag.accept_calls.fetchAdd(1, .monotonic);

        const to_accept = @min(batch_buf.len, accept_budget.*);
        const batch_count = SocketApiAdapter.acceptBatch(listener_id, to_accept, batch_buf) catch |err| switch (err) {
            error.WouldBlock => {
                _ = decouple_state.event_path_diag.accept_wouldblock.fetchAdd(1, .monotonic);
                continue;
            },
            else => {
                _ = decouple_state.event_path_diag.accept_errors.fetchAdd(1, .monotonic);
                std.log.warn("DECOUPLE acceptBatch FAILED: listener_id={} err={any}", .{ listener_id, err });
                continue;
            },
        };
        if (batch_count == 0) continue;

        decouple_state.burst_reap_rounds.store(decouple_state.burst_reap_rounds_target, .release);
        std.log.debug("[ACCEPT_DIAG] batch_count={} conns={any}", .{ batch_count, batch_buf[0..batch_count] });
        _ = decouple_state.event_path_diag.accept_successes.fetchAdd(@intCast(batch_count), .monotonic);
        consumeBudget(accept_budget, batch_count);

        distributeAcceptedBatch(listener_id, batch_buf[0..batch_count]);

        // 只要本次取出了连接且仍有 budget，requeue 继续排空
        if (batch_count > 0 and accept_budget.* > 0) {
            if (decouple_state.pending_accept_listeners.push(listener_id)) {
                _ = decouple_state.event_path_diag.accept_requeues.fetchAdd(1, .monotonic);
            } else {
                _ = decouple_state.event_path_diag.accept_ready_queue_drops.fetchAdd(1, .monotonic);
            }
        }
    }
}

/// known_listeners 探测节流：accept 突发期、每 256 轮兜底、或 SHM 有就绪连接时才探测。
pub fn shouldProbeKnownListeners(burst_remaining: usize, probe_tick: u64, has_shm_accepts: bool) bool {
    return burst_remaining > 0 or (probe_tick & (decouple_state.listener_probe_interval_rounds - 1)) == 0 or has_shm_accepts;
}

/// 阶段 2: 轮询所有 known_listeners（突发期、超时唤醒或常规轮询）。
/// 彻底解决多 Shard 连接建立时差导致的单次 acceptBatch 返回 0 后 listener 丢失挂死问题。
/// 无条件每轮轮询会按 worker×loop 频率打满 UDS（P0-PERF 2026-10-10）
/// acceptBatch IPC（实测 ~3.9M attempts / 64% daemon CPU，压垮控制面并
/// 放大连接建立延迟）。改为仅在 accept 突发期（burst_reap_rounds>0，
/// accept_ready 到达时置 64）或低频兜底探测（每 256 轮一次）时才轮询，
/// 保留防挂死语义但把空闲期 IPC 风暴降为零。
fn probeKnownListeners(accept_budget: *usize, batch_buf: *[zabi.ipc.ACCEPT_BATCH_MAX]u64, burst_remaining: usize) void {
    const k_count = decouple_state.known_listener_count.load(.acquire);
    const probe_tick = decouple_state.listener_probe_counter.fetchAdd(1, .monotonic);
    const has_shm_accepts = if (comptime @hasDecl(SocketApiAdapter, "hasPendingAccepts")) SocketApiAdapter.hasPendingAccepts() else false;
    const probe_eligible = shouldProbeKnownListeners(burst_remaining, probe_tick, has_shm_accepts);
    if (accept_budget.* > 0 and k_count > 0 and probe_eligible) {
        for (0..k_count) |k_i| {
            if (accept_budget.* == 0) break;
            const listener_id = decouple_state.known_listeners[k_i];
            if (listener_id == 0) continue;

            while (accept_budget.* > 0) {
                const to_accept = @min(batch_buf.len, accept_budget.*);
                const batch_count = SocketApiAdapter.acceptBatch(listener_id, to_accept, batch_buf) catch |err| switch (err) {
                    error.WouldBlock => @as(usize, 0),
                    else => blk: {
                        std.log.warn("DECOUPLE known acceptBatch FAILED: listener_id={} err={any}", .{ listener_id, err });
                        break :blk @as(usize, 0);
                    },
                };
                if (batch_count == 0) break;

                decouple_state.burst_reap_rounds.store(decouple_state.burst_reap_rounds_target, .release);
                std.log.debug("[ACCEPT_DIAG known] batch_count={} conns={any}", .{ batch_count, batch_buf[0..batch_count] });
                _ = decouple_state.event_path_diag.accept_successes.fetchAdd(@intCast(batch_count), .monotonic);
                if (batch_count >= accept_budget.*) {
                    accept_budget.* = 0;
                } else {
                    accept_budget.* -= batch_count;
                }

                distributeAcceptedBatch(listener_id, batch_buf[0..batch_count]);
            }
        }
    }
}

/// 后端无 acceptBatch（如 posix）时回退逐连接 accept。
fn acceptPendingListenersFallback(accept_budget: *usize) void {
    while (accept_budget.* > 0) {
        const listener_id = decouple_state.pending_accept_listeners.pop() orelse break;
        _ = decouple_state.event_path_diag.accept_calls.fetchAdd(1, .monotonic);

        if (SocketApiAdapter.accept(listener_id)) |conn_id| {
            _ = decouple_state.event_path_diag.accept_successes.fetchAdd(1, .monotonic);
            accept_budget.* -= 1;

            // 新连接全量对等均匀轮询分配至所有 Worker (0..N-1)
            const assigned_worker: u16 = if (decouple_route.getOwner(conn_id)) |existing_owner|
                existing_owner
            else blk: {
                const new_owner: u16 = @intCast(decouple_state.round_robin_worker.fetchAdd(1, .monotonic) % decouple_state.zlwebserver_workers_count);
                decouple_route.setOwner(conn_id, new_owner);
                if (comptime @hasDecl(SocketApiAdapter, "setConnWorker")) {
                    SocketApiAdapter.setConnWorker(conn_id, new_owner);
                }
                break :blk new_owner;
            };
            if (decouple_route.getRoute(conn_id)) |route| {
                route.closed = false;
            }
            decouple_events.pushIncomingEvent(assigned_worker, HandoffEvent{
                .typ = .accept_ready,
                .conn_id = conn_id,
                .listener_id = listener_id,
            });
            decouple_events.drainPendingEvents(routeQueueIndex(conn_id));

            if (decouple_state.pending_accept_listeners.push(listener_id)) {
                _ = decouple_state.event_path_diag.accept_requeues.fetchAdd(1, .monotonic);
            } else {
                _ = decouple_state.event_path_diag.accept_ready_queue_drops.fetchAdd(1, .monotonic);
            }
        } else |err| {
            if (err == error.WouldBlock) {
                _ = decouple_state.event_path_diag.accept_wouldblock.fetchAdd(1, .monotonic);
            } else {
                _ = decouple_state.event_path_diag.accept_errors.fetchAdd(1, .monotonic);
            }
            if (err != error.WouldBlock) {
                std.log.warn("DECOUPLE accept FAILED: listener_id={} err={any}", .{ listener_id, err });
            }
            break;
        }
    }
}

/// touched-shard 掩码位；shard 索引超出 64 位时返回 0（不参与本轮 drain）。
pub fn shardMaskBit(index: usize) u64 {
    if (index >= 64) return 0;
    return @as(u64, 1) << @intCast(index);
}

fn distributeAcceptedBatch(listener_id: u64, conns: []const u64) void {
    var touched_shards_mask: u64 = 0;
    for (conns) |conn_id| {
        // 新连接分配：优先继承底层已分配的 worker（与 pending_rx 及 SHM 投递队列严格对齐）
        const assigned_worker: u16 = if (decouple_route.getOwner(conn_id)) |existing_owner| blk: {
            if (comptime @hasDecl(SocketApiAdapter, "setConnWorker")) {
                SocketApiAdapter.setConnWorker(conn_id, existing_owner);
            }
            break :blk existing_owner;
        } else if (comptime @hasDecl(SocketApiAdapter, "getConnWorker")) blk: {
            if (SocketApiAdapter.getConnWorker(conn_id)) |w| {
                decouple_route.setOwner(conn_id, w);
                break :blk w;
            }
            const new_owner: u16 = @intCast(decouple_state.round_robin_worker.fetchAdd(1, .monotonic) % decouple_state.zlwebserver_workers_count);
            decouple_route.setOwner(conn_id, new_owner);
            if (comptime @hasDecl(SocketApiAdapter, "setConnWorker")) {
                SocketApiAdapter.setConnWorker(conn_id, new_owner);
            }
            break :blk new_owner;
        } else blk: {
            const new_owner: u16 = @intCast(decouple_state.round_robin_worker.fetchAdd(1, .monotonic) % decouple_state.zlwebserver_workers_count);
            decouple_route.setOwner(conn_id, new_owner);
            if (comptime @hasDecl(SocketApiAdapter, "setConnWorker")) {
                SocketApiAdapter.setConnWorker(conn_id, new_owner);
            }
            break :blk new_owner;
        };
        if (decouple_route.getRoute(conn_id)) |route| {
            route.closed = false;
        }
        decouple_events.pushIncomingEvent(assigned_worker, HandoffEvent{
            .typ = .accept_ready,
            .conn_id = conn_id,
            .listener_id = listener_id,
        });
        const q_idx = routeQueueIndex(conn_id);
        if (q_idx < 64) {
            touched_shards_mask |= shardMaskBit(q_idx);
        }
    }
    var s_idx: usize = 0;
    while (s_idx < decouple_state.zlstack_shards_count and s_idx < 64) : (s_idx += 1) {
        if ((touched_shards_mask & shardMaskBit(s_idx)) != 0) {
            decouple_events.drainPendingEvents(s_idx);
        }
    }
}
