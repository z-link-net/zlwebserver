//! Accept 分发与事件循环推进辅助。
// ============================================================================
// Accept 分发与事件循环推进辅助 (Accept Dispatch Helpers)
//
// Phase 1 拆分（2026-10-29）自 core/worker.zig 外提，语义与注释逐行保留：
// - accept 闩锁分桶：消 user-direct 模式 acceptBatch 活锁，同时避免不同
//   listener 互相串行化；
// - 新连接 → 目标 worker 归属判定（decouple owner / 事件队列投影）；
// - 热轮（事件密集）下的事件循环推进策略；
// - P2-2 超时最小堆的元素类型与比较器。
// 以上均为纯函数/全局状态，不依赖 Worker 实例，便于单测门禁独立验证。
// ============================================================================

const std = @import("std");
const el = @import("event_loop.zig");
const socket = @import("zlcore").impl.socket;

/// user-direct 模式下 accept_ready 广播到所有 worker，（P0-FIX 2026-10-05）
/// N 个 worker 同时调用 acceptBatch 会 (N-1)/N WouldBlock 后 break 退出，
/// 形成活锁，故需闩锁。但原全局单闩锁把不同 listener 的 accept 也串行化
/// （P1 改进 2026-10-26：如 HTTP/HTTPS 两端口互相排队等待）。现按
/// listener_id 哈希分 16 桶：同一 listener 仍互斥（消活锁），
/// 不同 listener 互不阻塞。decouple 模式不受影响（accept_ready 携带
/// conn_id，走 ev.conn_id 分支）。
pub var g_accept_latch: [16]std.atomic.Value(bool) = [_]std.atomic.Value(bool){std.atomic.Value(bool).init(false)} ** 16;

pub inline fn acceptLatchIdx(listener_id: u64) usize {
    const mixed = listener_id *% 0x9E37_79B9_7F4A_7C15;
    return @intCast((mixed >> 56) & 0xF);
}

pub fn targetWorkerForAcceptedConn(conn_id: u64, current_worker_id: usize, worker_count: usize) usize {
    return targetWorkerForAcceptedConnWithNet(socket, conn_id, current_worker_id, worker_count);
}

pub fn targetWorkerForAcceptedConnWithNet(comptime Net: type, conn_id: u64, current_worker_id: usize, worker_count: usize) usize {
    const decouple = @import("decouple.zig");
    if (decouple.decouple_state.is_initialized) {
        if (decouple.getOwner(conn_id)) |owner| {
            return owner;
        }
    }
    if (worker_count == 0) return 0;
    if (comptime @hasDecl(Net, "eventQueueProjection")) {
        const proj = Net.eventQueueProjection(conn_id);
        return @as(usize, @intCast(proj)) % worker_count;
    }
    return current_worker_id % worker_count;
}

/// 事件密集时先继续推进 stack，再让发送队列在同一轮里尽早刷新。
pub fn advanceEventLoopIfHot(comptime Net: type, event_loop: *el.EventLoop(Net), has_event: bool, idle_count: *usize) void {
    if (!has_event) return;

    idle_count.* = 0;
    if (comptime (@hasDecl(Net, "driveAndPublishOn") or @hasDecl(Net, "driveAndPublish"))) {
        _ = event_loop.driveAndPublish() catch 0;
    } else if (comptime @hasDecl(Net, "driveOnce")) {
        _ = event_loop.driveOnce() catch 0;
    } else {
        _ = event_loop.wait(0) catch 0;
    }
}

/// P2-2 优化：超时堆元素
pub const TimedConn = struct {
    deadline_ns: i128,
    conn_id: u64,
};

/// P2-2 优化：超时堆上下文（比较器）
pub fn timeoutLessThan(context: void, a: TimedConn, b: TimedConn) std.math.Order {
    _ = context;
    return std.math.order(a.deadline_ns, b.deadline_ns);
}
