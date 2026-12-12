//! decouple 模块的跨 Worker 事件投递与唤醒。
// 跨 Worker 交接：入站事件推送、休眠 Worker 唤醒，以及
// 延迟（pending-owner）事件路由。

const std = @import("std");
const zlcore = @import("zlcore");
const SocketApiAdapter = zlcore.impl.socket;
const decouple_queues = @import("decouple_queues.zig");
const decouple_state = @import("decouple_state.zig");
const decouple_route = @import("decouple_route.zig");

const HandoffEvent = decouple_queues.HandoffEvent;
const listenerWorker = decouple_state.listenerWorker;
const routeQueueIndex = decouple_state.routeQueueIndex;

pub fn pushIncomingEvent(worker_id: usize, ev: HandoffEvent) void {
    if (worker_id >= decouple_state.incoming_event_queues.len) return;
    if (decouple_state.incoming_event_queues[worker_id].push(ev)) {
        _ = decouple_state.event_path_diag.incoming_pushes.fetchAdd(1, .monotonic);
        if (worker_id < decouple_state.worker_event_diag.len) {
            const diag = &decouple_state.worker_event_diag[worker_id];
            _ = diag.incoming_pushes.fetchAdd(1, .monotonic);
            switch (ev.typ) {
                .recv_ready => _ = diag.recv_events.fetchAdd(1, .monotonic),
                .send_ready => _ = diag.send_events.fetchAdd(1, .monotonic),
                else => {},
            }
            decouple_state.updateMaxDepth(&diag.max_depth, decouple_state.incoming_event_queues[worker_id].len());
        }
        switch (ev.typ) {
            .recv_ready => _ = decouple_state.event_path_diag.recv_events.fetchAdd(1, .monotonic),
            .send_ready => _ = decouple_state.event_path_diag.send_events.fetchAdd(1, .monotonic),
            else => {},
        }
        _ = decouple_state.worker_event_counts[worker_id].fetchAdd(1, .release);

        // P0 唤醒合并：仅在目标 worker 确实处于 sleeping 状态时才写 eventfd。
        // 漏唤醒窗口由 waitOn 的「置位 sleeping 后二次检查 localEventCount」兜底：
        // 若本次 push 与 swap 发生在 worker 置位之前，worker 的二次检查会看到
        // 队列非空并立即返回，不会带着事件睡满整个退避超时。
        if (worker_id < decouple_state.worker_is_sleeping.len) {
            const was_sleeping = decouple_state.worker_is_sleeping[worker_id].swap(false, .acq_rel);
            if (was_sleeping) {
                if (worker_id < decouple_state.worker_event_diag.len) {
                    _ = decouple_state.worker_event_diag[worker_id].futex_wake_calls.fetchAdd(1, .monotonic);
                }
                SocketApiAdapter.wakeWorker(@intCast(worker_id));
            }
        }
    } else {
        _ = decouple_state.event_path_diag.incoming_drops.fetchAdd(1, .monotonic);
        std.log.warn("DECOUPLE pushIncomingEvent overflow: worker={} typ={any}", .{ worker_id, ev.typ });
    }
}

/// P0-3 CPU-OPT 2026-09-03: 唤醒所有正在休眠的 worker（写其 queue_eventfd）。
/// accept_ready 广播事件到达时调用——worker 空闲自适应退避休眠后，若新连接
/// 到达而无人唤醒，建连会被退避延迟（最长 100ms）。广播到达表示有连接可
/// accept，任一 worker 醒来处理 pending_accept_listeners 即可。
pub fn wakeSleepingWorkers() void {
    for (decouple_state.worker_is_sleeping, 0..) |*flag, i| {
        if (flag.swap(false, .acq_rel)) {
            if (i < decouple_state.worker_event_diag.len) {
                _ = decouple_state.worker_event_diag[i].futex_wake_calls.fetchAdd(1, .monotonic);
            }
            SocketApiAdapter.wakeWorker(@intCast(i));
        }
    }
}

pub fn pendingEventForConn(conn_id: u64, ev: HandoffEvent) void {
    const shard_idx = routeQueueIndex(conn_id);
    if (shard_idx >= decouple_state.zlstack_shards_count) return;
    if (!decouple_state.pending_incoming_event_queues[shard_idx].push(ev)) {
        std.log.warn("DECOUPLE pending overflow: conn_id={} shard={} typ={any}", .{ conn_id, shard_idx, ev.typ });
    } else {
        _ = decouple_state.event_path_diag.pending_pushes.fetchAdd(1, .monotonic);
    }
}

pub fn drainPendingEvents(shard_idx: usize) void {
    if (shard_idx >= decouple_state.zlstack_shards_count) return;

    var count = decouple_state.pending_incoming_event_queues[shard_idx].len();
    while (count > 0) : (count -= 1) {
        const ev = decouple_state.pending_incoming_event_queues[shard_idx].pop() orelse break;
        _ = decouple_state.event_path_diag.pending_pops.fetchAdd(1, .monotonic);
        if (ev.conn_id) |conn_id| {
            var owner = decouple_route.getOwner(conn_id);
            if (owner == null) {
                if (comptime @hasDecl(SocketApiAdapter, "getConnWorker")) {
                    owner = SocketApiAdapter.getConnWorker(conn_id);
                }
            }
            if (owner == null) {
                const assigned: u16 = @intCast(decouple_state.round_robin_worker.fetchAdd(1, .monotonic) % decouple_state.zlwebserver_workers_count);
                decouple_route.setOwner(conn_id, assigned);
                if (comptime @hasDecl(SocketApiAdapter, "setConnWorker")) {
                    SocketApiAdapter.setConnWorker(conn_id, assigned);
                }
                owner = assigned;
            }
            pushIncomingEvent(owner.?, ev);
        } else if (ev.listener_id) |listener_id| {
            const owner: usize = listenerWorker(listener_id);
            pushIncomingEvent(owner, ev);
        }
    }
}
