//! zlwebserver 解耦 Socket 适配器门面。
// zlwebserver 解耦 Socket 适配器。
// 将 zlwebserver 的 Worker 线程数与 zlstack 网络分片/队列数解耦。
//
// decouple 各子模块的门面：
//   decouple_queues  — 环形缓冲原语与交接消息类型
//   decouple_state   — 全局路由/事件表与诊断
//   decouple_route   — 连接/监听器路由表访问器
//   decouple_events  — 跨 Worker 事件交接与唤醒
//   decouple_adapter — DecoupledSocketAdapter（公开适配器类型）
//
// 可变全局变量仍由 decouple_state 持有；外部调用方通过
// decouple.decouple_state.<name> 访问。

pub const decouple_queues = @import("decouple_queues.zig");
pub const decouple_state = @import("decouple_state.zig");
pub const decouple_route = @import("decouple_route.zig");
pub const decouple_events = @import("decouple_events.zig");
pub const decouple_adapter = @import("decouple_adapter.zig");

pub const ZcBuffer = decouple_adapter.ZcBuffer;
pub const ConnState = decouple_adapter.ConnState;
pub const DecoupledSocketAdapter = decouple_adapter.DecoupledSocketAdapter;

pub const MAX_WORKERS = decouple_state.MAX_WORKERS;
pub const MAX_SHARDS = decouple_state.MAX_SHARDS;
pub const MAX_CONNS_PER_SHARD = decouple_state.MAX_CONNS_PER_SHARD;
pub const CONTROL_BUSY_POLL_INTERVAL = decouple_state.CONTROL_BUSY_POLL_INTERVAL;
pub const control_busy_poll_interval = &decouple_state.control_busy_poll_interval;
pub const applyTuning = decouple_state.applyTuning;
pub inline fn hasPendingAccepts() bool {
    if (comptime @hasDecl(decouple_adapter.SocketApiAdapter, "hasPendingAccepts")) {
        if (decouple_adapter.SocketApiAdapter.hasPendingAccepts()) return true;
    }
    return decouple_state.pending_accept_listeners.len() > 0;
}

// 访问器与辅助函数（函数别名）
pub const getOwner = decouple_route.getOwner;
pub const getListenerQueue = decouple_route.getListenerQueue;
pub const getRoute = decouple_route.getRoute;
pub const peekRoute = decouple_route.peekRoute;
pub const setOwner = decouple_route.setOwner;
pub const setLeftoverSend = decouple_route.setLeftoverSend;
pub const clearRoute = decouple_route.clearRoute;
pub const wakeSleepingWorkers = decouple_events.wakeSleepingWorkers;
pub const drainPendingEvents = decouple_events.drainPendingEvents;

// 环形缓冲原语与消息类型（供外部模块使用）
pub const HandoffEvent = decouple_queues.HandoffEvent;
pub const ConnectRequest = decouple_queues.ConnectRequest;
pub const WriteRequest = decouple_queues.WriteRequest;
pub const LockFreeRingBuffer = decouple_queues.LockFreeRingBuffer;
pub const MutexRingBuffer = decouple_queues.MutexRingBuffer;
pub const IncomingData = decouple_queues.IncomingData;
pub const OutgoingBuffer = decouple_queues.OutgoingBuffer;
pub const ConnRoute = decouple_queues.ConnRoute;
