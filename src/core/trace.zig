//! 核心追踪与可观测性门面。
//!
//! 职责：
//!   - 解除 zlwebserver 对 zlstack 内部 observability.trace 的非法反向依赖
//!   - 严格满足 AGENTS.md 规定的模块边界（应用层不得直接 @import 守护进程内部源码）
//!   - 提供高性能、零开销内联追踪桩与兼容接口

const std = @import("std");
const build_options = @import("build_options");

pub const EventType = enum(u8) {
    rx_packet,
    dispatch,
    queue_push,
    queue_pop,
    conn_accept,
    conn_close,
    conn_error,
    http_begin,
    http_end,
    tx_push,
    tx_send,
    tx_agg_push,
    tx_agg_pop,
    wakeup,
    drop,
    poll,
    advance,
    route_match,
    handler_begin,
    handler_end,
    response_create,
    send_attempt,
    send_wouldblock,
    send_error,
};

pub const Stage = enum(u8) {
    accept,
    parse,
    route,
    handler,
    response,
    complete,
    tx_enqueue,
    tx_send,
    tx_flush,
    ipc_close,
    send_prepare,
    enqueue_tx,
    runtime_flush,
    backend_send,
};

pub const Scope = struct {
    pub inline fn end(self: Scope) void {
        _ = self;
    }
};

pub inline fn emit(event_type: anytype, conn_id: u64, extra: u32) void {
    _ = event_type;
    _ = conn_id;
    _ = extra;
}

pub inline fn scope(stage: Stage, conn_id: u64) Scope {
    _ = stage;
    _ = conn_id;
    return Scope{};
}

pub inline fn mark(stage: Stage, conn_id: u64, extra: u32) void {
    _ = stage;
    _ = conn_id;
    _ = extra;
}

pub inline fn initShm() void {
    // 解耦后的常驻钩子，避免应用进程非法映射内部私有 trace shm
}

const testing = std.testing;

test "trace: event/stage tags keep stable numeric values" {
    try testing.expectEqual(@as(u8, 0), @intFromEnum(EventType.rx_packet));
    try testing.expectEqual(@as(u8, 23), @intFromEnum(EventType.send_error));
    try testing.expectEqualStrings("send_error", @tagName(EventType.send_error));

    try testing.expectEqual(@as(u8, 0), @intFromEnum(Stage.accept));
    try testing.expectEqual(@as(u8, 13), @intFromEnum(Stage.backend_send));
    try testing.expectEqualStrings("backend_send", @tagName(Stage.backend_send));
}

test "trace: no-op facade accepts every entry point" {
    emit(EventType.rx_packet, 1, 2);
    const s = scope(Stage.parse, 1);
    s.end();
    mark(Stage.handler, 1, 3);
    initShm();
    try testing.expect(true);
}
