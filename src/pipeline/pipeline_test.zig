//! Pipeline 集成测试。
// ============================================================================
// Pipeline 集成测试（Pipeline Tests）
//
// 自 pipeline.zig 拆分（2026-12-05）：测试独立文件，经 pipeline.step 公开入口
// 驱动状态机；main.zig 的匿名 test 聚合显式 import 本文件以纳入测试图。
// Mock Net 与 worker_test 共用 core/test_mock_net.zig。
// ============================================================================
const std = @import("std");
const pipeline = @import("pipeline.zig");
const ctx_mod = @import("context.zig");
const parser = @import("../protocol/http1/parser_gen.zig");
const MockNet = @import("../core/test_mock_net.zig").MockNet;

const step = pipeline.step;

test "pipeline: ReadRxBuffer falls back to recv when recvZc is not supported" {
    MockNet.reset();
    MockNet.feed("GET / HTTP/1.1\r\nHost: example\r\n\r\n");

    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx_storage: [256]u8 = undefined;
    var tx_storage: [256]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 1,
        .arena = arena,
        .rx_buffer = rx_storage[0..],
        .tx_buffer = tx_storage[0..],
    };
    defer ctx.deinit();

    try step(MockNet, &ctx);

    try std.testing.expectEqual(@as(usize, 1), MockNet.recv_zc_calls);
    try std.testing.expectEqual(@as(usize, 1), MockNet.recv_calls);
    try std.testing.expectEqual(ctx_mod.ConnectionState.WriteTxBuffer, ctx.state);
    try std.testing.expect(ctx.tx_len > 0);
    try std.testing.expectEqualStrings("/", ctx.path);
}

test "pipeline: ProcessHandler dispatches api status route" {
    MockNet.reset();
    MockNet.feed("GET /api/status HTTP/1.1\r\nHost: example\r\nConnection: close\r\n\r\n");

    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx_storage: [512]u8 = undefined;
    var tx_storage: [512]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 2,
        .arena = arena,
        .rx_buffer = rx_storage[0..],
        .tx_buffer = tx_storage[0..],
    };
    defer ctx.deinit();

    try step(MockNet, &ctx);
    try std.testing.expectEqual(ctx_mod.ConnectionState.WriteTxBuffer, ctx.state);

    try step(MockNet, &ctx);

    try std.testing.expectEqual(@as(usize, 1), MockNet.recv_calls);
    try std.testing.expectEqual(@as(usize, 1), MockNet.send_calls);
    try std.testing.expectEqual(ctx_mod.ConnectionState.Close, ctx.state);
    try std.testing.expectEqualStrings("/api/status", ctx.path);
    try std.testing.expect(std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "UP-AND-OK") != null);
}

test "pipeline: HTTP1 large body accumulates across recv beyond rx buffer" {
    MockNet.reset();
    var rx: [128]u8 = undefined;
    var tx: [512]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 24,
        .arena = std.heap.ArenaAllocator.init(std.testing.allocator),
        .rx_buffer = &rx,
        .tx_buffer = &tx,
        .conn_gpa = std.testing.allocator,
    };
    defer ctx.deinit();

    const body = "B" ** 1000;
    const header = "POST /echo HTTP/1.1\r\nContent-Length: 1000\r\nConnection: close\r\n\r\n";
    MockNet.feed(header);
    try step(MockNet, &ctx);
    try std.testing.expectEqual(ctx_mod.ConnectionState.ReadRxBuffer, ctx.state);
    try std.testing.expect(ctx.hasOwnedRx());
    try std.testing.expectEqual(header.len, ctx.rxPendingLen());

    MockNet.feed(body);
    try step(MockNet, &ctx);
    try std.testing.expectEqual(ctx_mod.ConnectionState.WriteTxBuffer, ctx.state);
    try std.testing.expectEqualStrings(body, ctx.body);
    try std.testing.expectEqualStrings(body, ctx.tx_file_data);
    try std.testing.expect(std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "Content-Length: 1000") != null);
}

test "pipeline: HTTP1 pipeline reads fragmented body before dispatch and preserves next request" {
    MockNet.reset();
    var rx: [512]u8 = undefined;
    var tx: [512]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 23,
        .arena = std.heap.ArenaAllocator.init(std.testing.allocator),
        .rx_buffer = &rx,
        .tx_buffer = &tx,
    };
    defer ctx.deinit();
    MockNet.feed("POST /api/status HTTP/1.1\r\nContent-Length: 4\r\n\r\nda");
    try step(MockNet, &ctx);
    try std.testing.expectEqual(ctx_mod.ConnectionState.ReadRxBuffer, ctx.state);
    try std.testing.expectEqual(@as(usize, 0), ctx.tx_len);
    MockNet.feed("taGET /next HTTP/1.1\r\n\r\n");
    try step(MockNet, &ctx);
    try std.testing.expectEqualStrings("data", ctx.body);
    try std.testing.expect(ctx.tx_len > 0);
    try std.testing.expectEqual(ctx_mod.ConnectionState.WriteTxBuffer, ctx.state);
    ctx.resetForNextRequest();
    try std.testing.expectEqualStrings("GET /next HTTP/1.1\r\n\r\n", ctx.requestBytes());
    try std.testing.expect(try parser.parse(&ctx));
    try std.testing.expectEqualStrings("/next", ctx.path);
    try std.testing.expectEqualStrings("", ctx.body);
}

test "pipeline: Expect 100-continue sends interim response before body" {
    MockNet.reset();
    MockNet.feed("POST /echo HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n");

    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx_storage: [256]u8 = undefined;
    var tx_storage: [512]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 27,
        .arena = arena,
        .rx_buffer = rx_storage[0..],
        .tx_buffer = tx_storage[0..],
    };
    defer ctx.deinit();

    try step(MockNet, &ctx);
    try std.testing.expect(std.mem.indexOf(u8, MockNet.sent[0..MockNet.sent_len], "HTTP/1.1 100 Continue\r\n\r\n") != null);
    try std.testing.expectEqual(ctx_mod.ConnectionState.ReadRxBuffer, ctx.state);

    MockNet.feed("pong");
    var i: usize = 0;
    while (i < 16 and ctx.state != .Close) : (i += 1) try step(MockNet, &ctx);
    try std.testing.expect(std.mem.indexOf(u8, MockNet.sent[0..MockNet.sent_len], "pong") != null);
}
