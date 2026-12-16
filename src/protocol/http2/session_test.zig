//! HTTP/2 会话处理器单元测试。
const std = @import("std");
const session = @import("session.zig");
const ctx_mod = @import("../../pipeline/context.zig");
const http_types = @import("../../core/http_types.zig");
const firewall_mod = @import("../../filter/firewall.zig");
const guard_mod = @import("../../filter/guard.zig");
const resp = @import("session_response.zig");
const enc = @import("hpack_encode.zig");
const hpack = @import("hpack.zig");

const processHttp2 = session.processHttp2;
const PREFACE = session.PREFACE;
const MAX_FRAME_SIZE = session.MAX_FRAME_SIZE;
const ERR_PROTOCOL = session.ERR_PROTOCOL;
const ERR_REFUSED_STREAM = session.ERR_REFUSED_STREAM;
const ERR_FRAME_SIZE = session.ERR_FRAME_SIZE;
/// 服务端前言 SETTINGS 帧长度（随通告项变化，测试按实际值取偏移）。
const settings_len = @import("session_constants.zig").SERVER_SETTINGS.len;

fn writeFrameHeader(out: []u8, length: u24, ftype: u8, flags: u8, stream_id: u32) void {
    std.mem.writeInt(u24, out[0..3], length, .big);
    out[3] = ftype;
    out[4] = flags;
    std.mem.writeInt(u32, out[5..9], stream_id, .big);
}

// ============================================================================
// 单元测试
// ============================================================================

/// 测试辅助：在 buf 偏移 p 处写入一个 HTTP/2 帧，返回新偏移。
fn testPutFrameNoPayload(buf: []u8, p0: usize, ftype: u8, flags: u8, sid: u32, len: usize) usize {
    std.mem.writeInt(u24, buf[p0..][0..3], @intCast(len), .big);
    buf[p0 + 3] = ftype;
    buf[p0 + 4] = flags;
    std.mem.writeInt(u32, buf[p0 + 5 ..][0..4], sid, .big);
    return p0 + 9 + len;
}

fn testPutFrame(buf: []u8, p0: usize, ftype: u8, flags: u8, sid: u31, payload: []const u8) usize {
    var p = p0;
    writeFrameHeader(buf[p..][0..9], @intCast(payload.len), ftype, flags, sid);
    p += 9;
    if (payload.len > 0) {
        @memcpy(buf[p..][0..payload.len], payload);
        p += payload.len;
    }
    return p;
}

test "session: HTTP/2 preface, settings and headers 200 response" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx_buf: [1024]u8 = undefined;
    var tx_buf: [1024]u8 = undefined;

    var ctx = ctx_mod.RequestContext{
        .id = 1,
        .arena = arena,
        .rx_buffer = rx_buf[0..],
        .tx_buffer = tx_buf[0..],
    };
    defer ctx.deinit();

    // 构造请求：Preface + 空 SETTINGS 帧 + HEADERS 帧 (stream_id = 1)
    var p: usize = 0;
    @memcpy(ctx.rx_buffer[p .. p + PREFACE.len], PREFACE);
    p += PREFACE.len;

    // 客户端空 SETTINGS 帧 (9 bytes, type=4, flags=0, stream_id=0)
    ctx.rx_buffer[p + 0] = 0x00;
    ctx.rx_buffer[p + 1] = 0x00;
    ctx.rx_buffer[p + 2] = 0x00;
    ctx.rx_buffer[p + 3] = 0x04; // SETTINGS
    ctx.rx_buffer[p + 4] = 0x00; // flags = 0
    @memset(ctx.rx_buffer[p + 5 .. p + 9], 0);
    p += 9;

    // 客户端 HEADERS 帧 (9 bytes header + 1 byte HPACK GET /, stream_id = 1)
    ctx.rx_buffer[p + 0] = 0x00;
    ctx.rx_buffer[p + 1] = 0x00;
    ctx.rx_buffer[p + 2] = 0x01; // len = 1
    ctx.rx_buffer[p + 3] = 0x01; // HEADERS
    ctx.rx_buffer[p + 4] = 0x05; // END_STREAM | END_HEADERS
    ctx.rx_buffer[p + 5] = 0x00;
    ctx.rx_buffer[p + 6] = 0x00;
    ctx.rx_buffer[p + 7] = 0x00;
    ctx.rx_buffer[p + 8] = 0x01; // stream_id = 1
    ctx.rx_buffer[p + 9] = 0x82; // :method: GET (HPACK index 2)
    p += 10;
    ctx.rx_len = p;

    const has_tx = try processHttp2(&ctx);
    try std.testing.expect(has_tx);
    try std.testing.expect(ctx.h2_preface_received);
    try std.testing.expectEqual(@as(u32, 1), ctx.request_count);

    // 服务端响应应包含：
    // 1. 服务端 Preface SETTINGS（9 字节头部 + 3 个 settings×6）
    // 2. SETTINGS ACK（9B）
    // 3. HEADERS 200（10B）
    // 4. DATA "Hello Final"（9 字节头部 + 11 字节 body = 20B）
    // 总计 settings_len + 9 + 10 + 20
    try std.testing.expectEqual(settings_len + 39, ctx.tx_len);
    // 检查 HEADERS 帧内的状态码 200
    // 偏移: settings_len(server settings) + 9(settings ack) + 9(HEADERS 帧头)
    try std.testing.expectEqual(@as(u8, 0x88), ctx.tx_buffer[settings_len + 18]);
    // 检查 DATA 帧内容 "Hello Final"（取尾部 11 字节，避免依赖前缀帧长）
    try std.testing.expectEqualStrings("Hello Final", ctx.tx_buffer[ctx.tx_len - 11 .. ctx.tx_len]);
}

test "session: HTTP/2 POST with DATA frame body accumulation and response" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx_buf: [1024]u8 = undefined;
    var tx_buf: [1024]u8 = undefined;

    var ctx = ctx_mod.RequestContext{
        .id = 2,
        .arena = arena,
        .rx_buffer = rx_buf[0..],
        .tx_buffer = tx_buf[0..],
    };
    defer ctx.deinit();

    // 1. 发送 Preface + SETTINGS + HEADERS (END_HEADERS only, NO END_STREAM)
    var p: usize = 0;
    @memcpy(ctx.rx_buffer[p .. p + PREFACE.len], PREFACE);
    p += PREFACE.len;

    // SETTINGS（9B）
    ctx.rx_buffer[p + 0] = 0x00;
    ctx.rx_buffer[p + 1] = 0x00;
    ctx.rx_buffer[p + 2] = 0x00;
    ctx.rx_buffer[p + 3] = 0x04; // SETTINGS
    ctx.rx_buffer[p + 4] = 0x00;
    @memset(ctx.rx_buffer[p + 5 .. p + 9], 0);
    p += 9;

    // HEADERS 帧 (stream_id = 3, flags = 0x04 (END_HEADERS only, no END_STREAM))
    // HPACK 块: 0x83 (:method: POST, index 3), 0x84 (:path: /, index 4)
    ctx.rx_buffer[p + 0] = 0x00;
    ctx.rx_buffer[p + 1] = 0x00;
    ctx.rx_buffer[p + 2] = 0x02; // len = 2
    ctx.rx_buffer[p + 3] = 0x01; // HEADERS
    ctx.rx_buffer[p + 4] = 0x04; // END_HEADERS only
    ctx.rx_buffer[p + 5] = 0x00;
    ctx.rx_buffer[p + 6] = 0x00;
    ctx.rx_buffer[p + 7] = 0x00;
    ctx.rx_buffer[p + 8] = 0x03; // stream_id = 3
    ctx.rx_buffer[p + 9] = 0x83; // :method: POST (index 3)
    ctx.rx_buffer[p + 10] = 0x84; // :path: / (index 4)
    p += 11;
    ctx.rx_len = p;

    // 第一次 process: 应该消费 preface, settings, headers, 并回复 server preface + settings ack
    // 但因为 END_STREAM 没有到达，不应提前产生 stream 3 的响应！
    _ = try processHttp2(&ctx);
    try std.testing.expect(ctx.h2_preface_received);
    try std.testing.expectEqual(@as(u32, 0), ctx.request_count);
    try std.testing.expect(ctx.h2_streams[0].active);
    try std.testing.expectEqual(@as(u32, 3), ctx.h2_streams[0].stream_id);
    try std.testing.expectEqual(http_types.Method.POST, ctx.h2_streams[0].method);

    // 清空 tx_len 准备接收第二批响应
    ctx.tx_len = 0;

    // 2. 发送 DATA 帧 (stream_id = 3, flags = 0x01 (END_STREAM), payload = "body_data")
    const post_body = "body_data";
    ctx.rx_buffer[0] = 0x00;
    ctx.rx_buffer[1] = 0x00;
    ctx.rx_buffer[2] = @intCast(post_body.len); // len
    ctx.rx_buffer[3] = 0x00; // type = DATA
    ctx.rx_buffer[4] = 0x01; // flags = END_STREAM
    ctx.rx_buffer[5] = 0x00;
    ctx.rx_buffer[6] = 0x00;
    ctx.rx_buffer[7] = 0x00;
    ctx.rx_buffer[8] = 0x03; // stream_id = 3
    @memcpy(ctx.rx_buffer[9 .. 9 + post_body.len], post_body);
    ctx.rx_len = 9 + post_body.len;

    const has_tx2 = try processHttp2(&ctx);
    try std.testing.expect(has_tx2);
    try std.testing.expectEqual(@as(u32, 1), ctx.request_count);
    try std.testing.expect(!ctx.h2_streams[0].active); // stream completed and deactivated

    // 验证响应包含 HEADERS 200 (10B) + DATA "Hello Final" (20B)
    try std.testing.expectEqual(@as(usize, 30), ctx.tx_len);
    try std.testing.expectEqual(@as(u8, 0x88), ctx.tx_buffer[9]); // status 200
    try std.testing.expectEqualStrings("Hello Final", ctx.tx_buffer[19..30]);
}

test "session: HTTP/2 RST_STREAM reclaims stream slot" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx_buf: [1024]u8 = undefined;
    var tx_buf: [1024]u8 = undefined;

    var ctx = ctx_mod.RequestContext{
        .id = 3,
        .arena = arena,
        .rx_buffer = rx_buf[0..],
        .tx_buffer = tx_buf[0..],
    };
    defer ctx.deinit();

    // Preface + HEADERS(sid=1，仅 END_HEADERS) + RST_STREAM(sid=1) + HEADERS(sid=3，END_STREAM)
    var p: usize = 0;
    @memcpy(rx_buf[p .. p + PREFACE.len], PREFACE);
    p += PREFACE.len;
    p = testPutFrame(&rx_buf, p, 0x01, 0x04, 1, &.{0x82}); // HEADERS GET /，无 END_STREAM
    p = testPutFrame(&rx_buf, p, 0x03, 0x00, 1, &.{ 0x00, 0x00, 0x00, 0x07 }); // RST_STREAM NO_ERROR
    p = testPutFrame(&rx_buf, p, 0x01, 0x05, 3, &.{0x82}); // HEADERS sid=3 带 END_STREAM
    ctx.rx_len = p;

    _ = try processHttp2(&ctx);

    // 槽位 0 必须先被 sid=1 占用再被 RST 释放，随后 sid=3 复用并完成响应
    for (&ctx.h2_streams) |*s| {
        try std.testing.expect(!s.active);
    }
    try std.testing.expectEqual(@as(u32, 1), ctx.request_count);

    // tx: SERVER SETTINGS + HEADERS 响应(10) + DATA(20)
    try std.testing.expectEqual(settings_len + 30, ctx.tx_len);
    try std.testing.expectEqualStrings("Hello Final", ctx.tx_buffer[ctx.tx_len - 11 .. ctx.tx_len]);
}

test "session: HTTP/2 HEADERS split via CONTINUATION is aggregated and dispatched once" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx_buf: [1024]u8 = undefined;
    var tx_buf: [1024]u8 = undefined;
    var ctx = ctx_mod.RequestContext{ .id = 40, .arena = arena, .rx_buffer = rx_buf[0..], .tx_buffer = tx_buf[0..] };
    defer ctx.deinit();

    var p: usize = 0;
    @memcpy(rx_buf[p .. p + PREFACE.len], PREFACE);
    p += PREFACE.len;
    // HEADERS：仅 END_STREAM、无 END_HEADERS → 进入聚合，块先留空
    p = testPutFrame(&rx_buf, p, 0x01, 0x01, 1, &.{});
    // CONTINUATION：END_HEADERS，携带完整 GET 块 0x82 → 齐备后整体解码派发
    p = testPutFrame(&rx_buf, p, 0x09, 0x04, 1, &.{0x82});
    ctx.rx_len = p;

    const has_tx = try processHttp2(&ctx);
    try std.testing.expect(has_tx);
    try std.testing.expect(!ctx.h2_hdr_pending); // 聚合已收口
    try std.testing.expectEqual(@as(u32, 1), ctx.request_count); // 恰好派发一次（GET /）
}

test "session: HTTP/2 HPACK decompression failure is fail-closed (no GET / fallback)" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx_buf: [1024]u8 = undefined;
    var tx_buf: [1024]u8 = undefined;
    var ctx = ctx_mod.RequestContext{ .id = 41, .arena = arena, .rx_buffer = rx_buf[0..], .tx_buffer = tx_buf[0..] };
    defer ctx.deinit();

    var p: usize = 0;
    @memcpy(rx_buf[p .. p + PREFACE.len], PREFACE);
    p += PREFACE.len;
    // 非法 HPACK：0x80 = indexed field 且索引 0 → error.HpackInvalidIndex（无后续字节，确定触发）
    p = testPutFrame(&rx_buf, p, 0x01, 0x05, 1, &.{0x80}); // END_STREAM|END_HEADERS
    ctx.rx_len = p;

    // fail-closed：解压失败 → 连接级 COMPRESSION_ERROR（返回错误关连接），绝不当作 GET / 服务
    try std.testing.expectError(error.H2CompressionError, processHttp2(&ctx));
    try std.testing.expectEqual(@as(u32, 0), ctx.request_count);
}

test "session: HTTP/2 refuses stream beyond capacity with REFUSED_STREAM" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx_buf: [1024]u8 = undefined;
    var tx_buf: [1024]u8 = undefined;

    var ctx = ctx_mod.RequestContext{
        .id = 4,
        .arena = arena,
        .rx_buffer = rx_buf[0..],
        .tx_buffer = tx_buf[0..],
    };
    defer ctx.deinit();

    var p: usize = 0;
    @memcpy(rx_buf[p .. p + PREFACE.len], PREFACE);
    p += PREFACE.len;
    // 填满 h2_max_streams 个槽位：均不带 END_STREAM，不触发响应
    var k: usize = 0;
    while (k < ctx_mod.h2_max_streams) : (k += 1) {
        const sid: u31 = @intCast(1 + 2 * k); // 客户端流号须为奇数：1,3,5,...
        p = testPutFrame(&rx_buf, p, 0x01, 0x04, sid, &.{0x82});
    }
    // 超出容量的一条流：槽位满 → 应收到 RST_STREAM(REFUSED_STREAM=0x5)
    const over_sid: u31 = @intCast(1 + 2 * ctx_mod.h2_max_streams);
    p = testPutFrame(&rx_buf, p, 0x01, 0x04, over_sid, &.{0x82});
    ctx.rx_len = p;

    _ = try processHttp2(&ctx);

    // 4 个槽位全部占用
    var active_count: usize = 0;
    for (&ctx.h2_streams) |*s| {
        if (s.active) active_count += 1;
    }
    try std.testing.expectEqual(ctx_mod.h2_max_streams, active_count);

    // tx：SERVER SETTINGS + RST_STREAM(13)
    try std.testing.expectEqual(settings_len + 13, ctx.tx_len);
    try std.testing.expectEqual(@as(u8, 0x03), ctx.tx_buffer[settings_len + 3]); // type = RST_STREAM
    const rst_sid = std.mem.readInt(u32, ctx.tx_buffer[settings_len + 5 .. settings_len + 9][0..4], .big);
    try std.testing.expectEqual(@as(u32, over_sid), rst_sid);
    const rst_code = std.mem.readInt(u32, ctx.tx_buffer[settings_len + 9 .. settings_len + 13][0..4], .big);
    try std.testing.expectEqual(ERR_REFUSED_STREAM, rst_code);
}

test "session: HTTP/2 send window stall defers body until WINDOW_UPDATE" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx_buf: [1024]u8 = undefined;
    var tx_buf: [1024]u8 = undefined;

    var ctx = ctx_mod.RequestContext{
        .id = 5,
        .arena = arena,
        .rx_buffer = rx_buf[0..],
        .tx_buffer = tx_buf[0..],
    };
    defer ctx.deinit();

    // Preface + SETTINGS(INITIAL_WINDOW_SIZE=0) + HEADERS(sid=1，END_STREAM)
    var p: usize = 0;
    @memcpy(rx_buf[p .. p + PREFACE.len], PREFACE);
    p += PREFACE.len;
    p = testPutFrame(&rx_buf, p, 0x04, 0x00, 0, &.{ 0x00, 0x04, 0x00, 0x00, 0x00, 0x00 });
    p = testPutFrame(&rx_buf, p, 0x01, 0x05, 1, &.{0x82});
    ctx.rx_len = p;

    _ = try processHttp2(&ctx);

    // 通告窗口为 0：HEADERS 可发（不占流控），11 字节响应体滞留 pend_tx。
    // tx: SERVER SETTINGS + SETTINGS ACK(9) + HEADERS(10)，无 DATA 帧
    try std.testing.expectEqual(settings_len + 19, ctx.tx_len);
    try std.testing.expect(ctx.h2_streams[0].active); // 等待窗口，槽位保持占用
    try std.testing.expectEqual(@as(usize, 11), ctx.h2_streams[0].pend_tx.items.len);
    try std.testing.expectEqual(@as(i64, 0), ctx.h2_stream_init_window);

    // 客户端 WINDOW_UPDATE(sid=1, inc=100) → 冲刷滞留 body 并回收槽位
    ctx.rx_len = testPutFrame(&rx_buf, 0, 0x08, 0x00, 1, &.{ 0x00, 0x00, 0x00, 100 });
    _ = try processHttp2(&ctx);

    // 追加 DATA(9+11=20B) with END_STREAM → 再追加 20B
    try std.testing.expectEqual(settings_len + 39, ctx.tx_len);
    try std.testing.expect(!ctx.h2_streams[0].active);
    try std.testing.expectEqualStrings("Hello Final", ctx.tx_buffer[ctx.tx_len - 11 .. ctx.tx_len]);
}

test "session: HTTP/2 stable static body borrows mmap instead of copying" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx_buf: [256]u8 = undefined;
    var tx_buf: [256]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 6,
        .arena = arena,
        .rx_buffer = rx_buf[0..],
        .tx_buffer = tx_buf[0..],
    };
    defer ctx.deinit();
    var s = &ctx.h2_streams[0];
    s.active = true;
    s.stream_id = 1;
    s.tx_window = 0;
    ctx.h2_conn_tx_window = 0;
    const body = "static-body-stable";
    resp.sendResponseBody(&ctx, s, 1, body, true);
    try std.testing.expectEqual(@as(usize, 0), s.pend_tx.items.len);
    try std.testing.expect(s.pend_borrowed != null);
    try std.testing.expectEqualStrings(body, s.pend_borrowed.?);

    s.tx_window = 100;
    ctx.h2_conn_tx_window = 100;
    resp.flushPendingData(&ctx, s);
    try std.testing.expectEqual(@as(usize, 9 + body.len), ctx.tx_len);
    try std.testing.expectEqualStrings(body, ctx.tx_buffer[9 .. 9 + body.len]);
    try std.testing.expect(!s.active);
    try std.testing.expect(s.pend_borrowed == null);
}

test "session: HTTP/2 large DATA body triggers WINDOW_UPDATE credit return" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx_buf: [32768]u8 = undefined;
    var tx_buf: [1024]u8 = undefined;

    var ctx = ctx_mod.RequestContext{
        .id = 6,
        .arena = arena,
        .rx_buffer = rx_buf[0..],
        .tx_buffer = tx_buf[0..],
    };
    defer ctx.deinit();

    // Preface + HEADERS(sid=1，仅 END_HEADERS) + DATA 9000 + DATA 9000（END_STREAM）
    var p: usize = 0;
    @memcpy(rx_buf[p .. p + PREFACE.len], PREFACE);
    p += PREFACE.len;
    p = testPutFrame(&rx_buf, p, 0x01, 0x04, 1, &.{ 0x83, 0x84 }); // POST /
    // 就地构造 9000B DATA 帧（payload 即缓冲本身，避免 @memcpy 自别名）
    p = testPutFrameNoPayload(&rx_buf, p, 0x00, 0x00, 1, 9000);
    @memset(rx_buf[p - 9000 .. p], 'x');
    p = testPutFrameNoPayload(&rx_buf, p, 0x00, 0x01, 1, 9000);
    @memset(rx_buf[p - 9000 .. p], 'y');
    ctx.rx_len = p;

    _ = try processHttp2(&ctx);

    // tx 帧序列：SERVER SETTINGS + WU conn(13) + WU stream(13) + HEADERS(10) + DATA(20)
    try std.testing.expectEqual(settings_len + 56, ctx.tx_len);
    var off: usize = settings_len;
    // 第一帧：连接级 WINDOW_UPDATE
    try std.testing.expectEqual(@as(u8, 0x08), ctx.tx_buffer[off + 3]);
    try std.testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, ctx.tx_buffer[off + 5 .. off + 9][0..4], .big) & 0x7FFF_FFFF);
    try std.testing.expectEqual(@as(u32, 18000), std.mem.readInt(u32, ctx.tx_buffer[off + 9 .. off + 13][0..4], .big));
    off += 13;
    // 第二帧：流级 WINDOW_UPDATE(sid=1)
    try std.testing.expectEqual(@as(u8, 0x08), ctx.tx_buffer[off + 3]);
    try std.testing.expectEqual(@as(u32, 1), std.mem.readInt(u32, ctx.tx_buffer[off + 5 .. off + 9][0..4], .big));
    try std.testing.expectEqual(@as(u32, 18000), std.mem.readInt(u32, ctx.tx_buffer[off + 9 .. off + 13][0..4], .big));
    off += 13;
    // 响应：HEADERS 200 + DATA "Hello Final"
    try std.testing.expectEqual(@as(u8, 0x01), ctx.tx_buffer[off + 3]);
    try std.testing.expectEqual(@as(u8, 0x88), ctx.tx_buffer[off + 9]);
    off += 10;
    try std.testing.expectEqual(@as(u8, 0x00), ctx.tx_buffer[off + 3]);
    try std.testing.expectEqual(@as(u8, 0x01), ctx.tx_buffer[off + 4]); // END_STREAM
    try std.testing.expectEqualStrings("Hello Final", ctx.tx_buffer[off + 9 .. off + 20]);

    // 未归还计数已清零
    try std.testing.expectEqual(@as(u32, 0), ctx.h2_rx_conn_unacked);
}

// ============================================================================
// 2026-10-27 H2 firewall/per-IP 接线回归测试
// ============================================================================

fn h2HasStr(needle: []const u8, hay: []const u8) bool {
    return std.mem.indexOf(u8, hay, needle) != null;
}

test "session: H2 firewall blocks blacklisted peer with in-frame 403 (no dispatch)" {
    var rx: [1024]u8 = undefined;
    var tx: [1024]u8 = undefined;
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var ctx = ctx_mod.RequestContext{
        .id = 200,
        .arena = arena,
        .rx_buffer = rx[0..],
        .tx_buffer = tx[0..],
    };
    defer ctx.deinit();

    const ip = firewall_mod.parseIp4("10.1.2.3").?;
    firewall_mod.global.loadList("10.1.2.3");
    defer firewall_mod.global.reset();
    ctx.peer_known = true;
    ctx.peer_ip4 = ip;

    var p: usize = 0;
    @memcpy(rx[p .. p + PREFACE.len], PREFACE);
    p += PREFACE.len;
    p = testPutFrame(&rx, p, 0x01, 0x05, 1, &.{0x82}); // HEADERS GET / END_STREAM
    ctx.rx_len = p;

    const before = firewall_mod.global.blocked.load(.monotonic);
    _ = try processHttp2(&ctx);
    const out = tx[0..ctx.tx_len];
    // 命中黑名单：帧内 403 + "forbidden"，且不进业务派发（无 "Hello Final"）
    try std.testing.expect(h2HasStr("forbidden", out));
    try std.testing.expect(!h2HasStr("Hello Final", out));
    try std.testing.expectEqual(@as(u32, 0), ctx.request_count);
    try std.testing.expectEqual(before + 1, firewall_mod.global.blocked.load(.monotonic));
}

test "session: H2 firewall allows unknown identity (zlstack phase-1) with 200" {
    var rx: [1024]u8 = undefined;
    var tx: [1024]u8 = undefined;
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var ctx = ctx_mod.RequestContext{
        .id = 201,
        .arena = arena,
        .rx_buffer = rx[0..],
        .tx_buffer = tx[0..],
    };
    defer ctx.deinit();

    firewall_mod.global.loadList("10.1.2.3");
    defer firewall_mod.global.reset();
    ctx.peer_known = false; // 身份未知 → 放行，不误杀
    ctx.peer_ip4 = 0;

    var p: usize = 0;
    @memcpy(rx[p .. p + PREFACE.len], PREFACE);
    p += PREFACE.len;
    p = testPutFrame(&rx, p, 0x01, 0x05, 1, &.{0x82});
    ctx.rx_len = p;

    _ = try processHttp2(&ctx);
    const out = tx[0..ctx.tx_len];
    try std.testing.expect(h2HasStr("Hello Final", out));
    try std.testing.expect(!h2HasStr("forbidden", out));
}

test "session: H2 firewall rejects unknown peer with in-frame 403 when configured" {
    var rx: [1024]u8 = undefined;
    var tx: [1024]u8 = undefined;
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var ctx = ctx_mod.RequestContext{
        .id = 202,
        .arena = arena,
        .rx_buffer = rx[0..],
        .tx_buffer = tx[0..],
    };
    defer ctx.deinit();
    firewall_mod.global.configure(true, "", .reject);
    defer firewall_mod.global.reset();
    ctx.peer_known = false;

    var p: usize = 0;
    @memcpy(rx[p .. p + PREFACE.len], PREFACE);
    p += PREFACE.len;
    p = testPutFrame(&rx, p, 0x01, 0x05, 1, &.{0x82});
    ctx.rx_len = p;

    _ = try processHttp2(&ctx);
    const out = tx[0..ctx.tx_len];
    try std.testing.expect(h2HasStr("forbidden", out));
    try std.testing.expect(!h2HasStr("Hello Final", out));
}

test "session: H2 per-IP guard rate limits 2nd request from same peer with 429" {
    var rx: [1024]u8 = undefined;
    var tx: [1024]u8 = undefined;
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var ctx = ctx_mod.RequestContext{
        .id = 202,
        .arena = arena,
        .rx_buffer = rx[0..],
        .tx_buffer = tx[0..],
    };
    defer ctx.deinit();

    // 全局桶保持关闭（allowGlobal 恒允许），仅 per-IP 生效：容量=1 令牌。
    guard_mod.global.configurePerIp(1.0, 1.0);
    defer guard_mod.global.configurePerIp(0, 0);
    ctx.peer_known = true;
    ctx.peer_ip4 = firewall_mod.parseIp4("10.9.9.9").?;

    // 请求1：认领槽位消耗唯一令牌 → 放行（200）
    var p: usize = 0;
    @memcpy(rx[p .. p + PREFACE.len], PREFACE);
    p += PREFACE.len;
    p = testPutFrame(&rx, p, 0x01, 0x05, 1, &.{0x82});
    ctx.rx_len = p;
    _ = try processHttp2(&ctx);
    ctx.tx_len = 0;

    // 请求2：同 IP，令牌耗尽（两次同步调用间隔 <1ms 不回填）→ 帧内 429
    p = 0;
    p = testPutFrame(&rx, p, 0x01, 0x05, 3, &.{0x82});
    ctx.rx_len = p;
    _ = try processHttp2(&ctx);
    const out = tx[0..ctx.tx_len];
    try std.testing.expect(h2HasStr("rate limited", out));
    try std.testing.expect(!h2HasStr("Hello Final", out));
}

// ============================================================================
// 2026-10-27 H2 RFC 裁决强化回归测试
// ============================================================================

fn h2GoawayCode(ctx: *ctx_mod.RequestContext) ?u32 {
    // GOAWAY 帧：17B（9B 头 + last_stream_id 4B + error code 4B）
    if (ctx.tx_len < 17) return null;
    const f = ctx.tx_buffer[ctx.tx_len - 17 .. ctx.tx_len];
    if (f[3] != 0x07) return null;
    return std.mem.readInt(u32, f[13..17], .big);
}

test "session: H2 even-numbered client stream id is connection PROTOCOL_ERROR" {
    var rx: [1024]u8 = undefined;
    var tx: [1024]u8 = undefined;
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var ctx = ctx_mod.RequestContext{ .id = 210, .arena = arena, .rx_buffer = rx[0..], .tx_buffer = tx[0..] };
    defer ctx.deinit();
    var p: usize = 0;
    @memcpy(rx[p .. p + PREFACE.len], PREFACE);
    p += PREFACE.len;
    p = testPutFrame(&rx, p, 0x01, 0x05, 2, &.{0x82}); // 偶数流号
    ctx.rx_len = p;
    try std.testing.expectError(error.H2ProtocolError, processHttp2(&ctx));
    try std.testing.expectEqual(@as(u32, 0), ctx.request_count);
    try std.testing.expectEqual(ERR_PROTOCOL, h2GoawayCode(&ctx).?);
}

test "session: H2 frame beyond advertised MAX_FRAME_SIZE rejected early" {
    var rx: [1024]u8 = undefined;
    var tx: [1024]u8 = undefined;
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var ctx = ctx_mod.RequestContext{ .id = 211, .arena = arena, .rx_buffer = rx[0..], .tx_buffer = tx[0..] };
    defer ctx.deinit();
    var p: usize = 0;
    @memcpy(rx[p .. p + PREFACE.len], PREFACE);
    p += PREFACE.len;
    // 声明 20000 字节负载（>16384）：手工构造帧头，不把 rx_len 写成声明长度
    // （真实链路 rx_len 由 socket 读数累加，物理上限天然小于声明值）
    std.mem.writeInt(u24, rx[p..][0..3], 20000, .big);
    rx[p + 3] = 0x00; // DATA
    rx[p + 4] = 0x00;
    std.mem.writeInt(u32, rx[p + 5 ..][0..4], 1, .big);
    ctx.rx_len = p + 9 + 64; // 仅到达 64 字节，帧不完整
    try std.testing.expectError(error.H2ProtocolError, processHttp2(&ctx));
    try std.testing.expectEqual(ERR_PROTOCOL, h2GoawayCode(&ctx).?);
}

test "session: H2 malformed PADDED HEADERS is PROTOCOL_ERROR" {
    var rx: [1024]u8 = undefined;
    var tx: [1024]u8 = undefined;
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var ctx = ctx_mod.RequestContext{ .id = 212, .arena = arena, .rx_buffer = rx[0..], .tx_buffer = tx[0..] };
    defer ctx.deinit();
    var p: usize = 0;
    @memcpy(rx[p .. p + PREFACE.len], PREFACE);
    p += PREFACE.len;
    p = testPutFrame(&rx, p, 0x01, 0x0D, 1, &.{ 0x04, 0x82 }); // PADDED：pad_len=4 超出块长
    ctx.rx_len = p;
    try std.testing.expectError(error.H2ProtocolError, processHttp2(&ctx));
    try std.testing.expectEqual(ERR_PROTOCOL, h2GoawayCode(&ctx).?);
}

test "session: H2 client PUSH_PROMISE is PROTOCOL_ERROR" {
    var rx: [1024]u8 = undefined;
    var tx: [1024]u8 = undefined;
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var ctx = ctx_mod.RequestContext{ .id = 213, .arena = arena, .rx_buffer = rx[0..], .tx_buffer = tx[0..] };
    defer ctx.deinit();
    var p: usize = 0;
    @memcpy(rx[p .. p + PREFACE.len], PREFACE);
    p += PREFACE.len;
    p = testPutFrame(&rx, p, 0x05, 0x04, 1, &.{ 0x00, 0x00, 0x00, 0x02, 0x82 });
    ctx.rx_len = p;
    try std.testing.expectError(error.H2ProtocolError, processHttp2(&ctx));
    try std.testing.expectEqual(ERR_PROTOCOL, h2GoawayCode(&ctx).?);
}

test "session: H2 short WINDOW_UPDATE payload is FRAME_SIZE_ERROR" {
    var rx: [1024]u8 = undefined;
    var tx: [1024]u8 = undefined;
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var ctx = ctx_mod.RequestContext{ .id = 214, .arena = arena, .rx_buffer = rx[0..], .tx_buffer = tx[0..] };
    defer ctx.deinit();
    var p: usize = 0;
    @memcpy(rx[p .. p + PREFACE.len], PREFACE);
    p += PREFACE.len;
    p = testPutFrame(&rx, p, 0x08, 0x00, 0, &.{ 0x00, 0x00 }); // 2B ≠ 4B
    ctx.rx_len = p;
    try std.testing.expectError(error.H2ProtocolError, processHttp2(&ctx));
    try std.testing.expectEqual(ERR_FRAME_SIZE, h2GoawayCode(&ctx).?);
}

test "session: trailing HEADERS ends request with accumulated body" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx_buf: [2048]u8 = undefined;
    var tx_buf: [2048]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 9,
        .arena = arena,
        .rx_buffer = rx_buf[0..],
        .tx_buffer = tx_buf[0..],
    };
    defer ctx.deinit();

    var p: usize = 0;
    @memcpy(ctx.rx_buffer[p .. p + PREFACE.len], PREFACE);
    p += PREFACE.len;
    p = testPutFrame(ctx.rx_buffer, p, 0x04, 0x00, 0, &.{}); // 空 SETTINGS

    var block: std.ArrayListUnmanaged(u8) = .empty;
    defer block.deinit(std.testing.allocator);
    try enc.appendFieldList(&block, std.testing.allocator, ":method", "POST");
    try enc.appendFieldList(&block, std.testing.allocator, ":scheme", "http");
    try enc.appendFieldList(&block, std.testing.allocator, ":path", "/echo");
    try enc.appendFieldList(&block, std.testing.allocator, ":authority", "t");
    p = testPutFrame(ctx.rx_buffer, p, 0x01, 0x04, 1, block.items); // HEADERS，仅 END_HEADERS
    p = testPutFrame(ctx.rx_buffer, p, 0x00, 0x00, 1, "hello"); // DATA，无 END_STREAM
    p = testPutFrame(ctx.rx_buffer, p, 0x01, 0x05, 1, &.{}); // trailers，END_STREAM|END_HEADERS
    ctx.rx_len = p;

    try std.testing.expect(try processHttp2(&ctx));
    try std.testing.expectEqual(@as(u32, 1), ctx.request_count);
    // /echo 回显 body；若 trailers 被误当作新请求会清空 body 并派发为 GET /。
    try std.testing.expect(std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "hello") != null);
    try std.testing.expect(std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "Hello Final") == null);
}

fn firstRstCode(buf: []const u8) ?u32 {
    var p: usize = 0;
    while (p + 9 <= buf.len) {
        const len = (@as(usize, buf[p]) << 16) | (@as(usize, buf[p + 1]) << 8) | buf[p + 2];
        const ftype = buf[p + 3];
        if (p + 9 + len > buf.len) break;
        if (ftype == 0x03 and len >= 4) return std.mem.readInt(u32, buf[p + 9 .. p + 13][0..4], .big);
        p += 9 + len;
    }
    return null;
}

fn putEchoRequest(rx: []u8, content_length: ?[]const u8, data: []const u8, data_end: bool) !usize {
    var p: usize = 0;
    @memcpy(rx[p .. p + PREFACE.len], PREFACE);
    p += PREFACE.len;
    p = testPutFrame(rx, p, 0x04, 0x00, 0, &.{});
    var block: std.ArrayListUnmanaged(u8) = .empty;
    defer block.deinit(std.testing.allocator);
    try enc.appendFieldList(&block, std.testing.allocator, ":method", "POST");
    try enc.appendFieldList(&block, std.testing.allocator, ":scheme", "http");
    try enc.appendFieldList(&block, std.testing.allocator, ":path", "/echo");
    try enc.appendFieldList(&block, std.testing.allocator, ":authority", "t");
    if (content_length) |v| try enc.appendFieldList(&block, std.testing.allocator, "content-length", v);
    p = testPutFrame(rx, p, 0x01, 0x04, 1, block.items);
    p = testPutFrame(rx, p, 0x00, if (data_end) 0x01 else 0x00, 1, data);
    return p;
}

test "session: DATA matching content-length is echoed" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx_buf: [2048]u8 = undefined;
    var tx_buf: [2048]u8 = undefined;
    var ctx = ctx_mod.RequestContext{ .id = 11, .arena = arena, .rx_buffer = rx_buf[0..], .tx_buffer = tx_buf[0..] };
    defer ctx.deinit();
    ctx.rx_len = try putEchoRequest(ctx.rx_buffer, "5", "hello", true);
    try std.testing.expect(try processHttp2(&ctx));
    try std.testing.expectEqual(@as(u32, 1), ctx.request_count);
    try std.testing.expect(std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "hello") != null);
}

test "session: DATA exceeding content-length is rejected" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx_buf: [2048]u8 = undefined;
    var tx_buf: [2048]u8 = undefined;
    var ctx = ctx_mod.RequestContext{ .id = 12, .arena = arena, .rx_buffer = rx_buf[0..], .tx_buffer = tx_buf[0..] };
    defer ctx.deinit();
    ctx.rx_len = try putEchoRequest(ctx.rx_buffer, "2", "hello", true);
    try std.testing.expect(try processHttp2(&ctx));
    try std.testing.expectEqual(@as(u32, 0), ctx.request_count);
    try std.testing.expectEqual(@as(u32, @intCast(ERR_PROTOCOL)), firstRstCode(ctx.tx_buffer[0..ctx.tx_len]) orelse 0xFFFF);
}

test "session: DATA shorter than content-length is rejected" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx_buf: [2048]u8 = undefined;
    var tx_buf: [2048]u8 = undefined;
    var ctx = ctx_mod.RequestContext{ .id = 13, .arena = arena, .rx_buffer = rx_buf[0..], .tx_buffer = tx_buf[0..] };
    defer ctx.deinit();
    ctx.rx_len = try putEchoRequest(ctx.rx_buffer, "5", "hi", true);
    try std.testing.expect(try processHttp2(&ctx));
    try std.testing.expectEqual(@as(u32, 0), ctx.request_count);
    try std.testing.expectEqual(@as(u32, @intCast(ERR_PROTOCOL)), firstRstCode(ctx.tx_buffer[0..ctx.tx_len]) orelse 0xFFFF);
}

test "session: H2 response trailers emitted as trailing HEADERS" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx_buf: [2048]u8 = undefined;
    var tx_buf: [2048]u8 = undefined;
    var ctx = ctx_mod.RequestContext{ .id = 14, .arena = arena, .rx_buffer = rx_buf[0..], .tx_buffer = tx_buf[0..] };
    defer ctx.deinit();

    const s = &ctx.h2_streams[0];
    s.active = true;
    s.stream_id = 1;
    s.tx_window = ctx.h2_stream_init_window;

    const hdrs = [_]http_types.HeaderEntry{.{ .name = "content-type", .value = "application/grpc" }};
    try std.testing.expect(resp.emitResponseHeadersEx(&ctx, 1, 200, &hdrs, true));
    const trailers = [_]http_types.HeaderEntry{
        .{ .name = "grpc-status", .value = "0" },
        .{ .name = "Grpc-Message", .value = "ok" },
    };
    resp.sendResponseBodyTrailers(&ctx, s, 1, "hello", false, &trailers);
    try std.testing.expect(!s.active); // 槽位已回收

    var p: usize = 0;
    var saw_data = false;
    var trailer_payload: []const u8 = &.{};
    while (p + 9 <= ctx.tx_len) {
        const len = (@as(usize, ctx.tx_buffer[p]) << 16) | (@as(usize, ctx.tx_buffer[p + 1]) << 8) | ctx.tx_buffer[p + 2];
        const ftype = ctx.tx_buffer[p + 3];
        const flags = ctx.tx_buffer[p + 4];
        if (p + 9 + len > ctx.tx_len) break;
        const payload = ctx.tx_buffer[p + 9 .. p + 9 + len];
        if (ftype == 0x00) {
            saw_data = true;
            try std.testing.expect(flags & 0x01 == 0); // trailers 响应：DATA 不置 END_STREAM
            try std.testing.expectEqualStrings("hello", payload);
        } else if (ftype == 0x01 and flags & 0x01 != 0) {
            try std.testing.expect(flags & 0x04 != 0);
            trailer_payload = payload;
        }
        p += 9 + len;
    }
    try std.testing.expect(saw_data);
    try std.testing.expect(trailer_payload.len > 0);

    var dec = hpack.Decoder.init(std.testing.allocator);
    defer dec.reset();
    var fields: [8]hpack.HeaderField = undefined;
    const n = try dec.decode(trailer_payload, &fields);
    try std.testing.expectEqual(@as(usize, 2), n);
    try std.testing.expectEqualStrings("grpc-status", fields[0].name);
    try std.testing.expectEqualStrings("0", fields[0].value);
    try std.testing.expectEqualStrings("grpc-message", fields[1].name);
    try std.testing.expectEqualStrings("ok", fields[1].value);
}

// ============================================================================
// RFC 8441 扩展 CONNECT（WebSocket over HTTP/2）
// ============================================================================

const proxy_mod = @import("../../handler/proxy.zig");

/// 构造一条扩展 CONNECT 请求帧序列（PREFACE + SETTINGS + HEADERS）。
fn buildExtendedConnect(
    ctx: *ctx_mod.RequestContext,
    method: []const u8,
    protocol: []const u8,
    path: []const u8,
    end_stream: bool,
) !void {
    var block: std.ArrayListUnmanaged(u8) = .empty;
    defer block.deinit(std.testing.allocator);
    try enc.appendFieldList(&block, std.testing.allocator, ":method", method);
    if (protocol.len > 0) try enc.appendFieldList(&block, std.testing.allocator, ":protocol", protocol);
    try enc.appendFieldList(&block, std.testing.allocator, ":scheme", "https");
    try enc.appendFieldList(&block, std.testing.allocator, ":path", path);
    try enc.appendFieldList(&block, std.testing.allocator, ":authority", "ws.test:443");
    try enc.appendFieldList(&block, std.testing.allocator, "sec-websocket-version", "13");

    var p: usize = 0;
    @memcpy(ctx.rx_buffer[p..][0..PREFACE.len], PREFACE);
    p += PREFACE.len;
    p = testPutFrame(ctx.rx_buffer, p, 0x04, 0, 0, "");
    p = testPutFrame(ctx.rx_buffer, p, 0x01, if (end_stream) 0x05 else 0x04, 1, block.items);
    ctx.rx_len = p;
}

test "session: extended CONNECT websocket builds H1 upgrade and marks tunnel" {
    proxy_mod.resetProxyConfigForTest();
    defer proxy_mod.resetProxyConfigForTest();
    proxy_mod.configureProxy(true, "/chat");

    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx_buf: [1024]u8 = undefined;
    var tx_buf: [1024]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 41,
        .arena = arena,
        .rx_buffer = rx_buf[0..],
        .tx_buffer = tx_buf[0..],
    };
    defer ctx.deinit();

    try buildExtendedConnect(&ctx, "CONNECT", "websocket", "/chat?room=1", false);
    _ = try processHttp2(&ctx);

    const s = &ctx.h2_streams[0];
    try std.testing.expect(s.active);
    try std.testing.expect(s.proxy_intent);
    try std.testing.expect(s.proxy_ws);
    try std.testing.expect(std.mem.startsWith(u8, s.proxy_req, "GET /chat?room=1 HTTP/1.1\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, s.proxy_req, "Host: ws.test:443\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, s.proxy_req, "Upgrade: websocket\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, s.proxy_req, "Connection: Upgrade\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, s.proxy_req, "Sec-WebSocket-Key: ") != null);
    // 隧道流不等 END_STREAM 就派发，否则客户端永远等不到 200。
    try std.testing.expectEqual(@as(u32, 0), ctx.request_count);
}

test "session: :protocol on non-CONNECT method is a stream protocol error" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx_buf: [1024]u8 = undefined;
    var tx_buf: [1024]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 42,
        .arena = arena,
        .rx_buffer = rx_buf[0..],
        .tx_buffer = tx_buf[0..],
    };
    defer ctx.deinit();

    try buildExtendedConnect(&ctx, "GET", "websocket", "/chat", false);
    _ = try processHttp2(&ctx);

    try std.testing.expect(!ctx.h2_streams[0].active);
    try std.testing.expect(ctx.tx_len >= 13);
    const off = ctx.tx_len - 13;
    try std.testing.expectEqual(@as(u8, 0x03), ctx.tx_buffer[off + 3]); // RST_STREAM
    try std.testing.expectEqual(ERR_PROTOCOL, std.mem.readInt(u32, ctx.tx_buffer[off + 9 ..][0..4], .big));
}

test "session: plain CONNECT is refused with 501" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx_buf: [1024]u8 = undefined;
    var tx_buf: [1024]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 43,
        .arena = arena,
        .rx_buffer = rx_buf[0..],
        .tx_buffer = tx_buf[0..],
    };
    defer ctx.deinit();

    try buildExtendedConnect(&ctx, "CONNECT", "", "/chat", false);
    _ = try processHttp2(&ctx);
    try std.testing.expect(!ctx.h2_streams[0].active);
    try std.testing.expect(!ctx.h2_streams[0].proxy_intent);
    try std.testing.expect(std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "501") != null);
}

test "session: unknown :protocol is refused with 501 and never proxied" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx_buf: [1024]u8 = undefined;
    var tx_buf: [1024]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 44,
        .arena = arena,
        .rx_buffer = rx_buf[0..],
        .tx_buffer = tx_buf[0..],
    };
    defer ctx.deinit();

    try buildExtendedConnect(&ctx, "CONNECT", "spdy-tunnel", "/chat", false);
    _ = try processHttp2(&ctx);
    try std.testing.expect(!ctx.h2_streams[0].active);
    try std.testing.expect(!ctx.h2_streams[0].proxy_intent);
    try std.testing.expect(std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "501") != null);
}
