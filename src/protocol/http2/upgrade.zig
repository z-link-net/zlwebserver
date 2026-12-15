//! h2c Upgrade（RFC 7540 §3.2）：101 切换并把原 HTTP/1.1 请求注入为 stream 1。
//! 首版仅支持无请求体（Content-Length=0 且非 chunked）；HTTP2-Settings 只校验存在，
//! 不应用自定义窗口参数（客户端随后发送的 SETTINGS 仍生效）。
const std = @import("std");
const ctx_mod = @import("../../pipeline/context.zig");
const hpack_encode = @import("hpack_encode.zig");

const switching_response = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n";

/// 写出 101 并准备 stream 1 HEADERS；调用方随后按普通响应冲刷。
pub fn beginH2c(ctx: *ctx_mod.RequestContext) !void {
    if (ctx.host.len == 0 or ctx.method.len == 0 or ctx.path.len == 0) return error.InvalidUpgradeRequest;
    errdefer ctx.h2_upgrade_block_len = 0;
    const block_len = try hpack_encode.encodeUpgradeRequest(&ctx.h2_upgrade_block_buf, ctx.method, ctx.path, ctx.host);
    ctx.h2_upgrade_block_len = block_len;

    if (switching_response.len > ctx.tx_buffer.len) return error.ResponseTooLarge;
    @memcpy(ctx.tx_buffer[0..switching_response.len], switching_response);
    ctx.tx_len = switching_response.len;
    ctx.tx_off = 0;
    ctx.tx_file_data = &.{};
    ctx.tx_file_off = 0;
    ctx.upgrade_h2c = false;
    ctx.is_http2 = true;
    ctx.h2_preface_received = false;
}

test "h2c upgrade: preface triggers settings and stream 1 response" {
    const session = @import("session.zig");
    var rx: [128]u8 = undefined;
    var tx: [4096]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 60,
        .arena = std.heap.ArenaAllocator.init(std.testing.allocator),
        .rx_buffer = &rx,
        .tx_buffer = &tx,
        .is_http2 = true,
    };
    defer ctx.deinit();

    ctx.h2_upgrade_block_len = try hpack_encode.encodeUpgradeRequest(&ctx.h2_upgrade_block_buf, "GET", "/", "example.test");
    @memcpy(rx[0..session.PREFACE.len], session.PREFACE);
    ctx.rx_len = session.PREFACE.len;

    try std.testing.expect(try session.processHttp2(&ctx));
    try std.testing.expect(ctx.h2_preface_received);
    try std.testing.expectEqual(@as(usize, 0), ctx.h2_upgrade_block_len);

    var saw_settings = false;
    var saw_headers_stream1 = false;
    var pos: usize = 0;
    while (pos + 9 <= ctx.tx_len) {
        const len = (@as(usize, ctx.tx_buffer[pos]) << 16) | (@as(usize, ctx.tx_buffer[pos + 1]) << 8) | ctx.tx_buffer[pos + 2];
        const frame_type = ctx.tx_buffer[pos + 3];
        const stream_id = (@as(u32, ctx.tx_buffer[pos + 5] & 0x7f) << 24) |
            (@as(u32, ctx.tx_buffer[pos + 6]) << 16) |
            (@as(u32, ctx.tx_buffer[pos + 7]) << 8) |
            ctx.tx_buffer[pos + 8];
        if (frame_type == 0x04) saw_settings = true;
        if (frame_type == 0x01 and stream_id == 1) saw_headers_stream1 = true;
        pos += 9 + len;
    }
    try std.testing.expect(saw_settings);
    try std.testing.expect(saw_headers_stream1);
}
