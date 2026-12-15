//! h2c Upgrade 解析测试（独立文件，避免推高 parser_gen.zig 行数棘轮）。
const std = @import("std");
const ctx_mod = @import("../../pipeline/context.zig");
const parser = @import("parser_gen.zig");

test "parser_gen: h2c upgrade requires connection/settings and no body" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx: [256]u8 = undefined;
    var tx: [64]u8 = undefined;
    var ctx = ctx_mod.RequestContext{ .id = 30, .arena = arena, .rx_buffer = &rx, .tx_buffer = &tx };
    defer ctx.arena.deinit();

    const ok = "GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n";
    @memcpy(rx[0..ok.len], ok);
    ctx.rx_len = ok.len;
    try std.testing.expect(try parser.parse(&ctx));
    try std.testing.expect(ctx.upgrade_h2c);

    ctx.resetForNextRequest();
    const no_settings = "GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n";
    @memcpy(rx[0..no_settings.len], no_settings);
    ctx.rx_len = no_settings.len;
    try std.testing.expectError(error.InvalidRequest, parser.parse(&ctx));

    ctx.resetForNextRequest();
    const with_body = "POST / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\nContent-Length: 1\r\n\r\na";
    @memcpy(rx[0..with_body.len], with_body);
    ctx.rx_len = with_body.len;
    try std.testing.expectError(error.InvalidRequest, parser.parse(&ctx));
}
