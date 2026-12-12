//! 统一 HTTP 错误响应构造。
// ============================================================================
// 统一 HTTP 错误响应构造（HTTP Error Response）
//
// P2 收敛（2026-12-05）：H1 明文拒绝/错误响应此前分散在 firewall、guard、
// pipeline、static、proxy 五处手写字符串，头字段组合不一致。本模块提供单一
// 冷路径构造入口，按需生成 Content-Type/Content-Length/Connection，并保留
// 缓冲区不足时的“仅状态行”降级语义。
// ============================================================================
const std = @import("std");
const ctx_mod = @import("../pipeline/context.zig");

pub const Options = struct {
    status: u16,
    body: []const u8 = "",
    close: bool = false,
    content_type: ?[]const u8 = null,
    /// 缓冲区不足时是否允许降级为仅状态行（proxy 502 的既有语义）。
    allow_truncated: bool = false,
};

fn reasonPhrase(status: u16) []const u8 {
    return switch (status) {
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        411 => "Length Required",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        500 => "Internal Error",
        502 => "Bad Gateway",
        else => "Error",
    };
}

/// 构造错误响应写入 `ctx.tx_buffer`，返回写入字节数；0 表示缓冲区不足。
/// 成功时同步 `tx_len/tx_off`；`close=true` 时关闭 keep-alive。
pub fn write(ctx: *ctx_mod.RequestContext, opts: Options) usize {
    var buf: [512]u8 = undefined;
    const head = std.fmt.bufPrint(&buf, "HTTP/1.1 {d} {s}\r\n", .{ opts.status, reasonPhrase(opts.status) }) catch return 0;
    var off = head.len;
    if (opts.content_type) |ct| {
        const part = std.fmt.bufPrint(buf[off..], "Content-Type: {s}\r\n", .{ct}) catch return 0;
        off += part.len;
    }
    const cl = std.fmt.bufPrint(buf[off..], "Content-Length: {d}\r\n", .{opts.body.len}) catch return 0;
    off += cl.len;
    if (opts.close) {
        const part = std.fmt.bufPrint(buf[off..], "Connection: close\r\n", .{}) catch return 0;
        off += part.len;
    }
    if (off + 2 + opts.body.len > buf.len) return 0;
    buf[off] = '\r';
    buf[off + 1] = '\n';
    off += 2;
    @memcpy(buf[off..][0..opts.body.len], opts.body);
    off += opts.body.len;

    if (off <= ctx.tx_buffer.len) {
        @memcpy(ctx.tx_buffer[0..off], buf[0..off]);
        ctx.tx_len = off;
        ctx.tx_off = 0;
        if (opts.close) ctx.keep_alive = false;
        return off;
    }

    if (opts.allow_truncated) {
        var small: [16]u8 = undefined;
        const fallback = std.fmt.bufPrint(&small, "HTTP/1.1 {d}\r\n\r\n", .{opts.status}) catch return 0;
        if (fallback.len <= ctx.tx_buffer.len) {
            @memcpy(ctx.tx_buffer[0..fallback.len], fallback);
            ctx.tx_len = fallback.len;
            ctx.tx_off = 0;
            if (opts.close) ctx.keep_alive = false;
            return fallback.len;
        }
    }

    ctx.tx_len = 0;
    return 0;
}

const testing = std.testing;

fn testCtx(tx: []u8, rx: []u8, arena: *std.heap.ArenaAllocator) ctx_mod.RequestContext {
    return .{ .id = 1, .arena = arena.*, .rx_buffer = rx, .tx_buffer = tx };
}

test "http_error: 403 with body and close matches legacy bytes" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var tx: [128]u8 = undefined;
    var rx: [8]u8 = undefined;
    var ctx = testCtx(&tx, &rx, &arena);

    const n = write(&ctx, .{ .status = 403, .body = "forbidden", .close = true });
    try testing.expectEqual(@as(usize, 73), n);
    try testing.expectEqualStrings(
        "HTTP/1.1 403 Forbidden\r\nContent-Length: 9\r\nConnection: close\r\n\r\nforbidden",
        ctx.tx_buffer[0..n],
    );
    try testing.expect(!ctx.keep_alive);
}

test "http_error: 404 without close keeps connection state" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var tx: [64]u8 = undefined;
    var rx: [8]u8 = undefined;
    var ctx = testCtx(&tx, &rx, &arena);
    ctx.keep_alive = true;

    const n = write(&ctx, .{ .status = 404 });
    try testing.expectEqualStrings("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n", ctx.tx_buffer[0..n]);
    try testing.expect(ctx.keep_alive);
}

test "http_error: 502 truncates to status line then zero" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var rx: [8]u8 = undefined;
    var tx: [18]u8 = undefined;
    var ctx = testCtx(&tx, &rx, &arena);
    try testing.expectEqual(@as(usize, 16), write(&ctx, .{ .status = 502, .body = "Bad Gateway", .close = true, .content_type = "text/plain", .allow_truncated = true }));
    try testing.expectEqualStrings("HTTP/1.1 502\r\n\r\n", ctx.tx_buffer[0..16]);

    var tiny: [4]u8 = undefined;
    ctx.tx_buffer = &tiny;
    try testing.expectEqual(@as(usize, 0), write(&ctx, .{ .status = 502, .body = "Bad Gateway", .close = true, .allow_truncated = true }));
    try testing.expectEqual(@as(usize, 0), ctx.tx_len);
}

test "http_error: strict callers get zero instead of a status-only fallback" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var tx: [12]u8 = undefined;
    var rx: [8]u8 = undefined;
    var ctx = testCtx(&tx, &rx, &arena);
    try testing.expectEqual(@as(usize, 0), write(&ctx, .{ .status = 400, .close = true }));
    try testing.expectEqual(@as(usize, 0), ctx.tx_len);
}
