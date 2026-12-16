//! H1 响应序列化（支持 trailer 段）。
// ============================================================================
// 把 HttpResponse 统一写成 H1 报文，补上此前缺失的「业务响应 trailers」生产路径：
// - 有 trailers 时强制 `Transfer-Encoding: chunked`：尾部字段只能跟在 chunked
//   终止块（`0\r\n`）之后，定长响应无法表达（RFC 7230 §4.1.2）；
// - 无 trailers 时保持 `Content-Length` 定长语义，与既有 handler 行为一致；
// - HEAD 只回头部，但 framing 头与 GET 等价（有 trailers 时仍是 chunked）；
// - 头名/头值做 CRLF 注入校验，遇到非法数据 fail-closed 返回 false；
// - 整段响应必须装进 `tx_buffer`，装不下返回 false 由调用方降级 500。
// 大 body 走 `tx_file_data` 的流式路径不在本模块（沿用既有 handler）。
// ============================================================================
const std = @import("std");
const ctx_mod = @import("../../pipeline/context.zig");
const http_types = @import("../../core/http_types.zig");

/// 写入完整 H1 响应；成功返回 true（ctx.tx_len 已就绪）。
pub fn write(ctx: *ctx_mod.RequestContext, res: *const http_types.HttpResponse) bool {
    const chunked = res.trailers.len > 0;
    const no_body = res.status == 204 or res.status == 304 or ctx.isHead();
    const buf = ctx.tx_buffer;
    var n: usize = 0;

    const line = std.fmt.bufPrint(buf[n..], "HTTP/1.1 {d} {s}\r\n", .{ res.status, res.statusText() }) catch return false;
    n += line.len;

    for (res.headers) |h| {
        if (!validName(h.name) or !validValue(h.value)) return false;
        // framing 头由本模块统一生成（定长 Content-Length 或 chunked），避免重复/冲突。
        if (std.ascii.eqlIgnoreCase(h.name, "content-length")) continue;
        const l = std.fmt.bufPrint(buf[n..], "{s}: {s}\r\n", .{ h.name, h.value }) catch return false;
        n += l.len;
    }

    if (no_body and !chunked) {
        // 204/304：不带 body 也不带 framing 头（HEAD 走下面的等价 framing 分支）。
        if (res.status != 204 and res.status != 304) {
            const cl = std.fmt.bufPrint(buf[n..], "Content-Length: {d}\r\n", .{res.body.len}) catch return false;
            n += cl.len;
        }
    } else if (chunked) {
        const te = "Transfer-Encoding: chunked\r\n";
        if (n + te.len > buf.len) return false;
        @memcpy(buf[n..][0..te.len], te);
        n += te.len;
    } else {
        const cl = std.fmt.bufPrint(buf[n..], "Content-Length: {d}\r\n", .{res.body.len}) catch return false;
        n += cl.len;
    }

    const conn = if (ctx.keep_alive) "Connection: keep-alive\r\n\r\n" else "Connection: close\r\n\r\n";
    if (n + conn.len > buf.len) return false;
    @memcpy(buf[n..][0..conn.len], conn);
    n += conn.len;

    if (!no_body) {
        if (chunked) {
            if (res.body.len > 0) {
                const size = std.fmt.bufPrint(buf[n..], "{x}\r\n", .{res.body.len}) catch return false;
                n += size.len;
                if (n + res.body.len + 2 > buf.len) return false;
                @memcpy(buf[n..][0..res.body.len], res.body);
                n += res.body.len;
                @memcpy(buf[n..][0..2], "\r\n");
                n += 2;
            }
            const term = "0\r\n";
            if (n + term.len > buf.len) return false;
            @memcpy(buf[n..][0..term.len], term);
            n += term.len;
            for (res.trailers) |t| {
                if (!validName(t.name) or !validValue(t.value)) return false;
                const l = std.fmt.bufPrint(buf[n..], "{s}: {s}\r\n", .{ t.name, t.value }) catch return false;
                n += l.len;
            }
            if (n + 2 > buf.len) return false;
            @memcpy(buf[n..][0..2], "\r\n");
            n += 2;
        } else if (res.body.len > 0) {
            if (n + res.body.len > buf.len) return false;
            @memcpy(buf[n..][0..res.body.len], res.body);
            n += res.body.len;
        }
    }

    ctx.tx_len = n;
    ctx.tx_off = 0;
    return true;
}

/// RFC 9110 §5.1 token（头名）。
fn validName(name: []const u8) bool {
    if (name.len == 0) return false;
    for (name) |ch| {
        const ok = std.ascii.isAlphanumeric(ch) or switch (ch) {
            '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~' => true,
            else => false,
        };
        if (!ok) return false;
    }
    return true;
}

/// 头值不得含 CR/LF/NUL（否则构成响应拆分）。
fn validValue(v: []const u8) bool {
    for (v) |ch| {
        if (ch == '\r' or ch == '\n' or ch == 0) return false;
    }
    return true;
}

// ============================================================================
// 测试
// ============================================================================

const testing = std.testing;

fn testCtx(buf: []u8, arena: *std.heap.ArenaAllocator) ctx_mod.RequestContext {
    return .{ .id = 1, .arena = arena.*, .tx_buffer = buf, .rx_buffer = buf };
}

test "h1_response: trailers force chunked framing and terminate the trailer block" {
    var buf: [256]u8 = undefined;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    var ctx = testCtx(buf[0..], &arena);
    ctx.keep_alive = true;
    const trailers = [_]http_types.HeaderEntry{
        .{ .name = "x-checksum", .value = "abc123" },
        .{ .name = "x-duration-ms", .value = "42" },
    };
    const headers = [_]http_types.HeaderEntry{
        .{ .name = "content-type", .value = "text/plain" },
    };
    const res = http_types.HttpResponse{ .status = 200, .headers = &headers, .body = "trailers-ok", .trailers = &trailers };
    try testing.expect(write(&ctx, &res));
    try testing.expectEqualStrings(
        "HTTP/1.1 200 OK\r\n" ++
            "content-type: text/plain\r\n" ++
            "Transfer-Encoding: chunked\r\n" ++
            "Connection: keep-alive\r\n" ++
            "\r\n" ++
            "b\r\ntrailers-ok\r\n" ++
            "0\r\n" ++
            "x-checksum: abc123\r\n" ++
            "x-duration-ms: 42\r\n" ++
            "\r\n",
        ctx.tx_buffer[0..ctx.tx_len],
    );
}

test "h1_response: no trailers keeps content-length framing" {
    var buf: [128]u8 = undefined;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    var ctx = testCtx(buf[0..], &arena);
    ctx.keep_alive = false;
    const res = http_types.HttpResponse{ .status = 200, .body = "ok" };
    try testing.expect(write(&ctx, &res));
    try testing.expectEqualStrings(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        ctx.tx_buffer[0..ctx.tx_len],
    );
}

test "h1_response: head keeps get-equivalent framing without body or trailers" {
    var buf: [256]u8 = undefined;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    var ctx = testCtx(buf[0..], &arena);
    ctx.method = "HEAD";
    const trailers = [_]http_types.HeaderEntry{.{ .name = "x-sum", .value = "1" }};
    const res = http_types.HttpResponse{ .status = 200, .body = "body", .trailers = &trailers };
    try testing.expect(write(&ctx, &res));
    try testing.expectEqualStrings(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n",
        ctx.tx_buffer[0..ctx.tx_len],
    );
}

test "h1_response: crlf injection in trailers is rejected" {
    var buf: [128]u8 = undefined;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    var ctx = testCtx(buf[0..], &arena);
    const trailers = [_]http_types.HeaderEntry{.{ .name = "x-bad", .value = "v\r\nInjected: 1" }};
    const res = http_types.HttpResponse{ .status = 200, .body = "x", .trailers = &trailers };
    try testing.expect(!write(&ctx, &res));
}

test "h1_response: 204 has no framing header and no body" {
    var buf: [128]u8 = undefined;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    var ctx = testCtx(buf[0..], &arena);
    const res = http_types.HttpResponse{ .status = 204, .body = "ignored" };
    try testing.expect(write(&ctx, &res));
    try testing.expectEqualStrings("HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n", ctx.tx_buffer[0..ctx.tx_len]);
}
