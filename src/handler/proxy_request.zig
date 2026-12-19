//! H2 下游请求 → 上游 HTTP/1.1 请求字节。
// ============================================================================
// 下游 H2 → 上游 H1 代理的请求构造：只做语义翻译，不碰 socket。
// - 伪头（:method/:path/:authority）按 RFC 9113 §8.3 还原为请求行与 Host；
// - 逐跳头（RFC 9110 §7.6.1）剥离，避免把 H2 连接语义泄漏给上游；
// - 统一补 `Connection: close` 与 `Content-Length`：首片上游连接一请求一连接，
//   且响应分帧有确定边界（无 CL 的响应由 EOF 收尾）；
// - 请求体在 H2 侧已完整聚集，这里一次性附在头部之后。
// ============================================================================
const std = @import("std");
const http_types = @import("../core/http_types.zig");
const secure_random = @import("zlcore").utils.secure_random;

pub const BuildError = std.mem.Allocator.Error || error{
    InvalidRequestHead,
    MissingAuthority,
    InvalidHeaderField,
};

/// 构造上游请求字节；返回值由调用方释放。
/// 带可用请求 trailers 时改用 chunked 编码（0\r\n 后跟 trailer 字段），
/// 否则仍用 Content-Length 定长请求；逐跳/定界头从 trailers 中过滤。
pub fn buildH1Request(
    allocator: std.mem.Allocator,
    method: []const u8,
    path: []const u8,
    authority: []const u8,
    headers: []const http_types.HeaderEntry,
    body: []const u8,
    trailers: []const http_types.HeaderEntry,
) BuildError![]u8 {
    if (method.len == 0 or !isToken(method)) return error.InvalidRequestHead;
    if (!isRequestTarget(path)) return error.InvalidRequestHead;
    const host = if (authority.len > 0) authority else (findHeader(headers, "host") orelse return error.MissingAuthority);
    if (!isAuthorityValue(host)) return error.InvalidRequestHead;

    var usable_trailers: usize = 0;
    for (trailers) |t| {
        if (t.name.len == 0 or t.name[0] == ':') continue;
        if (isDroppedHeader(t.name)) continue;
        if (!isToken(t.name) or !isFieldValue(t.value)) return error.InvalidHeaderField;
        usable_trailers += 1;
    }

    var out: std.ArrayListUnmanaged(u8) = .empty;
    errdefer out.deinit(allocator);
    try appendFmt(&out, allocator, "{s} {s} HTTP/1.1\r\n", .{ method, path });
    try appendFmt(&out, allocator, "Host: {s}\r\n", .{host});
    for (headers) |h| {
        if (h.name.len == 0 or h.name[0] == ':') continue;
        if (isDroppedHeader(h.name)) continue;
        if (!isToken(h.name) or !isFieldValue(h.value)) return error.InvalidHeaderField;
        try appendFmt(&out, allocator, "{s}: {s}\r\n", .{ h.name, h.value });
    }
    if (usable_trailers == 0) {
        try appendFmt(&out, allocator, "Connection: close\r\nContent-Length: {d}\r\n\r\n", .{body.len});
        try out.appendSlice(allocator, body);
        return out.toOwnedSlice(allocator);
    }
    try out.appendSlice(allocator, "Connection: close\r\nTransfer-Encoding: chunked\r\n\r\n");
    if (body.len > 0) {
        try appendFmt(&out, allocator, "{x}\r\n", .{body.len});
        try out.appendSlice(allocator, body);
        try out.appendSlice(allocator, "\r\n");
    }
    try out.appendSlice(allocator, "0\r\n");
    for (trailers) |t| {
        if (t.name.len == 0 or t.name[0] == ':') continue;
        if (isDroppedHeader(t.name)) continue;
        try appendFmt(&out, allocator, "{s}: {s}\r\n", .{ t.name, t.value });
    }
    try out.appendSlice(allocator, "\r\n");
    return out.toOwnedSlice(allocator);
}

fn appendFmt(out: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator, comptime fmt: []const u8, args: anytype) !void {
    const line = try std.fmt.allocPrint(allocator, fmt, args);
    defer allocator.free(line);
    try out.appendSlice(allocator, line);
}

fn findHeader(headers: []const http_types.HeaderEntry, name: []const u8) ?[]const u8 {
    for (headers) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, name)) return h.value;
    }
    return null;
}

/// 逐跳头 + 由本模块重写的头：H2 伪头之外必须整体丢弃的集合。
fn isDroppedHeader(name: []const u8) bool {
    const dropped = [_][]const u8{
        "connection",          "keep-alive",          "proxy-connection",
        "proxy-authenticate",  "proxy-authorization", "te",
        "trailer",             "transfer-encoding",   "upgrade",
        "host",                "content-length",
    };
    for (dropped) |d| {
        if (std.ascii.eqlIgnoreCase(name, d)) return true;
    }
    return false;
}

/// 构造上游 WebSocket 升级请求（H1）。
///
/// RFC 8441 的扩展 CONNECT 在 H2 侧不带 `Connection` / `Upgrade`（H2 禁止逐跳头），
/// 也不使用 `Sec-WebSocket-Key` 回执；回源到 H1 上游时必须补齐这组握手头，
/// 因此这里自行生成 16 字节随机 key（上游的 `Sec-WebSocket-Accept` 由本端接收后丢弃）。
pub fn buildWsUpgradeRequest(
    allocator: std.mem.Allocator,
    path: []const u8,
    authority: []const u8,
    headers: []const http_types.HeaderEntry,
) BuildError![]u8 {
    if (!isRequestTarget(path)) return error.InvalidRequestHead;
    const host = if (authority.len > 0) authority else (findHeader(headers, "host") orelse return error.MissingAuthority);
    if (!isAuthorityValue(host)) return error.InvalidRequestHead;

    var out: std.ArrayListUnmanaged(u8) = .empty;
    errdefer out.deinit(allocator);
    try appendFmt(&out, allocator, "GET {s} HTTP/1.1\r\n", .{path});
    try appendFmt(&out, allocator, "Host: {s}\r\n", .{host});
    var version_seen = false;
    for (headers) |h| {
        if (h.name.len == 0 or h.name[0] == ':') continue;
        if (isDroppedWsHeader(h.name)) continue;
        if (!isToken(h.name) or !isFieldValue(h.value)) return error.InvalidHeaderField;
        if (std.ascii.eqlIgnoreCase(h.name, "sec-websocket-version")) version_seen = true;
        try appendFmt(&out, allocator, "{s}: {s}\r\n", .{ h.name, h.value });
    }
    if (!version_seen) try appendFmt(&out, allocator, "Sec-WebSocket-Version: 13\r\n", .{});
    var raw: [16]u8 = undefined;
    // key 只用于满足上游 H1 握手（H2 侧不回执 Accept），失败即拒绝构造。
    secure_random.getRandomBytes(&raw) catch return error.InvalidRequestHead;
    var key_buf: [32]u8 = undefined;
    const key = std.base64.standard.Encoder.encode(&key_buf, &raw);
    try appendFmt(&out, allocator, "Sec-WebSocket-Key: {s}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", .{key});
    return out.toOwnedSlice(allocator);
}

/// WS 回源需重算/重写的头：逐跳头 + 由本模块生成的握手头。
fn isDroppedWsHeader(name: []const u8) bool {
    if (isDroppedHeader(name)) return true;
    const dropped = [_][]const u8{
        "sec-websocket-key",
        "sec-websocket-accept",
    };
    for (dropped) |d| {
        if (std.ascii.eqlIgnoreCase(name, d)) return true;
    }
    return false;
}

/// RFC 9110 §5.6.2 token（方法名与头名共用）。
fn isToken(s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |ch| {
        const ok = std.ascii.isAlphanumeric(ch) or switch (ch) {
            '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~' => true,
            else => false,
        };
        if (!ok) return false;
    }
    return true;
}

/// 请求目标：必须是 origin-form 且不含空白/控制字符，防止 H1 请求行注入。
fn isRequestTarget(s: []const u8) bool {
    if (s.len == 0 or s[0] != '/') return false;
    for (s) |ch| {
        if (ch <= 0x20 or ch == 0x7f) return false;
    }
    return true;
}

/// Host/authority：非空且不含空白/控制字符。
fn isAuthorityValue(v: []const u8) bool {
    if (v.len == 0) return false;
    for (v) |ch| {
        if (ch <= 0x20 or ch == 0x7f) return false;
    }
    return true;
}

/// 头值不得含 CR/LF/NUL 及除 HTAB 外的控制字符（否则构成 H1 请求走私）。
fn isFieldValue(v: []const u8) bool {
    for (v) |ch| {
        if (ch == 0x7f) return false;
        if (ch < 0x20 and ch != '\t') return false;
    }
    return true;
}

// ============================================================================
// 测试
// ============================================================================

test "proxy_request: pseudo headers become request line and Host, hop headers dropped" {
    const testing = std.testing;
    const headers = [_]http_types.HeaderEntry{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":path", .value = "/api/users?x=1" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "example.test:8443" },
        .{ .name = "accept", .value = "application/json" },
        .{ .name = "connection", .value = "keep-alive" },
        .{ .name = "te", .value = "trailers" },
        .{ .name = "content-length", .value = "999" },
    };
    const out = try buildH1Request(testing.allocator, "GET", "/api/users?x=1", "example.test:8443", &headers, "", &.{});
    defer testing.allocator.free(out);

    try testing.expect(std.mem.startsWith(u8, out, "GET /api/users?x=1 HTTP/1.1\r\n"));
    try testing.expect(std.mem.indexOf(u8, out, "Host: example.test:8443\r\n") != null);
    try testing.expect(std.mem.indexOf(u8, out, "accept: application/json\r\n") != null);
    try testing.expect(std.mem.indexOf(u8, out, "connection:") == null);
    try testing.expect(std.mem.indexOf(u8, out, "te:") == null);
    try testing.expect(std.mem.indexOf(u8, out, ":authority") == null);
    // 重算 Content-Length，不信任下游声明值。
    try testing.expect(std.mem.indexOf(u8, out, "Content-Length: 0\r\n") != null);
    try testing.expect(std.mem.endsWith(u8, out, "\r\n\r\n"));
}

test "proxy_request: body is appended with recomputed content length" {
    const testing = std.testing;
    const out = try buildH1Request(testing.allocator, "POST", "/rpc", "up.test", &.{}, "abc", &.{});
    defer testing.allocator.free(out);

    try testing.expect(std.mem.indexOf(u8, out, "Host: up.test\r\n") != null);
    try testing.expect(std.mem.indexOf(u8, out, "Content-Length: 3\r\n") != null);
    try testing.expect(std.mem.endsWith(u8, out, "\r\n\r\nabc"));
}

test "proxy_request: authority falls back to host header and rejects bad input" {
    const testing = std.testing;
    const with_host = [_]http_types.HeaderEntry{
        .{ .name = "host", .value = "fallback.test" },
    };
    const out = try buildH1Request(testing.allocator, "GET", "/", "", &with_host, "", &.{});
    defer testing.allocator.free(out);
    try testing.expect(std.mem.indexOf(u8, out, "Host: fallback.test\r\n") != null);
    // Host 头不应重复出现（由本模块统一补写）。
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, out, "Host:"));

    try testing.expectError(error.MissingAuthority, buildH1Request(testing.allocator, "GET", "/", "", &.{}, "", &.{}));
    try testing.expectError(error.InvalidRequestHead, buildH1Request(testing.allocator, "GET", "no-slash", "h", &.{}, "", &.{}));

    const injected = [_]http_types.HeaderEntry{
        .{ .name = "x-bad", .value = "v\r\nInjected: 1" },
    };
    try testing.expectError(error.InvalidHeaderField, buildH1Request(testing.allocator, "GET", "/", "h", &injected, "", &.{}));
}

test "proxy_request: request trailers switch to chunked and are filtered" {
    const testing = std.testing;
    const trailers = [_]http_types.HeaderEntry{
        .{ .name = "x-checksum", .value = "abc123" },
        .{ .name = "content-length", .value = "999" },
        .{ .name = "connection", .value = "close" },
    };
    const out = try buildH1Request(testing.allocator, "POST", "/rpc", "up.test", &.{}, "abc", &trailers);
    defer testing.allocator.free(out);
    try testing.expect(std.mem.indexOf(u8, out, "Transfer-Encoding: chunked\r\n") != null);
    try testing.expect(std.mem.indexOf(u8, out, "Content-Length") == null);
    try testing.expect(std.mem.endsWith(u8, out, "\r\n\r\n3\r\nabc\r\n0\r\nx-checksum: abc123\r\n\r\n"));
    try testing.expect(std.mem.indexOf(u8, out, "content-length: 999") == null);
    try testing.expect(std.mem.indexOf(u8, out, "connection: close\r\n\r\n") == null);

    // 空 body + trailers：只发终止块与 trailer 字段。
    const empty_out = try buildH1Request(testing.allocator, "POST", "/rpc", "up.test", &.{}, "", &trailers);
    defer testing.allocator.free(empty_out);
    try testing.expect(std.mem.endsWith(u8, empty_out, "\r\n\r\n0\r\nx-checksum: abc123\r\n\r\n"));

    // 只有被过滤字段时回落 Content-Length 定长路径。
    const only_dropped = [_]http_types.HeaderEntry{
        .{ .name = "content-length", .value = "1" },
    };
    const plain = try buildH1Request(testing.allocator, "POST", "/rpc", "up.test", &.{}, "abc", &only_dropped);
    defer testing.allocator.free(plain);
    try testing.expect(std.mem.indexOf(u8, plain, "Content-Length: 3\r\n") != null);
    try testing.expect(std.mem.indexOf(u8, plain, "Transfer-Encoding") == null);

    // 非法 trailer 头值 fail-closed。
    const bad = [_]http_types.HeaderEntry{
        .{ .name = "x-bad", .value = "v\r\nInjected: 1" },
    };
    try testing.expectError(error.InvalidHeaderField, buildH1Request(testing.allocator, "POST", "/rpc", "up.test", &.{}, "abc", &bad));
}

test "proxy_request: websocket upgrade request rebuilds H1 handshake headers" {
    const testing = std.testing;
    const headers = [_]http_types.HeaderEntry{
        .{ .name = "sec-websocket-version", .value = "13" },
        .{ .name = "sec-websocket-protocol", .value = "chat" },
        .{ .name = "sec-websocket-key", .value = "client-key-ignored" },
        .{ .name = "connection", .value = "Upgrade" },
    };
    const out = try buildWsUpgradeRequest(testing.allocator, "/chat?room=1", "ws.test:8080", &headers);
    defer testing.allocator.free(out);

    try testing.expect(std.mem.startsWith(u8, out, "GET /chat?room=1 HTTP/1.1\r\n"));
    try testing.expect(std.mem.indexOf(u8, out, "Host: ws.test:8080\r\n") != null);
    try testing.expect(std.mem.indexOf(u8, out, "Upgrade: websocket\r\n") != null);
    try testing.expect(std.mem.indexOf(u8, out, "Connection: Upgrade\r\n") != null);
    // 客户端带来的握手头按原样（保留大小写）转发。
    try testing.expect(std.mem.indexOf(u8, out, "sec-websocket-version: 13\r\n") != null);
    try testing.expect(std.mem.indexOf(u8, out, "sec-websocket-protocol: chat\r\n") != null);
    // 客户端带来的 key 不转发；由本端重新生成（16 字节 base64）。
    try testing.expect(std.mem.indexOf(u8, out, "client-key-ignored") == null);
    const key_at = std.mem.indexOf(u8, out, "Sec-WebSocket-Key: ").?;
    const key = out[key_at + "Sec-WebSocket-Key: ".len ..][0..24];
    try testing.expect(std.mem.endsWith(u8, key, "=="));
    // 升级请求只发一次握手头，不带 body。
    try testing.expect(std.mem.endsWith(u8, out, "\r\n\r\n"));

    const no_version = [_]http_types.HeaderEntry{};
    const out2 = try buildWsUpgradeRequest(testing.allocator, "/", "h", &no_version);
    defer testing.allocator.free(out2);
    try testing.expect(std.mem.indexOf(u8, out2, "Sec-WebSocket-Version: 13\r\n") != null);
    try testing.expectError(error.MissingAuthority, buildWsUpgradeRequest(testing.allocator, "/", "", &.{}));
}
