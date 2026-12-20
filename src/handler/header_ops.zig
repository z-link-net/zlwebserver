//! HTTP 头操作与路径前缀改写纯函数（location 级请求/响应改写）。
// ============================================================================
// 设计约束：
// - 校验与执行共用一份规则（配置校验期与请求运行期判定一致）；
// - 头名按 RFC 9110 token 校验，头值禁止 CR/LF/NUL 及控制字符；
// - 定界/逐跳头禁止通过通用操作修改；Host 仅允许 set（请求侧）；
// - 占位符仅支持封闭集合 {peer_ip}/{host}/{scheme}，未知占位符 fail-closed；
// - 提供原始 HTTP/1.1 头块改写与结构化头列表改写两种入口，
//   H1 透明桥与 H2/H3 构造路径复用同一套语义。
// ============================================================================
const std = @import("std");

pub const OpKind = enum { set, add, remove };

/// 单条头操作：remove 忽略 value；set/add 的 value 支持占位符模板。
pub const Op = struct {
    kind: OpKind,
    name: []const u8,
    value: []const u8 = "",
};

/// 占位符渲染上下文；peer_ip 为空表示对端未知（不伪造转发头）。
pub const PlaceholderCtx = struct {
    peer_ip: []const u8 = "",
    host: []const u8 = "",
    scheme: []const u8 = "http",
};

/// 头名长度上限（与常见服务器实现一致）。
pub const max_name_len: usize = 64; // allow-hardcoded: 头名长度上限
/// 头值长度上限。
pub const max_value_len: usize = 512; // allow-hardcoded: 头值长度上限
/// 单个 location 每方向头操作容量上限。
pub const max_ops_per_direction: usize = 16; // allow-hardcoded: location 头操作容量上限

/// 将 IPv4（native 字节序，与 sockaddr_in.addr 一致）格式化为点分文本；未知对端返回空。
pub fn formatPeerIp4(buf: *[16]u8, ip4: u32, known: bool) []const u8 {
    if (!known) return "";
    return std.fmt.bufPrint(buf, "{d}.{d}.{d}.{d}", .{
        @as(u8, @truncate(ip4)),
        @as(u8, @truncate(ip4 >> 8)),
        @as(u8, @truncate(ip4 >> 16)),
        @as(u8, @truncate(ip4 >> 24)),
    }) catch "";
}

/// 从原始 HTTP/1.1 请求字节中提取指定头部的值（首个匹配，大小写不敏感）。
pub fn rawHeaderValue(raw: []const u8, name: []const u8) ?[]const u8 {
    const head_end = std.mem.indexOf(u8, raw, "\r\n\r\n") orelse raw.len;
    var lines = std.mem.splitSequence(u8, raw[0..head_end], "\r\n");
    _ = lines.next();
    while (lines.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        if (std.ascii.eqlIgnoreCase(std.mem.trim(u8, line[0..colon], " \t"), name)) {
            return std.mem.trim(u8, line[colon + 1 ..], " \t");
        }
    }
    return null;
}

/// RFC 9110 §5.6.2 token：头名/方法名合法字符集。
pub fn isToken(s: []const u8) bool {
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

/// 头值合法：无 CR/LF/NUL 及除 HTAB 外的控制字符。
pub fn isValidFieldValue(v: []const u8) bool {
    for (v) |ch| {
        if (ch == 0x7f) return false;
        if (ch < 0x20 and ch != '\t') return false;
    }
    return true;
}

/// 请求侧禁止通过通用操作修改的定界/逐跳头。
pub fn isForbiddenRequestHeader(name: []const u8) bool {
    const forbidden = [_][]const u8{
        "content-length",      "transfer-encoding",    "connection",
        "keep-alive",          "upgrade",              "te",
        "trailer",             "proxy-connection",     "proxy-authenticate",
        "proxy-authorization",
    };
    for (forbidden) |f| {
        if (std.ascii.eqlIgnoreCase(name, f)) return true;
    }
    return false;
}

/// 响应侧禁止通过通用操作修改的定界/逐跳头与表示编码头。
pub fn isForbiddenResponseHeader(name: []const u8) bool {
    const forbidden = [_][]const u8{
        "content-length",   "transfer-encoding", "content-encoding",
        "connection",       "keep-alive",        "upgrade",
        "trailer",          "proxy-connection",
    };
    for (forbidden) |f| {
        if (std.ascii.eqlIgnoreCase(name, f)) return true;
    }
    return false;
}

/// 占位符模板合法：仅允许封闭集合 {peer_ip}/{host}/{scheme}，禁止裸花括号。
pub fn validatePlaceholders(template: []const u8) bool {
    var i: usize = 0;
    while (i < template.len) {
        const ch = template[i];
        if (ch == '{') {
            if (std.mem.startsWith(u8, template[i..], "{peer_ip}")) {
                i += "{peer_ip}".len;
                continue;
            }
            if (std.mem.startsWith(u8, template[i..], "{host}")) {
                i += "{host}".len;
                continue;
            }
            if (std.mem.startsWith(u8, template[i..], "{scheme}")) {
                i += "{scheme}".len;
                continue;
            }
            return false;
        }
        if (ch == '}') return false;
        i += 1;
    }
    return true;
}

/// 校验单条头操作；非法配置启动期 fail-closed。
pub fn validateHeaderOp(op: Op, is_request: bool) bool {
    if (op.name.len == 0 or op.name.len > max_name_len) return false;
    if (!isToken(op.name)) return false;
    if (is_request) {
        if (isForbiddenRequestHeader(op.name)) return false;
        // Host 必须唯一且存在：仅允许 set 改写，禁止 add/remove 造成缺失或重复。
        if (std.ascii.eqlIgnoreCase(op.name, "host") and op.kind != .set) return false;
    } else {
        if (isForbiddenResponseHeader(op.name)) return false;
    }
    switch (op.kind) {
        .remove => return true,
        .set, .add => {
            if (op.value.len > max_value_len) return false;
            if (!isValidFieldValue(op.value)) return false;
            if (!validatePlaceholders(op.value)) return false;
        },
    }
    return true;
}

/// 按封闭占位符集合渲染头值模板；调用方释放返回值。
pub fn renderValue(allocator: std.mem.Allocator, template: []const u8, ctx: PlaceholderCtx) ![]u8 {
    var out: std.ArrayListUnmanaged(u8) = .empty;
    errdefer out.deinit(allocator);
    var i: usize = 0;
    while (i < template.len) {
        if (template[i] == '{') {
            if (std.mem.startsWith(u8, template[i..], "{peer_ip}")) {
                try out.appendSlice(allocator, ctx.peer_ip);
                i += "{peer_ip}".len;
                continue;
            }
            if (std.mem.startsWith(u8, template[i..], "{host}")) {
                try out.appendSlice(allocator, ctx.host);
                i += "{host}".len;
                continue;
            }
            if (std.mem.startsWith(u8, template[i..], "{scheme}")) {
                try out.appendSlice(allocator, ctx.scheme);
                i += "{scheme}".len;
                continue;
            }
            return error.InvalidPlaceholder;
        }
        if (template[i] == '}') return error.InvalidPlaceholder;
        try out.append(allocator, template[i]);
        i += 1;
    }
    return out.toOwnedSlice(allocator);
}

/// 结构化头行（名称/值切片）。
pub const Line = struct {
    name: []const u8,
    value: []const u8,
};

/// 变换后的头列表：items 里被替换/追加的值可能指向 owned，统一在 deinit 释放。
pub const OwnedLines = struct {
    allocator: std.mem.Allocator,
    items: std.ArrayListUnmanaged(Line) = .empty,
    owned: std.ArrayListUnmanaged([]u8) = .empty,

    pub fn deinit(self: *OwnedLines) void {
        for (self.owned.items) |s| self.allocator.free(s);
        self.owned.deinit(self.allocator);
        self.items.deinit(self.allocator);
    }
};

fn removeLineAll(list: *std.ArrayListUnmanaged(Line), name: []const u8) void {
    var i: usize = 0;
    while (i < list.items.len) {
        if (std.ascii.eqlIgnoreCase(list.items[i].name, name)) {
            _ = list.orderedRemove(i);
        } else {
            i += 1;
        }
    }
}

fn setLineSingle(allocator: std.mem.Allocator, list: *OwnedLines, name: []const u8, value: []const u8) !void {
    // value 由调用方提供且生命周期覆盖本次调用（owned 已登记或静态切片）。
    var first: ?usize = null;
    var i: usize = 0;
    while (i < list.items.items.len) {
        if (std.ascii.eqlIgnoreCase(list.items.items[i].name, name)) {
            if (first == null) {
                first = i;
                i += 1;
            } else {
                _ = list.items.orderedRemove(i);
            }
        } else {
            i += 1;
        }
    }
    if (first) |idx| {
        list.items.items[idx].value = value;
    } else {
        try list.items.append(allocator, .{ .name = name, .value = value });
    }
}

fn appendLine(allocator: std.mem.Allocator, list: *OwnedLines, name: []const u8, value: []const u8) !void {
    try list.items.append(allocator, .{ .name = name, .value = value });
}

fn appendForwarded(allocator: std.mem.Allocator, list: *OwnedLines, ctx: PlaceholderCtx, peer_known: bool) !void {
    if (peer_known and ctx.peer_ip.len > 0) {
        var xff_found = false;
        for (list.items.items) |*ln| {
            if (!std.ascii.eqlIgnoreCase(ln.name, "X-Forwarded-For")) continue;
            const merged = try std.fmt.allocPrint(allocator, "{s}, {s}", .{ ln.value, ctx.peer_ip });
            try list.owned.append(allocator, merged);
            ln.value = merged;
            xff_found = true;
            break;
        }
        if (!xff_found) {
            const first_ip = try allocator.dupe(u8, ctx.peer_ip);
            try list.owned.append(allocator, first_ip);
            try appendLine(allocator, list, "X-Forwarded-For", first_ip);
        }
        const real_ip = try allocator.dupe(u8, ctx.peer_ip);
        try list.owned.append(allocator, real_ip);
        try setLineSingle(allocator, list, "X-Real-IP", real_ip);
    }
    const proto = try allocator.dupe(u8, ctx.scheme);
    try list.owned.append(allocator, proto);
    try setLineSingle(allocator, list, "X-Forwarded-Proto", proto);
    if (ctx.host.len > 0) {
        const host = try allocator.dupe(u8, ctx.host);
        try list.owned.append(allocator, host);
        try setLineSingle(allocator, list, "X-Forwarded-Host", host);
    }
}

/// 基于 base 头列表生成变换结果：auto forwarded（可选）→ 配置顺序显式操作。
pub fn buildHeaders(
    allocator: std.mem.Allocator,
    base: []const Line,
    ops: []const Op,
    ctx: PlaceholderCtx,
    forwarded: bool,
    peer_known: bool,
) !OwnedLines {
    var out = OwnedLines{ .allocator = allocator };
    errdefer out.deinit();
    for (base) |ln| try out.items.append(allocator, ln);
    if (forwarded) try appendForwarded(allocator, &out, ctx, peer_known);
    for (ops) |op| {
        switch (op.kind) {
            .remove => removeLineAll(&out.items, op.name),
            .set => {
                const rendered = try renderValue(allocator, op.value, ctx);
                try out.owned.append(allocator, rendered);
                try setLineSingle(allocator, &out, op.name, rendered);
            },
            .add => {
                const rendered = try renderValue(allocator, op.value, ctx);
                try out.owned.append(allocator, rendered);
                try appendLine(allocator, &out, op.name, rendered);
            },
        }
    }
    return out;
}

/// 路径前缀改写：match 为 location 已匹配的段边界前缀；保留查询串。
/// 返回 null 表示 match 不适用（调用方保留原路径）；返回值由调用方释放。
pub fn stripPrefixPath(
    allocator: std.mem.Allocator,
    path: []const u8,
    match: []const u8,
    replacement: []const u8,
) !?[]u8 {
    const q_idx = std.mem.indexOfScalar(u8, path, '?');
    const path_part = if (q_idx) |q| path[0..q] else path;
    const query = if (q_idx) |q| path[q..] else "";
    if (match.len == 0 or !std.mem.startsWith(u8, path_part, match)) return null;
    if (path_part.len != match.len and path_part[match.len] != '/') return null;
    var out: std.ArrayListUnmanaged(u8) = .empty;
    errdefer out.deinit(allocator);
    if (!std.mem.eql(u8, replacement, "/")) try out.appendSlice(allocator, replacement);
    try out.appendSlice(allocator, path_part[match.len..]);
    if (out.items.len == 0 or out.items[0] != '/') try out.insert(allocator, 0, '/');
    try out.appendSlice(allocator, query);
    return try out.toOwnedSlice(allocator);
}

/// 改写 HTTP/1.1 头块文本（不含结尾空行；首行 + 各行以 CRLF 分隔，最后一行无 CRLF）。
/// new_first_line 为 null 时保留原请求行/状态行。
pub fn rewriteHeadLines(
    allocator: std.mem.Allocator,
    head: []const u8,
    new_first_line: ?[]const u8,
    ops: []const Op,
    ctx: PlaceholderCtx,
    forwarded: bool,
    peer_known: bool,
) ![]u8 {
    const first_eol = std.mem.indexOf(u8, head, "\r\n") orelse head.len;
    const first_line = head[0..first_eol];

    var base: std.ArrayListUnmanaged(Line) = .empty;
    defer base.deinit(allocator);
    if (first_eol < head.len) {
        var it = std.mem.splitSequence(u8, head[first_eol + 2 ..], "\r\n");
        while (it.next()) |line| {
            if (line.len == 0) continue;
            const colon = std.mem.indexOfScalar(u8, line, ':') orelse return error.InvalidHeaderField;
            const name = std.mem.trim(u8, line[0..colon], " \t");
            const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
            if (!isToken(name) or !isValidFieldValue(value)) return error.InvalidHeaderField;
            try base.append(allocator, .{ .name = name, .value = value });
        }
    }
    var transformed = try buildHeaders(allocator, base.items, ops, ctx, forwarded, peer_known);
    defer transformed.deinit();

    var out: std.ArrayListUnmanaged(u8) = .empty;
    errdefer out.deinit(allocator);
    const fl = new_first_line orelse first_line;
    try out.appendSlice(allocator, fl);
    for (transformed.items.items) |ln| {
        try out.appendSlice(allocator, "\r\n");
        try out.appendSlice(allocator, ln.name);
        try out.appendSlice(allocator, ": ");
        try out.appendSlice(allocator, ln.value);
    }
    return try out.toOwnedSlice(allocator);
}

/// 改写原始 HTTP/1.1 头块（首个 CRLFCRLF 之前），保留正文与后续字节。
/// new_first_line 为 null 时保留原请求行/状态行。
pub fn rewriteRawH1Head(
    allocator: std.mem.Allocator,
    raw: []const u8,
    new_first_line: ?[]const u8,
    ops: []const Op,
    ctx: PlaceholderCtx,
    forwarded: bool,
    peer_known: bool,
) ![]u8 {
    const head_end = std.mem.indexOf(u8, raw, "\r\n\r\n") orelse return error.IncompleteHead;
    const head = raw[0..head_end];
    const rest = raw[head_end + 4 ..];
    const rewritten = try rewriteHeadLines(allocator, head, new_first_line, ops, ctx, forwarded, peer_known);
    defer allocator.free(rewritten);
    var out: std.ArrayListUnmanaged(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.appendSlice(allocator, rewritten);
    try out.appendSlice(allocator, "\r\n\r\n");
    try out.appendSlice(allocator, rest);
    return try out.toOwnedSlice(allocator);
}

// ============================================================================
// 测试
// ============================================================================

const testing = std.testing;

test "header_ops: token and value validation rejects injection" {
    try testing.expect(isToken("X-Test_1"));
    try testing.expect(!isToken("Bad Name"));
    try testing.expect(!isToken(""));
    try testing.expect(isValidFieldValue("ok value\twith tab"));
    try testing.expect(!isValidFieldValue("bad\r\nX-Injected: 1"));
    try testing.expect(!isValidFieldValue("bad\x00"));
}

test "header_ops: forbidden headers and host rules" {
    try testing.expect(validateHeaderOp(.{ .kind = .set, .name = "X-Edge", .value = "v" }, true));
    try testing.expect(!validateHeaderOp(.{ .kind = .set, .name = "Content-Length", .value = "1" }, true));
    try testing.expect(!validateHeaderOp(.{ .kind = .remove, .name = "Transfer-Encoding" }, true));
    try testing.expect(validateHeaderOp(.{ .kind = .set, .name = "Host", .value = "up.internal" }, true));
    try testing.expect(!validateHeaderOp(.{ .kind = .add, .name = "Host", .value = "a" }, true));
    try testing.expect(!validateHeaderOp(.{ .kind = .remove, .name = "Host" }, true));
    try testing.expect(!validateHeaderOp(.{ .kind = .set, .name = "Content-Encoding", .value = "gzip" }, false));
    try testing.expect(validateHeaderOp(.{ .kind = .add, .name = "X-Gateway", .value = "{scheme}" }, false));
}

test "header_ops: placeholders render only closed set" {
    const ctx = PlaceholderCtx{ .peer_ip = "10.0.0.5", .host = "api.test", .scheme = "https" };
    const out = try renderValue(testing.allocator, "ip={peer_ip};h={host};s={scheme}", ctx);
    defer testing.allocator.free(out);
    try testing.expectEqualStrings("ip=10.0.0.5;h=api.test;s=https", out);

    try testing.expectError(error.InvalidPlaceholder, renderValue(testing.allocator, "{unknown}", ctx));
    try testing.expect(!validatePlaceholders("bad {x}"));
    try testing.expect(validatePlaceholders("ok {peer_ip} tail"));
}

test "header_ops: buildHeaders applies forwarded then explicit ops in order" {
    const base = [_]Line{
        .{ .name = "Host", .value = "inbound.test" },
        .{ .name = "X-Forwarded-For", .value = "1.1.1.1" },
        .{ .name = "X-Remove", .value = "bye" },
    };
    const ops = [_]Op{
        .{ .kind = .set, .name = "Host", .value = "up.internal" },
        .{ .kind = .remove, .name = "x-remove" },
        .{ .kind = .add, .name = "X-Trace", .value = "{host}" },
        .{ .kind = .set, .name = "X-Forwarded-Proto", .value = "http" },
    };
    var out = try buildHeaders(testing.allocator, &base, &ops, .{
        .peer_ip = "10.0.0.5",
        .host = "inbound.test",
        .scheme = "https",
    }, true, true);
    defer out.deinit();

    var saw_host = false;
    var saw_remove = false;
    var saw_trace = false;
    var saw_proto = false;
    for (out.items.items) |ln| {
        if (std.ascii.eqlIgnoreCase(ln.name, "host")) {
            saw_host = true;
            try testing.expectEqualStrings("up.internal", ln.value);
        }
        if (std.ascii.eqlIgnoreCase(ln.name, "x-remove")) saw_remove = true;
        if (std.ascii.eqlIgnoreCase(ln.name, "x-trace")) {
            saw_trace = true;
            try testing.expectEqualStrings("inbound.test", ln.value);
        }
        if (std.ascii.eqlIgnoreCase(ln.name, "x-forwarded-proto")) {
            saw_proto = true;
            try testing.expectEqualStrings("http", ln.value);
        }
        if (std.ascii.eqlIgnoreCase(ln.name, "x-forwarded-for")) {
            try testing.expectEqualStrings("1.1.1.1, 10.0.0.5", ln.value);
        }
    }
    try testing.expect(saw_host and !saw_remove and saw_trace and saw_proto);
}

test "header_ops: stripPrefixPath preserves query and boundary" {
    const a = (try stripPrefixPath(testing.allocator, "/api/v1/users?x=1", "/api/v1", "")).?;
    defer testing.allocator.free(a);
    try testing.expectEqualStrings("/users?x=1", a);
    const b = (try stripPrefixPath(testing.allocator, "/api/v1/users", "/api/v1", "/v2")).?;
    defer testing.allocator.free(b);
    try testing.expectEqualStrings("/v2/users", b);
    const c = (try stripPrefixPath(testing.allocator, "/api", "/api", "")).?;
    defer testing.allocator.free(c);
    try testing.expectEqualStrings("/", c);
    const d = (try stripPrefixPath(testing.allocator, "/api?x=1", "/api", "")).?;
    defer testing.allocator.free(d);
    try testing.expectEqualStrings("/?x=1", d);
    try testing.expect((try stripPrefixPath(testing.allocator, "/apix/users", "/api", "")) == null);
}

test "header_ops: rewriteRawH1Head rewrites first head and keeps body/tail" {
    const raw = "GET /api/v1/users?x=1 HTTP/1.1\r\nHost: in.test\r\nX-Drop: 1\r\n\r\nBODY-TAIL";
    const ops = [_]Op{
        .{ .kind = .set, .name = "Host", .value = "up.internal" },
        .{ .kind = .remove, .name = "X-Drop" },
        .{ .kind = .add, .name = "X-Forwarded-For", .value = "{peer_ip}" },
    };
    const out = try rewriteRawH1Head(testing.allocator, raw, "GET /users?x=1 HTTP/1.1", &ops, .{
        .peer_ip = "10.0.0.5",
        .host = "in.test",
    }, false, true);
    defer testing.allocator.free(out);
    try testing.expect(std.mem.startsWith(u8, out, "GET /users?x=1 HTTP/1.1\r\n"));
    try testing.expect(std.mem.indexOf(u8, out, "Host: up.internal\r\n") != null);
    try testing.expect(std.mem.indexOf(u8, out, "X-Drop") == null);
    try testing.expect(std.mem.indexOf(u8, out, "X-Forwarded-For: 10.0.0.5\r\n") != null);
    try testing.expect(std.mem.endsWith(u8, out, "\r\n\r\nBODY-TAIL"));
}
