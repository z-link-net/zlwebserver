//! 代理上游粘性会话（cookie 亲和）与节点标识工具。
// ============================================================================
// 设计约束：
// - 节点标识为 host + port + proto 的 64 位哈希（16 位小写十六进制），与节点
//   下标无关：配置重排或热加载重建上游表后，同一 host:port 仍映射到同一标识；
// - 选点仅在 cookie 命中且目标节点存活时生效，否则返回 null 交由负载均衡策略；
// - 响应注入的 Set-Cookie 固定 `Path=/; HttpOnly`，可选 `Max-Age`（0 = 会话级）；
// - 所有解析函数对畸形输入 fail-open（返回 null 回落 LB），不阻断请求。
// ============================================================================
const std = @import("std");
const types = @import("proxy_types.zig");
const header_ops = @import("header_ops.zig");
const server_context = @import("../core/server_context.zig");

/// 节点标识十六进制长度（64 位哈希）。
pub const node_id_hex_len: usize = 16; // allow-hardcoded: 节点标识编码长度
/// Set-Cookie 头值栈缓冲上限（cookie 名 <=64 + 固定后缀）。
pub const set_cookie_max_len: usize = 160; // allow-hardcoded: Set-Cookie 头值长度上限

/// 按 location 解析出的粘性会话配置。
pub const StickyConfig = struct {
    name: []const u8,
    ttl_secs: u32,
};

fn isHexDigit(ch: u8) bool {
    return std.ascii.isDigit(ch) or (ch >= 'a' and ch <= 'f') or (ch >= 'A' and ch <= 'F');
}

/// 计算节点的稳定粘性标识（host + port + proto 的 64 位哈希）。
pub fn nodeStickyId(node: *const types.UpstreamNode) u64 {
    var hasher = std.hash.Wyhash.init(0);
    hasher.update(node.host);
    const tail = [3]u8{ @truncate(node.port >> 8), @truncate(node.port), @intFromEnum(node.proto) };
    hasher.update(&tail);
    return hasher.final();
}

/// 将节点粘性标识格式化为 16 位小写十六进制文本。
pub fn formatNodeStickyId(node: *const types.UpstreamNode, buf: *[node_id_hex_len]u8) []const u8 {
    const hex = "0123456789abcdef";
    var v = nodeStickyId(node);
    var i: usize = node_id_hex_len;
    while (i > 0) {
        i -= 1;
        buf[i] = hex[@intCast(v & 0xf)];
        v >>= 4;
    }
    return buf[0..];
}

/// 解析 16 位十六进制节点标识；长度或字符不合法返回 null。
pub fn parseNodeStickyId(text: []const u8) ?u64 {
    if (text.len != node_id_hex_len) return null;
    for (text) |ch| {
        if (!isHexDigit(ch)) return null;
    }
    return std.fmt.parseInt(u64, text, 16) catch null;
}

/// 从原始 HTTP/1.1 请求头中取 Cookie 头值（首个匹配，无则 null）。
pub fn cookieHeaderFromRawHead(raw_head: []const u8) ?[]const u8 {
    return header_ops.rawHeaderValue(raw_head, "cookie");
}

/// 从 Cookie 头值中查找指定 cookie 名对应的值（按 ';' 分隔，容忍空白）。
pub fn findCookieValue(cookie_header: []const u8, name: []const u8) ?[]const u8 {
    if (name.len == 0) return null;
    var it = std.mem.splitScalar(u8, cookie_header, ';');
    while (it.next()) |pair| {
        const trimmed = std.mem.trim(u8, pair, " \t");
        const eq = std.mem.indexOfScalar(u8, trimmed, '=') orelse continue;
        const key = std.mem.trim(u8, trimmed[0..eq], " \t");
        if (!std.mem.eql(u8, key, name)) continue;
        return std.mem.trim(u8, trimmed[eq + 1 ..], " \t");
    }
    return null;
}

/// 由 location 解析上游组索引；未命中 location 走隐式默认组。
pub fn groupIndexForLocationGen(server_ctx: *server_context.ServerContext, table_gen: u64, location_idx: u16) ?u8 {
    const tables = server_ctx.tablesForGen(table_gen);
    const s = &tables.upstreams;
    if (location_idx != @import("../pipeline/context.zig").no_location and @as(usize, location_idx) < tables.locations.count) {
        const loc = &tables.locations.entries[location_idx];
        if (loc.upstream_group < s.group_count) return loc.upstream_group;
        return null;
    }
    if (s.default_group_idx == 0xff or s.default_group_idx >= s.group_count) return null;
    return s.default_group_idx;
}

/// 按 location 解析该请求应使用的粘性 cookie 名与 Max-Age；未配置返回 null。
pub fn stickyConfigForLocationGen(server_ctx: *server_context.ServerContext, table_gen: u64, location_idx: u16) ?StickyConfig {
    const group_idx = groupIndexForLocationGen(server_ctx, table_gen, location_idx) orelse return null;
    const s = &server_ctx.tablesForGen(table_gen).upstreams;
    if (group_idx >= s.group_count) return null;
    const g = &s.groups[group_idx];
    if (g.sticky_cookie.len == 0) return null;
    return .{ .name = g.sticky_cookie, .ttl_secs = g.sticky_ttl_secs };
}

/// 在指定组内按 cookie 值匹配存活的节点；返回全局节点下标。
pub fn matchNodeInGroupGen(server_ctx: *server_context.ServerContext, table_gen: u64, group_idx: u8, value: []const u8) ?usize {
    const id = parseNodeStickyId(value) orelse return null;
    const s = &server_ctx.tablesForGen(table_gen).upstreams;
    if (group_idx >= s.group_count) return null;
    const g = &s.groups[group_idx];
    const start: usize = g.node_start;
    const count: usize = g.node_count;
    if (start + count > s.count) return null;
    for (0..count) |i| {
        const node = &s.nodes[start + i];
        if (!node.is_alive.load(.monotonic)) continue;
        if (nodeStickyId(node) == id) return start + i;
    }
    return null;
}

/// 按 location 的粘性配置从请求 Cookie 头中解析命中的节点组内偏移。
/// 返回 null 表示未命中（调用方回落到负载均衡策略）。
pub fn startIndexForLocationGen(server_ctx: *server_context.ServerContext, table_gen: u64, location_idx: u16, cookie_header: ?[]const u8) ?usize {
    const cfg = stickyConfigForLocationGen(server_ctx, table_gen, location_idx) orelse return null;
    const header = cookie_header orelse return null;
    const value = findCookieValue(header, cfg.name) orelse return null;
    const group_idx = groupIndexForLocationGen(server_ctx, table_gen, location_idx) orelse return null;
    const node_idx = matchNodeInGroupGen(server_ctx, table_gen, group_idx, value) orelse return null;
    const s = &server_ctx.tablesForGen(table_gen).upstreams;
    return node_idx - @as(usize, s.groups[group_idx].node_start);
}

/// 为命中节点生成 Set-Cookie 头值；cookie 名为空返回空串。
pub fn formatSetCookie(buf: []u8, name: []const u8, node: *const types.UpstreamNode, ttl_secs: u32) []const u8 {
    if (name.len == 0) return "";
    var id_buf: [node_id_hex_len]u8 = undefined;
    const id_hex = formatNodeStickyId(node, &id_buf);
    if (ttl_secs > 0) {
        return std.fmt.bufPrint(buf, "{s}={s}; Path=/; HttpOnly; Max-Age={d}", .{ name, id_hex, ttl_secs }) catch "";
    }
    return std.fmt.bufPrint(buf, "{s}={s}; Path=/; HttpOnly", .{ name, id_hex }) catch "";
}

/// 按 location 解析粘性配置并生成 Set-Cookie 头值；未启用返回空串。
/// 返回值指向调用方 `buf`，调用方需保证其生命周期覆盖响应写出。
pub fn setCookieForLocationNodeGen(
    server_ctx: *server_context.ServerContext,
    table_gen: u64,
    location_idx: u16,
    node: *const types.UpstreamNode,
    buf: []u8,
) []const u8 {
    const cfg = stickyConfigForLocationGen(server_ctx, table_gen, location_idx) orelse return "";
    return formatSetCookie(buf, cfg.name, node, cfg.ttl_secs);
}

/// 分配式生成 Set-Cookie 头值（调用方持有内存）；未启用返回 null。
pub fn allocSetCookieForLocationNodeGen(
    allocator: std.mem.Allocator,
    server_ctx: *server_context.ServerContext,
    table_gen: u64,
    location_idx: u16,
    node: *const types.UpstreamNode,
) ?[]const u8 {
    const cfg = stickyConfigForLocationGen(server_ctx, table_gen, location_idx) orelse return null;
    var stack_buf: [set_cookie_max_len]u8 = undefined;
    const value = formatSetCookie(&stack_buf, cfg.name, node, cfg.ttl_secs);
    if (value.len == 0) return null;
    return allocator.dupe(u8, value) catch null;
}

const testing = std.testing;

test "proxy_sticky: node id is stable hex and parses back" {
    var node = types.UpstreamNode{ .host = "127.0.0.1", .port = 8080, .proto = .tcp };
    var buf: [node_id_hex_len]u8 = undefined;
    const hex = formatNodeStickyId(&node, &buf);
    try testing.expectEqual(@as(usize, node_id_hex_len), hex.len);
    try testing.expectEqual(nodeStickyId(&node), parseNodeStickyId(hex).?);
    // 同 host:port 但不同 proto 必须区分；不同端口必须区分。
    node.proto = .udp;
    try testing.expect(nodeStickyId(&node) != parseNodeStickyId(hex).?);
    node.proto = .tcp;
    node.port = 8081;
    try testing.expect(nodeStickyId(&node) != parseNodeStickyId(hex).?);
    // 畸形值一律拒绝。
    try testing.expect(parseNodeStickyId("short") == null);
    try testing.expect(parseNodeStickyId("zzzzzzzzzzzzzzzz") == null);
}

test "proxy_sticky: cookie header extraction and lookup" {
    const raw = "GET /api HTTP/1.1\r\nHost: a\r\nCookie: sid=abc; zl_sticky=0123456789abcdef\r\n\r\n";
    const header = cookieHeaderFromRawHead(raw).?;
    try testing.expectEqualStrings("0123456789abcdef", findCookieValue(header, "zl_sticky").?);
    try testing.expectEqualStrings("abc", findCookieValue(header, "sid").?);
    try testing.expect(findCookieValue(header, "missing") == null);
    try testing.expect(findCookieValue(header, "zl_sticky2") == null);
    try testing.expect(findCookieValue("", "zl_sticky") == null);
}

test "proxy_sticky: format set-cookie with and without max-age" {
    const node = types.UpstreamNode{ .host = "up.internal", .port = 9000, .proto = .tcp };
    var buf: [set_cookie_max_len]u8 = undefined;
    const session = formatSetCookie(&buf, "zl_sticky", &node, 0);
    try testing.expect(std.mem.startsWith(u8, session, "zl_sticky="));
    try testing.expect(std.mem.endsWith(u8, session, "; Path=/; HttpOnly"));
    try testing.expect(std.mem.indexOf(u8, session, "Max-Age") == null);
    const aged = formatSetCookie(&buf, "zl_sticky", &node, 3600);
    try testing.expect(std.mem.endsWith(u8, aged, "; Max-Age=3600"));
    try testing.expectEqual(@as(usize, 0), formatSetCookie(&buf, "", &node, 0).len);
}
