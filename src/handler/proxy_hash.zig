//! 代理上游通用 hash 负载均衡策略（按 URI / 请求头 / Cookie / 对端 IP 取键）。
// ============================================================================
// 设计约束：
// - `hash_key` 语法：`uri`（默认）、`ip`、`header:<token>`、`cookie:<token>`；
// - 键值从已构造的 H1 请求字节提取（H1/H2/H3 下游共用同一份请求字节口径）；
// - 取不到键（缺头、空值、未知对端）返回 null，由调用方回落到轮询，避免
//   所有请求挤到同一节点；
// - 节点选择采用加权 Rendezvous（HRW）哈希：每个存活节点以
//   `-ln(u) / weight` 计算排序值（u 由节点标识与请求键哈希得到），取最小者；
//   节点上下线只迁移该节点原本承载的键，其余键的落点保持不变。
// ============================================================================
const std = @import("std");
const header_ops = @import("header_ops.zig");
const sticky = @import("proxy_sticky.zig");
const types = @import("proxy_types.zig");
const server_context = @import("../core/server_context.zig");

/// 默认 hash 键：按请求目标（路径 + 查询串）哈希。
pub const default_key = "uri";
/// `header:` / `cookie:` 键名的长度上限（与头名上限一致）。
pub const max_key_name_len: usize = header_ops.max_name_len;

/// 校验 `hash_key` 规格：`uri` / `ip` / `header:<token>` / `cookie:<token>`。
pub fn validHashKeySpec(spec: []const u8) bool {
    if (std.mem.eql(u8, spec, "uri") or std.mem.eql(u8, spec, "ip")) return true;
    if (std.mem.startsWith(u8, spec, "header:")) {
        const name = spec["header:".len..];
        return name.len > 0 and name.len <= max_key_name_len and header_ops.isToken(name);
    }
    if (std.mem.startsWith(u8, spec, "cookie:")) {
        const name = spec["cookie:".len..];
        return name.len > 0 and name.len <= max_key_name_len and header_ops.isToken(name);
    }
    return false;
}

/// 提取原始 HTTP/1.x 请求行中的请求目标（method 与 version 之间的 path+query）。
fn requestTarget(raw_head: []const u8) ?[]const u8 {
    const eol = std.mem.indexOf(u8, raw_head, "\r\n") orelse raw_head.len;
    const line = raw_head[0..eol];
    const sp1 = std.mem.indexOfScalar(u8, line, ' ') orelse return null;
    const sp2 = std.mem.indexOfScalarPos(u8, line, sp1 + 1, ' ') orelse line.len;
    if (sp2 <= sp1 + 1) return null;
    return line[sp1 + 1 .. sp2];
}

/// 按 `hash_key` 规格从请求字节计算哈希键；取不到键返回 null（调用方回落轮询）。
pub fn hashRequest(spec: []const u8, raw_head: []const u8, client_ip: u32, peer_known: bool) ?u64 {
    if (std.mem.eql(u8, spec, "ip")) {
        if (!peer_known) return null;
        var b: [4]u8 = undefined;
        std.mem.writeInt(u32, &b, client_ip, .big);
        return std.hash.Wyhash.hash(0, &b);
    }
    if (std.mem.startsWith(u8, spec, "header:")) {
        const name = spec["header:".len..];
        const value = header_ops.rawHeaderValue(raw_head, name) orelse return null;
        if (value.len == 0) return null;
        return std.hash.Wyhash.hash(0, value);
    }
    if (std.mem.startsWith(u8, spec, "cookie:")) {
        const name = spec["cookie:".len..];
        const header = header_ops.rawHeaderValue(raw_head, "cookie") orelse return null;
        const value = sticky.findCookieValue(header, name) orelse return null;
        if (value.len == 0) return null;
        return std.hash.Wyhash.hash(0, value);
    }
    // 默认按 URI 哈希（空规格兜底同 uri，保证运行时不会 panic）。
    const target = requestTarget(raw_head) orelse return null;
    return std.hash.Wyhash.hash(0, target);
}

/// 加权 Rendezvous 排序值：`-ln(u) / weight`，值越小优先级越高。
/// u 由节点稳定标识与请求键哈希得到（∈ (0, 1)），同键同节点结果稳定。
fn rendezvousRank(node: *const types.UpstreamNode, key_hash: u64, slow_start_secs: u32, now_ns: u64) f64 {
    const score = std.hash.Wyhash.hash(sticky.nodeStickyId(node), std.mem.asBytes(&key_hash));
    const u = (@as(f64, @floatFromInt(score)) + 0.5) / 18446744073709551616.0;
    const weight: f64 = @floatFromInt(node.effectiveWeight(slow_start_secs, now_ns));
    return -@log(u) / weight;
}

/// 按加权 Rendezvous 哈希把键值映射到存活节点组内偏移；无存活节点返回 0。
/// 节点上下线只影响原本落在该节点的键，其余键落点保持不变（最小迁移）；
/// 权重受慢启动窗口影响（`now_ns` 为当前单调时钟）。
pub fn hashBaseGroup(s: *const server_context.UpstreamState, g: *const server_context.UpstreamGroup, h: u64, now_ns: u64) usize {
    const start: usize = g.node_start;
    const count: usize = g.node_count;
    if (count == 0 or start + count > s.count) return 0;
    const nodes = s.nodes[start..][0..count];
    var best_i: usize = 0;
    var best_rank: f64 = std.math.inf(f64);
    var found = false;
    for (nodes, 0..) |*n, i| {
        if (!n.is_alive.load(.monotonic)) continue;
        const rank = rendezvousRank(n, h, g.slow_start_secs, now_ns);
        if (!found or rank < best_rank) {
            best_i = i;
            best_rank = rank;
            found = true;
        }
    }
    return if (found) best_i else 0;
}

const testing = std.testing;

test "proxy_hash: hash key spec validation" {
    try testing.expect(validHashKeySpec("uri"));
    try testing.expect(validHashKeySpec("ip"));
    try testing.expect(validHashKeySpec("header:X-User-Id"));
    try testing.expect(validHashKeySpec("cookie:sid"));
    try testing.expect(!validHashKeySpec(""));
    try testing.expect(!validHashKeySpec("path"));
    try testing.expect(!validHashKeySpec("header:"));
    try testing.expect(!validHashKeySpec("header:bad name"));
    try testing.expect(!validHashKeySpec("cookie:"));
    try testing.expect(!validHashKeySpec("header:bad:name"));
}

test "proxy_hash: extracts uri, header, cookie and ip keys" {
    const raw = "GET /api/v1/items?id=42 HTTP/1.1\r\nHost: up\r\nX-User-Id: u-77\r\nCookie: sid=abc; zl=def\r\n\r\n";
    const uri_h = hashRequest("uri", raw, 0, false).?;
    try testing.expectEqual(std.hash.Wyhash.hash(0, "/api/v1/items?id=42"), uri_h);
    const hdr_h = hashRequest("header:X-User-Id", raw, 0, false).?;
    try testing.expectEqual(std.hash.Wyhash.hash(0, "u-77"), hdr_h);
    try testing.expect(hashRequest("header:x-user-id", raw, 0, false).? == hdr_h);
    const ck_h = hashRequest("cookie:sid", raw, 0, false).?;
    try testing.expectEqual(std.hash.Wyhash.hash(0, "abc"), ck_h);
    // 缺失头/空值/未知对端返回 null，交由调用方回落轮询。
    try testing.expect(hashRequest("header:X-Missing", raw, 0, false) == null);
    try testing.expect(hashRequest("cookie:missing", raw, 0, false) == null);
    try testing.expect(hashRequest("ip", raw, 0x0a000001, false) == null);
    try testing.expect(hashRequest("ip", raw, 0x0a000001, true) != null);
    try testing.expect(hashRequest("uri", "bad-line", 0, false) == null);
}

test "proxy_hash: weighted rendezvous mapping is stable, minimal-disruption and skips dead nodes" {
    var s = server_context.UpstreamState{};
    s.count = 3;
    s.nodes[0] = .{ .host = "a", .port = 1, .weight = 3 };
    s.nodes[1] = .{ .host = "b", .port = 2, .weight = 1 };
    s.nodes[2] = .{ .host = "c", .port = 3, .weight = 1 };
    s.groups[0] = .{ .name = "default", .node_start = 0, .node_count = 3, .strategy = .hash, .hash_key = "uri" };
    const g = &s.groups[0];

    // 同一哈希值映射稳定；权重 3:1:1 下高权重节点命中占比显著更高。
    var counts = [_]usize{ 0, 0, 0 };
    var before: [400]usize = undefined;
    for (0..400) |t| {
        const p1 = hashBaseGroup(&s, g, t, 0);
        const p2 = hashBaseGroup(&s, g, t, 0);
        try testing.expectEqual(p1, p2);
        before[t] = p1;
        counts[p1] += 1;
    }
    try testing.expect(counts[0] > 200);
    try testing.expect(counts[0] < 350);

    // 节点死亡：原本落在其他节点的键保持不变，仅原属该节点的键被迁移。
    s.nodes[0].is_alive.store(false, .monotonic);
    for (0..400) |t| {
        const p = hashBaseGroup(&s, g, t, 0);
        try testing.expect(p == 1 or p == 2);
        if (before[t] != 0) try testing.expectEqual(before[t], p);
    }
}
