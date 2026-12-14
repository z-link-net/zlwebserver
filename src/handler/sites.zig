//! 多站点（[[sites]]）：按 Host 选择静态根目录。
// ============================================================================
// 多站点（Static Sites by Host）
//
// P2 多站点最小切片：运维配置 `[[sites]]`（host/root），按请求 Host（H1 `Host`，
// H2/H3 `:authority`）选择静态根目录；未命中回退 `static_root`。Host 比较忽略大小写
// 并剥离端口；IPv6 字面量保留方括号。代理前缀/证书按站点区分留待后续。
// root 快照进 ServerContext 静态池，启动生效（变更需重启）。
// ============================================================================
const std = @import("std");
const server_context = @import("../core/server_context.zig");

fn isAllDigits(s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |ch| {
        if (!std.ascii.isDigit(ch)) return false;
    }
    return true;
}

/// 取 host 的主体：剥离 `:port`（含 IPv6 `[..]:port`）。
pub fn hostOnly(h: []const u8) []const u8 {
    if (h.len == 0) return h;
    if (h[0] == '[') {
        if (std.mem.indexOfScalar(u8, h, ']')) |rb| return h[0 .. rb + 1];
        return h;
    }
    if (std.mem.lastIndexOfScalar(u8, h, ':')) |idx| {
        if (idx > 0 and isAllDigits(h[idx + 1 ..])) return h[0..idx];
    }
    return h;
}

pub fn addFor(server_ctx: *server_context.ServerContext, host: []const u8, root: []const u8) bool {
    const s = &server_ctx.sites;
    const bare = hostOnly(host);
    if (bare.len == 0 or root.len == 0) return false;
    if (s.count >= server_context.max_sites) return false;
    if (s.host_used + bare.len > s.host_pool.len) return false;
    if (s.root_used + root.len > s.root_pool.len) return false;

    @memcpy(s.host_pool[s.host_used..][0..bare.len], bare);
    const h = s.host_pool[s.host_used..][0..bare.len];
    s.host_used += bare.len;
    @memcpy(s.root_pool[s.root_used..][0..root.len], root);
    const r = s.root_pool[s.root_used..][0..root.len];
    s.root_used += root.len;

    s.entries[s.count] = .{ .host = h, .root = r };
    s.count += 1;
    return true;
}

/// 按 Host 精确匹配（忽略大小写、剥离端口）；无命中返回 null。
pub fn rootForHost(server_ctx: *const server_context.ServerContext, host: []const u8) ?[]const u8 {
    if (host.len == 0) return null;
    const bare = hostOnly(host);
    const s = &server_ctx.sites;
    var i: usize = 0;
    while (i < s.count) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(s.entries[i].host, bare)) return s.entries[i].root;
    }
    return null;
}

pub fn resetForTestFor(server_ctx: *server_context.ServerContext) void {
    const s = &server_ctx.sites;
    s.count = 0;
    s.host_used = 0;
    s.root_used = 0;
}

// ============================================================================
// 单元测试
// ============================================================================

test "sites: host matching ignores case and port" {
    var sc = server_context.ServerContext{};
    resetForTestFor(&sc);
    defer resetForTestFor(&sc);

    try std.testing.expect(addFor(&sc, "example.com", "/srv/a"));
    try std.testing.expect(addFor(&sc, "Example.ORG:8443", "/srv/b"));
    try std.testing.expect(!addFor(&sc, "", "/x"));

    try std.testing.expectEqualStrings("/srv/a", rootForHost(&sc, "EXAMPLE.com:80").?);
    try std.testing.expectEqualStrings("/srv/b", rootForHost(&sc, "example.org").?);
    try std.testing.expect(rootForHost(&sc, "other.com") == null);
    try std.testing.expect(rootForHost(&sc, "") == null);
}
