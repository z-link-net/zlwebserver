//! 多站点（[[sites]]）：按 Host 选择静态根目录。
// ============================================================================
// 多站点（Static Sites by Host）
//
// P2 多站点：运维配置 `[[sites]]`（host/root/proxy_prefix），按请求 Host
// （H1 `Host`，H2/H3 `:authority`）选择静态根目录与站点级代理前缀；未命中回退
// `static_root`。Host 比较忽略大小写并剥离端口；IPv6 字面量保留方括号。
// 证书/SNI 按站点区分留待后续。快照进 ServerContext 静态池，启动生效（变更需重启）。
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

pub fn addFor(server_ctx: *server_context.ServerContext, host: []const u8, root: []const u8, proxy_prefix: []const u8) bool {
    const s = &server_ctx.tablesMut().sites;
    const bare = hostOnly(host);
    if (bare.len == 0 or (root.len == 0 and proxy_prefix.len == 0)) return false;
    if (proxy_prefix.len > 0 and proxy_prefix[0] != '/') return false;
    if (s.count >= server_context.max_sites) return false;
    if (s.host_used + bare.len > s.host_pool.len) return false;
    if (s.root_used + root.len > s.root_pool.len) return false;
    if (s.prefix_used + proxy_prefix.len > s.prefix_pool.len) return false;

    @memcpy(s.host_pool[s.host_used..][0..bare.len], bare);
    const h = s.host_pool[s.host_used..][0..bare.len];
    s.host_used += bare.len;
    @memcpy(s.root_pool[s.root_used..][0..root.len], root);
    const r = s.root_pool[s.root_used..][0..root.len];
    s.root_used += root.len;
    @memcpy(s.prefix_pool[s.prefix_used..][0..proxy_prefix.len], proxy_prefix);
    const p = s.prefix_pool[s.prefix_used..][0..proxy_prefix.len];
    s.prefix_used += proxy_prefix.len;

    s.entries[s.count] = .{ .host = h, .root = r, .proxy_prefix = p };
    s.count += 1;
    return true;
}

fn entryForHost(server_ctx: *const server_context.ServerContext, host: []const u8) ?*const server_context.SiteEntry {
    if (host.len == 0) return null;
    const bare = hostOnly(host);
    const s = &server_ctx.tables().sites;
    var i: usize = 0;
    while (i < s.count) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(s.entries[i].host, bare)) return &s.entries[i];
    }
    return null;
}

/// 按 Host 精确匹配（忽略大小写、剥离端口）；无命中或未配置 root 返回 null。
pub fn rootForHost(server_ctx: *const server_context.ServerContext, host: []const u8) ?[]const u8 {
    const entry = entryForHost(server_ctx, host) orelse return null;
    return if (entry.root.len > 0) entry.root else null;
}

/// 站点级代理前缀匹配：Host 命中且 path 落在前缀的段边界上。
/// 仅前缀非空时返回 true；未配置站点前缀时由调用方回退全局 `[proxy]` 判定。
pub fn proxyMatchFor(server_ctx: *const server_context.ServerContext, host: []const u8, path: []const u8) bool {
    const entry = entryForHost(server_ctx, host) orelse return false;
    const prefix = entry.proxy_prefix;
    if (prefix.len == 0) return false;
    if (!std.mem.startsWith(u8, path, prefix)) return false;
    return path.len == prefix.len or path[prefix.len] == '/';
}

pub fn resetForTestFor(server_ctx: *server_context.ServerContext) void {
    const s = &server_ctx.tablesMut().sites;
    s.count = 0;
    s.host_used = 0;
    s.root_used = 0;
    s.prefix_used = 0;
}

// ============================================================================
// 单元测试
// ============================================================================

test "sites: host matching ignores case and port" {
    var sc = server_context.ServerContext{};
    resetForTestFor(&sc);
    defer resetForTestFor(&sc);

    try std.testing.expect(addFor(&sc, "example.com", "/srv/a", ""));
    try std.testing.expect(addFor(&sc, "Example.ORG:8443", "/srv/b", ""));
    try std.testing.expect(!addFor(&sc, "", "/x", ""));
    try std.testing.expect(!addFor(&sc, "empty.example", "", ""));

    try std.testing.expectEqualStrings("/srv/a", rootForHost(&sc, "EXAMPLE.com:80").?);
    try std.testing.expectEqualStrings("/srv/b", rootForHost(&sc, "example.org").?);
    try std.testing.expect(rootForHost(&sc, "other.com") == null);
    try std.testing.expect(rootForHost(&sc, "") == null);
}

test "sites: per-host proxy prefix respects segment boundary and root fallback" {
    var sc = server_context.ServerContext{};
    resetForTestFor(&sc);
    defer resetForTestFor(&sc);

    try std.testing.expect(addFor(&sc, "api.example", "", "/v1"));
    try std.testing.expect(addFor(&sc, "site.example:443", "/srv/site", ""));
    try std.testing.expect(addFor(&sc, "mixed.example", "/srv/mixed", "/app"));

    try std.testing.expect(rootForHost(&sc, "api.example") == null);
    try std.testing.expectEqualStrings("/srv/site", rootForHost(&sc, "SITE.example:80").?);

    try std.testing.expect(proxyMatchFor(&sc, "API.example:8443", "/v1/users"));
    try std.testing.expect(proxyMatchFor(&sc, "api.example", "/v1"));
    try std.testing.expect(!proxyMatchFor(&sc, "api.example", "/v1x"));
    try std.testing.expect(!proxyMatchFor(&sc, "site.example", "/v1/users"));
    try std.testing.expect(proxyMatchFor(&sc, "mixed.example", "/app/x"));
}
