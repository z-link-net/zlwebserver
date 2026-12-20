//! 静态重定向规则（[[redirects]]）：前缀匹配 + 3xx。
// ============================================================================
// 静态重定向（Static Redirects）
//
// P1 指令化最小集：运维配置 `[[redirects]]`（from/to/status），请求在代理/静态
// 回退前按最长前缀（段边界）匹配，回 301/302/303/307/308 与 Location。
// from/to 快照进 ServerContext 静态池，启动后只读（变更需重启）。
// ============================================================================
const std = @import("std");
const server_context = @import("../core/server_context.zig");

pub const Match = struct { to: []const u8, status: u16, prefix_len: usize };

pub fn addFor(server_ctx: *server_context.ServerContext, from: []const u8, to: []const u8, status: u16) bool {
    const s = &server_ctx.tablesMut().redirects;
    if (from.len == 0 or from[0] != '/' or to.len == 0) return false;
    if (s.count >= server_context.max_redirects) return false;
    if (s.from_used + from.len > s.from_pool.len) return false;
    if (s.to_used + to.len > s.to_pool.len) return false;

    @memcpy(s.from_pool[s.from_used..][0..from.len], from);
    const from_stored = s.from_pool[s.from_used..][0..from.len];
    s.from_used += from.len;
    @memcpy(s.to_pool[s.to_used..][0..to.len], to);
    const to_stored = s.to_pool[s.to_used..][0..to.len];
    s.to_used += to.len;

    s.entries[s.count] = .{ .from = from_stored, .to = to_stored, .status = status };
    s.count += 1;
    return true;
}

/// 段边界前缀匹配：`/old` 命中 `/old` 与 `/old/x`，不命中 `/oldx`。
fn segMatch(path: []const u8, from: []const u8) bool {
    if (!std.mem.startsWith(u8, path, from)) return false;
    if (path.len == from.len) return true;
    if (from[from.len - 1] == '/') return true;
    return path[from.len] == '/';
}

/// 最长前缀匹配；无命中返回 null。
pub fn matchFor(server_ctx: *const server_context.ServerContext, path: []const u8) ?Match {
    const s = &server_ctx.tables().redirects;
    var best: ?Match = null;
    var i: usize = 0;
    while (i < s.count) : (i += 1) {
        const e = s.entries[i];
        if (!segMatch(path, e.from)) continue;
        if (best == null or e.from.len > best.?.prefix_len) {
            best = .{ .to = e.to, .status = e.status, .prefix_len = e.from.len };
        }
    }
    return best;
}

pub fn resetForTestFor(server_ctx: *server_context.ServerContext) void {
    const s = &server_ctx.tablesMut().redirects;
    s.count = 0;
    s.from_used = 0;
    s.to_used = 0;
}

// ============================================================================
// 单元测试
// ============================================================================

test "redirects: longest prefix match with segment boundary" {
    var sc = server_context.ServerContext{};
    resetForTestFor(&sc);
    defer resetForTestFor(&sc);

    try std.testing.expect(addFor(&sc, "/old", "/new", 301));
    try std.testing.expect(addFor(&sc, "/old/deep", "https://x/y", 308));
    try std.testing.expect(!addFor(&sc, "relative", "/x", 302)); // 必须 '/' 开头

    const m1 = matchFor(&sc, "/old/a").?;
    try std.testing.expectEqualStrings("/new", m1.to);
    try std.testing.expectEqual(@as(u16, 301), m1.status);
    try std.testing.expectEqual(@as(usize, 4), m1.prefix_len);

    const m2 = matchFor(&sc, "/old/deep/z").?;
    try std.testing.expectEqualStrings("https://x/y", m2.to);
    try std.testing.expectEqual(@as(u16, 308), m2.status);
    try std.testing.expectEqual(@as(usize, 9), m2.prefix_len);

    try std.testing.expect(matchFor(&sc, "/oldx") == null);
    try std.testing.expect(matchFor(&sc, "/other") == null);
    try std.testing.expect(matchFor(&sc, "/old").?.prefix_len == 4);
}
