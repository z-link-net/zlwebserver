//! 路径重写（[[rewrites]]）：把请求路径前缀 from 替换为 to（静态查找用）。
// ============================================================================
// 路径重写（Static Rewrites）
//
// P1 指令化：运维配置 `[[rewrites]]`（from/to），在静态查找前做前缀替换（段边界、
// 最长匹配），不改现有路由架构；代理路径仍转发原始请求字节（本重写仅影响静态
// 资源解析与静态响应头匹配）。路径快照进 ServerContext 静态池，重启生效。
// ============================================================================
const std = @import("std");
const server_context = @import("../core/server_context.zig");

pub fn addFor(server_ctx: *server_context.ServerContext, from: []const u8, to: []const u8) bool {
    const s = &server_ctx.tablesMut().rewrites;
    if (from.len == 0 or from[0] != '/' or from[from.len - 1] == '/') return false;
    if (to.len == 0 or to[0] != '/') return false;
    if (s.count >= server_context.max_rewrites) return false;
    if (s.from_used + from.len > s.from_pool.len) return false;
    if (s.to_used + to.len > s.to_pool.len) return false;

    @memcpy(s.from_pool[s.from_used..][0..from.len], from);
    const f = s.from_pool[s.from_used..][0..from.len];
    s.from_used += from.len;
    @memcpy(s.to_pool[s.to_used..][0..to.len], to);
    const t = s.to_pool[s.to_used..][0..to.len];
    s.to_used += to.len;

    s.entries[s.count] = .{ .from = f, .to = t };
    s.count += 1;
    return true;
}

fn segMatch(path: []const u8, from: []const u8) bool {
    if (!std.mem.startsWith(u8, path, from)) return false;
    if (path.len == from.len) return true;
    return path[from.len] == '/';
}

/// 按最长前缀重写到 `out_buf`（保留查询串）。无命中返回 null（调用方用原路径）。
pub fn applyFor(server_ctx: *const server_context.ServerContext, path: []const u8, out_buf: []u8) ?[]const u8 {
    const s = &server_ctx.tables().rewrites;
    if (s.count == 0) return null;
    const q = std.mem.indexOfScalar(u8, path, '?');
    const p = if (q) |i| path[0..i] else path;
    const query = if (q) |i| path[i..] else "";

    var best: ?usize = null;
    var i: usize = 0;
    while (i < s.count) : (i += 1) {
        const e = s.entries[i];
        if (!segMatch(p, e.from)) continue;
        if (best == null or e.from.len > s.entries[best.?].from.len) best = i;
    }
    const bi = best orelse return null;
    const e = s.entries[bi];
    return std.fmt.bufPrint(out_buf, "{s}{s}{s}", .{ e.to, p[e.from.len..], query }) catch null;
}

pub fn resetForTestFor(server_ctx: *server_context.ServerContext) void {
    const s = &server_ctx.tablesMut().rewrites;
    s.count = 0;
    s.from_used = 0;
    s.to_used = 0;
}

// ============================================================================
// 单元测试
// ============================================================================

test "rewrites: longest prefix substitution preserves query" {
    var sc = server_context.ServerContext{};
    resetForTestFor(&sc);
    defer resetForTestFor(&sc);

    try std.testing.expect(addFor(&sc, "/assets", "/static"));
    try std.testing.expect(addFor(&sc, "/assets/img", "/cdn"));
    try std.testing.expect(!addFor(&sc, "relative", "/x")); // 必须 '/' 开头

    var buf: [128]u8 = undefined;
    try std.testing.expectEqualStrings("/static/a.css", applyFor(&sc, "/assets/a.css", &buf).?);
    try std.testing.expectEqualStrings("/cdn/logo.png", applyFor(&sc, "/assets/img/logo.png", &buf).?);
    try std.testing.expectEqualStrings("/static/a.css?v=1", applyFor(&sc, "/assets/a.css?v=1", &buf).?);
    try std.testing.expect(applyFor(&sc, "/other", &buf) == null);
    try std.testing.expect(applyFor(&sc, "/assetsx", &buf) == null);
}
