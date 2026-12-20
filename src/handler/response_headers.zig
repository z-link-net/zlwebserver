//! 静态响应头注入（[[headers]]）：前缀匹配后追加 name: value。
// ============================================================================
// 静态响应头注入（Static Response Headers）
//
// P1 指令化：运维配置 `[[headers]]`（match/name/value），静态资源响应（H1 与
// H2/H3）按前缀（段边界）匹配追加响应头（如安全头、Cache-Control）。规则快照进
// ServerContext 静态池，启动后只读（变更需重启）。仅作用于静态文件响应。
// ============================================================================
const std = @import("std");
const server_context = @import("../core/server_context.zig");

pub const Entry = server_context.HeaderRuleEntry;

/// 段边界前缀匹配；空 match 视为全站匹配。
pub fn pathMatches(path: []const u8, match: []const u8) bool {
    if (match.len == 0) return true;
    if (!std.mem.startsWith(u8, path, match)) return false;
    if (path.len == match.len) return true;
    if (match[match.len - 1] == '/') return true;
    return path[match.len] == '/';
}

fn validName(name: []const u8) bool {
    if (name.len == 0) return false;
    for (name) |ch| {
        if (ch <= ' ' or ch >= 0x7f or ch == ':') return false;
    }
    return true;
}

fn validValue(v: []const u8) bool {
    return std.mem.indexOfScalar(u8, v, '\r') == null and std.mem.indexOfScalar(u8, v, '\n') == null;
}

pub fn addFor(server_ctx: *server_context.ServerContext, match: []const u8, name: []const u8, value: []const u8) bool {
    const s = &server_ctx.tablesMut().response_headers;
    if (!validName(name) or !validValue(value)) return false;
    if (match.len != 0 and match[0] != '/') return false;
    if (s.count >= server_context.max_header_rules) return false;
    if (s.match_used + match.len > s.match_pool.len) return false;
    if (s.name_used + name.len > s.name_pool.len) return false;
    if (s.value_used + value.len > s.value_pool.len) return false;

    @memcpy(s.match_pool[s.match_used..][0..match.len], match);
    const m = s.match_pool[s.match_used..][0..match.len];
    s.match_used += match.len;
    @memcpy(s.name_pool[s.name_used..][0..name.len], name);
    const nm = s.name_pool[s.name_used..][0..name.len];
    s.name_used += name.len;
    @memcpy(s.value_pool[s.value_used..][0..value.len], value);
    const v = s.value_pool[s.value_used..][0..value.len];
    s.value_used += value.len;

    s.entries[s.count] = .{ .match = m, .name = nm, .value = v };
    s.count += 1;
    return true;
}

pub fn rulesFor(server_ctx: *const server_context.ServerContext) []const Entry {
    const s = &server_ctx.tables().response_headers;
    return s.entries[0..s.count];
}

pub fn resetForTestFor(server_ctx: *server_context.ServerContext) void {
    const s = &server_ctx.tablesMut().response_headers;
    s.count = 0;
    s.match_used = 0;
    s.name_used = 0;
    s.value_used = 0;
}

// ============================================================================
// 单元测试
// ============================================================================

test "response_headers: path match and CRLF/name validation" {
    try std.testing.expect(pathMatches("/a/b", ""));
    try std.testing.expect(pathMatches("/a/b", "/a"));
    try std.testing.expect(pathMatches("/a", "/a"));
    try std.testing.expect(!pathMatches("/ab", "/a"));
    try std.testing.expect(pathMatches("/a/b", "/a/"));

    var sc = server_context.ServerContext{};
    resetForTestFor(&sc);
    defer resetForTestFor(&sc);
    try std.testing.expect(addFor(&sc, "/a", "X-Frame-Options", "DENY"));
    try std.testing.expect(!addFor(&sc, "/a", "Bad:Name", "v")); // 名非法
    try std.testing.expect(!addFor(&sc, "/a", "X-Test", "a\r\nb")); // 值含 CRLF
    try std.testing.expectEqual(@as(usize, 1), rulesFor(&sc).len);
    try std.testing.expectEqualStrings("X-Frame-Options", rulesFor(&sc)[0].name);
}
