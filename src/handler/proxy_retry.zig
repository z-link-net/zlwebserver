//! 上游响应级故障转移（response-level next_upstream）策略。
// ============================================================================
// 设计约束：
// - `next_upstream_status` 为逗号分隔状态码列表（如 "502,503,504"），空串 = 关闭；
// - 仅幂等请求方法（GET/HEAD/OPTIONS/PUT/DELETE/TRACE）参与响应级重试，避免
//   POST 等非幂等请求被上游处理后重复提交；
// - 重试仅发生在响应头尚未转发给下游之前（由 H1 响应过滤器扣住响应头），
//   且最多尝试组内全部节点（沿用 proxy_tries 上限）。
// ============================================================================
const std = @import("std");

/// 单个策略允许配置的状态码数量上限。
pub const max_statuses: usize = 8; // allow-hardcoded: 响应级重试状态码数量上限

/// 响应级重试策略：命中任一配置状态码即触发重试。
pub const RetryPolicy = struct {
    statuses: [max_statuses]u16 = [_]u16{0} ** max_statuses,
    count: u8 = 0,

    /// 状态码是否命中重试集合。
    pub fn matches(self: *const RetryPolicy, status: u16) bool {
        for (self.statuses[0..self.count]) |s| {
            if (s == status) return true;
        }
        return false;
    }

    /// 策略是否为空（关闭响应级重试）。
    pub fn isEmpty(self: *const RetryPolicy) bool {
        return self.count == 0;
    }
};

/// 解析逗号分隔的状态码列表；空串返回空策略；非法格式/越界/超数量返回 null。
pub fn parsePolicy(spec: []const u8) ?RetryPolicy {
    var policy = RetryPolicy{};
    var it = std.mem.splitScalar(u8, spec, ',');
    while (it.next()) |raw| {
        const tok = std.mem.trim(u8, raw, " \t");
        if (tok.len == 0) continue;
        if (policy.count >= max_statuses) return null;
        const code = std.fmt.parseUnsigned(u16, tok, 10) catch return null;
        if (code < 100 or code > 599) return null;
        policy.statuses[policy.count] = code;
        policy.count += 1;
    }
    return policy;
}

/// 请求方法是否幂等（仅幂等方法参与响应级重试）。
pub fn isIdempotentMethod(raw_head: []const u8) bool {
    const eol = std.mem.indexOf(u8, raw_head, "\r\n") orelse raw_head.len;
    const line = raw_head[0..eol];
    const sp = std.mem.indexOfScalar(u8, line, ' ') orelse line.len;
    const method = line[0..sp];
    const idempotent = [_][]const u8{ "GET", "HEAD", "OPTIONS", "PUT", "DELETE", "TRACE" };
    for (idempotent) |m| {
        if (std.ascii.eqlIgnoreCase(method, m)) return true;
    }
    return false;
}

const testing = std.testing;

test "proxy_retry: parse policy and match statuses" {
    const empty = parsePolicy("").?;
    try testing.expect(empty.isEmpty());
    const p = parsePolicy("502, 503,504").?;
    try testing.expectEqual(@as(u8, 3), p.count);
    try testing.expect(p.matches(502));
    try testing.expect(p.matches(503));
    try testing.expect(p.matches(504));
    try testing.expect(!p.matches(500));
    try testing.expect(!p.matches(200));
    // 非法输入一律拒绝。
    try testing.expect(parsePolicy("abc") == null);
    try testing.expect(parsePolicy("99") == null);
    try testing.expect(parsePolicy("600") == null);
    try testing.expect(parsePolicy("500,501,502,503,504,505,506,507,508") == null);
}

test "proxy_retry: idempotent method detection" {
    try testing.expect(isIdempotentMethod("GET /api HTTP/1.1\r\nHost: x\r\n\r\n"));
    try testing.expect(isIdempotentMethod("HEAD / HTTP/1.1\r\n\r\n"));
    try testing.expect(isIdempotentMethod("PUT /x HTTP/1.1\r\n\r\n"));
    try testing.expect(isIdempotentMethod("delete /x HTTP/1.1\r\n\r\n"));
    try testing.expect(!isIdempotentMethod("POST /api HTTP/1.1\r\n\r\n"));
    try testing.expect(!isIdempotentMethod("PATCH /api HTTP/1.1\r\n\r\n"));
    try testing.expect(!isIdempotentMethod(""));
}
