//! 请求鉴权判定（Basic / Bearer / HS256 JWT）。
// ============================================================================
// 设计约束：
// - 只读取 Authorization 头，任何日志/错误响应都不回显凭据内容；
// - Basic 对比配置凭据的 base64 文本，Bearer 对比静态令牌，均使用常量时间比较；
// - JWT 仅支持 HS256（拒绝 none/其它 alg），要求存在 exp，校验 nbf/iss/aud；
// - 401 统一携带 WWW-Authenticate（realm 来自策略配置）。
// ============================================================================
const std = @import("std");
const auth_store = @import("../core/auth_store.zig");
const config_types = @import("../core/config_types.zig");

/// 鉴权判定结果。
pub const Decision = enum { allow, unauthorized };

fn constantTimeEql(a: []const u8, b: []const u8) bool {
    var diff: u8 = @intCast(a.len ^ b.len);
    const max_len = @max(a.len, b.len);
    var i: usize = 0;
    while (i < max_len) : (i += 1) {
        const x: u8 = if (i < a.len) a[i] else 0;
        const y: u8 = if (i < b.len) b[i] else 0;
        diff |= x ^ y;
    }
    return diff == 0;
}

fn schemeValue(header: []const u8, scheme: []const u8) ?[]const u8 {
    const trimmed = std.mem.trim(u8, header, " \t");
    if (trimmed.len <= scheme.len) return null;
    if (!std.ascii.eqlIgnoreCase(trimmed[0..scheme.len], scheme)) return null;
    if (trimmed[scheme.len] != ' ') return null;
    const rest = std.mem.trim(u8, trimmed[scheme.len + 1 ..], " \t");
    if (rest.len == 0) return null;
    return rest;
}

fn checkBasic(policy: *const auth_store.Policy, header: []const u8) Decision {
    const token = schemeValue(header, "Basic") orelse return .unauthorized;
    var buf: [1024]u8 = undefined; // allow-hardcoded: Basic 凭据 base64 缓冲上限
    var it = std.mem.splitScalar(u8, policy.credentials, ',');
    var matched = false;
    while (it.next()) |raw| {
        const cred = std.mem.trim(u8, raw, " \t");
        if (cred.len == 0) continue;
        const enc_len = std.base64.standard.Encoder.calcSize(cred.len);
        if (enc_len > buf.len) continue;
        const encoded = std.base64.standard.Encoder.encode(buf[0..enc_len], cred);
        if (constantTimeEql(encoded, token)) matched = true;
    }
    return if (matched) .allow else .unauthorized;
}

fn checkBearer(policy: *const auth_store.Policy, header: []const u8) Decision {
    const token = schemeValue(header, "Bearer") orelse return .unauthorized;
    var it = std.mem.splitScalar(u8, policy.tokens, ',');
    var matched = false;
    while (it.next()) |raw| {
        const tok = std.mem.trim(u8, raw, " \t");
        if (tok.len == 0) continue;
        if (constantTimeEql(tok, token)) matched = true;
    }
    return if (matched) .allow else .unauthorized;
}

fn jsonField(value: std.json.Value, key: []const u8) ?std.json.Value {
    return switch (value) {
        .object => |obj| obj.get(key),
        else => null,
    };
}

fn jsonFieldInt(value: std.json.Value, key: []const u8) ?i64 {
    const field = jsonField(value, key) orelse return null;
    return switch (field) {
        .integer => |v| v,
        .float => |v| blk: {
            if (!std.math.isFinite(v)) return null;
            if (v != @trunc(v)) return null;
            if (v < -9223372036854775808.0 or v >= 9223372036854775808.0) return null;
            break :blk @intFromFloat(v);
        },
        else => null,
    };
}

fn jsonFieldMatchesString(value: std.json.Value, key: []const u8, expected: []const u8) bool {
    const field = jsonField(value, key) orelse return false;
    switch (field) {
        .string => |s| return std.mem.eql(u8, s, expected),
        .array => |arr| {
            for (arr.items) |item| {
                if (item == .string and std.mem.eql(u8, item.string, expected)) return true;
            }
            return false;
        },
        else => return false,
    }
}

fn checkJwt(policy: *const auth_store.Policy, header: []const u8, now_secs: i64) Decision {
    const token = schemeValue(header, "Bearer") orelse return .unauthorized;
    if (policy.secret.len == 0) return .unauthorized;
    var parts = std.mem.splitScalar(u8, token, '.');
    const h_b64 = parts.next() orelse return .unauthorized;
    const p_b64 = parts.next() orelse return .unauthorized;
    const s_b64 = parts.next() orelse return .unauthorized;
    if (parts.next() != null) return .unauthorized;
    if (h_b64.len == 0 or p_b64.len == 0 or s_b64.len == 0) return .unauthorized;
    if (h_b64.len > 1024 or p_b64.len > 2048) return .unauthorized; // allow-hardcoded: JWT 单段长度上限

    var h_buf: [1024]u8 = undefined; // allow-hardcoded: JWT 头解码缓冲
    var p_buf: [2048]u8 = undefined; // allow-hardcoded: JWT 载荷解码缓冲
    var s_buf: [64]u8 = undefined;
    const h_len = std.base64.url_safe_no_pad.Decoder.calcSizeForSlice(h_b64) catch return .unauthorized;
    const p_len = std.base64.url_safe_no_pad.Decoder.calcSizeForSlice(p_b64) catch return .unauthorized;
    const s_len = std.base64.url_safe_no_pad.Decoder.calcSizeForSlice(s_b64) catch return .unauthorized;
    if (h_len > h_buf.len or p_len > p_buf.len or s_len != 32) return .unauthorized;
    std.base64.url_safe_no_pad.Decoder.decode(&h_buf, h_b64) catch return .unauthorized;
    std.base64.url_safe_no_pad.Decoder.decode(&p_buf, p_b64) catch return .unauthorized;
    std.base64.url_safe_no_pad.Decoder.decode(&s_buf, s_b64) catch return .unauthorized;
    const h_dec = h_buf[0..h_len];
    const p_dec = p_buf[0..p_len];
    const s_dec = s_buf[0..s_len];

    var mac: [32]u8 = undefined;
    const sign_input_len = h_b64.len + 1 + p_b64.len;
    var sign_input_buf: [4096]u8 = undefined; // allow-hardcoded: JWT 签名输入上限
    if (sign_input_len > sign_input_buf.len) return .unauthorized;
    const sign_input = sign_input_buf[0..sign_input_len];
    @memcpy(sign_input[0..h_b64.len], h_b64);
    sign_input[h_b64.len] = '.';
    @memcpy(sign_input[h_b64.len + 1 ..], p_b64);
    std.crypto.auth.hmac.sha2.HmacSha256.create(&mac, sign_input, policy.secret);
    if (!constantTimeEql(&mac, s_dec)) return .unauthorized;

    var payload_json_buf: [8192]u8 align(8) = undefined; // allow-hardcoded: JWT 载荷解析工作区
    var fba = std.heap.FixedBufferAllocator.init(&payload_json_buf);
    const parsed_payload = std.json.parseFromSlice(std.json.Value, fba.allocator(), p_dec, .{}) catch return .unauthorized;
    defer parsed_payload.deinit();
    var header_json_buf: [8192]u8 align(8) = undefined; // allow-hardcoded: JWT 头解析工作区
    var fba_h = std.heap.FixedBufferAllocator.init(&header_json_buf);
    const parsed_head = std.json.parseFromSlice(std.json.Value, fba_h.allocator(), h_dec, .{}) catch return .unauthorized;
    defer parsed_head.deinit();
    const alg = jsonField(parsed_head.value, "alg") orelse return .unauthorized;
    if (alg != .string or !std.mem.eql(u8, alg.string, "HS256")) return .unauthorized;

    const payload = parsed_payload.value;
    const exp = jsonFieldInt(payload, "exp") orelse return .unauthorized;
    const leeway: i64 = @intCast(policy.leeway_secs);
    if (now_secs > exp +| leeway) return .unauthorized;
    if (jsonFieldInt(payload, "nbf")) |nbf| {
        if (now_secs +| leeway < nbf) return .unauthorized;
    }
    if (policy.issuer.len > 0 and !jsonFieldMatchesString(payload, "iss", policy.issuer)) return .unauthorized;
    if (policy.audience.len > 0 and !jsonFieldMatchesString(payload, "aud", policy.audience)) return .unauthorized;
    return .allow;
}

/// 按策略校验 Authorization 头（null 表示请求未携带该头）。
pub fn check(policy: *const auth_store.Policy, authorization: ?[]const u8, now_secs: i64) Decision {
    const header = authorization orelse return .unauthorized;
    return switch (policy.kind) {
        .basic => checkBasic(policy, header),
        .bearer => checkBearer(policy, header),
        .jwt => checkJwt(policy, header, now_secs),
    };
}

/// 生成 WWW-Authenticate 头值（写入调用方缓冲）；未知类型返回空串。
pub fn challenge(policy: *const auth_store.Policy, buf: []u8) []const u8 {
    const scheme = switch (policy.kind) {
        .basic => "Basic",
        .bearer, .jwt => "Bearer",
    };
    return std.fmt.bufPrint(buf, "{s} realm=\"{s}\"", .{ scheme, policy.realm }) catch "";
}

/// H1 鉴权失败响应：401 + WWW-Authenticate + Connection: close。
/// H2/TLS 沿用既有拒绝语义（关连接），不注入 HTTP/1 文本。
pub fn rejectH1(ctx: *@import("../pipeline/context.zig").RequestContext, policy: *const auth_store.Policy) void {
    if (ctx.is_http2 or ctx.is_tls) {
        ctx.close_reason = .pipeline_close;
        ctx.state = .Close;
        return;
    }
    var ch_buf: [192]u8 = undefined;
    const ch = challenge(policy, &ch_buf);
    var buf: [512]u8 = undefined;
    const msg = std.fmt.bufPrint(&buf, "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: {s}\r\nContent-Length: 12\r\nConnection: close\r\n\r\nunauthorized", .{ch}) catch {
        ctx.close_reason = .pipeline_close;
        ctx.state = .Close;
        return;
    };
    if (msg.len <= ctx.tx_buffer.len) {
        @memcpy(ctx.tx_buffer[0..msg.len], msg);
        ctx.tx_len = msg.len;
        ctx.tx_off = 0;
        ctx.keep_alive = false;
        ctx.state = .WriteTxBuffer;
    } else {
        ctx.close_reason = .pipeline_close;
        ctx.state = .Close;
    }
}

/// 从原始 HTTP/1.1 请求字节中提取 Authorization 头值（首个匹配）。
pub fn authorizationFromRawH1(raw: []const u8) ?[]const u8 {
    const head_end = std.mem.indexOf(u8, raw, "\r\n\r\n") orelse raw.len;
    var lines = std.mem.splitSequence(u8, raw[0..head_end], "\r\n");
    _ = lines.next();
    while (lines.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        if (!std.ascii.eqlIgnoreCase(name, "authorization")) continue;
        return std.mem.trim(u8, line[colon + 1 ..], " \t");
    }
    return null;
}

/// 从结构化头列表提取 Authorization 头值。
pub fn authorizationFromEntries(entries: []const @import("../core/http_types.zig").HeaderEntry) ?[]const u8 {
    for (entries) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "authorization")) return std.mem.trim(u8, h.value, " \t");
    }
    return null;
}

/// 从任意含 name/value 字段的头列表提取 Authorization 头值（H2 HPACK 字段等）。
pub fn authorizationFromPairs(pairs: anytype) ?[]const u8 {
    for (pairs) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "authorization")) return std.mem.trim(u8, h.value, " \t");
    }
    return null;
}

const testing = std.testing;

test "auth: basic credential match and mismatch" {
    const p_basic = auth_store.Policy{ .kind = .basic, .credentials = "alice:secret, bob:pw" };
    try testing.expectEqual(Decision.unauthorized, check(&p_basic, null, 0));
    try testing.expectEqual(Decision.unauthorized, check(&p_basic, "Basic wrong", 0));
    // "alice:secret" 的 base64 标准编码
    try testing.expectEqual(Decision.allow, check(&p_basic, "Basic YWxpY2U6c2VjcmV0", 0));
    try testing.expectEqual(Decision.unauthorized, check(&p_basic, "Basic YWxpY2U6bm9wZQ==", 0));
}

test "auth: bearer token match and mismatch" {
    const p_bearer = auth_store.Policy{ .kind = .bearer, .tokens = "tok-a, tok-b" };
    try testing.expectEqual(Decision.allow, check(&p_bearer, "Bearer tok-a", 0));
    try testing.expectEqual(Decision.allow, check(&p_bearer, "bearer tok-b", 0));
    try testing.expectEqual(Decision.unauthorized, check(&p_bearer, "Bearer tok-c", 0));
    try testing.expectEqual(Decision.unauthorized, check(&p_bearer, "Basic tok-a", 0));
}

test "auth: hs256 jwt validates signature and claims" {
    const policy = auth_store.Policy{
        .kind = .jwt,
        .secret = "topsecret",
        .issuer = "zl",
        .audience = "api",
        .leeway_secs = 5,
    };
    // 手工构造 HS256 token：header={"alg":"HS256"} payload={"iss":"zl","aud":"api","exp":200}
    const h = "eyJhbGciOiJIUzI1NiJ9";
    const p = "eyJpc3MiOiJ6bCIsImF1ZCI6ImFwaSIsImV4cCI6MjAwfQ";
    const input = h ++ "." ++ p;
    var mac: [32]u8 = undefined;
    std.crypto.auth.hmac.sha2.HmacSha256.create(&mac, input, "topsecret");
    var sig_buf: [64]u8 = undefined;
    const sig = std.base64.url_safe_no_pad.Encoder.encode(&sig_buf, &mac);
    var header_buf: [256]u8 = undefined;
    const header = try std.fmt.bufPrint(&header_buf, "Bearer {s}.{s}", .{ input, sig });
    try testing.expectEqual(Decision.allow, check(&policy, header, 190));
    try testing.expectEqual(Decision.unauthorized, check(&policy, header, 206));
    try testing.expectEqual(Decision.unauthorized, check(&policy, "Bearer bad.token.sig", 190));
    var wrong_buf: [256]u8 = undefined;
    const wrong = try std.fmt.bufPrint(&wrong_buf, "Bearer {s}.x", .{input});
    try testing.expectEqual(Decision.unauthorized, check(&policy, wrong, 190));
}

test "auth: extracts authorization header from raw and structured request" {
    const raw = "GET /x HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer abc\r\n\r\n";
    try testing.expectEqualStrings("Bearer abc", authorizationFromRawH1(raw).?);
    const entries = [_]@import("../core/http_types.zig").HeaderEntry{
        .{ .name = "Host", .value = "a" },
        .{ .name = "authorization", .value = "Basic xyz" },
    };
    try testing.expectEqualStrings("Basic xyz", authorizationFromEntries(&entries).?);
}

test "auth: challenge formats realm per policy type" {
    var buf: [128]u8 = undefined;
    const p_basic = auth_store.Policy{ .kind = .basic, .realm = "admin" };
    try testing.expectEqualStrings("Basic realm=\"admin\"", challenge(&p_basic, &buf));
    const p_jwt = auth_store.Policy{ .kind = .jwt, .realm = "api" };
    try testing.expectEqualStrings("Bearer realm=\"api\"", challenge(&p_jwt, &buf));
    _ = config_types.AuthPolicyType.basic;
}

test "auth: constantTimeEql compares equal and mismatched lengths" {
    try std.testing.expect(constantTimeEql("token", "token"));
    try std.testing.expect(!constantTimeEql("token", "tokeN"));
    try std.testing.expect(!constantTimeEql("token", "token-longer"));
    try std.testing.expect(!constantTimeEql("", "x"));
}

test "auth: JWT numeric claims reject NaN/Inf/out-of-range and saturate exp" {
    var parsed_big = try std.json.parseFromSlice(std.json.Value, testing.allocator, "{\"exp\":1e300}", .{});
    defer parsed_big.deinit();
    try testing.expect(jsonFieldInt(parsed_big.value, "exp") == null);

    var parsed_neg = try std.json.parseFromSlice(std.json.Value, testing.allocator, "{\"exp\":-1e300}", .{});
    defer parsed_neg.deinit();
    try testing.expect(jsonFieldInt(parsed_neg.value, "exp") == null);

    var parsed_frac = try std.json.parseFromSlice(std.json.Value, testing.allocator, "{\"exp\":1.5}", .{});
    defer parsed_frac.deinit();
    try testing.expect(jsonFieldInt(parsed_frac.value, "exp") == null);

    const policy = auth_store.Policy{
        .kind = .jwt,
        .secret = "topsecret",
        .leeway_secs = 5,
    };
    const header_b64 = "eyJhbGciOiJIUzI1NiJ9";
    const payload_json = "{\"exp\":9223372036854775807}";
    var payload_buf: [128]u8 = undefined;
    const payload_b64 = std.base64.url_safe_no_pad.Encoder.encode(&payload_buf, payload_json);
    var input_buf: [256]u8 = undefined;
    const input = try std.fmt.bufPrint(&input_buf, "{s}.{s}", .{ header_b64, payload_b64 });
    var mac: [32]u8 = undefined;
    std.crypto.auth.hmac.sha2.HmacSha256.create(&mac, input, policy.secret);
    var sig_buf: [64]u8 = undefined;
    const sig = std.base64.url_safe_no_pad.Encoder.encode(&sig_buf, &mac);
    var req_buf: [384]u8 = undefined;
    const req = try std.fmt.bufPrint(&req_buf, "Bearer {s}.{s}", .{ input, sig });
    try testing.expectEqual(Decision.allow, check(&policy, req, 1700000000));
}
