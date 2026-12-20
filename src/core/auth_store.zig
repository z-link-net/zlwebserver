//! 鉴权策略运行时快照（[[auth_policies]] 装配后的只读存储）。
// ============================================================================
// - 策略按配置顺序装入静态数组与字符串池，启动/热加载期一次性构建；
// - 请求期只读，按 location 记录的策略索引查表；
// - 凭据、令牌、密钥仅存入静态池，不写日志。
// ============================================================================
const std = @import("std");
const config_types = @import("config_types.zig");

pub const max_auth_policies: usize = 32; // allow-hardcoded: 鉴权策略容量上限
/// location 未绑定鉴权策略的哨兵索引。
pub const no_policy: u8 = 0xff;
pub const max_policy_str_len: usize = 512; // allow-hardcoded: 单条策略字段最大长度
const pool_capacity: usize = 8192; // allow-hardcoded: 鉴权策略字符串静态池

pub const Policy = struct {
    name: []const u8 = "",
    kind: config_types.AuthPolicyType = .basic,
    realm: []const u8 = "restricted",
    credentials: []const u8 = "",
    tokens: []const u8 = "",
    secret: []const u8 = "",
    issuer: []const u8 = "",
    audience: []const u8 = "",
    leeway_secs: u32 = 0,
};

pub const AuthState = struct {
    entries: [max_auth_policies]Policy = [_]Policy{.{}} ** max_auth_policies,
    count: usize = 0,
    pool: [pool_capacity]u8 = undefined,
    pool_used: usize = 0,

    fn copyStr(self: *AuthState, value: []const u8) ?[]const u8 {
        if (value.len == 0) return "";
        if (value.len > max_policy_str_len) return null;
        if (self.pool_used + value.len > self.pool.len) return null;
        @memcpy(self.pool[self.pool_used..][0..value.len], value);
        const out = self.pool[self.pool_used..][0..value.len];
        self.pool_used += value.len;
        return out;
    }

    /// 装配一条鉴权策略；容量不足/字段超长/策略非法返回 false。
    pub fn addFor(self: *AuthState, cfg: *const config_types.AuthPolicyConfig) bool {
        if (self.count >= max_auth_policies) return false;
        if (!config_types.validAuthPolicyName(cfg.name)) return false;
        for (self.entries[0..self.count]) |prev| {
            if (std.mem.eql(u8, prev.name, cfg.name)) return false;
        }
        if (cfg.realm.len == 0 or cfg.realm.len > 128) return false;
        const name = self.copyStr(cfg.name) orelse return false;
        const realm = self.copyStr(cfg.realm) orelse return false;
        const creds = self.copyStr(cfg.credentials) orelse return false;
        const tokens = self.copyStr(cfg.tokens) orelse return false;
        const secret = self.copyStr(cfg.secret) orelse return false;
        const issuer = self.copyStr(cfg.issuer) orelse return false;
        const audience = self.copyStr(cfg.audience) orelse return false;
        self.entries[self.count] = .{
            .name = name,
            .kind = cfg.kind,
            .realm = realm,
            .credentials = creds,
            .tokens = tokens,
            .secret = secret,
            .issuer = issuer,
            .audience = audience,
            .leeway_secs = cfg.leeway_secs,
        };
        self.count += 1;
        return true;
    }

    /// 按名称查找策略索引；未找到返回 null。
    pub fn indexOf(self: *const AuthState, name: []const u8) ?u8 {
        if (name.len == 0) return null;
        for (self.entries[0..self.count], 0..) |p, i| {
            if (std.mem.eql(u8, p.name, name)) return @intCast(i);
        }
        return null;
    }

    /// 按索引取策略；越界返回 null。
    pub fn at(self: *const AuthState, idx: u8) ?*const Policy {
        if (@as(usize, idx) >= self.count) return null;
        return &self.entries[idx];
    }
};

test "auth_store: adds unique policies and rejects duplicates" {
    var state = AuthState{};
    const p1 = config_types.AuthPolicyConfig{ .name = "basic-a", .kind = .basic, .credentials = "u:p" };
    const p2 = config_types.AuthPolicyConfig{ .name = "basic-a", .kind = .basic, .credentials = "u:p" };
    try std.testing.expect(state.addFor(&p1));
    try std.testing.expect(!state.addFor(&p2));
    try std.testing.expectEqual(@as(?u8, 0), state.indexOf("basic-a"));
    try std.testing.expect(state.indexOf("missing") == null);
}
