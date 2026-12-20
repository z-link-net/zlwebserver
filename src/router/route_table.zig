//! 路由表与统一代理解析（[[locations]] 最长前缀 + 旧式代理前缀回退）。
// ============================================================================
// 设计要点：
// - 唯一代理判定入口：H1 管线捕获、notFoundHandler、H2 会话、H3 adapter、WS 均调用
//   resolveProxyFor，避免多处重复条件漂移；
// - location 按 Host 作用域 + 路径段边界前缀匹配，最长前缀优先，
//   同长度带 host 的优先于通配；无命中回退旧式站点/全局前缀（返回 none_location）；
// - 路由条目为启动期构建的只读快照（字符串全部拷贝进 ServerContext 静态池），
//   为后续热加载换代预留结构；Phase 1 变更仍要求重启。
// ============================================================================
const std = @import("std");
const server_context = @import("../core/server_context.zig");
const config_types = @import("../core/config_types.zig");
const proxy_types = @import("../handler/proxy_types.zig");
const sites_mod = @import("../handler/sites.zig");
const proxy_upstreams = @import("../handler/proxy_upstreams.zig");
const ip_acl = @import("../core/ip_acl.zig");
const auth_store = @import("../core/auth_store.zig");

/// 旧式代理前缀命中（非 location）哨兵。
pub const none_location = @import("../pipeline/context.zig").no_location;

/// location 生效参数的缺省来源（[proxy] 段）。
pub const LocationDefaults = struct {
    connect_timeout_ms: u32,
    bridge_idle_timeout_ms: u32,
    max_buffered_request: usize,
};

/// 按 Host + path 匹配 location；返回最长匹配索引（带 host 优先），无命中返回 null。
pub fn matchLocationFor(server_ctx: *const server_context.ServerContext, host: []const u8, path: []const u8) ?u16 {
    const s = &server_ctx.tables().locations;
    if (s.count == 0) return null;
    const p = if (std.mem.indexOfScalar(u8, path, '?')) |q| path[0..q] else path;
    const bare = if (host.len > 0) sites_mod.hostOnly(host) else "";
    var best: ?u16 = null;
    var best_len: usize = 0;
    var best_host_specific = false;
    for (s.entries[0..s.count], 0..) |*loc, i| {
        if (loc.match.len == 0) continue;
        if (!std.mem.startsWith(u8, p, loc.match)) continue;
        if (p.len != loc.match.len and p[loc.match.len] != '/') continue;
        const host_specific = loc.host.len > 0;
        if (host_specific) {
            if (bare.len == 0 or !std.ascii.eqlIgnoreCase(bare, loc.host)) continue;
        }
        const better = if (best == null)
            true
        else if (loc.match.len > best_len)
            true
        else
            loc.match.len == best_len and host_specific and !best_host_specific;
        if (better) {
            best = @intCast(i);
            best_len = loc.match.len;
            best_host_specific = host_specific;
        }
    }
    return best;
}

/// 统一代理命中判定：返回 location 索引或 none_location（旧式前缀），未命中返回 null。
/// `[proxy].enabled=false` 时恒为 null（locations 不生效）。
pub fn resolveProxyFor(server_ctx: *server_context.ServerContext, host: []const u8, path: []const u8) ?u16 {
    if (!server_ctx.proxy.enabled) return null;
    if (matchLocationFor(server_ctx, host, path)) |idx| return idx;
    const p = if (std.mem.indexOfScalar(u8, path, '?')) |q| path[0..q] else path;
    if (sites_mod.proxyMatchFor(server_ctx, host, p)) return none_location;
    const prefix = server_ctx.proxy.prefix();
    if (prefix.len > 0 and std.mem.startsWith(u8, p, prefix)) {
        if (p.len == prefix.len or p[prefix.len] == '/') return none_location;
    }
    return null;
}

pub fn locationAtFor(server_ctx: *const server_context.ServerContext, idx: u16) ?*const server_context.LocationEntry {
    const s = &server_ctx.tables().locations;
    if (idx == none_location or idx >= s.count) return null;
    return &s.entries[idx];
}

/// 按请求捕获的表代际取 location 条目（热加载后在途请求继续读旧快照）。
pub fn locationAtGenFor(server_ctx: *const server_context.ServerContext, table_gen: u64, idx: u16) ?*const server_context.LocationEntry {
    if (table_gen == 0) return locationAtFor(server_ctx, idx);
    const s = &server_ctx.tablesForGen(table_gen).locations;
    if (idx == none_location or idx >= s.count) return null;
    return &s.entries[idx];
}

/// 命中 location 是否需要请求侧改写（强制 H1 一连接一请求收口）。
pub fn hasRequestTransformsFor(server_ctx: *const server_context.ServerContext, idx: u16) bool {
    const loc = locationAtFor(server_ctx, idx) orelse return false;
    return loc.req_op_count > 0 or loc.forwarded_headers or loc.strip_prefix != null;
}

/// 命中 location 是否存在响应侧头操作。
pub fn hasResponseTransformsFor(server_ctx: *const server_context.ServerContext, idx: u16) bool {
    const loc = locationAtFor(server_ctx, idx) orelse return false;
    return loc.resp_op_count > 0;
}

fn copyIntoPool(pool: []u8, used: *usize, value: []const u8) ?[]const u8 {
    if (used.* + value.len > pool.len) return null;
    @memcpy(pool[used.*..][0..value.len], value);
    const out = pool[used.*..][0..value.len];
    used.* += value.len;
    return out;
}

/// 装配单条 location（启动期）：复制字符串进静态池、解析上游组、计算生效参数。
/// 返回 false 表示容量不足/组缺失/头操作超限（调用方应告警并按配置校验拒绝）。
pub fn addLocationFor(
    server_ctx: *server_context.ServerContext,
    loc: *const config_types.LocationConfig,
    defaults: LocationDefaults,
) bool {
    const s = &server_ctx.tablesMut().locations;
    if (s.count >= proxy_types.max_locations) return false;
    const op_limits = @import("../handler/header_ops.zig").max_ops_per_direction;
    if (loc.req_ops.items.len > op_limits or loc.resp_ops.items.len > op_limits) return false;
    const group_idx = proxy_upstreams.groupIndexByNameFor(server_ctx, loc.upstream_group) orelse return false;

    const host_bare = if (loc.host.len > 0) sites_mod.hostOnly(loc.host) else "";
    const host_copy = if (host_bare.len > 0) (copyIntoPool(&s.host_pool, &s.host_used, host_bare) orelse return false) else "";
    const match_copy = copyIntoPool(&s.match_pool, &s.match_used, loc.match) orelse return false;
    var strip_copy: ?[]const u8 = null;
    if (loc.strip_prefix) |sp_raw| {
        if (sp_raw.len == 0) {
            strip_copy = "";
        } else {
            strip_copy = copyIntoPool(&s.strip_pool, &s.strip_used, sp_raw) orelse return false;
        }
    }

    var auth_idx: u8 = auth_store.no_policy;
    if (loc.auth.len > 0) {
        auth_idx = server_ctx.tables().auth.indexOf(loc.auth) orelse return false;
    }
    if (loc.allow.items.len > ip_acl.location_acl_capacity or loc.deny.items.len > ip_acl.location_acl_capacity) return false;
    var allow_rules: [ip_acl.location_acl_capacity]ip_acl.Cidr = [_]ip_acl.Cidr{.{}} ** ip_acl.location_acl_capacity;
    var deny_rules: [ip_acl.location_acl_capacity]ip_acl.Cidr = [_]ip_acl.Cidr{.{}} ** ip_acl.location_acl_capacity;
    var allow_count: u8 = 0;
    var deny_count: u8 = 0;
    for (loc.allow.items) |rule| {
        allow_rules[allow_count] = ip_acl.parseCidr(rule) orelse return false;
        allow_count += 1;
    }
    for (loc.deny.items) |rule| {
        deny_rules[deny_count] = ip_acl.parseCidr(rule) orelse return false;
        deny_count += 1;
    }

    var entry = server_context.LocationEntry{
        .host = host_copy,
        .match = match_copy,
        .upstream_group = group_idx,
        .strip_prefix = strip_copy,
        .forwarded_headers = loc.forwarded_headers,
        .connect_timeout_ns = @as(i128, loc.connect_timeout_ms orelse defaults.connect_timeout_ms) * std.time.ns_per_ms,
        .bridge_idle_ns = @as(i128, loc.bridge_idle_timeout_ms orelse defaults.bridge_idle_timeout_ms) * std.time.ns_per_ms,
        .max_buffered_request = loc.max_buffered_request orelse defaults.max_buffered_request,
        .req_op_count = 0,
        .resp_op_count = 0,
        .auth_policy = auth_idx,
        .allow_rules = allow_rules,
        .allow_count = allow_count,
        .deny_rules = deny_rules,
        .deny_count = deny_count,
        .cache_ttl_secs = loc.cache_ttl_secs orelse 0,
    };
    for (loc.req_ops.items) |op| {
        if (op.name.len == 0) return false;
        const name_copy = copyIntoPool(&s.op_name_pool, &s.op_name_used, op.name) orelse return false;
        const value_copy = if (op.value.len > 0)
            (copyIntoPool(&s.op_value_pool, &s.op_value_used, op.value) orelse return false)
        else
            "";
        entry.req_ops[entry.req_op_count] = .{ .kind = op.kind, .name = name_copy, .value = value_copy };
        entry.req_op_count += 1;
    }
    for (loc.resp_ops.items) |op| {
        if (op.name.len == 0) return false;
        const name_copy = copyIntoPool(&s.op_name_pool, &s.op_name_used, op.name) orelse return false;
        const value_copy = if (op.value.len > 0)
            (copyIntoPool(&s.op_value_pool, &s.op_value_used, op.value) orelse return false)
        else
            "";
        entry.resp_ops[entry.resp_op_count] = .{ .kind = op.kind, .name = name_copy, .value = value_copy };
        entry.resp_op_count += 1;
    }
    s.entries[s.count] = entry;
    s.count += 1;
    return true;
}

pub fn resetForTestFor(server_ctx: *server_context.ServerContext) void {
    const s = &server_ctx.tablesMut().locations;
    s.count = 0;
    s.host_used = 0;
    s.match_used = 0;
    s.strip_used = 0;
    s.op_name_used = 0;
    s.op_value_used = 0;
}

// ============================================================================
// 测试
// ============================================================================

const testing = std.testing;

fn testCtxWithApiGroup(sc: *server_context.ServerContext) void {
    sc.proxy.enabled = true;
    sc.proxy.setPrefix("/legacy");
    _ = proxy_upstreams.resetUpstreamsForTestFor(sc);
    const g = proxy_upstreams.addGroupFor(sc, "api", .round_robin, 3).?;
    _ = proxy_upstreams.addUpstreamInGroupFor(sc, g, .tcp, "127.0.0.1", 9000, false, false, 1); // allow-hardcoded: 测试夹具地址端口
    const g2 = proxy_upstreams.addGroupFor(sc, "other", .round_robin, 3).?;
    _ = proxy_upstreams.addUpstreamInGroupFor(sc, g2, .tcp, "127.0.0.1", 9001, false, false, 1); // allow-hardcoded: 测试夹具地址端口
}

test "route_table: longest prefix with host specific tie-break" {
    var sc = server_context.ServerContext{};
    resetForTestFor(&sc);
    testCtxWithApiGroup(&sc);
    defer proxy_upstreams.resetUpstreamsForTestFor(&sc);

    const loc_a = config_types.LocationConfig{ .match = "/api", .upstream_group = "api" };
    const loc_b = config_types.LocationConfig{ .match = "/api/v1", .upstream_group = "other" };
    const loc_c = config_types.LocationConfig{ .match = "/api/v1", .host = "api.test:8443", .upstream_group = "api" };
    const defaults = LocationDefaults{ .connect_timeout_ms = 3000, .bridge_idle_timeout_ms = 300000, .max_buffered_request = 131072 };
    try testing.expect(addLocationFor(&sc, &loc_a, defaults));
    try testing.expect(addLocationFor(&sc, &loc_b, defaults));
    try testing.expect(addLocationFor(&sc, &loc_c, defaults));

    // 最长前缀优先：/api/v1/users -> loc_b（通配）
    try testing.expectEqual(@as(?u16, 1), matchLocationFor(&sc, "x.test", "/api/v1/users"));
    // host 精确命中且同长度：带 host 优先 -> loc_c
    try testing.expectEqual(@as(?u16, 2), matchLocationFor(&sc, "API.test:443", "/api/v1/users"));
    // 段边界：/apifile 不命中 /api，且旧式全局前缀 /legacy 也不命中，返回 null
    try testing.expectEqual(@as(?u16, null), resolveProxyFor(&sc, "x.test", "/apifile"));
    // 旧式全局前缀命中（无 location 覆盖）
    try testing.expectEqual(@as(?u16, none_location), resolveProxyFor(&sc, "x.test", "/legacy/other"));
    // /api 命中 loc_a；/api/other 同样命中 loc_a（/api 前缀覆盖其子路径）
    try testing.expectEqual(@as(?u16, 0), matchLocationFor(&sc, "x.test", "/api"));
    try testing.expectEqual(@as(?u16, 0), resolveProxyFor(&sc, "x.test", "/api/other"));
    // 查询串不参与段边界判定
    try testing.expectEqual(@as(?u16, 0), matchLocationFor(&sc, "x.test", "/api?x=1"));
    try testing.expectEqual(@as(?u16, 1), matchLocationFor(&sc, "x.test", "/api/v1?x=1"));
}

test "route_table: disabled proxy ignores locations" {
    var sc = server_context.ServerContext{};
    resetForTestFor(&sc);
    testCtxWithApiGroup(&sc);
    defer proxy_upstreams.resetUpstreamsForTestFor(&sc);
    const loc = config_types.LocationConfig{ .match = "/svc", .upstream_group = "api" };
    try testing.expect(addLocationFor(&sc, &loc, .{ .connect_timeout_ms = 3000, .bridge_idle_timeout_ms = 300000, .max_buffered_request = 131072 }));
    sc.proxy.enabled = false;
    try testing.expectEqual(@as(?u16, null), resolveProxyFor(&sc, "x.test", "/svc/x"));
}

test "route_table: request transforms flag covers ops/forwarded/strip" {
    var sc = server_context.ServerContext{};
    resetForTestFor(&sc);
    testCtxWithApiGroup(&sc);
    defer proxy_upstreams.resetUpstreamsForTestFor(&sc);
    var loc = config_types.LocationConfig{ .match = "/svc", .upstream_group = "api" };
    try testing.expect(addLocationFor(&sc, &loc, .{ .connect_timeout_ms = 3000, .bridge_idle_timeout_ms = 300000, .max_buffered_request = 131072 }));
    try testing.expect(!hasRequestTransformsFor(&sc, 0));
    try testing.expect(!hasResponseTransformsFor(&sc, 0));
    resetForTestFor(&sc);
    loc = .{ .match = "/svc", .upstream_group = "api", .forwarded_headers = true };
    try testing.expect(addLocationFor(&sc, &loc, .{ .connect_timeout_ms = 3000, .bridge_idle_timeout_ms = 300000, .max_buffered_request = 131072 }));
    try testing.expect(hasRequestTransformsFor(&sc, 0));
}

test "route_table: group node ranges isolate selection and failover" {
    var sc = server_context.ServerContext{};
    resetForTestFor(&sc);
    _ = proxy_upstreams.resetUpstreamsForTestFor(&sc);
    defer proxy_upstreams.resetUpstreamsForTestFor(&sc);
    const ga = proxy_upstreams.addGroupFor(&sc, "api", .round_robin, 3).?;
    const gb = proxy_upstreams.addGroupFor(&sc, "other", .round_robin, 3).?;
    try testing.expect(proxy_upstreams.addUpstreamInGroupFor(&sc, ga, .tcp, "127.0.0.1", 9000, false, false, 1));
    try testing.expect(proxy_upstreams.addUpstreamInGroupFor(&sc, ga, .tcp, "127.0.0.1", 9001, false, false, 1));
    try testing.expect(proxy_upstreams.addUpstreamInGroupFor(&sc, gb, .tcp, "127.0.0.1", 9002, false, false, 1));
    try testing.expectEqual(@as(usize, 2), proxy_upstreams.groupAtFor(&sc, ga).?.node_count);
    try testing.expectEqual(@as(usize, 1), proxy_upstreams.groupAtFor(&sc, gb).?.node_count);
    // api 组只会在节点 0/1 内选点，tried=2 视为耗尽。
    try testing.expectEqual(@as(?usize, 0), proxy_upstreams.selectNodeInGroupFor(&sc, ga, 0, 0));
    try testing.expectEqual(@as(?usize, 1), proxy_upstreams.selectNodeInGroupFor(&sc, ga, 1, 0));
    try testing.expectEqual(@as(?usize, null), proxy_upstreams.selectNodeInGroupFor(&sc, ga, 2, 0));
    // other 组只命中节点 2；tried=1 耗尽，不跨组回退。
    try testing.expectEqual(@as(?usize, 2), proxy_upstreams.selectNodeInGroupFor(&sc, gb, 0, 0));
    try testing.expectEqual(@as(?usize, null), proxy_upstreams.selectNodeInGroupFor(&sc, gb, 1, 0));
    // 失活节点被跳过：tried=0 从 start=0 跳过节点 0 选中节点 1；tried=1 起点已越过仅剩节点。
    proxy_upstreams.upstreamAtFor(&sc, 0).?.is_alive.store(false, .monotonic);
    try testing.expectEqual(@as(?usize, 1), proxy_upstreams.selectNodeInGroupFor(&sc, ga, 0, 0));
    try testing.expectEqual(@as(?usize, null), proxy_upstreams.selectNodeInGroupFor(&sc, ga, 2, 0));
}
