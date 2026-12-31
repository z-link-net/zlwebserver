//! 统一请求预检（防火墙 → location ACL → 令牌桶限流 → 鉴权）。
// ============================================================================
// H1/H2/H3 共用同一判定顺序与条件，避免三处各写一遍导致漂移；
// location 级 ACL/鉴权仅在请求命中 [[locations]] 时生效（location_idx != no_location）；
// 各协议只保留自己的拒绝响应格式（H1 明文 401/403/429、H2/H3 帧内状态码）。
// ============================================================================
const std = @import("std");
const ctx_mod = @import("../pipeline/context.zig");
const firewall = @import("firewall.zig");
const server_context = @import("../core/server_context.zig");
const guard = @import("guard.zig");
const auth = @import("auth.zig");
const auth_store = @import("../core/auth_store.zig");
const ip_acl = @import("../core/ip_acl.zig");
const time_util = @import("../utils/time.zig");

pub const Decision = enum {
    allow,
    firewall_reject,
    acl_reject,
    guard_reject,
    auth_reject,
};

/// location 级 ACL 判定；未配置规则或非 location 请求放行。
pub fn allowAclFor(
    server_ctx: *const server_context.ServerContext,
    table_gen: u64,
    location_idx: u16,
    addr: ?ip_acl.IpAddr,
    known: bool,
) bool {
    if (location_idx == ctx_mod.no_location) return true;
    const tables = server_ctx.tablesForGen(table_gen);
    if (@as(usize, location_idx) >= tables.locations.count) return true;
    const loc = &tables.locations.entries[location_idx];
    if (loc.allow_count == 0 and loc.deny_count == 0) return true;
    if (!known) return false;
    const peer = addr orelse return false;
    if (ip_acl.anyCidrMatches(loc.denyRules(), peer)) return false;
    if (loc.allow_count > 0 and !ip_acl.anyCidrMatches(loc.allowRules(), peer)) return false;
    return true;
}

/// 取 location 绑定的鉴权策略；无绑定返回 null。
pub fn authPolicyFor(
    server_ctx: *const server_context.ServerContext,
    table_gen: u64,
    location_idx: u16,
) ?*const auth_store.Policy {
    if (location_idx == ctx_mod.no_location) return null;
    const tables = server_ctx.tablesForGen(table_gen);
    if (@as(usize, location_idx) >= tables.locations.count) return null;
    const loc = &tables.locations.entries[location_idx];
    if (loc.auth_policy == auth_store.no_policy) return null;
    return tables.auth.at(loc.auth_policy);
}

/// 统一 location 门禁：ACL → 鉴权。H2/H3 已解析出 Authorization 头时使用。
pub fn checkLocationAccess(
    server_ctx: *const server_context.ServerContext,
    table_gen: u64,
    location_idx: u16,
    addr: ?ip_acl.IpAddr,
    known: bool,
    authorization: ?[]const u8,
    now_secs: i64,
) Decision {
    if (!allowAclFor(server_ctx, table_gen, location_idx, addr, known)) return .acl_reject;
    if (authPolicyFor(server_ctx, table_gen, location_idx)) |policy| {
        if (auth.check(policy, authorization, now_secs) != .allow) return .auth_reject;
    }
    return .allow;
}

fn checkLocationGateCtx(ctx: *ctx_mod.RequestContext) ?Decision {
    if (ctx.location_idx == ctx_mod.no_location) return null;
    // 仅当配置了 ACL 或鉴权时才读取地址/请求头，避免无谓开销与无请求缓冲的场景。
    if (!allowAclFor(ctx.server_ctx, ctx.table_gen, ctx.location_idx, ctx.peerAddr(), ctx.peer_known)) {
        return .acl_reject;
    }
    if (authPolicyFor(ctx.server_ctx, ctx.table_gen, ctx.location_idx)) |policy| {
        const authz: ?[]const u8 = if (ctx.auth_present) ctx.auth_header else null;
        if (auth.check(policy, authz, time_util.epochSecs()) != .allow) return .auth_reject;
    }
    return null;
}

/// H1/H2（RequestContext）统一判定：防火墙 → location ACL → 限流 → 鉴权。
pub inline fn decideCtx(ctx: *ctx_mod.RequestContext) Decision {
    const fw = firewall.forContext(ctx.server_ctx);
    if (!fw.allowCtx(ctx)) return .firewall_reject;
    if (checkLocationGateCtx(ctx)) |d| return d;
    const g = guard.forContext(ctx.server_ctx);
    if (!g.allowRequest(ctx)) return .guard_reject;
    return .allow;
}

/// H3/H2 显式 location + Authorization 的判定入口（按统一顺序）。
pub fn decidePeerForLocation(
    server_ctx: *server_context.ServerContext,
    table_gen: u64,
    location_idx: u16,
    peer_addr: ?ip_acl.IpAddr,
    peer_ip4: u32,
    peer_known: bool,
    authorization: ?[]const u8,
    now_secs: i64,
) Decision {
    const fw = firewall.forContext(server_ctx);
    const resolved_peer: ?ip_acl.IpAddr = if (peer_addr) |a| a else if (peer_known) ip_acl.IpAddr{ .v4 = peer_ip4 } else null;
    const fw_ok = if (resolved_peer) |a| fw.allowAddr(a, true) else fw.allowAddr(.{ .v4 = peer_ip4 }, false);
    if (!fw_ok) return .firewall_reject;
    switch (checkLocationAccess(server_ctx, table_gen, location_idx, resolved_peer, peer_known, authorization, now_secs)) {
        .allow => {},
        else => |d| return d,
    }
    const g = guard.forContext(server_ctx);
    if (!g.allowGlobal()) return .guard_reject;
    if (!g.allowPerIpAddr(resolved_peer, peer_known)) return .guard_reject;
    return .allow;
}

/// H3 历史入口（无 location 维度）：防火墙 → 限流。
pub inline fn decidePeerFor(server_ctx: *server_context.ServerContext, peer_ip4: u32, peer_known: bool) Decision {
    const fw = firewall.forContext(server_ctx);
    const g = guard.forContext(server_ctx);
    if (!fw.allowPeer(peer_ip4, peer_known)) return .firewall_reject;
    if (!g.allowGlobal()) return .guard_reject;
    const peer_addr: ?ip_acl.IpAddr = if (peer_known) .{ .v4 = peer_ip4 } else null;
    if (!g.allowPerIpAddr(peer_addr, peer_known)) return .guard_reject;
    return .allow;
}

pub inline fn decidePeer(peer_ip4: u32, peer_known: bool) Decision {
    return decidePeerFor(&server_context.global, peer_ip4, peer_known);
}

test "preflight: defaults allow and firewall reject short-circuits" {
    firewall.global.reset();
    guard.global.configure(false, 0, 0);
    guard.global.configurePerIp(0, 0);
    defer {
        firewall.global.reset();
        guard.global.configure(false, 0, 0);
        guard.global.configurePerIp(0, 0);
    }

    var ctx: ctx_mod.RequestContext = undefined;
    ctx.server_ctx = &server_context.global;
    ctx.peer_ip4 = 0;
    ctx.peer_known = true;
    ctx.location_idx = ctx_mod.no_location;
    ctx.table_gen = 0;
    try std.testing.expectEqual(Decision.allow, decideCtx(&ctx));
    try std.testing.expectEqual(Decision.allow, decidePeer(0, true));

    const ip = firewall.parseIp4("10.1.2.3").?;
    firewall.global.configure(true, "10.1.2.3", .allow);
    try std.testing.expectEqual(Decision.firewall_reject, decidePeer(ip, true));
    ctx.peer_ip4 = ip;
    try std.testing.expectEqual(Decision.firewall_reject, decideCtx(&ctx));
}

test "preflight: H1 location auth reads Authorization header from raw request" {
    firewall.global.reset();
    guard.global.configure(false, 0, 0);
    guard.global.configurePerIp(0, 0);
    defer {
        firewall.global.reset();
        guard.global.configure(false, 0, 0);
        guard.global.configurePerIp(0, 0);
    }
    var sc = server_context.ServerContext{};
    const p = @import("../core/config_types.zig").AuthPolicyConfig{ .name = "tok", .kind = .bearer, .tokens = "secret" };
    try std.testing.expect(sc.tablesMut().auth.addFor(&p));
    sc.tablesMut().locations.entries[0] = .{ .match = "/auth", .auth_policy = 0 };
    sc.tablesMut().locations.count = 1;

    var rx: [256]u8 = undefined;
    var tx: [64]u8 = undefined;
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var ctx = ctx_mod.RequestContext{
        .id = 7,
        .server_ctx = &sc,
        .arena = arena,
        .rx_buffer = rx[0..],
        .tx_buffer = tx[0..],
    };
    defer ctx.deinit();
    ctx.peer_known = true;
    ctx.peer_ip4 = firewall.parseIp4("127.0.0.1").?;
    ctx.location_idx = 0;
    ctx.table_gen = 1;
    ctx.auth_present = true;
    ctx.auth_header = "Bearer secret";
    try std.testing.expectEqual(Decision.allow, decideCtx(&ctx));
    ctx.auth_header = "Bearer nope";
    try std.testing.expectEqual(Decision.auth_reject, decideCtx(&ctx));
    // 原始请求头提取在零拷贝分离前完成（此处仅校验提取器本身）。
    const ok_req = "GET /auth/x HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer secret\r\n\r\n";
    @memcpy(rx[0..ok_req.len], ok_req);
    ctx.rx_len = ok_req.len;
    ctx.auth_header = @import("../handler/header_ops.zig").rawHeaderValue(rx[0..ctx.rx_len], "authorization").?;
    try std.testing.expectEqual(Decision.allow, decideCtx(&ctx));
}

test "preflight: IPv6 peer applies location ACL and per-IP guard" {
    firewall.global.reset();
    guard.global.configure(false, 0, 0);
    guard.global.configurePerIp(0, 0);
    guard.global.configurePerIpLimits(64, 8);
    defer {
        firewall.global.reset();
        guard.global.configure(false, 0, 0);
        guard.global.configurePerIp(0, 0);
        guard.global.configurePerIpLimits(64, 8);
    }
    var sc = server_context.ServerContext{};
    const t = sc.tablesMut();
    t.locations.entries[0] = .{
        .match = "/v6",
        .allow_rules = blk: {
            var rules = [_]ip_acl.Cidr{.{}} ** ip_acl.location_acl_capacity;
            rules[0] = ip_acl.parseCidr("::1/128").?;
            break :blk rules;
        },
        .allow_count = 1,
    };
    t.locations.count = 1;
    const v6_ok = ip_acl.IpAddr{ .v6 = ip_acl.parseIpv6("::1").? };
    const v6_out = ip_acl.IpAddr{ .v6 = ip_acl.parseIpv6("2001:db8::1").? };
    try std.testing.expectEqual(Decision.allow, decidePeerForLocation(&sc, 0, 0, v6_ok, 0, true, null, 0));
    try std.testing.expectEqual(Decision.acl_reject, decidePeerForLocation(&sc, 0, 0, v6_out, 0, true, null, 0));

    // per-IP 令牌桶对 IPv6 同地址生效：burst=1 首个放行、第二个拒绝。
    guard.global.configurePerIp(0.0001, 1.0);
    try std.testing.expectEqual(Decision.allow, decidePeerForLocation(&sc, 0, 0, v6_ok, 0, true, null, 0));
    try std.testing.expectEqual(Decision.guard_reject, decidePeerForLocation(&sc, 0, 0, v6_ok, 0, true, null, 0));
}

test "preflight: location acl and auth policy reject unknown and mismatched peers" {
    firewall.global.reset();
    guard.global.configure(false, 0, 0);
    guard.global.configurePerIp(0, 0);
    defer {
        firewall.global.reset();
        guard.global.configure(false, 0, 0);
        guard.global.configurePerIp(0, 0);
    }
    var sc = server_context.ServerContext{};
    const t = sc.tablesMut();
    t.locations.entries[0] = .{
        .match = "/api",
        .allow_rules = blk: {
            var rules = [_]ip_acl.Cidr{.{}} ** ip_acl.location_acl_capacity;
            rules[0] = ip_acl.parseCidr("10.0.0.0/8").?;
            break :blk rules;
        },
        .allow_count = 1,
    };
    t.locations.count = 1;
    // 未命中 location：不评估 location ACL。
    try std.testing.expectEqual(Decision.allow, checkLocationAccess(&sc, 0, ctx_mod.no_location, null, false, null, 0));
    // 未知对端在配置 ACL 后拒绝。
    try std.testing.expectEqual(Decision.acl_reject, checkLocationAccess(&sc, 0, 0, null, false, null, 0));
    // 允许网段放行，网段外拒绝。
    try std.testing.expectEqual(Decision.allow, checkLocationAccess(&sc, 0, 0, .{ .v4 = firewall.parseIp4("10.5.6.7").? }, true, null, 0));
    try std.testing.expectEqual(Decision.acl_reject, checkLocationAccess(&sc, 0, 0, .{ .v4 = firewall.parseIp4("192.168.1.1").? }, true, null, 0));
    // 鉴权策略绑定后缺少凭据返回 auth_reject。
    const p = @import("../core/config_types.zig").AuthPolicyConfig{ .name = "tok", .kind = .bearer, .tokens = "abc" };
    try std.testing.expect(t.auth.addFor(&p));
    t.locations.entries[0].auth_policy = 0;
    try std.testing.expectEqual(Decision.auth_reject, checkLocationAccess(&sc, 0, 0, .{ .v4 = firewall.parseIp4("10.5.6.7").? }, true, null, 0));
    try std.testing.expectEqual(Decision.allow, checkLocationAccess(&sc, 0, 0, .{ .v4 = firewall.parseIp4("10.5.6.7").? }, true, "Bearer abc", 0));
}
