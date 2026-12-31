//! 反向代理上游节点表与上游组选点。
// ============================================================================
// 自 handler/proxy.zig 拆分（2026-12-05）：节点静态表、host 静态池、注册/
// 选点与请求建桥态入口；proxy.zig 保留门面 re-export，调用方零改动。
// Phase 1：节点按上游组连续存放（groups[].node_start/node_count），
// 组内独立 LB 游标与健康阈值；旧式单表 API 保留为隐式默认组门面。
// ============================================================================
const std = @import("std");
const ctx_mod = @import("../pipeline/context.zig");
const types = @import("proxy_types.zig");
const dns = @import("proxy_dns.zig");
const sticky = @import("proxy_sticky.zig");
const hash_lb = @import("proxy_hash.zig");
const server_context = @import("../core/server_context.zig");
const time_util = @import("../utils/time.zig");

const max_upstreams = types.max_upstreams;
const UpstreamProtocol = types.UpstreamProtocol;
const UpstreamNode = types.UpstreamNode;

/// host 静态池（启动后只增不改）
const host_pool_cap: usize = 4096;

fn state(server_ctx: *server_context.ServerContext) *server_context.UpstreamState {
    return &server_ctx.tablesMut().upstreams;
}

/// 配置上游节点运行时上限（[proxy].max_upstreams）；需在 addUpstream* 前调用。
pub fn setMaxUpstreamsFor(server_ctx: *server_context.ServerContext, max_nodes: usize) void {
    state(server_ctx).max_nodes = @min(@max(max_nodes, 1), max_upstreams);
}

/// 设置默认负载均衡策略（[proxy].lb）；同时更新隐式默认组策略。
pub fn setLbStrategyFor(server_ctx: *server_context.ServerContext, strategy: types.LbStrategy) void {
    const s = state(server_ctx);
    s.strategy = strategy;
    if (s.default_group_idx != 0xff and s.default_group_idx < s.group_count) {
        s.groups[s.default_group_idx].strategy = strategy;
    }
}

pub fn setLbStrategy(strategy: types.LbStrategy) void {
    setLbStrategyFor(&server_context.global, strategy);
}

/// 创建上游组（装配期调用）；返回组索引；表满/重名/池满/非法名返回 null。
/// 组节点区间在首次追加节点时确定，装配期需保证同组节点连续追加。
pub fn addGroupFor(server_ctx: *server_context.ServerContext, name: []const u8, strategy: types.LbStrategy, unhealthy_after: u32) ?u8 {
    return addGroupWithStickyFor(server_ctx, name, strategy, unhealthy_after, "", 0);
}

/// 上游组装配选项：策略、健康阈值、粘性会话、通用 hash 键与组级探活配置。
pub const GroupOptions = struct {
    strategy: types.LbStrategy,
    unhealthy_after: u32,
    sticky_cookie: []const u8 = "",
    sticky_ttl_secs: u32 = 0,
    hash_key: []const u8 = hash_lb.default_key,
    health_check_path: ?[]const u8 = null,
    health_check_timeout_ns: i128 = 0,
    health_check_healthy_after: u32 = 0,
    slow_start_secs: u32 = 0,
};

/// 创建上游组并写入组级粘性会话配置（sticky_cookie 为空 = 关闭）。
/// 组名与 cookie 名都拷贝进静态池，热加载重建快照后旧请求仍可安全读取。
pub fn addGroupWithStickyFor(
    server_ctx: *server_context.ServerContext,
    name: []const u8,
    strategy: types.LbStrategy,
    unhealthy_after: u32,
    sticky_cookie: []const u8,
    sticky_ttl_secs: u32,
) ?u8 {
    return addGroupWithOptionsFor(server_ctx, name, .{
        .strategy = strategy,
        .unhealthy_after = unhealthy_after,
        .sticky_cookie = sticky_cookie,
        .sticky_ttl_secs = sticky_ttl_secs,
    });
}

/// 创建上游组（完整选项）：组名、粘性 cookie 名与 hash 键规格均拷贝进静态池，
/// 热加载重建快照后旧请求仍可安全读取。
pub fn addGroupWithOptionsFor(server_ctx: *server_context.ServerContext, name: []const u8, opts: GroupOptions) ?u8 {
    const s = state(server_ctx);
    if (name.len == 0 or s.group_count >= s.groups.len) return null;
    for (s.groups[0..s.group_count]) |g| {
        if (std.mem.eql(u8, g.name, name)) return null;
    }
    if (std.mem.eql(u8, name, "default") and s.default_group_idx != 0xff) return null;
    if (s.group_name_used + name.len > s.group_name_pool.len) return null;
    if (s.sticky_used + opts.sticky_cookie.len > s.sticky_pool.len) return null;
    if (s.hash_used + opts.hash_key.len > s.hash_pool.len) return null;
    const hc_path = opts.health_check_path orelse "";
    if (s.hc_path_used + hc_path.len > s.hc_path_pool.len) return null;
    @memcpy(s.group_name_pool[s.group_name_used..][0..name.len], name);
    const stored = s.group_name_pool[s.group_name_used..][0..name.len];
    s.group_name_used += name.len;
    var stored_sticky: []const u8 = "";
    if (opts.sticky_cookie.len > 0) {
        @memcpy(s.sticky_pool[s.sticky_used..][0..opts.sticky_cookie.len], opts.sticky_cookie);
        stored_sticky = s.sticky_pool[s.sticky_used..][0..opts.sticky_cookie.len];
        s.sticky_used += opts.sticky_cookie.len;
    }
    var stored_hash: []const u8 = hash_lb.default_key;
    if (opts.hash_key.len > 0) {
        @memcpy(s.hash_pool[s.hash_used..][0..opts.hash_key.len], opts.hash_key);
        stored_hash = s.hash_pool[s.hash_used..][0..opts.hash_key.len];
        s.hash_used += opts.hash_key.len;
    }
    var stored_hc_path: []const u8 = "";
    if (hc_path.len > 0) {
        @memcpy(s.hc_path_pool[s.hc_path_used..][0..hc_path.len], hc_path);
        stored_hc_path = s.hc_path_pool[s.hc_path_used..][0..hc_path.len];
        s.hc_path_used += hc_path.len;
    }
    const idx: u8 = @intCast(s.group_count);
    s.groups[s.group_count] = .{
        .name = stored,
        .node_start = 0,
        .node_count = 0,
        .strategy = opts.strategy,
        .unhealthy_after = opts.unhealthy_after,
        .sticky_cookie = stored_sticky,
        .sticky_ttl_secs = opts.sticky_ttl_secs,
        .hash_key = stored_hash,
        .health_check_path = stored_hc_path,
        .health_check_path_set = opts.health_check_path != null,
        .health_check_timeout_ns = opts.health_check_timeout_ns,
        .health_check_healthy_after = opts.health_check_healthy_after,
        .slow_start_secs = opts.slow_start_secs,
    };
    s.group_count += 1;
    if (std.mem.eql(u8, name, "default")) s.default_group_idx = idx;
    return idx;
}

/// 兼容旧入口/测试：确保隐式默认组存在并返回其索引。
fn ensureDefaultGroupFor(server_ctx: *server_context.ServerContext) ?u8 {
    const s = state(server_ctx);
    if (s.default_group_idx != 0xff and s.default_group_idx < s.group_count) return s.default_group_idx;
    if (s.group_count >= s.groups.len) return null;
    const idx: u8 = @intCast(s.group_count);
    s.groups[s.group_count] = .{
        .name = "default",
        .node_start = 0,
        .node_count = 0,
        .strategy = s.strategy,
        .unhealthy_after = server_ctx.proxy.params.unhealthy_after,
    };
    s.group_count += 1;
    s.default_group_idx = idx;
    return idx;
}

pub fn groupCountFor(server_ctx: *server_context.ServerContext) usize {
    return state(server_ctx).group_count;
}

pub fn groupAtFor(server_ctx: *server_context.ServerContext, idx: usize) ?*server_context.UpstreamGroup {
    const s = state(server_ctx);
    if (idx >= s.group_count) return null;
    return &s.groups[idx];
}

pub fn defaultGroupIndexFor(server_ctx: *server_context.ServerContext) ?u8 {
    const s = state(server_ctx);
    if (s.default_group_idx == 0xff or s.default_group_idx >= s.group_count) return null;
    return s.default_group_idx;
}

/// 按组名查索引；"default" 返回隐式默认组（若存在）。
pub fn groupIndexByNameFor(server_ctx: *server_context.ServerContext, name: []const u8) ?u8 {
    const s = state(server_ctx);
    if (std.mem.eql(u8, name, "default")) return defaultGroupIndexFor(server_ctx);
    for (s.groups[0..s.group_count], 0..) |g, i| {
        if (std.mem.eql(u8, g.name, name)) return @intCast(i);
    }
    return null;
}

/// 追加节点到指定组（持续保持组区间连续；装配期按组逐个追加）。
fn appendNodeFor(
    server_ctx: *server_context.ServerContext,
    group_idx: u8,
    proto: UpstreamProtocol,
    host: []const u8,
    port: u16,
    prefer_ipv6: bool,
    tls: bool,
    h2: bool,
    weight: u16,
) bool {
    const s = state(server_ctx);
    if (group_idx >= s.group_count) return false;
    if (host.len == 0 or s.count >= s.max_nodes) return false;
    if (s.host_used + host.len > s.host_pool.len) return false;
    @memcpy(s.host_pool[s.host_used..][0..host.len], host);
    const stored = s.host_pool[s.host_used..][0..host.len];
    s.host_used += host.len;

    var node = UpstreamNode{
        .proto = proto,
        .host = stored,
        .port = port,
        .weight = @max(weight, 1),
        .tls = tls,
        .h2 = h2,
        .group_idx = group_idx,
    };
    if (proto == .h3) {
        if (dns.resolveDnsIpv4(host, port)) |ip| {
            node.resolved_ip.store(ip, .release);
        } else if (dns.resolveDnsIpv6(host, port)) |ip6| {
            node.resolved_ip6 = ip6;
            node.has_ipv6.store(true, .release);
        }
    } else if (proto == .tcp or proto == .udp) {
        if (prefer_ipv6) {
            if (dns.resolveDnsIpv6(host, port)) |ip6| {
                node.resolved_ip6 = ip6;
                node.has_ipv6.store(true, .release);
            } else if (dns.resolveDnsIpv4(host, port)) |ip| {
                node.resolved_ip.store(ip, .release);
            }
        } else {
            if (dns.resolveDnsIpv4(host, port)) |ip| {
                node.resolved_ip.store(ip, .release);
            } else if (dns.resolveDnsIpv6(host, port)) |ip6| {
                node.resolved_ip6 = ip6;
                node.has_ipv6.store(true, .release);
            }
        }
    }
    const node_idx = s.count;
    s.nodes[node_idx] = node;
    s.count += 1;
    const g = &s.groups[group_idx];
    if (g.node_count == 0) g.node_start = @intCast(node_idx);
    g.node_count += 1;
    return true;
}

/// 注册一个上游节点（带协议支持与 IP 族偏好）。表满/池满/host 非法返回 false。
pub fn addUpstreamWithProtoAndFamilyFor(server_ctx: *server_context.ServerContext, proto: UpstreamProtocol, host: []const u8, port: u16, prefer_ipv6: bool) bool {
    const group_idx = ensureDefaultGroupFor(server_ctx) orelse return false;
    return appendNodeFor(server_ctx, group_idx, proto, host, port, prefer_ipv6, false, false, 1);
}

pub fn addUpstreamWithProtoAndFamily(proto: UpstreamProtocol, host: []const u8, port: u16, prefer_ipv6: bool) bool {
    return addUpstreamWithProtoAndFamilyFor(&server_context.global, proto, host, port, prefer_ipv6);
}

/// 注册节点到指定组（装配期使用，支持权重/TLS/H2 标志）。
pub fn addUpstreamInGroupFor(
    server_ctx: *server_context.ServerContext,
    group_idx: u8,
    proto: UpstreamProtocol,
    host: []const u8,
    port: u16,
    tls: bool,
    h2: bool,
    weight: u16,
) bool {
    const prefer_ipv6 = std.mem.indexOfScalar(u8, host, ':') != null;
    return appendNodeFor(server_ctx, group_idx, proto, host, port, prefer_ipv6, tls, h2, weight);
}

/// 注册一个上游节点（带协议支持，自动识别 IPv6 偏好）。表满/池满/host 非法返回 false。
pub fn addUpstreamWithProtoFor(server_ctx: *server_context.ServerContext, proto: UpstreamProtocol, host: []const u8, port: u16) bool {
    const is_ipv6_hint = std.mem.indexOfScalar(u8, host, ':') != null;
    return addUpstreamWithProtoAndFamilyFor(server_ctx, proto, host, port, is_ipv6_hint);
}

pub fn addUpstreamWithProto(proto: UpstreamProtocol, host: []const u8, port: u16) bool {
    return addUpstreamWithProtoFor(&server_context.global, proto, host, port);
}

/// 注册上游并标记 TLS / HTTP2 回源；仅 TCP 有效。
pub fn addUpstreamWithProtoTlsH2For(server_ctx: *server_context.ServerContext, proto: UpstreamProtocol, host: []const u8, port: u16, tls: bool, h2: bool) bool {
    const before = state(server_ctx).count;
    if (!addUpstreamWithProtoFor(server_ctx, proto, host, port)) return false;
    if (proto == .tcp) {
        state(server_ctx).nodes[before].tls = tls;
        state(server_ctx).nodes[before].h2 = h2;
    }
    return true;
}

/// 兼容旧入口：只标记 TLS，不启用 H2 上游。
pub fn addUpstreamWithProtoTlsFor(server_ctx: *server_context.ServerContext, proto: UpstreamProtocol, host: []const u8, port: u16, tls: bool) bool {
    return addUpstreamWithProtoTlsH2For(server_ctx, proto, host, port, tls, false);
}

/// 兼容旧版入口：默认注册为 TCP 节点
pub fn addUpstream(host: []const u8, port: u16) bool {
    return addUpstreamWithProto(.tcp, host, port);
}

pub fn upstreamCountFor(server_ctx: *server_context.ServerContext) usize {
    return state(server_ctx).count;
}

pub fn upstreamCount() usize {
    return upstreamCountFor(&server_context.global);
}

pub fn upstreamAtFor(server_ctx: *server_context.ServerContext, i: usize) ?*UpstreamNode {
    const s = state(server_ctx);
    if (i >= s.count) return null;
    return &s.nodes[i];
}

pub fn upstreamAt(i: usize) ?*UpstreamNode {
    return upstreamAtFor(&server_context.global, i);
}

/// 清空节点表与组表（仅测试复位用）。
pub fn resetUpstreamsForTestFor(server_ctx: *server_context.ServerContext) void {
    const s = state(server_ctx);
    s.count = 0;
    s.host_used = 0;
    s.rr_cursor.store(0, .monotonic);
    s.strategy = .round_robin;
    s.group_count = 0;
    s.default_group_idx = 0xff;
    s.group_name_used = 0;
    s.sticky_used = 0;
    s.hash_used = 0;
    s.hc_path_used = 0;
}

pub fn resetUpstreamsForTest() void {
    resetUpstreamsForTestFor(&server_context.global);
}

/// 按请求表代际取上游表（仅读取/原子状态更新；旧快照保留至关停）。
fn stateForGen(server_ctx: *server_context.ServerContext, table_gen: u64) *server_context.UpstreamState {
    return &server_ctx.tablesMutForGen(table_gen).upstreams;
}

/// 组内选点：从 start 偏移起线性尝试第 tried 次（跳过死亡节点）。
pub fn selectNodeInGroupFor(server_ctx: *server_context.ServerContext, group_idx: u8, tried: u8, start: usize) ?usize {
    return selectNodeInGroupGenFor(server_ctx, 0, group_idx, tried, start);
}

/// 按表代际的组内选点。
pub fn selectNodeInGroupGenFor(server_ctx: *server_context.ServerContext, table_gen: u64, group_idx: u8, tried: u8, start: usize) ?usize {
    const s = stateForGen(server_ctx, table_gen);
    if (group_idx >= s.group_count) return null;
    const g = &s.groups[group_idx];
    const count: usize = g.node_count;
    if (count == 0 or tried >= count) return null;
    var k: usize = tried;
    while (k < count) : (k += 1) {
        const local = (start + k) % count;
        const idx = @as(usize, g.node_start) + local;
        if (idx < s.count and s.nodes[idx].is_alive.load(.monotonic)) return idx;
    }
    return null;
}

/// 选点：默认组内尝试第 tried 次（旧式单表 API 兼容入口）。
pub fn selectNodeFor(server_ctx: *server_context.ServerContext, tried: u8, start: usize) ?usize {
    if (defaultGroupIndexFor(server_ctx)) |g| {
        return selectNodeInGroupFor(server_ctx, g, tried, start);
    }
    // 无组兜底（理论上仅测试直接写入节点表才会出现）：按旧逻辑遍历全表。
    const s = state(server_ctx);
    const count = s.count;
    if (count == 0 or tried >= count) return null;
    var k: usize = tried;
    while (k < count) : (k += 1) {
        const idx = (start + k) % count;
        if (s.nodes[idx].is_alive.load(.monotonic)) return idx;
    }
    return null;
}

pub fn selectNode(tried: u8, start: usize) ?usize {
    return selectNodeFor(&server_context.global, tried, start);
}

fn groupNodes(s: *server_context.UpstreamState, g: *const server_context.UpstreamGroup) []UpstreamNode {
    const start: usize = g.node_start;
    const count: usize = g.node_count;
    if (start + count > s.count) return s.nodes[0..0];
    return s.nodes[start..][0..count];
}

/// 组内加权轮询基准（返回组内偏移）；权重受慢启动窗口影响。
fn rrBaseGroup(s: *server_context.UpstreamState, g: *server_context.UpstreamGroup, now_ns: u64) usize {
    const nodes = groupNodes(s, g);
    const count = nodes.len;
    if (count == 0) return 0;
    var total: usize = 0;
    for (nodes) |*n| {
        if (n.is_alive.load(.monotonic)) total += n.effectiveWeight(g.slow_start_secs, now_ns);
    }
    const cursor = g.rr_cursor.fetchAdd(1, .monotonic);
    if (total == 0) return cursor % count;
    const ticket = cursor % total;
    var acc: usize = 0;
    for (nodes, 0..) |*n, i| {
        if (!n.is_alive.load(.monotonic)) continue;
        acc += n.effectiveWeight(g.slow_start_secs, now_ns);
        if (ticket < acc) return i;
    }
    return 0;
}

/// 组内 least_conn 基准（返回组内偏移）；按 active_conns / 生效权重取最小，
/// 权重越大可承载的并发越多；并列按组游标轮转。
fn leastConnBaseGroup(s: *server_context.UpstreamState, g: *server_context.UpstreamGroup, now_ns: u64) usize {
    const nodes = groupNodes(s, g);
    const count = nodes.len;
    if (count == 0) return 0;
    var alive: usize = 0;
    var best_i: usize = 0;
    var best_conns: u64 = std.math.maxInt(u64);
    var best_weight: u64 = 1;
    for (nodes, 0..) |*n, i| {
        if (!n.is_alive.load(.monotonic)) continue;
        const conns: u64 = n.active_conns.load(.monotonic);
        const weight: u64 = @intCast(n.effectiveWeight(g.slow_start_secs, now_ns));
        if (alive == 0 or conns * best_weight < best_conns * weight) {
            best_i = i;
            best_conns = conns;
            best_weight = weight;
        }
        alive += 1;
    }
    if (alive == 0) return rrBaseGroup(s, g, now_ns);
    // 统计与最优分数并列的节点，按组游标轮转选点，避免恒选首节点。
    var ties: usize = 0;
    for (nodes) |*n| {
        if (!n.is_alive.load(.monotonic)) continue;
        const conns: u64 = n.active_conns.load(.monotonic);
        const weight: u64 = @intCast(n.effectiveWeight(g.slow_start_secs, now_ns));
        if (conns * best_weight == best_conns * weight) ties += 1;
    }
    const pick = g.rr_cursor.fetchAdd(1, .monotonic) % ties;
    var seen: usize = 0;
    for (nodes, 0..) |*n, i| {
        if (!n.is_alive.load(.monotonic)) continue;
        const conns: u64 = n.active_conns.load(.monotonic);
        const weight: u64 = @intCast(n.effectiveWeight(g.slow_start_secs, now_ns));
        if (conns * best_weight != best_conns * weight) continue;
        if (seen == pick) return i;
        seen += 1;
    }
    return best_i;
}

/// 组内 ip_hash 基准（返回组内偏移）；未知对端退回轮询。
fn ipHashBaseGroup(s: *server_context.UpstreamState, g: *server_context.UpstreamGroup, client_ip: u32) usize {
    const nodes = groupNodes(s, g);
    const count = nodes.len;
    if (count == 0) return 0;
    var b: [4]u8 = undefined;
    std.mem.writeInt(u32, &b, client_ip, .big);
    return @intCast(std.hash.Wyhash.hash(0, &b) % count);
}

/// 按组策略计算选点基准（返回组内偏移；调用方再经 selectNodeInGroupFor 跳过死亡节点）。
pub fn selectStartForGroup(server_ctx: *server_context.ServerContext, group_idx: u8, client_ip: u32, peer_known: bool) usize {
    return selectStartForGroupGen(server_ctx, 0, group_idx, client_ip, peer_known);
}

/// 按表代际的组内选点基准（无请求字节；hash 策略因取不到键回落轮询）。
pub fn selectStartForGroupGen(server_ctx: *server_context.ServerContext, table_gen: u64, group_idx: u8, client_ip: u32, peer_known: bool) usize {
    return selectStartForGroupReqGen(server_ctx, table_gen, group_idx, client_ip, peer_known, "");
}

/// 按表代际 + 请求字节的组内选点基准：hash 策略从 raw_head 提取 URI/头/Cookie 键。
pub fn selectStartForGroupReqGen(server_ctx: *server_context.ServerContext, table_gen: u64, group_idx: u8, client_ip: u32, peer_known: bool, raw_head: []const u8) usize {
    const s = stateForGen(server_ctx, table_gen);
    if (group_idx >= s.group_count) return 0;
    const g = &s.groups[group_idx];
    const now_ns = time_util.monotonicNowNs();
    return switch (g.strategy) {
        .round_robin => rrBaseGroup(s, g, now_ns),
        .least_conn => leastConnBaseGroup(s, g, now_ns),
        .ip_hash => if (peer_known) ipHashBaseGroup(s, g, client_ip) else rrBaseGroup(s, g, now_ns),
        .hash => if (hash_lb.hashRequest(g.hash_key, raw_head, client_ip, peer_known)) |h|
            hash_lb.hashBaseGroup(s, g, h, now_ns)
        else
            rrBaseGroup(s, g, now_ns),
    };
}

/// 默认组选点基准（旧式单表 API 兼容入口）。
pub fn selectStartFor(server_ctx: *server_context.ServerContext, client_ip: u32, peer_known: bool) usize {
    const g = defaultGroupIndexFor(server_ctx) orelse return 0;
    return selectStartForGroup(server_ctx, g, client_ip, peer_known);
}

pub fn selectStart(client_ip: u32, peer_known: bool) usize {
    return selectStartFor(&server_context.global, client_ip, peer_known);
}

/// 由 location 索引解析上游组索引；未命中 location 走隐式默认组。
pub fn groupIndexForLocationFor(server_ctx: *server_context.ServerContext, location_idx: u16) ?u8 {
    return groupIndexForLocationGen(server_ctx, 0, location_idx);
}

/// 按表代际由 location 索引解析上游组索引。
pub fn groupIndexForLocationGen(server_ctx: *server_context.ServerContext, table_gen: u64, location_idx: u16) ?u8 {
    const s = stateForGen(server_ctx, table_gen);
    const locs = &server_ctx.tablesForGen(table_gen).locations;
    if (location_idx != ctx_mod.no_location and @as(usize, location_idx) < locs.count) {
        const loc = &locs.entries[location_idx];
        if (loc.upstream_group < s.group_count) return loc.upstream_group;
        return null;
    }
    if (s.default_group_idx == 0xff or s.default_group_idx >= s.group_count) return null;
    return s.default_group_idx;
}

/// 按 location 语义选点基准（H2/H3 Link 与 H1 首次建连共用）。
pub fn selectStartForLocationFor(server_ctx: *server_context.ServerContext, location_idx: u16, client_ip: u32, peer_known: bool) usize {
    return selectStartForLocationGen(server_ctx, 0, location_idx, client_ip, peer_known);
}

/// 按表代际的 location 选点基准。
pub fn selectStartForLocationGen(server_ctx: *server_context.ServerContext, table_gen: u64, location_idx: u16, client_ip: u32, peer_known: bool) usize {
    const g = groupIndexForLocationGen(server_ctx, table_gen, location_idx) orelse return 0;
    return selectStartForGroupGen(server_ctx, table_gen, g, client_ip, peer_known);
}

/// 按表代际 + 请求字节的 location 选点基准（hash 策略从 raw_head 取键）。
pub fn selectStartForLocationReqGen(server_ctx: *server_context.ServerContext, table_gen: u64, location_idx: u16, client_ip: u32, peer_known: bool, raw_head: []const u8) usize {
    const g = groupIndexForLocationGen(server_ctx, table_gen, location_idx) orelse return 0;
    return selectStartForGroupReqGen(server_ctx, table_gen, g, client_ip, peer_known, raw_head);
}

/// 按 location 语义选点（限定在对应上游组内）。
pub fn selectNodeForLocationFor(server_ctx: *server_context.ServerContext, location_idx: u16, tried: u8, start: usize) ?usize {
    return selectNodeForLocationGen(server_ctx, 0, location_idx, tried, start);
}

/// 按表代际的 location 选点。
pub fn selectNodeForLocationGen(server_ctx: *server_context.ServerContext, table_gen: u64, location_idx: u16, tried: u8, start: usize) ?usize {
    const g = groupIndexForLocationGen(server_ctx, table_gen, location_idx) orelse return null;
    return selectNodeInGroupGenFor(server_ctx, table_gen, g, tried, start);
}

/// 按表代际取上游节点指针（旧快照保留至关停，指针在在途流期间稳定）。
pub fn upstreamAtGenFor(server_ctx: *server_context.ServerContext, table_gen: u64, i: usize) ?*UpstreamNode {
    const s = stateForGen(server_ctx, table_gen);
    if (i >= s.count) return null;
    return &s.nodes[i];
}

/// 节点所属组的 unhealthy_after 阈值；无组信息时回落 [proxy] 默认值。
pub fn unhealthyAfterForNodeFor(server_ctx: *server_context.ServerContext, node_idx: usize) u32 {
    const s = state(server_ctx);
    if (upstreamAtFor(server_ctx, node_idx)) |node| {
        if (node.group_idx < s.group_count) return s.groups[node.group_idx].unhealthy_after;
    }
    return server_ctx.proxy.params.unhealthy_after;
}

/// 按节点指针取所属组 unhealthy_after（健康检查线程用）。
pub fn unhealthyAfterForNodePtrFor(server_ctx: *server_context.ServerContext, node: *const UpstreamNode) u32 {
    const s = state(server_ctx);
    if (node.group_idx < s.group_count) return s.groups[node.group_idx].unhealthy_after;
    return server_ctx.proxy.params.unhealthy_after;
}

/// 按节点所属组取 HTTP 主动探活路径（健康检查线程用）；组未显式覆盖时回落 [proxy] 值。
pub fn healthCheckPathForNodePtrFor(server_ctx: *server_context.ServerContext, node: *const UpstreamNode) []const u8 {
    const s = state(server_ctx);
    if (node.group_idx < s.group_count) {
        const g = &s.groups[node.group_idx];
        if (g.health_check_path_set) return g.health_check_path;
    }
    return server_ctx.proxy.healthCheckPath();
}

/// 按节点所属组取主动探活超时（纳秒）；组未覆盖（0）时回落 [proxy] 值。
pub fn healthCheckTimeoutForNodePtrFor(server_ctx: *server_context.ServerContext, node: *const UpstreamNode) i128 {
    const s = state(server_ctx);
    if (node.group_idx < s.group_count) {
        const g = &s.groups[node.group_idx];
        if (g.health_check_timeout_ns > 0) return g.health_check_timeout_ns;
    }
    return server_ctx.proxy.params.health_check_timeout_ns;
}

/// 按节点所属组取主动探活恢复阈值；组未覆盖（0）时回落 [proxy] 值。
pub fn healthCheckHealthyAfterForNodePtrFor(server_ctx: *server_context.ServerContext, node: *const UpstreamNode) u32 {
    const s = state(server_ctx);
    if (node.group_idx < s.group_count) {
        const g = &s.groups[node.group_idx];
        if (g.health_check_healthy_after > 0) return g.health_check_healthy_after;
    }
    return server_ctx.proxy.params.health_check_healthy_after;
}

/// 标记节点失败一次（按所属组阈值决定是否下线）。
pub fn markUpstreamUnhealthyFor(server_ctx: *server_context.ServerContext, node_idx: usize) void {
    markUpstreamUnhealthyGenFor(server_ctx, 0, node_idx);
}

/// 按表代际标记节点失败一次（仅操作旧快照节点原子状态）。
pub fn markUpstreamUnhealthyGenFor(server_ctx: *server_context.ServerContext, table_gen: u64, node_idx: usize) void {
    const s = stateForGen(server_ctx, table_gen);
    if (node_idx >= s.count) return;
    const node = &s.nodes[node_idx];
    const threshold = if (node.group_idx < s.group_count) s.groups[node.group_idx].unhealthy_after else server_ctx.proxy.params.unhealthy_after;
    node.markUnhealthy(threshold);
}

/// 按表代际记录一次被动成功（建桥/回源连接建立成功），清零连续失败计数。
pub fn markUpstreamSuccessGenFor(server_ctx: *server_context.ServerContext, table_gen: u64, node_idx: usize) void {
    const s = stateForGen(server_ctx, table_gen);
    if (node_idx >= s.count) return;
    s.nodes[node_idx].notePassiveSuccess();
}

/// 标记节点被动成功（旧式单表入口）。
pub fn markUpstreamSuccessFor(server_ctx: *server_context.ServerContext, node_idx: usize) void {
    markUpstreamSuccessGenFor(server_ctx, 0, node_idx);
}

/// A 层 handler 入口：把请求标记为「代理待建桥」，交由 worker 异步驱动。
/// 不做任何网络调用（同步 connect 会卡 worker 事件循环——P2 修的根本问题）。
pub fn beginProxy(ctx: *ctx_mod.RequestContext) void {
    ctx.proxy_tries = 0;
    ctx.proxy_started = false;
    ctx.proxy_node = null;
    // 不清 proxy_buf：零拷贝分离前已捕获的完整请求负载须保留至建桥。
    const group_opt = groupIndexForLocationGen(ctx.server_ctx, ctx.table_gen, ctx.location_idx);
    ctx.proxy_group_idx = group_opt orelse ctx_mod.no_group;
    const lb_start = if (group_opt) |g| selectStartForGroupReqGen(ctx.server_ctx, ctx.table_gen, g, ctx.peer_ip4, ctx.peer_known, ctx.proxy_buf) else 0;
    // 粘性会话优先：Cookie 命中存活节点时以其组内偏移为起点，否则回落 LB 起点。
    const sticky_start = sticky.startIndexForLocationGen(
        ctx.server_ctx,
        ctx.table_gen,
        ctx.location_idx,
        sticky.cookieHeaderFromRawHead(ctx.proxy_buf),
    );
    const start = sticky_start orelse lb_start;
    ctx.proxy_start_idx = @intCast(start);
    ctx.state = .ProxyConnecting;
}
