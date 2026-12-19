//! 反向代理上游节点表。
// ============================================================================
// 反向代理上游节点表（Proxy Upstream Registry）
//
// 自 handler/proxy.zig 拆分（2026-12-05）：节点静态表、host 静态池、注册/
// 选点与请求建桥态入口；proxy.zig 保留门面 re-export，调用方零改动。
// ============================================================================
const std = @import("std");
const ctx_mod = @import("../pipeline/context.zig");
const types = @import("proxy_types.zig");
const dns = @import("proxy_dns.zig");
const server_context = @import("../core/server_context.zig");

const max_upstreams = types.max_upstreams;
const UpstreamProtocol = types.UpstreamProtocol;
const UpstreamNode = types.UpstreamNode;

/// host 静态池（启动后只增不改）
const host_pool_cap: usize = 4096;

fn state(server_ctx: *server_context.ServerContext) *server_context.UpstreamState {
    return &server_ctx.upstreams;
}

/// 配置上游节点运行时上限（[proxy].max_upstreams）；需在 addUpstream* 前调用。
pub fn setMaxUpstreamsFor(server_ctx: *server_context.ServerContext, max_nodes: usize) void {
    state(server_ctx).max_nodes = @min(@max(max_nodes, 1), max_upstreams);
}

/// 设置负载均衡策略（[proxy].lb）；需在 beginProxy 前调用。
pub fn setLbStrategyFor(server_ctx: *server_context.ServerContext, strategy: types.LbStrategy) void {
    state(server_ctx).strategy = strategy;
}

pub fn setLbStrategy(strategy: types.LbStrategy) void {
    setLbStrategyFor(&server_context.global, strategy);
}

/// 注册一个上游节点（带协议支持与 IP 族偏好）。表满/池满/host 非法返回 false。
pub fn addUpstreamWithProtoAndFamilyFor(server_ctx: *server_context.ServerContext, proto: UpstreamProtocol, host: []const u8, port: u16, prefer_ipv6: bool) bool {
    const s = state(server_ctx);
    if (host.len == 0 or s.count >= s.max_nodes) return false;
    if (s.host_used + host.len > s.host_pool.len) return false;
    @memcpy(s.host_pool[s.host_used..][0..host.len], host);
    const stored = s.host_pool[s.host_used..][0..host.len];
    s.host_used += host.len;

    var node = UpstreamNode{
        .proto = proto,
        .host = stored,
        .port = port,
    };
    if (proto == .h3) {
        // H3 上游优先 IPv4，无 A 记录时回落 IPv6。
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
    s.nodes[s.count] = node;
    s.count += 1;
    return true;
}

pub fn addUpstreamWithProtoAndFamily(proto: UpstreamProtocol, host: []const u8, port: u16, prefer_ipv6: bool) bool {
    return addUpstreamWithProtoAndFamilyFor(&server_context.global, proto, host, port, prefer_ipv6);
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

/// 清空节点表（仅测试复位用）。
pub fn resetUpstreamsForTestFor(server_ctx: *server_context.ServerContext) void {
    const s = state(server_ctx);
    s.count = 0;
    s.host_used = 0;
    s.rr_cursor.store(0, .monotonic);
    s.strategy = .round_robin;
}

pub fn resetUpstreamsForTest() void {
    resetUpstreamsForTestFor(&server_context.global);
}

/// 选点：从 start 偏移起线性尝试第 tried 次（跳过死亡节点）。
/// tried>=count 或全灭返回 null（调用方 502；半开恢复由健康检查负责）。
pub fn selectNodeFor(server_ctx: *server_context.ServerContext, tried: u8, start: usize) ?usize {
    const s = state(server_ctx);
    const count = s.count;
    if (count == 0) return null;
    if (tried >= count) return null;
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

/// 加权轮询基准：按节点权重取「轮询票号」映射到具体节点（跳过死亡节点）。
fn rrBase(s: *server_context.UpstreamState) usize {
    const count = s.count;
    if (count == 0) return 0;
    var total: usize = 0;
    var i: usize = 0;
    while (i < count) : (i += 1) {
        if (s.nodes[i].is_alive.load(.monotonic)) total += @max(@as(usize, s.nodes[i].weight), 1);
    }
    const cursor = s.rr_cursor.fetchAdd(1, .monotonic);
    if (total == 0) return cursor % count;
    const ticket = cursor % total;
    var acc: usize = 0;
    i = 0;
    while (i < count) : (i += 1) {
        if (!s.nodes[i].is_alive.load(.monotonic)) continue;
        acc += @max(@as(usize, s.nodes[i].weight), 1);
        if (ticket < acc) return i;
    }
    return 0;
}

/// least_conn 基准：取活跃连接数最小的存活节点；并列时按 rr_cursor 轮转，
/// 避免空闲（全 0）时恒选 0 号节点。全灭时退回加权轮询。
fn leastConnBase(s: *server_context.UpstreamState) usize {
    const count = s.count;
    if (count == 0) return 0;
    var alive: usize = 0;
    var min_conns: u32 = std.math.maxInt(u32);
    var i: usize = 0;
    while (i < count) : (i += 1) {
        if (!s.nodes[i].is_alive.load(.monotonic)) continue;
        alive += 1;
        min_conns = @min(min_conns, s.nodes[i].active_conns.load(.monotonic));
    }
    if (alive == 0) return rrBase(s);
    const pick = s.rr_cursor.fetchAdd(1, .monotonic) % alive;
    var seen: usize = 0;
    i = 0;
    while (i < count) : (i += 1) {
        if (!s.nodes[i].is_alive.load(.monotonic)) continue;
        if (s.nodes[i].active_conns.load(.monotonic) != min_conns) continue;
        if (seen == pick) return i;
        seen += 1;
    }
    return 0;
}

/// ip_hash 基准：对客户端 IPv4 做亲和哈希（同 IP 固定落点）；未知对端退回轮询。
fn ipHashBase(s: *server_context.UpstreamState, client_ip: u32) usize {
    const count = s.count;
    if (count == 0) return 0;
    var b: [4]u8 = undefined;
    std.mem.writeInt(u32, &b, client_ip, .big);
    return @intCast(std.hash.Wyhash.hash(0, &b) % count);
}

/// 按当前 [proxy].lb 策略计算本轮选点基准（实际节点由 selectNodeFor 从该基准
/// 起跳过死亡节点）。`client_ip`/`peer_known` 供 ip_hash 使用。
pub fn selectStartFor(server_ctx: *server_context.ServerContext, client_ip: u32, peer_known: bool) usize {
    const s = state(server_ctx);
    return switch (s.strategy) {
        .round_robin => rrBase(s),
        .least_conn => leastConnBase(s),
        .ip_hash => if (peer_known) ipHashBase(s, client_ip) else rrBase(s),
    };
}

pub fn selectStart(client_ip: u32, peer_known: bool) usize {
    return selectStartFor(&server_context.global, client_ip, peer_known);
}

/// A 层 handler 入口：把请求标记为「代理待建桥」，交由 worker 异步驱动。
/// 不做任何网络调用（同步 connect 会卡 worker 事件循环——P2 修的根本问题）。
pub fn beginProxy(ctx: *ctx_mod.RequestContext) void {
    ctx.proxy_tries = 0;
    ctx.proxy_started = false;
    ctx.proxy_node = null;
    // 不清 proxy_buf：零拷贝分离前已捕获的完整请求负载须保留至建桥。
    ctx.proxy_start_idx = @intCast(selectStartFor(ctx.server_ctx, ctx.peer_ip4, ctx.peer_known));
    ctx.state = .ProxyConnecting;
}
