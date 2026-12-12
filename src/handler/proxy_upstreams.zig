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

/// 注册一个上游节点（带协议支持与 IP 族偏好）。表满/池满/host 非法返回 false。
pub fn addUpstreamWithProtoAndFamilyFor(server_ctx: *server_context.ServerContext, proto: UpstreamProtocol, host: []const u8, port: u16, prefer_ipv6: bool) bool {
    const s = state(server_ctx);
    if (host.len == 0 or s.count >= max_upstreams) return false;
    if (s.host_used + host.len > s.host_pool.len) return false;
    @memcpy(s.host_pool[s.host_used..][0..host.len], host);
    const stored = s.host_pool[s.host_used..][0..host.len];
    s.host_used += host.len;

    var node = UpstreamNode{
        .proto = proto,
        .host = stored,
        .port = port,
    };
    if (proto == .tcp or proto == .udp) {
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

/// A 层 handler 入口：把请求标记为「代理待建桥」，交由 worker 异步驱动。
/// 不做任何网络调用（同步 connect 会卡 worker 事件循环——P2 修的根本问题）。
pub fn beginProxy(ctx: *ctx_mod.RequestContext) void {
    ctx.proxy_tries = 0;
    ctx.proxy_started = false;
    // 不清 proxy_buf：零拷贝分离前已捕获的完整请求负载须保留至建桥。
    const s = state(ctx.server_ctx);
    const count = @max(s.count, 1);
    ctx.proxy_start_idx = @intCast(s.rr_cursor.fetchAdd(1, .monotonic) % count);
    ctx.state = .ProxyConnecting;
}
