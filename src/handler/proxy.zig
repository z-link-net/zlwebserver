//! 反向代理共享层。
// ============================================================================
// 反向代理共享层（Proxy Shared Layer）
//
// 功能说明（P2 重构，docs/08_proxy_wiring_design.md §3.1/§3.2）：
// - 全局上游节点表：启动时 addUpstream 静态快照，规避 config reload 悬垂；
// - 健康标志（is_alive/fail_count）为原子字段，Proxy 选点与健康检查线程互通；
// - selectNode/beginProxy/write502 均为纯函数（不触碰 Net），可脱离守护进程单测；
// - 实际建连与桥接由 worker 驱动（connectAsync → serviceProxyConnects → 建桥），
//   旧版 ProxyHandler(Net) 的「同步阻塞 connect + 单向 peer」死代码已移除。
//
// 2026-12-05 拆分：类型 → proxy_types.zig，DNS → proxy_dns.zig，
// 节点表/选点 → proxy_upstreams.zig；本文件保留门面 re-export 与路由/502 核心，
// 所有 @import("handler/proxy.zig") 的调用方零改动。
// ============================================================================
const std = @import("std");
const ctx_mod = @import("../pipeline/context.zig");
const http_error = @import("../core/http_error.zig");
const types = @import("proxy_types.zig");
const dns = @import("proxy_dns.zig");
const upstreams = @import("proxy_upstreams.zig");
const server_context = @import("../core/server_context.zig");

// ============================================================================
// 门面 re-export：保持原公开 API 不变
// ============================================================================
pub const max_upstreams = types.max_upstreams;
pub const UpstreamProtocol = types.UpstreamProtocol;
pub const UpstreamNode = types.UpstreamNode;
pub const LbStrategy = types.LbStrategy;
pub const IpFamily = types.IpFamily;
pub const IpAddr = types.IpAddr;
pub const ProxyParams = types.ProxyParams;

pub const parseIpv4 = dns.parseIpv4;
pub const parseIpv6 = dns.parseIpv6;
pub const resolveDnsIpv4 = dns.resolveDnsIpv4;
pub const resolveDnsIpv6 = dns.resolveDnsIpv6;
pub const resolveDnsDual = dns.resolveDnsDual;
pub const configureDnsTimeout = dns.configureDnsTimeout;
pub const configureDnsPacing = dns.configureDnsPacing;

pub const addUpstreamWithProtoAndFamily = upstreams.addUpstreamWithProtoAndFamily;
pub const addUpstreamWithProtoAndFamilyFor = upstreams.addUpstreamWithProtoAndFamilyFor;
pub const addUpstreamWithProto = upstreams.addUpstreamWithProto;
pub const addUpstreamWithProtoFor = upstreams.addUpstreamWithProtoFor;
pub const addUpstream = upstreams.addUpstream;
pub const setMaxUpstreamsFor = upstreams.setMaxUpstreamsFor;
pub const setLbStrategyFor = upstreams.setLbStrategyFor;
pub const setLbStrategy = upstreams.setLbStrategy;
pub const upstreamCount = upstreams.upstreamCount;
pub const upstreamCountFor = upstreams.upstreamCountFor;
pub const upstreamAt = upstreams.upstreamAt;
pub const upstreamAtFor = upstreams.upstreamAtFor;
pub const resetUpstreamsForTest = upstreams.resetUpstreamsForTest;
pub const resetUpstreamsForTestFor = upstreams.resetUpstreamsForTestFor;
pub const selectNode = upstreams.selectNode;
pub const selectNodeFor = upstreams.selectNodeFor;
pub const selectStartFor = upstreams.selectStartFor;
pub const selectStart = upstreams.selectStart;
pub const beginProxy = upstreams.beginProxy;

fn state() *server_context.ProxyState {
    return &server_context.global.proxy;
}

/// P3 运行参数（docs/08 §4）：默认值即 P2 编译期内联常量，main 启动时按 [proxy]
/// 配置 setParams 覆盖；worker 建桥逻辑经 params() 读取，热路径无锁（启动后只读）。
pub fn setParamsFor(server_ctx: *server_context.ServerContext, p: ProxyParams) void {
    server_ctx.proxy.params = p;
}
pub fn setParams(p: ProxyParams) void {
    setParamsFor(&server_context.global, p);
}
pub fn paramsFor(server_ctx: *server_context.ServerContext) ProxyParams {
    return server_ctx.proxy.params;
}
pub fn params() ProxyParams {
    return paramsFor(&server_context.global);
}

/// P3 路由挂载配置（docs/08 §4）：enabled 与前缀在启动时从 config 快照进静态区，
/// 不持有 config allocator 切片 → config reload/热加载不产生悬垂（同节点表策略）。
pub fn configureProxyFor(server_ctx: *server_context.ServerContext, enabled: bool, prefix: []const u8) void {
    server_ctx.proxy.enabled = enabled;
    server_ctx.proxy.setPrefix(prefix);
}
pub fn configureProxy(enabled: bool, prefix: []const u8) void {
    configureProxyFor(&server_context.global, enabled, prefix);
}

/// 路由挂载判定：精确路由未命中时，命中前缀（且已启用）即走反向代理。
/// 段边界对齐：前缀须落在 '/' 分隔边界（"/api" 命中 "/api" 与 "/api/x"，
/// 不劫持同头异义路径 "/apifile"）——路由劫持防护。
pub fn routeMatchFor(server_ctx: *server_context.ServerContext, path: []const u8) bool {
    const s = &server_ctx.proxy;
    if (!s.enabled) return false;
    const prefix = s.prefix();
    if (prefix.len == 0) return false;
    if (!std.mem.startsWith(u8, path, prefix)) return false;
    return path.len == prefix.len or path[prefix.len] == '/';
}

pub fn routeMatch(path: []const u8) bool {
    return routeMatchFor(&server_context.global, path);
}

pub fn isEnabledFor(server_ctx: *server_context.ServerContext) bool {
    return server_ctx.proxy.enabled;
}

pub fn isEnabled() bool {
    return isEnabledFor(&server_context.global);
}

pub fn pathPrefixFor(server_ctx: *server_context.ServerContext) []const u8 {
    return server_ctx.proxy.prefix();
}

pub fn pathPrefix() []const u8 {
    return pathPrefixFor(&server_context.global);
}

/// 清空路由挂载配置（仅测试复位用）。
pub fn resetProxyConfigForTest() void {
    state().* = .{};
}

/// 零拷贝分离「之前」捕获完整请求字节（docs/08 §3.4）。pipeline 在 parse（P4）
/// 成功后、detachZeroCopyMetadata 之前调用——此后 requestBytes() 仅剩未消费尾包。
/// 关闭态零成本（enabled bool 短路），命中前缀才 arena dupe，不改任何响应语义。
pub fn captureRequestIfProxied(ctx: *ctx_mod.RequestContext) !void {
    const s = &ctx.server_ctx.proxy;
    if (!s.enabled) return;
    if (!routeMatchFor(ctx.server_ctx, ctx.path)) return;
    // 转发"当前已收到的全部字节"（含管线化尾包）：detach 后 rx_buffer 残留不会再
    // 被本连接处理，故不存在重复发送；而截断到 req_len 会把已缓冲的后续请求丢弃，
    // 导致客户端在该连接上挂起。上游按序处理，HTTP/1.1 天然支持。
    ctx.proxy_buf = try ctx.arena.allocator().dupe(u8, ctx.requestBytes());
}

/// 构建 502 Bad Gateway 响应并写入 ctx.tx_buffer。
/// 返回写入字节数；缓冲区不足先降级截断版，仍不足返回 0（调用方关连接）。
pub fn write502(ctx: *ctx_mod.RequestContext) usize {
    return http_error.write(ctx, .{
        .status = 502,
        .body = "Bad Gateway",
        .close = true,
        .content_type = "text/plain",
        .allow_truncated = true,
    });
}
