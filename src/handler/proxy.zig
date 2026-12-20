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
const sites_mod = @import("sites.zig");
const upstreams = @import("proxy_upstreams.zig");
const header_ops = @import("header_ops.zig");
const route_table = @import("../router/route_table.zig");
const proxy_h1_compress = @import("proxy_h1_compress.zig");
const proxy_retry = @import("proxy_retry.zig");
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
pub const addUpstreamWithProtoTlsH2For = upstreams.addUpstreamWithProtoTlsH2For;
pub const addUpstreamWithProtoTlsFor = upstreams.addUpstreamWithProtoTlsFor;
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
pub const addGroupFor = upstreams.addGroupFor;
pub const addGroupWithStickyFor = upstreams.addGroupWithStickyFor;
pub const addGroupWithOptionsFor = upstreams.addGroupWithOptionsFor;
pub const addUpstreamInGroupFor = upstreams.addUpstreamInGroupFor;
pub const groupCountFor = upstreams.groupCountFor;
pub const groupAtFor = upstreams.groupAtFor;
pub const groupIndexByNameFor = upstreams.groupIndexByNameFor;
pub const defaultGroupIndexFor = upstreams.defaultGroupIndexFor;
pub const groupIndexForLocationFor = upstreams.groupIndexForLocationFor;
pub const selectStartForGroup = upstreams.selectStartForGroup;
pub const selectStartForGroupReqGen = upstreams.selectStartForGroupReqGen;
pub const selectNodeInGroupFor = upstreams.selectNodeInGroupFor;
pub const selectStartForLocationFor = upstreams.selectStartForLocationFor;
pub const selectStartForLocationGen = upstreams.selectStartForLocationGen;
pub const selectStartForLocationReqGen = upstreams.selectStartForLocationReqGen;
pub const selectNodeForLocationFor = upstreams.selectNodeForLocationFor;
pub const selectNodeForLocationGen = upstreams.selectNodeForLocationGen;
pub const upstreamAtGenFor = upstreams.upstreamAtGenFor;
pub const markUpstreamUnhealthyGenFor = upstreams.markUpstreamUnhealthyGenFor;
pub const markUpstreamSuccessGenFor = upstreams.markUpstreamSuccessGenFor;
pub const markUpstreamSuccessFor = upstreams.markUpstreamSuccessFor;
pub const unhealthyAfterForNodeFor = upstreams.unhealthyAfterForNodeFor;
pub const unhealthyAfterForNodePtrFor = upstreams.unhealthyAfterForNodePtrFor;
pub const healthCheckPathForNodePtrFor = upstreams.healthCheckPathForNodePtrFor;
pub const healthCheckTimeoutForNodePtrFor = upstreams.healthCheckTimeoutForNodePtrFor;
pub const healthCheckHealthyAfterForNodePtrFor = upstreams.healthCheckHealthyAfterForNodePtrFor;
pub const markUpstreamUnhealthyFor = upstreams.markUpstreamUnhealthyFor;
pub const sticky = @import("proxy_sticky.zig");
pub const hash = @import("proxy_hash.zig");
pub const retry = @import("proxy_retry.zig");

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

/// location 生效参数：命中 [[locations]] 时覆盖连接/空闲超时与请求缓冲上限。
pub fn paramsForLocation(server_ctx: *server_context.ServerContext, location_idx: u16) ProxyParams {
    return paramsForLocationGen(server_ctx, 0, location_idx);
}

/// 按请求代际取 location 生效参数。
pub fn paramsForLocationGen(server_ctx: *server_context.ServerContext, table_gen: u64, location_idx: u16) ProxyParams {
    var p = server_ctx.proxy.params;
    const locs = &server_ctx.tablesForGen(table_gen).locations;
    if (location_idx != ctx_mod.no_location and @as(usize, location_idx) < locs.count) {
        const loc = &locs.entries[location_idx];
        p.connect_timeout_ns = loc.connect_timeout_ns;
        p.bridge_idle_ns = loc.bridge_idle_ns;
        p.max_buffered_request = loc.max_buffered_request;
    }
    return p;
}

/// 请求上下文生效参数（H1 下游链路使用，按请求捕获代际读取）。
pub fn paramsForCtx(ctx: *const ctx_mod.RequestContext) ProxyParams {
    return paramsForLocationGen(ctx.server_ctx, ctx.table_gen, ctx.location_idx);
}

/// P3 路由挂载配置（docs/08 §4）：enabled 与前缀在启动时从 config 快照进静态区，
/// 不持有 config allocator 切片 → config reload/热加载不产生悬垂（同节点表策略）。
pub fn configureProxyFor(server_ctx: *server_context.ServerContext, enabled: bool, prefix: []const u8) void {
    server_ctx.proxy.enabled = enabled;
    server_ctx.proxy.setPrefix(prefix);
}

/// TLS 回源参数快照（verify 默认开启；CA 为空则用系统信任库）。
pub fn configureUpstreamTlsFor(server_ctx: *server_context.ServerContext, verify: bool, ca_file: []const u8) void {
    server_ctx.proxy.upstream_verify_tls = verify;
    server_ctx.proxy.setCaFile(ca_file);
}

/// HTTP 主动探活路径快照（空串 = 关闭 HTTP 层探活，退回连接级探测）。
pub fn configureHealthPathFor(server_ctx: *server_context.ServerContext, path: []const u8) void {
    server_ctx.proxy.setHealthCheckPath(path);
}

/// 当前生效的 HTTP 主动探活路径。
pub fn healthCheckPathFor(server_ctx: *const server_context.ServerContext) []const u8 {
    return server_ctx.proxy.healthCheckPath();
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
    // 统一路由判定：location 最长前缀优先，未命中回退旧式站点/全局前缀。
    const resolved = route_table.resolveProxyFor(ctx.server_ctx, ctx.host, ctx.path) orelse return;
    ctx.location_idx = resolved;
    // 零拷贝分离前提取鉴权与升级头（arena 持有），供后续统一门禁/缓存判定使用。
    const raw_request = ctx.requestBytes();
    if (header_ops.rawHeaderValue(raw_request, "authorization")) |auth_val| {
        ctx.auth_present = true;
        ctx.auth_header = try ctx.arena.allocator().dupe(u8, auth_val);
    }
    ctx.upgrade_present = header_ops.rawHeaderValue(raw_request, "upgrade") != null;
    ctx.cookie_present = header_ops.rawHeaderValue(raw_request, "cookie") != null;
    const cache_mod = @import("proxy_cache.zig");
    ctx.cache_request_bypass = cache_mod.cacheBypassValues(
        header_ops.rawHeaderValue(raw_request, "cache-control"),
        header_ops.rawHeaderValue(raw_request, "pragma"),
    );
    const auth_store = @import("../core/auth_store.zig");
    if (route_table.locationAtFor(ctx.server_ctx, resolved)) |loc| {
        // 带鉴权的 location 不参与代理缓存，避免跨用户内容泄漏。
        if (loc.auth_policy == auth_store.no_policy) ctx.cache_ttl_secs = loc.cache_ttl_secs;
    }
    const sanitized = try sanitizeProxyRequest(ctx);
    if (route_table.hasRequestTransformsFor(ctx.server_ctx, resolved)) {
        ctx.proxy_buf = try transformH1ProxyRequest(ctx, sanitized, resolved);
        return;
    }
    // 转发"当前已收到的全部字节"（含管线化尾包）：detach 后 rx_buffer 残留不会再
    // 被本连接处理，故不存在重复发送；而截断到 req_len 会把已缓冲的后续请求丢弃，
    // 导致客户端在该连接上挂起。上游按序处理，HTTP/1.1 天然支持。
    ctx.proxy_buf = sanitized;
}

/// 判断 H1 原始请求是否为 WebSocket Upgrade（保留 Connection/Upgrade 握手语义）。
fn isWebSocketUpgradeH1(first_line: []const u8, raw: []const u8) bool {
    _ = first_line;
    const head_end = std.mem.indexOf(u8, raw, "\r\n\r\n") orelse raw.len;
    var lines = std.mem.splitSequence(u8, raw[0..head_end], "\r\n");
    _ = lines.next();
    while (lines.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        if (!std.ascii.eqlIgnoreCase(name, "upgrade")) continue;
        const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
        return std.ascii.eqlIgnoreCase(value, "websocket");
    }
    return false;
}

/// 按 location 请求侧规则改写 H1 原始请求：
/// - 仅保留本次请求字节（丢弃管线化尾包），并强制 `Connection: close`（上游响应后
///   级联关闭下游，避免后续 keep-alive/pipelined 请求绕过改写）；
/// - `strip_prefix` 改写请求目标；`forwarded_headers` 自动注入转发头；
/// - 配置的请求头操作按出现顺序执行。
fn transformH1ProxyRequest(ctx: *ctx_mod.RequestContext, sanitized: []const u8, location_idx: u16) ![]const u8 {
    const loc = route_table.locationAtGenFor(ctx.server_ctx, ctx.table_gen, location_idx) orelse return sanitized;
    const allocator = ctx.arena.allocator();
    const raw = if (ctx.req_len > 0 and ctx.req_len <= sanitized.len) sanitized[0..ctx.req_len] else sanitized;

    const first_eol = std.mem.indexOf(u8, raw, "\r\n") orelse raw.len;
    const first_line = raw[0..first_eol];
    var new_first_line: ?[]const u8 = null;
    if (loc.strip_prefix) |sp| {
        const sp1 = std.mem.indexOfScalar(u8, first_line, ' ') orelse return error.InvalidRequestHead;
        const target_start = sp1 + 1;
        const sp2 = std.mem.indexOfScalarPos(u8, first_line, target_start, ' ') orelse return error.InvalidRequestHead;
        const target = first_line[target_start..sp2];
        if (try header_ops.stripPrefixPath(allocator, target, loc.match, sp)) |new_target| {
            new_first_line = try std.fmt.allocPrint(allocator, "{s} {s} {s}", .{
                first_line[0..sp1], new_target, first_line[sp2 + 1 ..],
            });
        }
    }

    var ops_buf: [header_ops.max_ops_per_direction + 1]header_ops.Op = undefined;
    const loc_ops = loc.reqOps();
    for (loc_ops, 0..) |op, i| ops_buf[i] = op;
    var op_count = loc_ops.len;
    if (!isWebSocketUpgradeH1(first_line, raw)) {
        ops_buf[op_count] = .{ .kind = .set, .name = "Connection", .value = "close" };
        op_count += 1;
    }

    var peer_buf: [64]u8 = undefined;
    const ph = header_ops.PlaceholderCtx{
        .peer_ip = ctx.formatPeer(&peer_buf),
        .host = ctx.host,
        .scheme = if (ctx.is_tls) "https" else "http",
    };
    return try header_ops.rewriteRawH1Head(
        allocator,
        raw,
        new_first_line,
        ops_buf[0..op_count],
        ph,
        loc.forwarded_headers,
        ctx.peer_known,
    );
}

const max_conn_tokens = 8;
const ConnTokens = struct {
    buf: [max_conn_tokens][32]u8 = undefined,
    len: [max_conn_tokens]usize = [_]usize{0} ** max_conn_tokens,
    count: usize = 0,

    fn add(self: *ConnTokens, token: []const u8) void {
        if (self.count >= max_conn_tokens or token.len == 0 or token.len > self.buf[0].len) return;
        @memcpy(self.buf[self.count][0..token.len], token);
        self.len[self.count] = token.len;
        self.count += 1;
    }

    fn contains(self: *const ConnTokens, name: []const u8) bool {
        for (self.buf[0..self.count], self.len[0..self.count]) |buf, n| {
            if (std.ascii.eqlIgnoreCase(buf[0..n], name)) return true;
        }
        return false;
    }
};

fn collectConnTokens(raw_head: []const u8) ConnTokens {
    var tokens = ConnTokens{};
    var lines = std.mem.splitSequence(u8, raw_head, "\r\n");
    _ = lines.next();
    while (lines.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        if (!std.ascii.eqlIgnoreCase(name, "connection")) continue;
        var value_it = std.mem.tokenizeScalar(u8, line[colon + 1 ..], ',');
        while (value_it.next()) |token| tokens.add(std.mem.trim(u8, token, " \t"));
    }
    return tokens;
}

fn isHopHeader(name: []const u8, tokens: *const ConnTokens) bool {
    const standard = [_][]const u8{
        "expect",     "proxy-connection", "proxy-authenticate", "proxy-authorization",
        "keep-alive", "te",               "trailer",
    };
    for (standard) |hop| {
        if (std.ascii.eqlIgnoreCase(name, hop)) return true;
    }
    // Connection 里点名的逐跳头，但保留 Upgrade（WebSocket 透传）与分帧/路由关键头。
    if (std.ascii.eqlIgnoreCase(name, "connection") or
        std.ascii.eqlIgnoreCase(name, "transfer-encoding") or
        std.ascii.eqlIgnoreCase(name, "content-length") or
        std.ascii.eqlIgnoreCase(name, "host")) return false;
    // WebSocket：保留 Upgrade 头与其 Connection 令牌。
    if (std.ascii.eqlIgnoreCase(name, "upgrade")) return false;
    return tokens.contains(name);
}

/// 逐跳头清理：本机已回 100 Continue，转发 `Expect` 会让上游再发一次临时响应；
/// `Connection` 点名的头、代理认证/保活/TE/Upgrade 等按 RFC 7230 剥离，
/// 但保留 `Connection: Upgrade` 的 WebSocket 语义与 chunked 分帧。
fn sanitizeProxyRequest(ctx: *ctx_mod.RequestContext) ![]const u8 {
    const allocator = ctx.arena.allocator();
    const raw = ctx.requestBytes();
    const header_end = std.mem.indexOf(u8, raw, "\r\n\r\n") orelse return allocator.dupe(u8, raw);
    const tokens = collectConnTokens(raw[0..header_end]);
    const needs_sanitize = blk: {
        var lines = std.mem.splitSequence(u8, raw[0..header_end], "\r\n");
        _ = lines.next();
        while (lines.next()) |line| {
            const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
            if (isHopHeader(std.mem.trim(u8, line[0..colon], " \t"), &tokens)) break :blk true;
        }
        break :blk false;
    };
    if (!needs_sanitize) return allocator.dupe(u8, raw);

    var out = try allocator.alloc(u8, raw.len);
    var w: usize = 0;
    var lines = std.mem.splitSequence(u8, raw[0..header_end], "\r\n");
    const first = lines.next() orelse return allocator.dupe(u8, raw);
    @memcpy(out[0..first.len], first);
    w = first.len;
    while (lines.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse {
            out[w..][0..2].* = .{ '\r', '\n' };
            w += 2;
            @memcpy(out[w..][0..line.len], line);
            w += line.len;
            continue;
        };
        if (isHopHeader(std.mem.trim(u8, line[0..colon], " \t"), &tokens)) continue;
        out[w..][0..2].* = .{ '\r', '\n' };
        w += 2;
        @memcpy(out[w..][0..line.len], line);
        w += line.len;
    }
    out[w..][0..4].* = .{ '\r', '\n', '\r', '\n' };
    w += 4;
    const rest = raw[header_end + 4 ..];
    @memcpy(out[w..][0..rest.len], rest);
    w += rest.len;
    return out[0..w];
}

/// 构造 H1 下游响应过滤器（响应头操作 + 可选粘性 Set-Cookie + 可选压缩 + 可选响应级重试）；
/// 无需处理时返回 null。`sticky_header` 非空时追加一条 `add Set-Cookie` 操作；
/// `allow_retry` 为 true 且配置了 next_upstream_status 且请求方法幂等时启用响应级重试。
pub fn createH1ResponseFilterFor(
    ctx: *ctx_mod.RequestContext,
    accept_encoding: []const u8,
    has_range: bool,
    is_head: bool,
    sticky_header: ?[]const u8,
    allow_retry: bool,
) ?*proxy_h1_compress.State {
    const sc = ctx.server_ctx;
    const loc = route_table.locationAtGenFor(sc, ctx.table_gen, ctx.location_idx);
    const loc_ops = if (loc) |l| l.respOps() else &[_]header_ops.Op{};
    const has_sticky = if (sticky_header) |s| s.len > 0 else false;
    const need_ops = loc_ops.len > 0 or has_sticky;
    const retry_policy = if (allow_retry) retryPolicyForCtx(ctx) else proxy_retry.RetryPolicy{};
    const retry_active = !retry_policy.isEmpty();
    if (!need_ops and accept_encoding.len == 0 and !retry_active) return null;
    const allocator = ctx.arena.allocator();
    if (need_ops) {
        var peer_buf: [64]u8 = undefined;
        const ph = header_ops.PlaceholderCtx{
            .peer_ip = ctx.formatPeer(&peer_buf),
            .host = ctx.host,
            .scheme = if (ctx.is_tls) "https" else "http",
        };
        const ops = allocator.alloc(header_ops.Op, loc_ops.len + @as(usize, if (has_sticky) 1 else 0)) catch return null;
        for (loc_ops, 0..) |op, i| ops[i] = op;
        var op_count = loc_ops.len;
        if (has_sticky) {
            ops[op_count] = .{ .kind = .add, .name = "Set-Cookie", .value = sticky_header.? };
            op_count += 1;
        }
        const st = proxy_h1_compress.createWithTransform(
            allocator,
            sc,
            accept_encoding,
            has_range,
            is_head,
            ops[0..op_count],
            ph,
        ) orelse return null;
        st.setRetryPolicy(retry_policy);
        return st;
    }
    const st = proxy_h1_compress.create(allocator, sc, accept_encoding, has_range, is_head) orelse return null;
    st.setRetryPolicy(retry_policy);
    return st;
}

/// 当前请求的响应级重试策略：仅幂等方法生效；策略为空/请求字节缺失时关闭。
fn retryPolicyForCtx(ctx: *ctx_mod.RequestContext) proxy_retry.RetryPolicy {
    const policy = paramsForCtx(ctx).retry;
    if (policy.isEmpty()) return .{};
    if (ctx.proxy_buf.len == 0) return .{};
    if (!proxy_retry.isIdempotentMethod(ctx.proxy_buf)) return .{};
    return policy;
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
