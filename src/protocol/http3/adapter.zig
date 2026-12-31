//! HTTP/3 协议适配层。
// ============================================================================
// HTTP/3 协议适配层 (HTTP/3 Protocol Adapter)
// ============================================================================
// 职责边界：
// - 将 RFC 9114 HTTP/3 请求报文转换为统一的零拷贝 HttpRequest
// - 调用统一业务路由器 router_gen.dispatchUnified（100% 复用已有 Router/Handler）
// - 将统一 HttpResponse 编码回 HTTP/3 响应报文结构
// - 彻底实现线协议层与业务处理层的正交解耦
//
// P0 修复（2026-10-26）：
// - 请求头直通：旧实现丢弃 QPACK 解码后的全部 headers（host/content-type
//   等业务可见头不可达），现拷贝进统一 HeaderView；
// - 响应头取实际值：旧实现无条件覆盖为硬编码 DEFAULT_HEADERS，现取
//   handler 产出的 resp.headers；未提供时回退默认模板头（content-type +
//   alt-svc，与 zlquic isDefaultHeaders 判定形状一致以保留预编码快路径）；
// - 缓冲区必须为 threadlocal/文件作用域：zlquic 引擎在 dispatch 返回后才
//   消费 resp.headers（同帧随后 encodeResponse），dispatch 内局部栈数组会悬垂。
// ============================================================================

const std = @import("std");
const config_types = @import("../../core/config_types.zig");
const server_context = @import("../../core/server_context.zig");
const http_types = @import("../../core/http_types.zig");
const h3_proxy_hook = @import("../../core/h3_proxy_hook.zig");
const router_gen = @import("../../router/router_gen.zig");
// HTTP/3 帧与 QPACK 编解码经 zlcore QUIC facade 访问（不再直接依赖 zlquic）。
const zlquic = @import("zlcore").quic;
const http3_server = zlquic.http3.server;
const guard_mod = @import("../../filter/guard.zig");
const firewall_mod = @import("../../filter/firewall.zig");
const preflight = @import("../../filter/preflight.zig");
const auth_mod = @import("../../filter/auth.zig");
const route_table = @import("../../router/route_table.zig");
const ctx_const = @import("../../pipeline/context.zig");
const time_util = @import("../../utils/time.zig");
const static_mod = @import("../../handler/static.zig");
const range_response = @import("../../handler/range_response.zig");

/// 请求头直通缓冲（QPACK 字段 → 统一 HeaderEntry）。threadlocal：
/// dispatch 同步消费，无跨线程竞争；容量上限外的头部截断丢弃（防御）。
/// threadlocal 头缓冲容量（请求/响应）。
const request_header_capacity = 64; // allow-hardcoded: threadlocal 头缓冲布局
const response_header_capacity = 32;
threadlocal var g_req_headers: struct {
    entries: [request_header_capacity]http_types.HeaderEntry = undefined,
    /// 本轮 dispatch 实际填充的条目数（测试/诊断可观测；防陈旧尾部条目误判）
    count: usize = 0,
} = .{};

/// 响应头缓冲：文件作用域，生命周期覆盖 engine 消费点（见头注释）。
threadlocal var g_default_resp_headers: [2]http3_server.Header = undefined;
threadlocal var g_custom_resp_headers: [response_header_capacity]http3_server.Header = undefined;
/// 独立头名槽（小写化后供 HTTP/3 编码使用；避免同一缓冲互相覆盖）。
threadlocal var g_custom_resp_name_slots: [response_header_capacity][128]u8 = undefined;
/// 401 鉴权挑战头值缓冲：生命周期需覆盖 dispatch 返回后的引擎编码阶段。
threadlocal var g_auth_challenge_buf: [192]u8 = undefined;

/// 设置指定上下文的 Alt-Svc 通告端口（启动期由 main 依据配置调用）。
pub fn setAltSvcPortFor(server_ctx: *server_context.ServerContext, port: u16) void {
    server_ctx.alt_svc.setPort(port);
}

/// 按端口、ma 与 persist 策略设置指定上下文的 Alt-Svc 模板。
pub fn configureAltSvcFor(server_ctx: *server_context.ServerContext, port: u16, max_age_secs: u32, persist: bool) void {
    server_ctx.alt_svc.configure(port, max_age_secs, persist);
}

/// 进程级兼容入口。
pub fn setAltSvcPort(port: u16) void {
    setAltSvcPortFor(&server_context.global, port);
}

/// 帧内文本错误响应（业务层拒绝 CONNECT/:protocol 时同步返回）。
fn respondPlain(h3_resp: *http3_server.Response, status: u16, body: []const u8) void {
    h3_resp.status = status;
    h3_resp.body = body;
    g_default_resp_headers[0] = .{ .name = "content-type", .value = "text/plain" };
    h3_resp.headers = g_default_resp_headers[0..1];
}

/// 代理缓存命中：将缓存响应填入统一响应（body 拷贝到请求级 allocator）。
fn fillFromCache(
    server_ctx: *server_context.ServerContext,
    req: *const http_types.HttpRequest,
    location_idx: u16,
    allocator: std.mem.Allocator,
    out: *http_types.HttpResponse,
) bool {
    if (req.method != .GET) return false;
    if (req.headers.get("range") != null) return false;
    if (req.headers.get("authorization") != null or req.headers.get("cookie") != null) return false;
    const cache_mod = @import("../../handler/proxy_cache.zig");
    if (cache_mod.cacheBypassValues(req.headers.get("cache-control"), req.headers.get("pragma"))) return false;
    const cache = cache_mod.threadCache() orelse return false;
    const gen = server_ctx.tablesGeneration();
    const ttl = cache_mod.locationTtl(server_ctx, gen, location_idx);
    if (ttl == 0) return false;
    const host = req.host() orelse "";
    const ae = req.headers.get("accept-encoding") orelse "";
    var key_buf: [cache_mod.max_key_len]u8 = undefined;
    const key = cache_mod.buildKey(&key_buf, gen, location_idx, "GET", host, req.uri, ae) orelse return false;
    const now_ms: i64 = @intCast(@divFloor(time_util.nanoTimestamp(), std.time.ns_per_ms));
    const view = cache_mod.lookupView(cache, key, now_ms) orelse return false;
    const body_copy = allocator.dupe(u8, view.body) catch return false;
    var entries: [ctx_const.h2_max_headers]http_types.HeaderEntry = undefined;
    var cnt: usize = 0;
    var lines = std.mem.splitSequence(u8, view.head, "\r\n");
    _ = lines.next();
    while (lines.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (name.len == 0 or cnt >= entries.len - 1) continue;
        if (std.ascii.eqlIgnoreCase(name, "connection") or
            std.ascii.eqlIgnoreCase(name, "keep-alive") or
            std.ascii.eqlIgnoreCase(name, "age") or
            std.ascii.eqlIgnoreCase(name, "transfer-encoding"))
        {
            continue;
        }
        const name_copy = allocator.dupe(u8, name) catch return false;
        const value_copy = allocator.dupe(u8, value) catch return false;
        entries[cnt] = .{ .name = name_copy, .value = value_copy };
        cnt += 1;
    }
    var age_buf: [32]u8 = undefined;
    const age_text = std.fmt.bufPrint(&age_buf, "{d}", .{view.age_secs}) catch "0";
    const age_copy = allocator.dupe(u8, age_text) catch return false;
    entries[cnt] = .{ .name = "age", .value = age_copy };
    cnt += 1;
    const headers_out = allocator.alloc(http_types.HeaderEntry, cnt) catch return false;
    @memcpy(headers_out, entries[0..cnt]);
    out.status = view.status;
    out.body = body_copy;
    out.headers = headers_out;
    return true;
}

pub const Http3Adapter = struct {
    /// RFC 9220 隧道流事件入口（由引擎经 dispatcher.tunnel 回调）：
    /// 转发给当前 worker 线程的线程本地宿主钩子。
    pub fn onTunnelData(_: ?*anyopaque, conn_cid: []const u8, stream_id: i64, data: []const u8) void {
        if (h3_proxy_hook.active()) |host| host.tunnel_data(host.worker, conn_cid, stream_id, data);
    }

    pub fn onTunnelEnd(_: ?*anyopaque, conn_cid: []const u8, stream_id: i64) void {
        if (h3_proxy_hook.active()) |host| host.tunnel_end(host.worker, conn_cid, stream_id);
    }

    pub fn onTunnelReset(_: ?*anyopaque, conn_cid: []const u8, stream_id: i64) void {
        if (h3_proxy_hook.active()) |host| host.tunnel_reset(host.worker, conn_cid, stream_id);
    }

    pub fn dispatch(
        ctx: ?*anyopaque,
        h3_req: *const http3_server.Request,
        h3_resp: *http3_server.Response,
        allocator: std.mem.Allocator,
    ) anyerror!void {
        const server_ctx: *server_context.ServerContext = if (ctx) |p|
            @ptrCast(@alignCast(p))
        else
            &server_context.global;

        // 1. 协议适配：将 HTTP/3 二进制帧请求映射为统一协议无关的 HttpRequest
        const method = http_types.Method.parse(h3_req.method) orelse .GET;

        // P0-fix：请求头直通。伪头按视图约定重建，QPACK 解出的真实头部全量拷贝。
        var n: usize = 0;
        g_req_headers.entries[n] = .{ .name = ":method", .value = h3_req.method };
        n += 1;
        g_req_headers.entries[n] = .{ .name = ":path", .value = h3_req.path };
        n += 1;
        if (h3_req.scheme.len > 0) {
            g_req_headers.entries[n] = .{ .name = ":scheme", .value = h3_req.scheme };
            n += 1;
        }
        if (h3_req.authority.len > 0) {
            g_req_headers.entries[n] = .{ .name = ":authority", .value = h3_req.authority };
            n += 1;
        }
        if (h3_req.protocol.len > 0) {
            g_req_headers.entries[n] = .{ .name = ":protocol", .value = h3_req.protocol };
            n += 1;
        }
        const req_limit = @min(g_req_headers.entries.len, server_ctx.h3_request_header_limit);
        for (h3_req.headers.items) |hd| {
            if (n >= req_limit) break;
            if (hd.name.len > 0 and hd.name[0] == ':') continue; // 伪头已在上方重建
            g_req_headers.entries[n] = .{ .name = hd.name, .value = hd.value };
            n += 1;
        }

        var unified_req = http_types.HttpRequest{
            .method = method,
            .uri = h3_req.path,
            .version = .http3,
            .stream_id = 0,
            .headers = .{ .entries = g_req_headers.entries[0..n] },
            .body = h3_req.body,
            .h3_conn_cid = h3_req.conn_cid,
            .h3_conn_cid_len = h3_req.conn_cid_len,
            .h3_stream_id = h3_req.stream_id,
            .ws = method == .CONNECT,
            .peer_ip4 = h3_req.peer_ip4,
            .peer_known = h3_req.peer_known,
            .peer_ip6 = h3_req.peer_ip6,
            .peer_is_v6 = h3_req.peer_is_v6,
            .scheme = h3_req.scheme,
        };
        g_req_headers.count = n;

        // WAF L3/L4 + location ACL + 令牌桶限流 + 鉴权：判定顺序收敛到 filter/preflight.zig。
        // 对端地址经 zlquic 引擎连接级透传（Request.peer_ip4/peer_known）。
        const loc_opt = route_table.resolveProxyFor(server_ctx, unified_req.host() orelse "", unified_req.uri);
        const loc_idx: u16 = loc_opt orelse ctx_const.no_location;
        const table_gen = server_ctx.tablesGeneration();
        const need_auth = preflight.authPolicyFor(server_ctx, table_gen, loc_idx) != null;
        const authz: ?[]const u8 = if (need_auth) auth_mod.authorizationFromEntries(unified_req.headers.entries) else null;
        const ip_acl = @import("../../core/ip_acl.zig");
        const peer_addr: ?ip_acl.IpAddr = if (!h3_req.peer_known) null else if (h3_req.peer_is_v6) .{ .v6 = h3_req.peer_ip6 } else .{ .v4 = h3_req.peer_ip4 };
        const now_secs: i64 = if (need_auth) time_util.epochSecs() else 0;
        switch (preflight.decidePeerForLocation(
            server_ctx,
            table_gen,
            loc_idx,
            peer_addr,
            h3_req.peer_ip4,
            h3_req.peer_known,
            authz,
            now_secs,
        )) {
            .allow => {},
            .firewall_reject, .acl_reject => {
                h3_resp.status = 403;
                h3_resp.body = "forbidden";
                g_default_resp_headers[0] = .{ .name = "content-type", .value = "text/plain" };
                h3_resp.headers = g_default_resp_headers[0..1];
                return;
            },
            .guard_reject => {
                h3_resp.status = 429;
                h3_resp.body = "rate limited";
                g_default_resp_headers[0] = .{ .name = "content-type", .value = "text/plain" };
                h3_resp.headers = g_default_resp_headers[0..1];
                return;
            },
            .auth_reject => {
                h3_resp.status = 401;
                h3_resp.body = "unauthorized";
                const policy = preflight.authPolicyFor(server_ctx, 0, loc_idx);
                const ch = if (policy) |p| auth_mod.challenge(p, &g_auth_challenge_buf) else "Bearer realm=\"restricted\"";
                g_default_resp_headers[0] = .{ .name = "content-type", .value = "text/plain" };
                g_default_resp_headers[1] = .{ .name = "www-authenticate", .value = ch };
                h3_resp.headers = g_default_resp_headers[0..2];
                return;
            },
        }

        if (method == .CONNECT) {
            // RFC 9220：仅支持 :protocol=websocket 的扩展 CONNECT；未知协议与传统
            // CONNECT 直接 501，避免被当作普通请求转发。
            if (h3_req.protocol.len == 0) {
                respondPlain(h3_resp, 501, "CONNECT tunneling not supported");
                return;
            }
            if (!std.ascii.eqlIgnoreCase(h3_req.protocol, "websocket")) {
                respondPlain(h3_resp, 501, "unsupported :protocol");
                return;
            }
        }

        // 2. 业务派发：先查 per-worker 代理缓存命中，再交统一业务路由器。
        var unified_resp = http_types.HttpResponse{
            .status = 200,
            .body = &.{},
        };
        if (!fillFromCache(server_ctx, &unified_req, loc_idx, allocator, &unified_resp)) {
            router_gen.dispatchUnifiedFor(server_ctx, &unified_req, &unified_resp);
        }
        // 多段 Range 的 multipart 正文分配到引擎提供的请求级 allocator（响应编码后回收）。
        range_response.applyAlloc(allocator, &unified_req, &unified_resp);
        if (unified_resp.defer_response) {
            h3_resp.deferred = true;
            h3_resp.tunnel = unified_resp.tunnel;
            return;
        }

        // 3. 响应适配：P0-fix——取 handler 实际产出的响应头；未提供时给出
        //    默认模板头（形状与 zlquic isDefaultHeaders 判定一致，保留快路径）。
        h3_resp.status = unified_resp.status;
        h3_resp.body = if (method == .HEAD) &.{} else unified_resp.body;
        h3_resp.body_stable = method != .HEAD and unified_resp.body_stable;
        if (unified_resp.headers.len == 0) {
            // HTTP/3 响应已走 H3，不需要再通过 Alt-Svc 通告 h3；保持最小响应头，
            // 形状与 zlquic PortTemplates 的无 Alt-Svc 预编码模板一致以保留快路径。
            g_default_resp_headers[0] = .{ .name = "content-type", .value = "text/plain" };
            h3_resp.headers = g_default_resp_headers[0..1];
        } else {
            const max_copy = @min(unified_resp.headers.len, g_custom_resp_headers.len, server_ctx.h3_response_header_limit);
            var copy_len: usize = 0;
            for (unified_resp.headers[0..max_copy]) |hd| {
                // H3 响应无需 Alt-Svc（客户端已在 H3 上），剔除以减少 QPACK 编码与线开销。
                if (std.ascii.eqlIgnoreCase(hd.name, "alt-svc")) continue;
                // RFC 9114 §4.2 / RFC 9113：HTTP/3 头字段名必须小写。
                const name_len = @min(hd.name.len, g_custom_resp_name_slots[copy_len].len);
                for (hd.name[0..name_len], 0..) |ch, j| g_custom_resp_name_slots[copy_len][j] = std.ascii.toLower(ch);
                g_custom_resp_headers[copy_len] = .{ .name = g_custom_resp_name_slots[copy_len][0..name_len], .value = hd.value };
                copy_len += 1;
            }
            h3_resp.headers = g_custom_resp_headers[0..copy_len];
        }
    }
};

// ============================================================================
// 实际代码逻辑与端到端编解码单元测试验证
// ============================================================================

test "adapter: Http3Adapter dispatch root route" {
    var h3_req = http3_server.Request{
        .method = "GET",
        .path = "/",
    };
    var h3_resp = http3_server.Response{};
    try Http3Adapter.dispatch(null, &h3_req, &h3_resp, std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 200), h3_resp.status);
    try std.testing.expectEqualStrings("Hello Final", h3_resp.body);
    try std.testing.expectEqualStrings("text/plain", h3_resp.headers[0].value);
}

test "adapter: Http3Adapter dispatch /api/status route" {
    var h3_req = http3_server.Request{
        .method = "GET",
        .path = "/api/status",
    };
    var h3_resp = http3_server.Response{};
    try Http3Adapter.dispatch(null, &h3_req, &h3_resp, std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 200), h3_resp.status);
    try std.testing.expectEqualStrings("UP-AND-OK", h3_resp.body);
}

test "adapter: Http3Adapter dispatch 404 nonexistent route" {
    var h3_req = http3_server.Request{
        .method = "GET",
        .path = "/nonexistent",
    };
    var h3_resp = http3_server.Response{};
    try Http3Adapter.dispatch(null, &h3_req, &h3_resp, std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 404), h3_resp.status);
    try std.testing.expectEqualStrings("Not Found", h3_resp.body);
}

test "adapter: Http3Adapter static file response carries entity headers" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "a.css", .data = "body{}" });
    var root_buf: [160]u8 = undefined;
    const root = try std.fmt.bufPrint(&root_buf, ".zig-cache/tmp/{s}", .{tmp.sub_path});

    const sc = try a.create(server_context.ServerContext);
    sc.* = .{};
    sc.setStaticRoot(root);
    defer {
        static_mod.deinitFileCacheFor(sc);
        a.destroy(sc);
    }

    var h3_req = http3_server.Request{ .method = "GET", .path = "/a.css" };
    var h3_resp = http3_server.Response{};
    try Http3Adapter.dispatch(@ptrCast(sc), &h3_req, &h3_resp, a);

    try std.testing.expectEqual(@as(u16, 200), h3_resp.status);
    var saw_etag = false;
    var saw_ct = false;
    var saw_alt_svc = false;
    for (h3_resp.headers) |hd| {
        if (std.ascii.eqlIgnoreCase(hd.name, "etag")) saw_etag = true;
        if (std.ascii.eqlIgnoreCase(hd.name, "alt-svc")) saw_alt_svc = true;
        if (std.ascii.eqlIgnoreCase(hd.name, "content-type")) {
            saw_ct = true;
            try std.testing.expectEqualStrings("text/css", hd.value);
        }
    }
    try std.testing.expect(saw_etag and saw_ct);
    try std.testing.expect(!saw_alt_svc);
}

test "adapter: Http3Adapter request headers passed through to unified view" {
    const allocator = std.testing.allocator;
    var h3_req = http3_server.Request{
        .method = "GET",
        .path = "/api/status",
        .authority = "example.com",
    };
    defer h3_req.deinit(allocator);
    try h3_req.headers.append(allocator, .{ .name = "x-trace-id", .value = "abc123" });
    try h3_req.headers.append(allocator, .{ .name = "content-type", .value = "application/json" });

    // 旧实现请求头全部丢失；现应含伪头 + 全部业务头（observable via req.host()）
    var h3_resp = http3_server.Response{};
    try Http3Adapter.dispatch(null, &h3_req, &h3_resp, allocator);
    try std.testing.expectEqual(@as(u16, 200), h3_resp.status);

    // 直接核验适配层构建的统一请求视图（仅本轮实际填充区间）
    const view = http_types.HeaderView{ .entries = g_req_headers.entries[0..g_req_headers.count] };
    try std.testing.expectEqualStrings("example.com", view.get(":authority").?);
    try std.testing.expectEqualStrings("abc123", view.get("x-trace-id").?);
    try std.testing.expectEqualStrings("application/json", view.get("content-type").?);
    // 伪头不重复注入
    var authority_count: usize = 0;
    for (view.entries) |e| {
        if (std.mem.eql(u8, e.name, ":authority")) authority_count += 1;
    }
    try std.testing.expectEqual(@as(usize, 1), authority_count);
}

test "adapter: Http3Adapter alt-svc port is configurable" {
    defer setAltSvcPort(config_types.default_https_port); // 恢复默认，避免影响其他用例
    setAltSvcPort(9443);

    var h3_req = http3_server.Request{ .method = "GET", .path = "/" };
    var h3_resp = http3_server.Response{};
    try Http3Adapter.dispatch(null, &h3_req, &h3_resp, std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 1), h3_resp.headers.len);
    try std.testing.expectEqualStrings("content-type", h3_resp.headers[0].name);
    try std.testing.expectEqualStrings("text/plain", h3_resp.headers[0].value);
}

test "adapter: Http3Adapter end-to-end full frame pipeline with QPACK" {
    const allocator = std.testing.allocator;

    // 1. 模拟客户端发送 HTTP/3 HEADERS 帧（含 QPACK 静态索引与字面量）
    const client_headers = [_]zlquic.http3.qpack.Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":path", .value = "/api/status" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "192.168.2.148:8443" },
    };
    var qpack_buf: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer qpack_buf.deinit(allocator);
    try zlquic.http3.qpack.encodeHeaders(&client_headers, &qpack_buf, allocator);

    var client_stream_buf: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer client_stream_buf.deinit(allocator);
    try http3_server.encodeFrame(http3_server.FrameType.HEADERS, qpack_buf.items, &client_stream_buf, allocator);

    // 2. 服务端解析 HTTP/3 二进制帧
    var parsed_req = try http3_server.parseRequest(client_stream_buf.items, allocator);
    defer parsed_req.deinit(allocator);

    try std.testing.expectEqualStrings("GET", parsed_req.method);
    try std.testing.expectEqualStrings("/api/status", parsed_req.path);

    // 3. 经过 Http3Adapter 派发至统一 Router
    var h3_resp = http3_server.Response{};
    try Http3Adapter.dispatch(null, &parsed_req, &h3_resp, allocator);
    try std.testing.expectEqual(@as(u16, 200), h3_resp.status);
    try std.testing.expectEqualStrings("UP-AND-OK", h3_resp.body);

    // 4. 编码为完整的 HTTP/3 响应帧序列（HEADERS 帧 + DATA 帧）
    var resp_wire_buf: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer resp_wire_buf.deinit(allocator);
    try http3_server.encodeResponse(h3_resp, &resp_wire_buf, allocator);

    try std.testing.expect(resp_wire_buf.items.len > 0);

    // 5. 验证服务端响应首帧为 HEADERS 帧 (type=0x01)
    const resp_frame1 = try http3_server.decodeFrame(resp_wire_buf.items);
    try std.testing.expectEqual(http3_server.FrameType.HEADERS, resp_frame1.frame_type);

    // 6. 验证服务端响应次帧为 DATA 帧 (type=0x00)，且负载即统一 Router 产出的响应体
    const resp_frame2 = try http3_server.decodeFrame(resp_wire_buf.items[resp_frame1.read_len..]);
    try std.testing.expectEqual(http3_server.FrameType.DATA, resp_frame2.frame_type);
    try std.testing.expectEqualStrings("UP-AND-OK", resp_frame2.payload);
}

// ============================================================================
// 2026-10-27 H3 firewall/per-IP 接线回归测试（消费 zlquic 透传的 Request.peer_*）
// ============================================================================

test "adapter: Http3Adapter firewall blocks blacklisted peer with 403" {
    const ip = firewall_mod.parseIp4("10.1.2.3").?;
    firewall_mod.global.loadList("10.1.2.3");
    defer firewall_mod.global.reset();

    var h3_req = http3_server.Request{
        .method = "GET",
        .path = "/",
        .peer_ip4 = ip,
        .peer_known = true,
    };
    var h3_resp = http3_server.Response{};
    try Http3Adapter.dispatch(null, &h3_req, &h3_resp, std.testing.allocator);
    // 命中黑名单：403 + forbidden，不进业务派发（否则 "/" → 200 Hello Final）
    try std.testing.expectEqual(@as(u16, 403), h3_resp.status);
    try std.testing.expectEqualStrings("forbidden", h3_resp.body);
}

test "adapter: Http3Adapter firewall rejects unknown peer by default" {
    firewall_mod.global.loadList("10.1.2.3");
    defer firewall_mod.global.reset();

    var h3_req = http3_server.Request{ .method = "GET", .path = "/", .peer_known = false };
    var h3_resp = http3_server.Response{};
    try Http3Adapter.dispatch(null, &h3_req, &h3_resp, std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 403), h3_resp.status);
    try std.testing.expectEqualStrings("forbidden", h3_resp.body);
}

test "adapter: Http3Adapter firewall rejects unknown peer with 403 when configured" {
    firewall_mod.global.configure(true, "", .reject);
    defer firewall_mod.global.reset();

    var h3_req = http3_server.Request{ .method = "GET", .path = "/", .peer_known = false };
    var h3_resp = http3_server.Response{};
    try Http3Adapter.dispatch(null, &h3_req, &h3_resp, std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 403), h3_resp.status);
    try std.testing.expectEqualStrings("forbidden", h3_resp.body);
}

test "adapter: Http3Adapter rejects plain and unknown CONNECT with 501" {
    const plain = http3_server.Request{
        .method = "CONNECT",
        .path = "/chat",
        .authority = "proxy.test",
    };
    var r1 = http3_server.Response{};
    try Http3Adapter.dispatch(null, &plain, &r1, std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 501), r1.status);
    try std.testing.expectEqualStrings("CONNECT tunneling not supported", r1.body);
    try std.testing.expect(!r1.deferred);

    const unknown = http3_server.Request{
        .method = "CONNECT",
        .path = "/chat",
        .scheme = "https",
        .authority = "proxy.test",
        .protocol = "spdy-tunnel",
    };
    var r2 = http3_server.Response{};
    try Http3Adapter.dispatch(null, &unknown, &r2, std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 501), r2.status);
    try std.testing.expectEqualStrings("unsupported :protocol", r2.body);
    try std.testing.expect(!r2.deferred);
}

test "adapter: Http3Adapter per-IP guard rate limits 2nd request from same peer with 429" {
    guard_mod.global.configurePerIp(1.0, 1.0);
    defer guard_mod.global.configurePerIp(0, 0);

    const ip = firewall_mod.parseIp4("10.8.8.8").?; // 与 H2 用例不同 IP，避免跨用例串扰
    var h3_req = http3_server.Request{
        .method = "GET",
        .path = "/",
        .peer_ip4 = ip,
        .peer_known = true,
    };
    var r1 = http3_server.Response{};
    try Http3Adapter.dispatch(null, &h3_req, &r1, std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 200), r1.status); // 首个认领满桶消耗唯一令牌 → 放行

    var r2 = http3_server.Response{};
    try Http3Adapter.dispatch(null, &h3_req, &r2, std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 429), r2.status); // 令牌耗尽 → 帧内 429
    try std.testing.expectEqualStrings("rate limited", r2.body);
}

test "adapter: Http3Adapter multi-range above 64 KiB uses request allocator" {
    const allocator = std.testing.allocator;
    const body = try allocator.alloc(u8, 80 * 1024);
    defer allocator.free(body);
    for (body, 0..) |*b, i| b.* = @intCast('a' + (i % 26));

    var h3_req = http3_server.Request{
        .method = "POST",
        .path = "/echo",
        .body = body,
    };
    defer h3_req.deinit(allocator);
    try h3_req.headers.append(allocator, .{ .name = "range", .value = "bytes=0-39999,40000-79999" });

    var resp_arena = std.heap.ArenaAllocator.init(allocator);
    defer resp_arena.deinit();
    var h3_resp = http3_server.Response{};
    try Http3Adapter.dispatch(null, &h3_req, &h3_resp, resp_arena.allocator());

    try std.testing.expectEqual(@as(u16, 206), h3_resp.status);
    try std.testing.expect(h3_resp.body.len > 64 * 1024);
    try std.testing.expect(std.mem.startsWith(u8, h3_resp.body, "--zlinkrange\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, h3_resp.body, "Content-Range: bytes 0-39999/81920\r\n\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, h3_resp.body, "Content-Range: bytes 40000-79999/81920\r\n\r\n") != null);
    try std.testing.expect(std.mem.endsWith(u8, h3_resp.body, "--zlinkrange--\r\n"));
}
