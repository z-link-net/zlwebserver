//! 编译期静态路由匹配与派发。
const std = @import("std");
const config_types = @import("../core/config_types.zig");
const ctx_mod = @import("../pipeline/context.zig");
const h1_response = @import("../protocol/http1/response_write.zig");
const range_response = @import("../handler/range_response.zig");
const static_mod = @import("../handler/static.zig");
const static_meta = @import("../handler/static_meta.zig");
const runtime_compress = @import("../handler/runtime_compress.zig");
const redirects_mod = @import("../handler/redirects.zig");
const response_headers = @import("../handler/response_headers.zig");
const rewrites_mod = @import("../handler/rewrites.zig");
const metrics_mod = @import("../filter/metrics.zig");
const sites_mod = @import("../handler/sites.zig");
const dynamic_routes_mod = @import("dynamic_routes.zig");
const h2c_upgrade = @import("../protocol/http2/upgrade.zig");
const proxy_mod = @import("../handler/proxy.zig");
const http_error = @import("../core/http_error.zig");
const server_context = @import("../core/server_context.zig");
const h3_proxy_hook = @import("../core/h3_proxy_hook.zig");
const route_table_mod = @import("route_table.zig");

/// C 层 Comptime 特化：Wyhash 编译期静态路由匹配
/// 所有路由 hash 在编译期计算，运行时仅一次 switch 跳转
pub const HandlerFn = *const fn (ctx: *ctx_mod.RequestContext) void;

/// 路由表条目：编译期预计算的 hash → handler 映射
const RouteEntry = struct {
    hash: u64,
    handler: HandlerFn,
};

/// 编译期生成的路由表
/// 新增路由只需在此数组添加条目，无需修改 matchRouteByPath 逻辑
const route_table = [_]RouteEntry{
    .{ .hash = std.hash.Wyhash.hash(0, "/"), .handler = &indexHandler },
    .{ .hash = std.hash.Wyhash.hash(0, "/api/status"), .handler = &statusHandler },
    .{ .hash = std.hash.Wyhash.hash(0, "/echo"), .handler = &echoHandler },
    .{ .hash = std.hash.Wyhash.hash(0, "/api/trailers"), .handler = &trailersHandler },
};

/// 编译期静态路由匹配函数（保留向后兼容）
/// 使用 Wyhash 对路径在编译期计算 hash，生成 switch 跳转表
pub fn matchRoute(comptime path: []const u8) HandlerFn {
    return comptime switch (std.hash.Wyhash.hash(0, path)) {
        std.hash.Wyhash.hash(0, "/") => &indexHandler,
        std.hash.Wyhash.hash(0, "/api/status") => &statusHandler,
        std.hash.Wyhash.hash(0, "/echo") => &echoHandler,
        std.hash.Wyhash.hash(0, "/api/trailers") => &trailersHandler,
        else => &notFoundHandler,
    };
}

/// 表驱动路由匹配：运行时计算 path 的 hash，遍历路由表查找匹配
/// 相比 pipeline 中多次 std.mem.eql 字符串比较，仅需一次 hash 计算 + 线性扫描
/// 当路由表增大时可改为排序后二分查找或完美哈希
pub fn matchRouteByPath(path: []const u8) HandlerFn {
    const h = std.hash.Wyhash.hash(0, path);
    for (route_table) |entry| {
        if (entry.hash == h) return entry.handler;
    }
    return &notFoundHandler;
}

/// 按 QUIC 通告端口重渲染指定服务上下文的响应模板。
pub fn setAltSvcPortFor(server_ctx: *server_context.ServerContext, port: u16) void {
    server_ctx.alt_svc.setPort(port);
}

/// 按端口、ma 与 persist 策略重渲染指定服务上下文的 Alt-Svc 模板。
pub fn configureAltSvcFor(server_ctx: *server_context.ServerContext, port: u16, max_age_secs: u32, persist: bool) void {
    server_ctx.alt_svc.configure(port, max_age_secs, persist);
}

/// 进程级兼容入口：重渲染 server_context.global 的响应模板。
pub fn setAltSvcPort(port: u16) void {
    setAltSvcPortFor(&server_context.global, port);
}

const allow_root = "GET, HEAD, POST, OPTIONS";
const allow_status = "GET, HEAD, OPTIONS";
const allow_echo = "GET, HEAD, POST, OPTIONS";
const allow_trailers = "GET, HEAD, OPTIONS";

/// 根路径 "/" 的处理器，返回 200 OK 并注入 Alt-Svc 头部
fn indexHandler(ctx: *ctx_mod.RequestContext) void {
    if (writeH1BuiltinMethod(ctx, allow_root, true)) return;
    if (ctx.range.len > 0) {
        const alt = ctx.server_ctx.alt_svc.h3Value();
        var hdrs: [1]http_types.HeaderEntry = undefined;
        const hs: []const http_types.HeaderEntry = if (alt.len > 0) blk: {
            hdrs[0] = .{ .name = "Alt-Svc", .value = alt };
            break :blk hdrs[0..1];
        } else &.{};
        var res = http_types.HttpResponse{ .status = 200, .headers = hs, .body = "Hello Final" };
        range_response.applyRangeValueAlloc(ctx.arena.allocator(), ctx.range, &res);
        if (!h1_response.write(ctx, &res)) writeServerError(ctx);
        return;
    }
    const msg = ctx.server_ctx.alt_svc.indexMsg();
    @memcpy(ctx.tx_buffer[0..msg.len], msg);
    ctx.tx_len = msg.len;
}

/// "/api/status" 的健康检查处理器并注入 Alt-Svc 头部
fn statusHandler(ctx: *ctx_mod.RequestContext) void {
    if (writeH1BuiltinMethod(ctx, allow_status, false)) return;
    if (ctx.range.len > 0) {
        const alt = ctx.server_ctx.alt_svc.h3Value();
        var hdrs: [1]http_types.HeaderEntry = undefined;
        const hs: []const http_types.HeaderEntry = if (alt.len > 0) blk: {
            hdrs[0] = .{ .name = "Alt-Svc", .value = alt };
            break :blk hdrs[0..1];
        } else &.{};
        var res = http_types.HttpResponse{ .status = 200, .headers = hs, .body = "UP-AND-OK" };
        range_response.applyRangeValueAlloc(ctx.arena.allocator(), ctx.range, &res);
        if (!h1_response.write(ctx, &res)) writeServerError(ctx);
        return;
    }
    const msg = ctx.server_ctx.alt_svc.statusMsg();
    @memcpy(ctx.tx_buffer[0..msg.len], msg);
    ctx.tx_len = msg.len;
}

/// "/echo" 的回显处理器，保持与 HTTP/2、HTTP/3 统一语义
fn echoHandler(ctx: *ctx_mod.RequestContext) void {
    if (writeH1BuiltinMethod(ctx, allow_echo, true)) return;
    const body_str = if (ctx.body.len > 0) ctx.body else "echo";
    if (ctx.range.len > 0) {
        const hdrs = [_]http_types.HeaderEntry{.{ .name = "Content-Type", .value = "text/plain" }};
        var res = http_types.HttpResponse{ .status = 200, .headers = &hdrs, .body = body_str };
        range_response.applyRangeValueAlloc(ctx.arena.allocator(), ctx.range, &res);
        if (!h1_response.write(ctx, &res)) writeServerError(ctx);
        return;
    }
    var line_buf: [128]u8 = undefined;
    const ka_str = if (ctx.keep_alive) "Connection: keep-alive\r\n" else "Connection: close\r\n";
    const head = std.fmt.bufPrint(&line_buf, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {d}\r\n{s}\r\n", .{ body_str.len, ka_str }) catch return;
    const total = head.len + body_str.len;
    if (total <= ctx.tx_buffer.len) {
        @memcpy(ctx.tx_buffer[0..head.len], head);
        @memcpy(ctx.tx_buffer[head.len..total], body_str);
        ctx.tx_len = total;
        return;
    }
    // 大 body 超出 H1 tx 缓冲：头部留在 tx_buffer，body 走 tx_file_data 分片发送。
    // body 指向 rx 缓冲，生命周期持续到 finishResponse 的 resetForNextRequest。
    if (head.len > ctx.tx_buffer.len) {
        _ = http_error.write(ctx, .{ .status = 500, .close = true });
        return;
    }
    @memcpy(ctx.tx_buffer[0..head.len], head);
    ctx.tx_len = head.len;
    ctx.tx_file_data = body_str;
    ctx.tx_file_off = 0;
}

/// "/api/trailers" 的尾随头示例字段（H1 chunked trailer 段 / H2 trailing HEADERS）。
const demo_trailers = [_]http_types.HeaderEntry{
    .{ .name = "x-checksum", .value = "abc123" },
    .{ .name = "x-duration-ms", .value = "42" },
};

const demo_trailer_headers = [_]http_types.HeaderEntry{
    .{ .name = "content-type", .value = "text/plain" },
};

/// "/api/trailers"：演示业务响应 trailers 的生产路径（H1 走 chunked 尾块）。
fn trailersHandler(ctx: *ctx_mod.RequestContext) void {
    if (writeH1BuiltinMethod(ctx, allow_trailers, false)) return;
    var res = http_types.HttpResponse{
        .status = 200,
        .headers = &demo_trailer_headers,
        .body = "trailers-ok",
        .trailers = &demo_trailers,
    };
    if (ctx.range.len > 0) range_response.applyRangeValueAlloc(ctx.arena.allocator(), ctx.range, &res);
    if (!h1_response.write(ctx, &res)) writeServerError(ctx);
}

/// 404 未找到处理器（接线点）：优先回退到静态文件服务。
/// StaticHandler 内部完成 路径遍历防护/查询串剥离/线程本地头部缓存，
/// 文件不存在时自行响应 404；静态根目录被显式禁用时退回旧式 404（带 Alt-Svc）。
fn notFoundHandler(ctx: *ctx_mod.RequestContext) void {
    if (ctx.upgrade_h2c) {
        h2c_upgrade.beginH2c(ctx) catch {
            _ = http_error.write(ctx, .{ .status = 400, .close = true });
        };
        return;
    }
    // P2 观测：Prometheus 端点（默认关闭，命中即写出并返回）。
    if (metrics_mod.handleHttp(ctx)) return;
    if (dynamic_routes_mod.matchFor(ctx.server_ctx, ctx.path)) |route| {
        dynamic_routes_mod.dispatchH1(ctx, route);
        return;
    }
    // 仅对非空、以 '/' 开始的请求路径回退静态服务；空/畸形路径走旧式 404。
    // 防止把 "" 归一成 index.html 误发首页（曾触发 tx 越界 panic）。
    // P3 分发顺序（docs/08 §4）：精确路由 → [proxy] 前缀 → 静态回退 → 404。
    // beginProxy 仅置 .ProxyConnecting 态，建桥由 worker 异步驱动（P2 机制）。
    // P1 指令化：静态重定向优先于代理/静态回退。
    if (redirects_mod.matchFor(ctx.server_ctx, ctx.path)) |m| {
        writeRedirectH1(ctx, m, ctx.path);
        return;
    }
    if (route_table_mod.resolveProxyFor(ctx.server_ctx, ctx.host, ctx.path)) |location_idx| {
        ctx.location_idx = location_idx;
        if (@import("../handler/proxy_cache.zig").tryServeHit(ctx)) return;
        proxy_mod.beginProxy(ctx);
        return;
    }
    // 方法语义（P0）：OPTIONS（含 `OPTIONS *`）返回 Allow。
    if (std.mem.eql(u8, ctx.method, "OPTIONS")) {
        static_mod.StaticHandler.sendAllowOptions(ctx);
        return;
    }
    const static_root = sites_mod.rootForHost(ctx.server_ctx, ctx.host) orelse ctx.server_ctx.staticRoot();
    if (static_root.len > 0 and ctx.path.len > 0 and ctx.path[0] == '/') {
        // P1 指令化：静态查找前应用 [[rewrites]]（代理仍转发原始请求字节）。
        var rw_buf: [512]u8 = undefined;
        if (rewrites_mod.applyFor(ctx.server_ctx, ctx.path, &rw_buf)) |eff| {
            const saved = ctx.path;
            ctx.path = eff;
            static_mod.StaticHandler.handle(ctx, static_root);
            ctx.path = saved;
            return;
        }
        static_mod.StaticHandler.handle(ctx, static_root);
        return;
    }
    const msg = ctx.server_ctx.alt_svc.notFoundMsg();
    @memcpy(ctx.tx_buffer[0..msg.len], msg);
    ctx.tx_len = msg.len;
}

fn redirectReason(status: u16) []const u8 {
    return switch (status) {
        301 => "Moved Permanently",
        303 => "See Other",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        else => "Found",
    };
}

fn writeServerError(ctx: *ctx_mod.RequestContext) void {
    const msg = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    if (msg.len > ctx.tx_buffer.len) {
        ctx.tx_len = 0;
        return;
    }
    @memcpy(ctx.tx_buffer[0..msg.len], msg);
    ctx.tx_len = msg.len;
    ctx.keep_alive = false;
}

/// H1 静态重定向：Location = to + 命中前缀之后的路径（含查询串）。
fn writeRedirectH1(ctx: *ctx_mod.RequestContext, m: redirects_mod.Match, path: []const u8) void {
    const suffix = if (path.len > m.prefix_len) path[m.prefix_len..] else "";
    var buf: [1024]u8 = undefined; // allow-hardcoded: 重定向响应栈上限
    const text = std.fmt.bufPrint(&buf, "HTTP/1.1 {d} {s}\r\nLocation: {s}{s}\r\nContent-Length: 0\r\nConnection: {s}\r\n\r\n", .{
        m.status, redirectReason(m.status), m.to, suffix, if (ctx.keep_alive) "keep-alive" else "close",
    }) catch {
        writeServerError(ctx);
        return;
    };
    if (text.len > ctx.tx_buffer.len) {
        writeServerError(ctx);
        return;
    }
    @memcpy(ctx.tx_buffer[0..text.len], text);
    ctx.tx_len = text.len;
}

test "router_gen: matchRouteByPath dispatches root" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var rx_storage: [64]u8 = undefined;
    var tx_storage: [256]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 1,
        .arena = arena,
        .rx_buffer = rx_storage[0..],
        .tx_buffer = tx_storage[0..],
    };
    defer ctx.deinit();

    const handler = matchRouteByPath("/");
    handler(&ctx);
    try std.testing.expect(std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "Hello Final") != null);
}

test "router_gen: matchRouteByPath dispatches api status" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var rx_storage: [64]u8 = undefined;
    var tx_storage: [256]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 2,
        .arena = arena,
        .rx_buffer = rx_storage[0..],
        .tx_buffer = tx_storage[0..],
    };
    defer ctx.deinit();

    const handler = matchRouteByPath("/api/status");
    handler(&ctx);
    try std.testing.expect(std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "UP-AND-OK") != null);
}

test "router_gen: /api/trailers emits chunked trailer section on H1" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var rx_storage: [64]u8 = undefined;
    var tx_storage: [256]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 3,
        .arena = arena,
        .rx_buffer = rx_storage[0..],
        .tx_buffer = tx_storage[0..],
    };
    defer ctx.deinit();

    matchRouteByPath("/api/trailers")(&ctx);
    const wire = ctx.tx_buffer[0..ctx.tx_len];
    try std.testing.expect(std.mem.indexOf(u8, wire, "Transfer-Encoding: chunked\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire, "\r\nb\r\ntrailers-ok\r\n0\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire, "x-checksum: abc123\r\n") != null);
    try std.testing.expect(std.mem.endsWith(u8, wire, "\r\n\r\n"));
}

test "router_gen: /api/trailers response carries trailers for H2/H3 unified path" {
    var req = http_types.HttpRequest{ .method = .GET, .uri = "/api/trailers", .version = .http2 };
    var res = http_types.HttpResponse{};
    dispatchUnifiedFor(&server_context.global, &req, &res);
    try std.testing.expectEqual(@as(u16, 200), res.status);
    try std.testing.expectEqualStrings("trailers-ok", res.body);
    try std.testing.expectEqual(@as(usize, 2), res.trailers.len);
    try std.testing.expectEqualStrings("x-checksum", res.trailers[0].name);
}

test "router_gen: matchRouteByPath dispatches echo" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var rx_storage: [64]u8 = undefined;
    var tx_storage: [256]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 3,
        .arena = arena,
        .rx_buffer = rx_storage[0..],
        .tx_buffer = tx_storage[0..],
        .body = "pong",
    };
    defer ctx.deinit();

    const handler = matchRouteByPath("/echo");
    handler(&ctx);
    try std.testing.expect(std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "pong") != null);
}

test "router_gen: echo body larger than tx buffer streams via tx_file_data" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var rx_storage: [64]u8 = undefined;
    var tx_storage: [128]u8 = undefined;
    const payload = "x" ** 256;
    var ctx = ctx_mod.RequestContext{
        .id = 4,
        .arena = arena,
        .rx_buffer = rx_storage[0..],
        .tx_buffer = tx_storage[0..],
        .body = payload,
        .keep_alive = true,
    };
    defer ctx.deinit();

    const handler = matchRouteByPath("/echo");
    handler(&ctx);
    try std.testing.expect(std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "Content-Length: 256") != null);
    try std.testing.expectEqualStrings(payload, ctx.tx_file_data);
    try std.testing.expectEqual(@as(usize, 0), ctx.tx_file_off);
    try std.testing.expect(ctx.keep_alive);
}

test "router_gen: matchRouteByPath returns 404 for unknown" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var rx_storage: [64]u8 = undefined;
    var tx_storage: [256]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 3,
        .arena = arena,
        .rx_buffer = rx_storage[0..],
        .tx_buffer = tx_storage[0..],
    };
    defer ctx.deinit();

    ctx.path = "/unknown/path";
    const handler = matchRouteByPath(ctx.path);
    handler(&ctx);
    try std.testing.expect(std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "404") != null);
}

test "router_gen: matchRouteByPath matches comptime matchRoute" {
    try std.testing.expectEqual(matchRoute("/"), matchRouteByPath("/"));
    try std.testing.expectEqual(matchRoute("/api/status"), matchRouteByPath("/api/status"));
    try std.testing.expectEqual(matchRoute("/__not_found__"), matchRouteByPath("/__not_found__"));
}

test "router_gen: notFound handler falls back to static serving (wired)" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx_storage: [64]u8 = undefined;
    var tx_storage: [4096]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 20,
        .arena = arena,
        .rx_buffer = rx_storage[0..],
        .tx_buffer = tx_storage[0..],
    };
    defer ctx.deinit();
    // www/style.css 为仓库自带静态资源；未注册路由，应经 notFound 回退命中静态服务
    ctx.path = "/style.css";
    const handler = matchRouteByPath(ctx.path);
    handler(&ctx);
    try std.testing.expect(std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "200 OK") != null);
    try std.testing.expect(std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "text/css") != null);
}

test "router_gen: static fallback strips query string from path" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx_storage: [64]u8 = undefined;
    var tx_storage: [4096]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 21,
        .arena = arena,
        .rx_buffer = rx_storage[0..],
        .tx_buffer = tx_storage[0..],
    };
    defer ctx.deinit();
    ctx.path = "/style.css?v=17";
    const handler = matchRouteByPath(ctx.path);
    handler(&ctx);
    try std.testing.expect(std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "200 OK") != null);
}

test "router_gen: static fallback still 404s missing and traversal paths" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx_storage: [64]u8 = undefined;
    var tx_storage: [4096]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 22,
        .arena = arena,
        .rx_buffer = rx_storage[0..],
        .tx_buffer = tx_storage[0..],
    };
    defer ctx.deinit();
    ctx.path = "/definitely_missing_file.zzz";
    matchRouteByPath(ctx.path)(&ctx);
    try std.testing.expect(std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "404") != null);

    ctx.tx_len = 0;
    ctx.path = "/../zlwebserver.toml";
    matchRouteByPath(ctx.path)(&ctx);
    try std.testing.expect(std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "404") != null);
    try std.testing.expect(std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "port") == null);
}

const http_types = @import("../core/http_types.zig");

pub const UnifiedHandlerFn = *const fn (req: *const http_types.HttpRequest, resp: *http_types.HttpResponse) void;

pub fn dispatchUnified(req: *const http_types.HttpRequest, resp: *http_types.HttpResponse) void {
    dispatchUnifiedFor(&server_context.global, req, resp);
}

pub fn dispatchUnifiedFor(server_ctx: *server_context.ServerContext, req: *const http_types.HttpRequest, resp: *http_types.HttpResponse) void {
    const p = req.path();
    // RFC 9220 扩展 CONNECT(websocket)：隧道请求不按内置路由/静态回退处理，
    // 必须与普通代理使用同一启用/前缀/站点授权谓词。
    if (req.version == .http3 and req.ws) {
        const resolved = route_table_mod.resolveProxyFor(server_ctx, req.host() orelse "", p) orelse {
            resp.status = 403;
            resp.body = "websocket proxy not allowed";
            return;
        };
        if (h3_proxy_hook.active()) |host| {
            if (host.enqueue(host.worker, .{
                .conn_cid = req.h3_conn_cid,
                .conn_cid_len = req.h3_conn_cid_len,
                .stream_id = req.h3_stream_id,
                .method = req.method.asString(),
                .path = req.uri,
                .authority = req.host() orelse "",
                .headers = req.headers.entries,
                .body = req.body,
                .trailers = req.trailers,
                .ws = true,
                .location_idx = resolved,
                .table_gen = server_ctx.tablesGeneration(),
                .peer_ip4 = req.peer_ip4,
                .peer_ip6 = req.peer_ip6,
                .peer_is_v6 = req.peer_is_v6,
                .peer_known = req.peer_known,
                .scheme = if (req.scheme.len > 0) req.scheme else "https",
            })) {
                resp.defer_response = true;
                resp.tunnel = true;
                return;
            }
        }
        resp.status = 502;
        resp.body = "Bad Gateway";
        return;
    }
    const h = std.hash.Wyhash.hash(0, p);
    switch (h) {
        std.hash.Wyhash.hash(0, "/") => {
            if (guardBuiltinMethod(req, resp, allow_root, true)) return;
            resp.status = 200;
            resp.body = "Hello Final";
        },
        std.hash.Wyhash.hash(0, "/api/status") => {
            if (guardBuiltinMethod(req, resp, allow_status, false)) return;
            resp.status = 200;
            resp.body = "UP-AND-OK";
        },
        std.hash.Wyhash.hash(0, "/echo") => {
            if (guardBuiltinMethod(req, resp, allow_echo, true)) return;
            resp.status = 200;
            resp.body = if (req.body.len > 0) req.body else "echo";
        },
        std.hash.Wyhash.hash(0, "/api/trailers") => {
            if (guardBuiltinMethod(req, resp, allow_trailers, false)) return;
            resp.status = 200;
            resp.body = "trailers-ok";
            resp.headers = &demo_trailer_headers;
            resp.trailers = &demo_trailers;
        },
        else => {
            if (dynamic_routes_mod.matchFor(server_ctx, p)) |route| {
                dynamic_routes_mod.dispatchUnified(route, resp);
                return;
            }
            // P1 指令化：静态重定向优先于代理/静态回退。
            if (redirects_mod.matchFor(server_ctx, p)) |m| {
                const suffix = if (p.len > m.prefix_len) p[m.prefix_len..] else "";
                const loc = std.fmt.bufPrint(&g_redirect_loc, "{s}{s}", .{ m.to, suffix }) catch "";
                g_redirect_hdr[0] = .{ .name = "location", .value = loc };
                resp.status = m.status;
                resp.body = "";
                resp.headers = g_redirect_hdr[0..1];
                return;
            }
            if (route_table_mod.resolveProxyFor(server_ctx, req.host() orelse "", p)) |location_idx| {
                if (req.version == .http3) {
                    if (h3_proxy_hook.active()) |host| {
                        if (host.enqueue(host.worker, .{
                            .conn_cid = req.h3_conn_cid,
                            .conn_cid_len = req.h3_conn_cid_len,
                            .stream_id = req.h3_stream_id,
                            .method = req.method.asString(),
                            .path = req.uri,
                            .authority = req.host() orelse "",
                            .headers = req.headers.entries,
                            .body = req.body,
                            .trailers = req.trailers,
                            .ws = req.ws,
                            .location_idx = location_idx,
                            .table_gen = server_ctx.tablesGeneration(),
                            .peer_ip4 = req.peer_ip4,
                            .peer_ip6 = req.peer_ip6,
                            .peer_is_v6 = req.peer_is_v6,
                            .peer_known = req.peer_known,
                            .scheme = if (req.scheme.len > 0) req.scheme else "https",
                        })) {
                            resp.defer_response = true;
                            resp.tunnel = req.ws;
                            return;
                        }
                    }
                }
                resp.status = 502;
                resp.body = "Bad Gateway";
                return;
            }
            // 方法语义 + 静态回退（P0）：OPTIONS→204、静态非 GET/HEAD→405、
            // 命中条件请求→304，其余按静态文件返回。
            const static_root = sites_mod.rootForHost(server_ctx, req.host() orelse "") orelse server_ctx.staticRoot();
            if (static_root.len > 0 and p.len > 0 and p[0] == '/') {
                switch (req.method) {
                    .OPTIONS => {
                        resp.status = 204;
                        resp.body = "";
                        fillAllowHeaders(resp, false);
                        return;
                    },
                    .GET, .HEAD => {},
                    else => {
                        resp.status = 405;
                        resp.body = "Method Not Allowed";
                        fillAllowHeaders(resp, true);
                        return;
                    },
                }
                // P1 指令化：静态查找前应用 [[rewrites]]（代理仍用原始路径）。
                var rw_buf: [512]u8 = undefined;
                const sp = rewrites_mod.applyFor(server_ctx, p, &rw_buf) orelse p;
                if (static_mod.StaticHandler.getFileMetaVariantFor(server_ctx, static_root, sp, req.headers.get("accept-encoding") orelse "")) |variant| {
                    const meta = variant.meta;
                    // 运行期压缩（sidecar 未命中兜底）：正文落线程本地缓冲，长度参与
                    // ETag，故 gzip 表示与 identity 表示的校验器不同；此时必须置
                    // body_stable=false，由 H2/H3 在本次调用内拷贝走缓冲。
                    const accept = req.headers.get("accept-encoding") orelse "";
                    const encoded = if (variant.coding.len == 0)
                        runtime_compress.encodeShared(server_ctx, .{
                            .accept_encoding = accept,
                            .mime = static_mod.StaticHandler.getMimeType(sp),
                            .size = meta.size,
                            .has_range = req.headers.get("range") != null,
                            .key = .{ .ptr = @intFromPtr(meta.data.ptr), .size = meta.size, .mtime = meta.mtime },
                        }, meta.data[0..meta.size])
                    else
                        null;
                    const body_meta: static_mod.StaticHandler.FileMeta = if (encoded) |g|
                        .{ .data = g.data, .size = g.data.len, .mtime = meta.mtime }
                    else
                        meta;
                    const coding = if (encoded) |g| g.coding else variant.coding;
                    var etag_buf: [64]u8 = undefined;
                    const etag = static_meta.makeEtag(body_meta.mtime, body_meta.size, &etag_buf);
                    const mtime_secs: i64 = @intCast(@divFloor(body_meta.mtime, std.time.ns_per_s));
                    if (requestNotModified(req, etag, mtime_secs)) {
                        resp.status = 304;
                        resp.body = "";
                        fillStaticHeaders(server_ctx, resp, sp, body_meta, false, 0, "", coding);
                        return;
                    }
                    // 单段 Range（H2/H3 与 H1 语义一致）：206/416，否则整文件 200。
                    // 注意：编码变体下 Range 作用于所选（压缩后）表示。
                    var status: u16 = 200;
                    var body: []const u8 = body_meta.data[0..body_meta.size];
                    var content_length: usize = body_meta.size;
                    var content_range: []const u8 = "";
                    if (req.headers.get("range")) |range_val| {
                        switch (static_meta.parseRange(range_val, body_meta.size)) {
                            .none => {},
                            .unsatisfiable => {
                                const cr = std.fmt.bufPrint(&g_static_cr, "bytes */{d}", .{body_meta.size}) catch "";
                                resp.status = 416;
                                resp.body = "";
                                fillStaticHeaders(server_ctx, resp, sp, body_meta, false, 0, cr, coding);
                                return;
                            },
                            .satisfiable => |r| {
                                status = 206;
                                body = body_meta.data[r.start..r.end_exclusive];
                                content_length = r.end_exclusive - r.start;
                                content_range = std.fmt.bufPrint(&g_static_cr, "bytes {d}-{d}/{d}", .{ r.start, r.end_exclusive - 1, body_meta.size }) catch "";
                            },
                        }
                    }
                    resp.status = status;
                    resp.body = body;
                    // 运行期压缩缓冲只在本线程存活到下一次压缩，不能跨事件等待流控。
                    resp.body_stable = encoded == null;
                    fillStaticHeaders(server_ctx, resp, sp, body_meta, true, content_length, content_range, coding);
                    return;
                }
            }
            resp.status = 404;
            resp.body = "Not Found";
        },
    }
}

/// 统一请求的条件请求判定（H2/H3）：If-None-Match 优先，其次 If-Modified-Since。
fn requestNotModified(req: *const http_types.HttpRequest, etag: []const u8, mtime_secs: i64) bool {
    if (req.headers.get("if-none-match")) |inm| return static_meta.ifNoneMatchMatches(inm, etag);
    if (req.headers.get("if-modified-since")) |ims| {
        if (static_meta.parseHttpDate(ims)) |ims_parts| {
            return static_meta.notModifiedSince(static_meta.partsFromEpoch(mtime_secs), ims_parts);
        }
    }
    return false;
}

// 统一响应头缓冲：threadlocal，dispatch 同步消费（H3 adapter 立即拷贝；H2 忽略）。
threadlocal var g_static_hdr_entries: [32]http_types.HeaderEntry = undefined;
threadlocal var g_static_date: [29]u8 = undefined;
threadlocal var g_static_lm: [29]u8 = undefined;
threadlocal var g_static_etag: [64]u8 = undefined;
threadlocal var g_static_cc: [48]u8 = undefined;
threadlocal var g_static_cl: [24]u8 = undefined;
threadlocal var g_static_cr: [64]u8 = undefined;
threadlocal var g_redirect_loc: [1024]u8 = undefined; // allow-hardcoded: 重定向 Location 栈上限
threadlocal var g_redirect_hdr: [1]http_types.HeaderEntry = undefined;

fn nowSecsRouter() i64 {
    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.REALTIME, &ts);
    return ts.sec;
}

/// 为统一静态响应构造 ETag/Last-Modified/Date/Server/Vary 等头（H2/H3 均会编码发送）。
/// `content_length` 为本次响应的实体长度（206 时为区间长度）；`content_range` 非空时追加。
fn fillStaticHeaders(
    server_ctx: *server_context.ServerContext,
    resp: *http_types.HttpResponse,
    path: []const u8,
    meta: static_mod.StaticHandler.FileMeta,
    include_entity: bool,
    content_length: usize,
    content_range: []const u8,
    content_encoding: []const u8,
) void {
    var n: usize = 0;
    const date = static_meta.formatHttpDateCached(nowSecsRouter(), &g_static_date);
    const mtime_secs: i64 = @intCast(@divFloor(meta.mtime, std.time.ns_per_s));
    const lm = static_meta.formatHttpDate(mtime_secs, &g_static_lm);
    const etag = static_meta.makeEtag(meta.mtime, meta.size, &g_static_etag);
    const cc = std.fmt.bufPrint(&g_static_cc, "public, max-age={d}", .{server_ctx.staticCacheMaxAgeSecs()}) catch "";
    const cl = std.fmt.bufPrint(&g_static_cl, "{d}", .{content_length}) catch "";
    if (include_entity) {
        g_static_hdr_entries[n] = .{ .name = "content-type", .value = static_mod.StaticHandler.getMimeType(path) };
        n += 1;
        g_static_hdr_entries[n] = .{ .name = "content-length", .value = cl };
        n += 1;
        if (content_encoding.len != 0) {
            g_static_hdr_entries[n] = .{ .name = "content-encoding", .value = content_encoding };
            n += 1;
        }
    }
    if (content_range.len != 0) {
        g_static_hdr_entries[n] = .{ .name = "content-range", .value = content_range };
        n += 1;
    }
    g_static_hdr_entries[n] = .{ .name = "date", .value = date };
    n += 1;
    g_static_hdr_entries[n] = .{ .name = "server", .value = "zlwebserver" };
    n += 1;
    g_static_hdr_entries[n] = .{ .name = "etag", .value = etag };
    n += 1;
    g_static_hdr_entries[n] = .{ .name = "last-modified", .value = lm };
    n += 1;
    g_static_hdr_entries[n] = .{ .name = "cache-control", .value = cc };
    n += 1;
    g_static_hdr_entries[n] = .{ .name = "accept-ranges", .value = "bytes" };
    n += 1;
    g_static_hdr_entries[n] = .{ .name = "vary", .value = "Accept-Encoding" };
    n += 1;
    g_static_hdr_entries[n] = .{ .name = "alt-svc", .value = server_ctx.alt_svc.h3Value() };
    n += 1;
    // [[headers]] 静态响应头注入（按请求路径前缀匹配）。
    for (response_headers.rulesFor(server_ctx)) |r| {
        if (!response_headers.pathMatches(path, r.match)) continue;
        if (n >= g_static_hdr_entries.len) break;
        g_static_hdr_entries[n] = .{ .name = r.name, .value = r.value };
        n += 1;
    }
    resp.headers = g_static_hdr_entries[0..n];
}

/// OPTIONS / 405 的 Allow 头。
fn fillAllowHeaders(resp: *http_types.HttpResponse, include_content_type: bool) void {
    fillAllowHeadersValue(resp, static_mod.allow_methods, include_content_type);
}

fn fillAllowHeadersValue(resp: *http_types.HttpResponse, allow: []const u8, include_content_type: bool) void {
    g_static_hdr_entries[0] = .{ .name = "allow", .value = allow };
    if (include_content_type) {
        g_static_hdr_entries[1] = .{ .name = "content-type", .value = "text/plain" };
        resp.headers = g_static_hdr_entries[0..2];
    } else {
        resp.headers = g_static_hdr_entries[0..1];
    }
}

/// 内置路由方法守卫：返回 true 表示已写出 OPTIONS/405 响应。
fn guardBuiltinMethod(
    req: *const http_types.HttpRequest,
    resp: *http_types.HttpResponse,
    allow: []const u8,
    allow_post: bool,
) bool {
    switch (req.method) {
        .OPTIONS => {
            resp.status = 204;
            resp.body = "";
            resp.headers = &.{};
            fillAllowHeadersValue(resp, allow, false);
            return true;
        },
        .GET, .HEAD => return false,
        .POST => {
            if (allow_post) return false;
        },
        else => {},
    }
    resp.status = 405;
    resp.body = "Method Not Allowed";
    fillAllowHeadersValue(resp, allow, true);
    return true;
}

/// H1 内置路由方法守卫：返回 true 表示已写出 OPTIONS/405 响应。
fn writeH1BuiltinMethod(ctx: *ctx_mod.RequestContext, allow: []const u8, allow_post: bool) bool {
    const method = if (ctx.method.len == 0) "GET" else ctx.method;
    if (std.mem.eql(u8, method, "OPTIONS")) {
        const hdrs = [_]http_types.HeaderEntry{.{ .name = "Allow", .value = allow }};
        var res = http_types.HttpResponse{ .status = 204, .headers = &hdrs };
        if (!h1_response.write(ctx, &res)) writeServerError(ctx);
        return true;
    }
    const allowed = std.mem.eql(u8, method, "GET") or std.mem.eql(u8, method, "HEAD") or
        (allow_post and std.mem.eql(u8, method, "POST"));
    if (allowed) return false;
    const hdrs = [_]http_types.HeaderEntry{
        .{ .name = "Allow", .value = allow },
        .{ .name = "Content-Type", .value = "text/plain" },
    };
    var res = http_types.HttpResponse{ .status = 405, .headers = &hdrs, .body = "Method Not Allowed" };
    if (!h1_response.write(ctx, &res)) writeServerError(ctx);
    return true;
}

test "router_gen: dispatchUnified routes correctly" {
    var req = http_types.HttpRequest{
        .method = .GET,
        .uri = "/",
        .version = .http2,
        .stream_id = 1,
    };
    var resp = http_types.HttpResponse{};
    dispatchUnified(&req, &resp);
    try std.testing.expectEqual(@as(u16, 200), resp.status);
    try std.testing.expectEqualStrings("Hello Final", resp.body);

    req.uri = "/api/status";
    dispatchUnified(&req, &resp);
    try std.testing.expectEqual(@as(u16, 200), resp.status);
    try std.testing.expectEqualStrings("UP-AND-OK", resp.body);

    req.uri = "/echo";
    req.body = "hello echo";
    dispatchUnified(&req, &resp);
    try std.testing.expectEqual(@as(u16, 200), resp.status);
    try std.testing.expectEqualStrings("hello echo", resp.body);

    req.uri = "/non-existent";
    req.body = "";
    dispatchUnified(&req, &resp);
    try std.testing.expectEqual(@as(u16, 404), resp.status);
}

test "router_gen: built-in route method semantics across H1 and unified paths" {
    var req = http_types.HttpRequest{ .method = .POST, .uri = "/", .version = .http2 };
    var resp = http_types.HttpResponse{};
    dispatchUnifiedFor(&server_context.global, &req, &resp);
    try std.testing.expectEqual(@as(u16, 200), resp.status);
    try std.testing.expectEqualStrings("Hello Final", resp.body);

    req.method = .PUT;
    resp = .{};
    dispatchUnifiedFor(&server_context.global, &req, &resp);
    try std.testing.expectEqual(@as(u16, 405), resp.status);
    try std.testing.expectEqualStrings("allow", resp.headers[0].name);
    try std.testing.expectEqualStrings(allow_root, resp.headers[0].value);

    req.uri = "/api/status";
    req.method = .POST;
    resp = .{};
    dispatchUnifiedFor(&server_context.global, &req, &resp);
    try std.testing.expectEqual(@as(u16, 405), resp.status);
    try std.testing.expectEqualStrings(allow_status, resp.headers[0].value);

    req.method = .OPTIONS;
    resp = .{};
    dispatchUnifiedFor(&server_context.global, &req, &resp);
    try std.testing.expectEqual(@as(u16, 204), resp.status);
    try std.testing.expectEqualStrings(allow_status, resp.headers[0].value);

    req.uri = "/echo";
    req.method = .POST;
    req.body = "echo-body";
    resp = .{};
    dispatchUnifiedFor(&server_context.global, &req, &resp);
    try std.testing.expectEqual(@as(u16, 200), resp.status);
    try std.testing.expectEqualStrings("echo-body", resp.body);

    req.method = .OPTIONS;
    resp = .{};
    dispatchUnifiedFor(&server_context.global, &req, &resp);
    try std.testing.expectEqual(@as(u16, 204), resp.status);
    try std.testing.expectEqualStrings(allow_echo, resp.headers[0].value);

    req.uri = "/api/trailers";
    req.method = .DELETE;
    resp = .{};
    dispatchUnifiedFor(&server_context.global, &req, &resp);
    try std.testing.expectEqual(@as(u16, 405), resp.status);
    try std.testing.expectEqualStrings(allow_trailers, resp.headers[0].value);

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var rx: [64]u8 = undefined;
    var tx: [512]u8 = undefined;
    var ctx = ctx_mod.RequestContext{ .id = 9, .arena = arena, .rx_buffer = rx[0..], .tx_buffer = tx[0..] };
    defer ctx.deinit();

    ctx.path = "/";
    ctx.method = "POST";
    matchRouteByPath(ctx.path)(&ctx);
    try std.testing.expect(std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "Hello Final") != null);

    ctx.resetForNextRequest();
    ctx.path = "/api/status";
    ctx.method = "PUT";
    matchRouteByPath(ctx.path)(&ctx);
    try std.testing.expect(std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "405 Method Not Allowed") != null);
    try std.testing.expect(std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "Allow: GET, HEAD, OPTIONS") != null);

    ctx.resetForNextRequest();
    ctx.path = "/echo";
    ctx.method = "OPTIONS";
    matchRouteByPath(ctx.path)(&ctx);
    try std.testing.expect(std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "204 No Content") != null);
    try std.testing.expect(std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "Allow: GET, HEAD, POST, OPTIONS") != null);
}

test "router_gen: P4 分发顺序红线：精确路由 > [proxy] 前缀 > 静态/404" {
    proxy_mod.resetProxyConfigForTest();
    proxy_mod.resetUpstreamsForTest();
    defer proxy_mod.resetProxyConfigForTest();
    defer proxy_mod.resetUpstreamsForTest();
    proxy_mod.configureProxy(true, "/api");
    _ = proxy_mod.addUpstream("127.0.0.1", 9999);

    // 1) 精确路由优先于代理前缀：/api/status 命中注册路由，绝不进 notFound 的 routeMatch 分支
    {
        var rx: [16]u8 = undefined;
        var tx: [256]u8 = undefined;
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        var ctx = ctx_mod.RequestContext{ .id = 30, .arena = arena, .rx_buffer = rx[0..], .tx_buffer = tx[0..], .path = "/api/status" };
        defer ctx.deinit();
        matchRouteByPath(ctx.path)(&ctx);
        try std.testing.expect(std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "UP-AND-OK") != null);
        try std.testing.expectEqual(ctx_mod.ConnectionState.ReadRxBuffer, ctx.state);
    }

    // 2) 代理前缀命中：/api/users → notFound → routeMatch 真 → beginProxy（置 .ProxyConnecting）
    {
        var rx: [16]u8 = undefined;
        var tx: [256]u8 = undefined;
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        var ctx = ctx_mod.RequestContext{ .id = 31, .arena = arena, .rx_buffer = rx[0..], .tx_buffer = tx[0..], .path = "/api/users" };
        defer ctx.deinit();
        matchRouteByPath(ctx.path)(&ctx);
        try std.testing.expectEqual(ctx_mod.ConnectionState.ProxyConnecting, ctx.state);
    }

    // 3) 段边界防劫持：/apifile 不命中 /api 前缀 → 回落静态/404，状态保持非桥态
    {
        var rx: [16]u8 = undefined;
        var tx: [4096]u8 = undefined;
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        var ctx = ctx_mod.RequestContext{ .id = 32, .arena = arena, .rx_buffer = rx[0..], .tx_buffer = tx[0..], .path = "/apifile" };
        defer ctx.deinit();
        matchRouteByPath(ctx.path)(&ctx);
        try std.testing.expectEqual(ctx_mod.ConnectionState.ReadRxBuffer, ctx.state);
    }
}
