//! 编译期静态路由匹配与派发。
const std = @import("std");
const config_types = @import("../core/config_types.zig");
const ctx_mod = @import("../pipeline/context.zig");
const static_mod = @import("../handler/static.zig");
const proxy_mod = @import("../handler/proxy.zig");
const server_context = @import("../core/server_context.zig");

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
};

/// 编译期静态路由匹配函数（保留向后兼容）
/// 使用 Wyhash 对路径在编译期计算 hash，生成 switch 跳转表
pub fn matchRoute(comptime path: []const u8) HandlerFn {
    return comptime switch (std.hash.Wyhash.hash(0, path)) {
        std.hash.Wyhash.hash(0, "/") => &indexHandler,
        std.hash.Wyhash.hash(0, "/api/status") => &statusHandler,
        std.hash.Wyhash.hash(0, "/echo") => &echoHandler,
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

/// 进程级兼容入口：重渲染 server_context.global 的响应模板。
pub fn setAltSvcPort(port: u16) void {
    setAltSvcPortFor(&server_context.global, port);
}

/// 根路径 "/" 的处理器，返回 200 OK 并注入 Alt-Svc 头部
fn indexHandler(ctx: *ctx_mod.RequestContext) void {
    const msg = ctx.server_ctx.alt_svc.indexMsg();
    @memcpy(ctx.tx_buffer[0..msg.len], msg);
    ctx.tx_len = msg.len;
}

/// "/api/status" 的健康检查处理器并注入 Alt-Svc 头部
fn statusHandler(ctx: *ctx_mod.RequestContext) void {
    const msg = ctx.server_ctx.alt_svc.statusMsg();
    @memcpy(ctx.tx_buffer[0..msg.len], msg);
    ctx.tx_len = msg.len;
}

/// "/echo" 的回显处理器，保持与 HTTP/2、HTTP/3 统一语义
fn echoHandler(ctx: *ctx_mod.RequestContext) void {
    const body_str = if (ctx.body.len > 0) ctx.body else "echo";
    var line_buf: [128]u8 = undefined;
    const ka_str = if (ctx.keep_alive) "Connection: keep-alive\r\n" else "Connection: close\r\n";
    const head = std.fmt.bufPrint(&line_buf, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {d}\r\n{s}\r\n", .{ body_str.len, ka_str }) catch return;
    const total = head.len + body_str.len;
    if (total <= ctx.tx_buffer.len) {
        @memcpy(ctx.tx_buffer[0..head.len], head);
        @memcpy(ctx.tx_buffer[head.len..total], body_str);
        ctx.tx_len = total;
    }
}

/// 404 未找到处理器（接线点）：优先回退到静态文件服务。
/// StaticHandler 内部完成 路径遍历防护/查询串剥离/线程本地头部缓存，
/// 文件不存在时自行响应 404；静态根目录被显式禁用时退回旧式 404（带 Alt-Svc）。
fn notFoundHandler(ctx: *ctx_mod.RequestContext) void {
    // 仅对非空、以 '/' 开始的请求路径回退静态服务；空/畸形路径走旧式 404。
    // 防止把 "" 归一成 index.html 误发首页（曾触发 tx 越界 panic）。
    // P3 分发顺序（docs/08 §4）：精确路由 → [proxy] 前缀 → 静态回退 → 404。
    // beginProxy 仅置 .ProxyConnecting 态，建桥由 worker 异步驱动（P2 机制）。
    if (proxy_mod.routeMatchFor(ctx.server_ctx, ctx.path)) {
        proxy_mod.beginProxy(ctx);
        return;
    }
    const static_root = ctx.server_ctx.staticRoot();
    if (static_root.len > 0 and ctx.path.len > 0 and ctx.path[0] == '/') {
        static_mod.StaticHandler.handle(ctx, static_root);
        return;
    }
    const msg = ctx.server_ctx.alt_svc.notFoundMsg();
    @memcpy(ctx.tx_buffer[0..msg.len], msg);
    ctx.tx_len = msg.len;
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
    const h = std.hash.Wyhash.hash(0, p);
    switch (h) {
        std.hash.Wyhash.hash(0, "/") => {
            resp.status = 200;
            resp.body = "Hello Final";
        },
        std.hash.Wyhash.hash(0, "/api/status") => {
            resp.status = 200;
            resp.body = "UP-AND-OK";
        },
        std.hash.Wyhash.hash(0, "/echo") => {
            resp.status = 200;
            resp.body = if (req.body.len > 0) req.body else "echo";
        },
        else => {
            if (proxy_mod.routeMatchFor(server_ctx, p)) {
                resp.status = 502;
                resp.body = "Bad Gateway";
                return;
            }
            const static_root = server_ctx.staticRoot();
            if (static_root.len > 0 and p.len > 0 and p[0] == '/') {
                if (static_mod.StaticHandler.getFileDataFor(server_ctx, static_root, p)) |data| {
                    resp.status = 200;
                    resp.body = data;
                    resp.body_stable = true;
                    return;
                }
            }
            resp.status = 404;
            resp.body = "Not Found";
        },
    }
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
