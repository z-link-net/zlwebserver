//! 反向代理测试。
// ============================================================================
// 反向代理测试（Proxy Tests）
//
// 自 handler/proxy.zig 拆分（2026-12-05）：测试独立文件，经代理门面调用
// 公开 API；main.zig 的匿名 test 聚合显式 import 本文件以纳入测试图。
// ============================================================================
const std = @import("std");
const proxy = @import("proxy.zig");
const proxy_sticky = @import("proxy_sticky.zig");
const proxy_retry = @import("proxy_retry.zig");
const server_context = @import("../core/server_context.zig");
const sites_mod = @import("sites.zig");
const ctx_mod = @import("../pipeline/context.zig");
const swallowed = @import("../core/swallowed.zig");

const max_upstreams = proxy.max_upstreams;
const UpstreamProtocol = proxy.UpstreamProtocol;
const IpFamily = proxy.IpFamily;
const resetUpstreamsForTest = proxy.resetUpstreamsForTest;
const resetUpstreamsForTestFor = proxy.resetUpstreamsForTestFor;
const addUpstream = proxy.addUpstream;
const addUpstreamWithProto = proxy.addUpstreamWithProto;
const addUpstreamWithProtoTlsFor = proxy.addUpstreamWithProtoTlsFor;
const addUpstreamWithProtoTlsH2For = proxy.addUpstreamWithProtoTlsH2For;
const upstreamAt = proxy.upstreamAt;
const upstreamAtFor = proxy.upstreamAtFor;
const upstreamCount = proxy.upstreamCount;
const selectNode = proxy.selectNode;
const beginProxy = proxy.beginProxy;
const write502 = proxy.write502;
const resetProxyConfigForTest = proxy.resetProxyConfigForTest;
const routeMatch = proxy.routeMatch;
const isEnabled = proxy.isEnabled;
const configureProxy = proxy.configureProxy;
const setParams = proxy.setParams;
const params = proxy.params;
const captureRequestIfProxied = proxy.captureRequestIfProxied;
const resolveDnsIpv4 = proxy.resolveDnsIpv4;
const resolveDnsIpv6 = proxy.resolveDnsIpv6;
const resolveDnsDual = proxy.resolveDnsDual;
const parseIpv6 = proxy.parseIpv6;

test "proxy: upstream registry isolates server contexts" {
    var a = server_context.ServerContext{};
    var b = server_context.ServerContext{};
    proxy.resetUpstreamsForTestFor(&a);
    proxy.resetUpstreamsForTestFor(&b);
    defer {
        proxy.resetUpstreamsForTestFor(&a);
        proxy.resetUpstreamsForTestFor(&b);
    }

    try std.testing.expect(proxy.addUpstreamWithProtoFor(&a, .tcp, "127.0.0.1", 8080));
    try std.testing.expectEqual(@as(usize, 1), proxy.upstreamCountFor(&a));
    try std.testing.expectEqual(@as(usize, 0), proxy.upstreamCountFor(&b));
    try std.testing.expect(proxy.upstreamAtFor(&a, 0) != null);
    try std.testing.expect(proxy.upstreamAtFor(&b, 0) == null);
}

test "proxy: proxy addUpstream 静态拷贝与容量上限" {
    resetUpstreamsForTest();
    defer resetUpstreamsForTest();
    var host: [8]u8 = .{ '1', '0', '.', '0', '.', '0', '.', '1' };
    try std.testing.expect(addUpstream(host[0..], 8080));
    host[0] = '9'; // 源缓冲改写不影响快照（拷贝语义）
    try std.testing.expectEqualSlices(u8, "10.0.0.1", upstreamAt(0).?.host);
    try std.testing.expectEqual(@as(usize, 1), upstreamCount());
    try std.testing.expect(!addUpstream("", 80)); // 空 host 拒绝
    // 容量灌满后拒绝
    var i: usize = 1;
    while (i < max_upstreams) : (i += 1) {
        _ = addUpstream("10.0.0.1", 1);
    }
    try std.testing.expectEqual(max_upstreams, upstreamCount());
    try std.testing.expect(!addUpstream("overflow", 1));
}

test "proxy: proxy addUpstreamWithProto 支持多协议与 DNS 缓存" {
    resetUpstreamsForTest();
    defer resetUpstreamsForTest();
    try std.testing.expect(addUpstreamWithProto(.unix_stream, "/tmp/app.sock", 0));
    try std.testing.expect(addUpstreamWithProto(.udp, "127.0.0.1", 5353));
    try std.testing.expect(addUpstreamWithProto(.tcp, "localhost", 8080));

    try std.testing.expectEqual(UpstreamProtocol.unix_stream, upstreamAt(0).?.proto);
    try std.testing.expectEqualStrings("/tmp/app.sock", upstreamAt(0).?.host);
    try std.testing.expectEqual(@as(u16, 0), upstreamAt(0).?.port);

    try std.testing.expectEqual(UpstreamProtocol.udp, upstreamAt(1).?.proto);
    try std.testing.expectEqualStrings("127.0.0.1", upstreamAt(1).?.host);
    try std.testing.expectEqual(@as(u16, 5353), upstreamAt(1).?.port);
    try std.testing.expectEqual(@as(u32, 0x7F000001), upstreamAt(1).?.resolved_ip.load(.acquire));

    try std.testing.expectEqual(UpstreamProtocol.tcp, upstreamAt(2).?.proto);
    try std.testing.expectEqualStrings("localhost", upstreamAt(2).?.host);
    try std.testing.expectEqual(@as(u32, 0x7F000001), upstreamAt(2).?.resolved_ip.load(.acquire));
}

test "proxy: proxy selectNode 跳过死亡节点且全灭返回 null" {
    resetUpstreamsForTest();
    defer resetUpstreamsForTest();
    try std.testing.expect(addUpstream("a", 1));
    try std.testing.expect(addUpstream("b", 2));
    try std.testing.expect(addUpstream("c", 3));
    // start=0：tried=0 命中 a；a 死亡后命中 b；start=2 时先命中 c
    try std.testing.expectEqual(@as(usize, 0), selectNode(0, 0).?);
    upstreamAt(0).?.is_alive.store(false, .monotonic);
    try std.testing.expectEqual(@as(usize, 1), selectNode(0, 0).?);
    try std.testing.expectEqual(@as(usize, 2), selectNode(0, 2).?);
    // tried 达节点数：不再绕第二圈 → null
    try std.testing.expectEqual(@as(?usize, null), selectNode(3, 0));
    upstreamAt(1).?.is_alive.store(false, .monotonic);
    upstreamAt(2).?.is_alive.store(false, .monotonic);
    try std.testing.expectEqual(@as(?usize, null), selectNode(0, 0));
}

test "proxy: proxy beginProxy 置异步建桥态" {
    resetUpstreamsForTest();
    defer resetUpstreamsForTest();
    _ = addUpstream("a", 1);
    _ = addUpstream("b", 2);
    var rx: [8]u8 = undefined;
    var tx: [8]u8 = undefined;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var ctx = ctx_mod.RequestContext{
        .id = 1,
        .arena = arena,
        .rx_buffer = rx[0..],
        .tx_buffer = tx[0..],
    };
    beginProxy(&ctx);
    try std.testing.expectEqual(ctx_mod.ConnectionState.ProxyConnecting, ctx.state);
    try std.testing.expectEqual(@as(u8, 0), ctx.proxy_tries);
    try std.testing.expectEqual(@as(usize, 0), ctx.proxy_buf.len);
    try std.testing.expect(ctx.proxy_start_idx < 2);
}

test "proxy: proxy write502 容量守卫三档" {
    var big_storage: [256]u8 = undefined;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var rx: [8]u8 = undefined;

    var ctx = ctx_mod.RequestContext{
        .id = 1,
        .arena = arena,
        .rx_buffer = rx[0..],
        .tx_buffer = big_storage[0..],
    };
    const n = write502(&ctx);
    try std.testing.expectEqual(@as(usize, 104), n);
    try std.testing.expect(std.mem.indexOf(u8, ctx.tx_buffer[0..n], "Content-Length: 11\r\n") != null);
    try std.testing.expect(std.mem.endsWith(u8, ctx.tx_buffer[0..n], "Bad Gateway"));
    try std.testing.expect(!ctx.keep_alive);

    var small_storage: [18]u8 = undefined;
    ctx.tx_buffer = small_storage[0..];
    const n2 = write502(&ctx);
    try std.testing.expectEqual(@as(usize, 16), n2); // 截断档

    var tiny_storage: [4]u8 = undefined;
    ctx.tx_buffer = tiny_storage[0..];
    try std.testing.expectEqual(@as(usize, 0), write502(&ctx));
    try std.testing.expectEqual(@as(usize, 0), ctx.tx_len);
}

test "proxy: P3 routeMatch 默认关闭与零影响红线" {
    resetProxyConfigForTest();
    defer resetProxyConfigForTest();
    // 未 configure：任何路径不命中（分发链走原静态/404 路径，行为与接线前一致）
    try std.testing.expect(!routeMatch("/api/x"));
    try std.testing.expect(!isEnabled());
    // 启用但空前缀：保守不命中
    configureProxy(true, "");
    try std.testing.expect(!routeMatch("/api/x"));
    // 启用 + /api 前缀：命中前缀族，不误伤同头异义路径
    configureProxy(true, "/api");
    try std.testing.expect(routeMatch("/api/users"));
    try std.testing.expect(routeMatch("/api"));
    try std.testing.expect(!routeMatch("/apifile"));
    try std.testing.expect(!routeMatch("/health"));
}

test "proxy: P3 beginProxy 经路由挂载置建桥态" {
    resetProxyConfigForTest();
    resetUpstreamsForTest();
    defer resetProxyConfigForTest();
    defer resetUpstreamsForTest();
    configureProxy(true, "/api");
    _ = addUpstream("127.0.0.1", 9999);
    var rx: [8]u8 = undefined;
    var tx: [8]u8 = undefined;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var cctx = ctx_mod.RequestContext{
        .id = 7,
        .arena = arena,
        .rx_buffer = rx[0..],
        .tx_buffer = tx[0..],
        .path = "/api/users",
    };
    // 路由挂载完整判定式（与 router_gen.notFoundHandler 内一致）
    if (routeMatch(cctx.path)) beginProxy(&cctx);
    try std.testing.expectEqual(ctx_mod.ConnectionState.ProxyConnecting, cctx.state);
    // setParams 覆盖后 params 即时生效（启动快照语义）
    setParams(.{ .connect_timeout_ns = 1234, .max_buffered_request = 7, .bridge_idle_ns = 5 });
    try std.testing.expectEqual(@as(i128, 1234), params().connect_timeout_ns);
    resetProxyConfigForTest();
    try std.testing.expectEqual(@as(i128, 3 * std.time.ns_per_s), params().connect_timeout_ns);
}

test "proxy: P4 captureRequestIfProxied 零拷贝前捕获与关闭态零副作用" {
    resetProxyConfigForTest();
    defer resetProxyConfigForTest();
    var rx: [64]u8 = undefined;
    var tx: [64]u8 = undefined;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var ctx = ctx_mod.RequestContext{ .id = 40, .arena = arena, .rx_buffer = rx[0..], .tx_buffer = tx[0..] };
    defer ctx.deinit();
    const req = "GET /api/users HTTP/1.1\r\nHost: x\r\n\r\n";
    @memcpy(rx[0..req.len], req);
    ctx.rx_len = req.len;
    ctx.path = "/api/users";

    // 关闭态：不捕获，proxy_buf 保持空（红线：未启用零影响）
    captureRequestIfProxied(&ctx) catch {
        swallowed.note(.proxy_capture);
    };
    try std.testing.expectEqual(@as(usize, 0), ctx.proxy_buf.len);

    // 启用 + 命中前缀：捕获完整原始请求字节（此刻 buffer 未被 detach 清空）
    configureProxy(true, "/api");
    captureRequestIfProxied(&ctx) catch {
        swallowed.note(.proxy_capture);
    };
    try std.testing.expectEqualStrings(req, ctx.proxy_buf);

    // 启用但非命中路径：零捕获
    ctx.proxy_buf = "";
    ctx.path = "/health";
    captureRequestIfProxied(&ctx) catch {
        swallowed.note(.proxy_capture);
    };
    try std.testing.expectEqual(@as(usize, 0), ctx.proxy_buf.len);
}

test "proxy: P4 beginProxy 保留已捕获负载并复位 started 标记" {
    resetProxyConfigForTest();
    resetUpstreamsForTest();
    defer resetProxyConfigForTest();
    defer resetUpstreamsForTest();
    configureProxy(true, "/api");
    _ = addUpstream("127.0.0.1", 9999);
    var rx: [8]u8 = undefined;
    var tx: [8]u8 = undefined;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var ctx = ctx_mod.RequestContext{ .id = 41, .arena = arena, .rx_buffer = rx[0..], .tx_buffer = tx[0..] };
    defer ctx.deinit();
    ctx.proxy_buf = "PAYLOAD";
    ctx.proxy_started = true;
    beginProxy(&ctx);
    // 关键：beginProxy 不得清空已捕获的负载（否则建桥恒缺请求 → 502）
    try std.testing.expectEqualStrings("PAYLOAD", ctx.proxy_buf);
    // 复位"是否已发起"标记，与负载解耦
    try std.testing.expect(!ctx.proxy_started);
    try std.testing.expectEqual(@as(u8, 0), ctx.proxy_tries);
    try std.testing.expectEqual(ctx_mod.ConnectionState.ProxyConnecting, ctx.state);
}

test "proxy: DNS resolution strategy and fail-closed userspace mode" {
    const c_env = struct {
        extern "c" fn setenv(name: [*:0]const u8, value: [*:0]const u8, overwrite: c_int) c_int;
        extern "c" fn unsetenv(name: [*:0]const u8) c_int;
    };

    // 1. 本地字面量及 localhost 必须即时同步解析
    try std.testing.expectEqual(@as(?u32, 0x7F000001), resolveDnsIpv4("localhost", 80));
    try std.testing.expectEqual(@as(?u32, 0x7F000001), resolveDnsIpv4("127.0.0.1", 80));
    try std.testing.expectEqual(@as(?u32, 0x0A000001), resolveDnsIpv4("10.0.0.1", 80));

    // 2. 空主机名或无点名字直接返回 null
    try std.testing.expectEqual(@as(?u32, null), resolveDnsIpv4("", 80));
    try std.testing.expectEqual(@as(?u32, null), resolveDnsIpv4("nodots", 80));

    // 3. 显式开启 ZLSTACK_DNS_USERSPACE_ONLY 时，若无 zlstack daemon 响应，
    //    严格 fail-closed 返回 null，禁止回退系统内核解析
    _ = c_env.setenv("ZLSTACK_DNS_USERSPACE_ONLY", "1", 1);
    defer _ = c_env.unsetenv("ZLSTACK_DNS_USERSPACE_ONLY");

    const fail_ip = resolveDnsIpv4("non-existent-domain-404-test.invalid", 80);
    try std.testing.expectEqual(@as(?u32, null), fail_ip);
}

test "proxy: IPv6 literal parsing and dual stack resolution" {
    // 1. IPv6 字面量解析（支持 ::1, [::1], 完整与压缩十六进制格式）
    const loopback1 = parseIpv6("::1").?;
    try std.testing.expectEqual(@as(u8, 1), loopback1[15]);
    try std.testing.expectEqual(@as(u8, 0), loopback1[0]);

    const loopback2 = parseIpv6("[::1]").?;
    try std.testing.expectEqualSlices(u8, &loopback1, &loopback2);

    const full_ip = parseIpv6("2001:db8:0:0:0:0:0:1").?;
    try std.testing.expectEqual(@as(u8, 0x20), full_ip[0]);
    try std.testing.expectEqual(@as(u8, 0x01), full_ip[1]);
    try std.testing.expectEqual(@as(u8, 0x0d), full_ip[2]);
    try std.testing.expectEqual(@as(u8, 0xb8), full_ip[3]);
    try std.testing.expectEqual(@as(u8, 0x01), full_ip[15]);

    // 2. resolveDnsIpv6 对字面量与 localhost 解析
    const resolved_v6 = resolveDnsIpv6("[2001:db8::1]", 8080).?;
    try std.testing.expectEqual(@as(u8, 0x20), resolved_v6[0]);
    try std.testing.expectEqual(@as(u8, 0x01), resolved_v6[15]);

    // 3. resolveDnsDual 自适应解析
    const dual_v6 = resolveDnsDual("[::1]", 80, true).?;
    try std.testing.expectEqual(IpFamily.ipv6, std.meta.activeTag(dual_v6));

    const dual_v4 = resolveDnsDual("127.0.0.1", 80, false).?;
    try std.testing.expectEqual(IpFamily.ipv4, std.meta.activeTag(dual_v4));
    try std.testing.expectEqual(@as(u32, 0x7F000001), dual_v4.ipv4);

    // 4. addUpstreamWithProto 对 IPv6 节点的识别与注册
    resetUpstreamsForTest();
    defer resetUpstreamsForTest();
    try std.testing.expect(addUpstreamWithProto(.tcp, "[2001:db8::1]", 9090));
    const node = upstreamAt(0).?;
    try std.testing.expect(node.isIpv6());
    try std.testing.expectEqual(@as(u16, 9090), node.port);
    try std.testing.expectEqual(@as(u8, 0x20), node.resolved_ip6[0]);
    try std.testing.expectEqual(@as(u8, 0x01), node.resolved_ip6[15]);
}

test "proxy: failed userspace DNS lookup leaves no leaked upstream state" {
    const c_env = struct {
        extern "c" fn setenv(name: [*:0]const u8, value: [*:0]const u8, overwrite: c_int) c_int;
        extern "c" fn unsetenv(name: [*:0]const u8) c_int;
    };
    _ = c_env.setenv("ZLSTACK_DNS_USERSPACE_ONLY", "1", 1);
    defer _ = c_env.unsetenv("ZLSTACK_DNS_USERSPACE_ONLY");

    resetUpstreamsForTest();
    defer resetUpstreamsForTest();

    try std.testing.expectEqual(@as(?u32, null), resolveDnsIpv4("missing-upstream-cleanup.invalid", 8080));
    try std.testing.expectEqual(@as(?[16]u8, null), resolveDnsIpv6("missing-upstream-cleanup.invalid", 8080));
    try std.testing.expect(upstreamAt(0) == null);
}

test "proxy: unhealthy threshold is configurable" {
    var node = proxy.UpstreamNode{ .host = "upstream.invalid", .port = 1 };
    for (0..4) |_| node.markUnhealthy(5);
    try std.testing.expect(node.is_alive.load(.monotonic));
    node.markUnhealthy(5);
    try std.testing.expect(!node.is_alive.load(.monotonic));

    node.markHealthy();
    node.markUnhealthy(1);
    try std.testing.expect(!node.is_alive.load(.monotonic));
}

test "proxy: LB strategies (weighted RR, least_conn, ip_hash)" {
    var a = server_context.ServerContext{};
    proxy.resetUpstreamsForTestFor(&a);
    defer proxy.resetUpstreamsForTestFor(&a);

    try std.testing.expect(proxy.addUpstreamWithProtoFor(&a, .tcp, "127.0.0.1", 8080));
    try std.testing.expect(proxy.addUpstreamWithProtoFor(&a, .tcp, "127.0.0.2", 8080));
    proxy.upstreamAtFor(&a, 0).?.weight = 3;
    proxy.upstreamAtFor(&a, 1).?.weight = 1;

    // 加权轮询：8 次抽取（3:1）→ 6/2
    proxy.setLbStrategyFor(&a, .round_robin);
    var counts = [_]usize{ 0, 0 };
    for (0..8) |_| {
        const idx = proxy.selectStartFor(&a, 0, false);
        counts[idx] += 1;
    }
    try std.testing.expectEqual(@as(usize, 6), counts[0]);
    try std.testing.expectEqual(@as(usize, 2), counts[1]);

    // least_conn 取活跃连接数最小的存活节点（忽略权重）
    proxy.setLbStrategyFor(&a, .least_conn);
    proxy.upstreamAtFor(&a, 0).?.active_conns.store(5, .monotonic);
    proxy.upstreamAtFor(&a, 1).?.active_conns.store(1, .monotonic);
    try std.testing.expectEqual(@as(usize, 1), proxy.selectStartFor(&a, 0, false));
    proxy.upstreamAtFor(&a, 1).?.active_conns.store(9, .monotonic);
    try std.testing.expectEqual(@as(usize, 0), proxy.selectStartFor(&a, 0, false));

    // least_conn 并列（全 0）时轮转选点，避免恒选 0 号节点
    proxy.upstreamAtFor(&a, 0).?.active_conns.store(0, .monotonic);
    proxy.upstreamAtFor(&a, 1).?.active_conns.store(0, .monotonic);
    var lc_counts = [_]usize{ 0, 0 };
    for (0..8) |_| {
        const idx = proxy.selectStartFor(&a, 0, false);
        lc_counts[idx] += 1;
    }
    try std.testing.expectEqual(@as(usize, 4), lc_counts[0]);
    try std.testing.expectEqual(@as(usize, 4), lc_counts[1]);

    // ip_hash：同 IP 落点稳定；未知对端退回轮询且在范围内
    proxy.setLbStrategyFor(&a, .ip_hash);
    const h1 = proxy.selectStartFor(&a, 0x0a000001, true);
    const h2 = proxy.selectStartFor(&a, 0x0a000001, true);
    try std.testing.expectEqual(h1, h2);
    try std.testing.expect(h1 < 2);
    try std.testing.expect(proxy.selectStartFor(&a, 0, false) < 2);

    // 从选定起点跳过死亡节点
    proxy.upstreamAtFor(&a, h1).?.is_alive.store(false, .monotonic);
    try std.testing.expectEqual(@as(usize, 1 - h1), proxy.selectNodeFor(&a, 0, h1).?);
}

test "proxy: site-prefix capture sanitizes Expect/Proxy-Connection" {
    resetProxyConfigForTest();
    defer resetProxyConfigForTest();

    var sc = server_context.ServerContext{};
    sc.proxy.enabled = true;
    _ = sites_mod.addFor(&sc, "site.example", "", "/api");
    defer sites_mod.resetForTestFor(&sc);

    var rx: [256]u8 = undefined;
    var tx: [64]u8 = undefined;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var ctx = ctx_mod.RequestContext{
        .id = 41,
        .arena = arena,
        .rx_buffer = rx[0..],
        .tx_buffer = tx[0..],
        .server_ctx = &sc,
    };
    defer ctx.deinit();

    const req = "POST /api/users HTTP/1.1\r\nHost: site.example\r\nExpect: 100-continue\r\nProxy-Connection: keep-alive\r\nConnection: X-Internal, Upgrade\r\nX-Internal: secret\r\nKeep-Alive: timeout=5\r\nTE: trailers\r\nUpgrade: websocket\r\nContent-Length: 4\r\n\r\npong";
    @memcpy(rx[0..req.len], req);
    ctx.rx_len = req.len;
    ctx.path = "/api/users";
    ctx.host = "site.example";

    captureRequestIfProxied(&ctx) catch {
        swallowed.note(.proxy_capture);
    };
    try std.testing.expect(ctx.proxy_buf.len > 0);
    try std.testing.expect(std.mem.startsWith(u8, ctx.proxy_buf, "POST /api/users HTTP/1.1\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, ctx.proxy_buf, "Expect:") == null);
    try std.testing.expect(std.mem.indexOf(u8, ctx.proxy_buf, "Proxy-Connection:") == null);
    try std.testing.expect(std.mem.indexOf(u8, ctx.proxy_buf, "X-Internal:") == null);
    try std.testing.expect(std.mem.indexOf(u8, ctx.proxy_buf, "Keep-Alive:") == null);
    try std.testing.expect(std.mem.indexOf(u8, ctx.proxy_buf, "TE:") == null);
    try std.testing.expect(std.mem.indexOf(u8, ctx.proxy_buf, "Upgrade: websocket") != null);
    try std.testing.expect(std.mem.indexOf(u8, ctx.proxy_buf, "Content-Length: 4") != null);
    try std.testing.expect(std.mem.endsWith(u8, ctx.proxy_buf, "\r\n\r\npong"));
}

test "proxy: chunked framing survives hop-by-hop sanitization" {
    resetProxyConfigForTest();
    defer resetProxyConfigForTest();
    configureProxy(true, "/api");

    var rx: [256]u8 = undefined;
    var tx: [64]u8 = undefined;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var ctx = ctx_mod.RequestContext{ .id = 42, .arena = arena, .rx_buffer = rx[0..], .tx_buffer = tx[0..] };
    defer ctx.deinit();

    const req = "POST /api/up HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    @memcpy(rx[0..req.len], req);
    ctx.rx_len = req.len;
    ctx.path = "/api/up";

    captureRequestIfProxied(&ctx) catch {
        swallowed.note(.proxy_capture);
    };
    try std.testing.expect(std.mem.indexOf(u8, ctx.proxy_buf, "Transfer-Encoding: chunked") != null);
    try std.testing.expect(std.mem.indexOf(u8, ctx.proxy_buf, "Expect:") == null);
    try std.testing.expect(std.mem.endsWith(u8, ctx.proxy_buf, "\r\n5\r\nhello\r\n0\r\n\r\n"));
}

test "proxy: tls upstream flag is snapshotted" {
    var sc = server_context.ServerContext{};
    defer resetUpstreamsForTestFor(&sc);
    try std.testing.expect(addUpstreamWithProtoTlsFor(&sc, .tcp, "origin.example", 443, true));
    try std.testing.expect(upstreamAtFor(&sc, 0).?.tls);
}

test "proxy: h2 upstream flag is snapshotted with tls variant" {
    var sc = server_context.ServerContext{};
    defer resetUpstreamsForTestFor(&sc);
    try std.testing.expect(addUpstreamWithProtoTlsH2For(&sc, .tcp, "grpc.example", 443, true, true));
    try std.testing.expect(addUpstreamWithProtoTlsH2For(&sc, .tcp, "plain.example", 80, false, true));
    const tls_node = upstreamAtFor(&sc, 0).?;
    try std.testing.expect(tls_node.tls and tls_node.h2);
    const plain_node = upstreamAtFor(&sc, 1).?;
    try std.testing.expect(!plain_node.tls and plain_node.h2);
}

test "proxy: weighted least_conn prefers higher weight for equal load" {
    var a = server_context.ServerContext{};
    proxy.resetUpstreamsForTestFor(&a);
    defer proxy.resetUpstreamsForTestFor(&a);
    try std.testing.expect(proxy.addUpstreamWithProtoFor(&a, .tcp, "127.0.0.1", 8080));
    try std.testing.expect(proxy.addUpstreamWithProtoFor(&a, .tcp, "127.0.0.2", 8080));
    proxy.upstreamAtFor(&a, 0).?.weight = 3;
    proxy.upstreamAtFor(&a, 1).?.weight = 1;
    proxy.setLbStrategyFor(&a, .least_conn);
    // 2/3 < 1/1：权重 3 的节点即使连接数更多也优先。
    proxy.upstreamAtFor(&a, 0).?.active_conns.store(2, .monotonic);
    proxy.upstreamAtFor(&a, 1).?.active_conns.store(1, .monotonic);
    try std.testing.expectEqual(@as(usize, 0), proxy.selectStartFor(&a, 0, false));
    // 4/3 > 1/1：改选低负载节点。
    proxy.upstreamAtFor(&a, 0).?.active_conns.store(4, .monotonic);
    try std.testing.expectEqual(@as(usize, 1), proxy.selectStartFor(&a, 0, false));
}

test "proxy: sticky cookie selects matched node and falls back on dead or invalid" {
    var a = server_context.ServerContext{};
    proxy.resetUpstreamsForTestFor(&a);
    defer proxy.resetUpstreamsForTestFor(&a);
    const g = proxy.addGroupWithStickyFor(&a, "default", .round_robin, 3, "zl_sticky", 60).?;
    try std.testing.expect(proxy.addUpstreamInGroupFor(&a, g, .tcp, "127.0.0.1", 9000, false, false, 1));
    try std.testing.expect(proxy.addUpstreamInGroupFor(&a, g, .tcp, "127.0.0.2", 9000, false, false, 1));
    var id_buf: [proxy_sticky.node_id_hex_len]u8 = undefined;
    const node1_hex = proxy_sticky.formatNodeStickyId(proxy.upstreamAtFor(&a, 1).?, &id_buf);

    var rx: [8]u8 = undefined;
    var tx: [8]u8 = undefined;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var ctx = ctx_mod.RequestContext{ .id = 7, .arena = arena, .rx_buffer = rx[0..], .tx_buffer = tx[0..], .server_ctx = &a };
    var req_buf: [256]u8 = undefined;
    ctx.proxy_buf = try std.fmt.bufPrint(&req_buf, "GET /api HTTP/1.1\r\nHost: x\r\nCookie: zl_sticky={s}\r\n\r\n", .{node1_hex});
    beginProxy(&ctx);
    try std.testing.expectEqual(@as(u16, 1), ctx.proxy_start_idx);

    // 目标节点死亡：粘性失效，回落 LB 合法起点。
    proxy.upstreamAtFor(&a, 1).?.is_alive.store(false, .monotonic);
    beginProxy(&ctx);
    try std.testing.expect(ctx.proxy_start_idx < 2);

    // 无 Cookie / 畸形值：回落 LB 合法起点。
    ctx.proxy_buf = "GET /api HTTP/1.1\r\nHost: x\r\n\r\n";
    beginProxy(&ctx);
    try std.testing.expect(ctx.proxy_start_idx < 2);
    ctx.proxy_buf = "GET /api HTTP/1.1\r\nHost: x\r\nCookie: zl_sticky=zzzz\r\n\r\n";
    beginProxy(&ctx);
    try std.testing.expect(ctx.proxy_start_idx < 2);
}

test "proxy: passive success resets consecutive failure count" {
    var a = server_context.ServerContext{};
    proxy.resetUpstreamsForTestFor(&a);
    defer proxy.resetUpstreamsForTestFor(&a);
    try std.testing.expect(proxy.addUpstreamWithProtoFor(&a, .tcp, "127.0.0.1", 9000));
    const node = proxy.upstreamAtFor(&a, 0).?;
    proxy.markUpstreamUnhealthyFor(&a, 0);
    proxy.markUpstreamUnhealthyFor(&a, 0);
    try std.testing.expectEqual(@as(u32, 2), node.fail_count.load(.monotonic));
    try std.testing.expect(node.is_alive.load(.monotonic));
    proxy.markUpstreamSuccessFor(&a, 0);
    try std.testing.expectEqual(@as(u32, 0), node.fail_count.load(.monotonic));
    // 后续失败重新从 0 累计，不会因历史失败立刻下线。
    proxy.markUpstreamUnhealthyFor(&a, 0);
    try std.testing.expect(node.is_alive.load(.monotonic));
}

test "proxy: H1 response filter injects sticky set-cookie header" {
    var sc = server_context.ServerContext{};
    var rx: [8]u8 = undefined;
    var tx: [8]u8 = undefined;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var ctx = ctx_mod.RequestContext{ .id = 9, .arena = arena, .rx_buffer = rx[0..], .tx_buffer = tx[0..], .server_ctx = &sc };
    defer ctx.deinit();
    const st = proxy.createH1ResponseFilterFor(&ctx, "", false, false, "zl_sticky=0123456789abcdef; Path=/; HttpOnly", false) orelse return error.TestUnexpectedResult;
    const raw = "HTTP/1.1 200 OK\r\nServer: up\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ntest\r\n0\r\n\r\n";
    const out = try st.feed(raw);
    try std.testing.expect(std.mem.startsWith(u8, out, "HTTP/1.1 200 OK\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, out, "Set-Cookie: zl_sticky=0123456789abcdef; Path=/; HttpOnly\r\n") != null);
    try std.testing.expect(std.mem.endsWith(u8, out, "\r\n\r\n4\r\ntest\r\n0\r\n\r\n"));
}

test "proxy: slow start ramps effective weight after recovery" {
    var node = proxy.UpstreamNode{ .host = "a", .port = 1, .weight = 10 };
    // 未经历恢复：直接满权重。
    try std.testing.expectEqual(@as(usize, 10), node.effectiveWeight(10, 12345));
    const rec: u64 = 1_000_000_000;
    node.recovered_at_ns.store(rec, .monotonic);
    // 关闭慢启动（0）或已过窗口：满权重。
    try std.testing.expectEqual(@as(usize, 10), node.effectiveWeight(0, rec + 1));
    try std.testing.expectEqual(@as(usize, 10), node.effectiveWeight(10, rec + 10 * std.time.ns_per_s));
    try std.testing.expectEqual(@as(usize, 10), node.effectiveWeight(10, rec + 30 * std.time.ns_per_s));
    // 窗口 10s 内：从 1 线性爬升到 10。
    try std.testing.expectEqual(@as(usize, 1), node.effectiveWeight(10, rec + 1));
    try std.testing.expectEqual(@as(usize, 5), node.effectiveWeight(10, rec + 5 * std.time.ns_per_s));
}

test "proxy: H1 filter enables retry only for idempotent requests" {
    var sc = server_context.ServerContext{};
    var rx: [8]u8 = undefined;
    var tx: [8]u8 = undefined;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var ctx = ctx_mod.RequestContext{ .id = 11, .arena = arena, .rx_buffer = rx[0..], .tx_buffer = tx[0..], .server_ctx = &sc };
    defer ctx.deinit();
    proxy.setParamsFor(&sc, .{ .retry = proxy_retry.parsePolicy("503").? });
    ctx.proxy_buf = "GET /api HTTP/1.1\r\nHost: x\r\n\r\n";
    const st = proxy.createH1ResponseFilterFor(&ctx, "", false, false, null, true) orelse return error.TestUnexpectedResult;
    const raw = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 2\r\n\r\nno";
    try std.testing.expectEqual(@as(usize, 0), (try st.feed(raw)).len);
    try std.testing.expect(st.retryRequested());
    const out = st.declineRetry();
    try std.testing.expect(std.mem.startsWith(u8, out, "HTTP/1.1 503"));
    // POST 非幂等：不创建带重试的过滤器（无其他过滤需求时返回 null）。
    ctx.proxy_buf = "POST /api HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n";
    try std.testing.expect(proxy.createH1ResponseFilterFor(&ctx, "", false, false, null, true) == null);
}

test "proxy: hash strategy maps by uri, header and cookie with round-robin fallback" {
    var a = server_context.ServerContext{};
    proxy.resetUpstreamsForTestFor(&a);
    defer proxy.resetUpstreamsForTestFor(&a);
    try std.testing.expect(proxy.addUpstreamWithProtoFor(&a, .tcp, "127.0.0.1", 8080));
    try std.testing.expect(proxy.addUpstreamWithProtoFor(&a, .tcp, "127.0.0.2", 8080));
    proxy.setLbStrategyFor(&a, .hash);
    const g = proxy.groupIndexByNameFor(&a, "default").?;
    try std.testing.expectEqualStrings("uri", proxy.groupAtFor(&a, g).?.hash_key);

    // 同一 URI 稳定落到同一节点。
    const r1 = proxy.selectStartForGroupReqGen(&a, 0, g, 0, false, "GET /api/a HTTP/1.1\r\nHost: x\r\n\r\n");
    const r2 = proxy.selectStartForGroupReqGen(&a, 0, g, 0, false, "GET /api/a HTTP/1.1\r\nHost: x\r\n\r\n");
    try std.testing.expectEqual(r1, r2);
    try std.testing.expect(r1 < 2);

    // 请求头键：同头值稳定；缺失头回落轮询（仍在合法范围）。
    proxy.groupAtFor(&a, g).?.hash_key = "header:X-Tenant";
    const h1 = proxy.selectStartForGroupReqGen(&a, 0, g, 0, false, "GET /api HTTP/1.1\r\nHost: x\r\nX-Tenant: t1\r\n\r\n");
    const h2 = proxy.selectStartForGroupReqGen(&a, 0, g, 0, false, "GET /api HTTP/1.1\r\nHost: x\r\nX-Tenant: t1\r\n\r\n");
    try std.testing.expectEqual(h1, h2);
    const missing = proxy.selectStartForGroupReqGen(&a, 0, g, 0, false, "GET /api HTTP/1.1\r\nHost: x\r\n\r\n");
    try std.testing.expect(missing < 2);

    // Cookie 键。
    proxy.groupAtFor(&a, g).?.hash_key = "cookie:tenant";
    const c1 = proxy.selectStartForGroupReqGen(&a, 0, g, 0, false, "GET /api HTTP/1.1\r\nHost: x\r\nCookie: tenant=t1\r\n\r\n");
    const c2 = proxy.selectStartForGroupReqGen(&a, 0, g, 0, false, "GET /api HTTP/1.1\r\nHost: x\r\nCookie: tenant=t1\r\n\r\n");
    try std.testing.expectEqual(c1, c2);
    try std.testing.expect(c1 < 2);

    // ip 键：未知对端回落轮询；已知对端稳定。
    proxy.groupAtFor(&a, g).?.hash_key = "ip";
    const ip_unknown = proxy.selectStartForGroupReqGen(&a, 0, g, 0, false, "GET /api HTTP/1.1\r\nHost: x\r\n\r\n");
    try std.testing.expect(ip_unknown < 2);
    const ip_known = proxy.selectStartForGroupReqGen(&a, 0, g, 0x0a000001, true, "GET /api HTTP/1.1\r\nHost: x\r\n\r\n");
    try std.testing.expect(ip_known < 2);
}
