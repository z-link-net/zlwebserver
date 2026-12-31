//! 健康检查管理器。
// ============================================================================
// 健康检查管理器 (Health Checker)
//
// P3 接线重写（docs/08_proxy_wiring_design.md §3.5/§4）：
// - 节点来源改为 proxy 全局表（upstreamCount/upstreamAt），不再持有 nodes 切片
//   快照 —— config reload 悬垂与表变更后失联问题一并消除；
// - 可停止：模块级 should_stop 原子标志 + requestStop()，main 排空阶段调用；
//   替换旧 while(true) 无退出条件的线程泄漏；
// - 探测仍走同步 Net.connect + close：独立低频线程执行，不碰 worker 事件循环，
//   符合数据面禁阻塞纪律（connect 自旋等待发生在本线程，可接受）。
// ============================================================================
const std = @import("std");
const zlcore = @import("zlcore");
const proxy = @import("../handler/proxy.zig");
const proxy_types = @import("../handler/proxy_types.zig");
const swallowed = @import("swallowed.zig");
const server_context = @import("server_context.zig");
const upstream_tls = @import("upstream_tls.zig");
const h2client = @import("../protocol/http2/client.zig");
const time_util = @import("../utils/time.zig");
const h3_up = zlcore.quic.zlquic.http3.upstream_client;
const tls_async = zlcore.impl.tls_client_async;

/// 模块级停止标志：requestStop() 后当前 sleep 分片结束即退出循环。
var should_stop = std.atomic.Value(bool).init(false);

pub fn requestStop() void {
    should_stop.store(true, .release);
}

/// 供集成用例/限流诊断读取的停止状态。
pub fn stopRequested() bool {
    return should_stop.load(.acquire);
}

/// 泛型健康检查器，Net 为底层 Socket 实现（须具备 connect/close）。
pub fn HealthChecker(comptime Net: type) type {
    return struct {
        /// 检查间隔（纳秒），main 从 [proxy] health_check_interval_ms 换算注入
        interval_ns: i128 = @as(i128, proxy_types.default_health_check_interval_ms) * std.time.ns_per_ms,
        /// 节点表所属服务上下文；默认进程级，可注入独立实例。
        server_ctx: *server_context.ServerContext = &server_context.global,

        const Self = @This();

        /// 启动健康检查后台线程（detach 运行；退出经 requestStop 收敛）。
        pub fn start(self: *Self) !void {
            const thread = try std.Thread.spawn(.{}, run, .{self});
            thread.detach();
        }

        /// 单轮探测：遍历全局表内全部节点（抽离以便无锁、无需线程的确定性测试）。
        fn runOnce(self: *Self) void {
            var i: usize = 0;
            while (i < proxy.upstreamCountFor(self.server_ctx) and !should_stop.load(.acquire)) : (i += 1) {
                const node = proxy.upstreamAtFor(self.server_ctx, i) orelse break;
                if (self.check(node)) {
                    // 探测恢复：连续成功达到节点所属组的 healthy_after 才复活（默认 1 次即恢复）。
                    const was_alive = node.is_alive.load(.monotonic);
                    node.markProbeSuccess(proxy.healthCheckHealthyAfterForNodePtrFor(self.server_ctx, node));
                    if (!was_alive and node.is_alive.load(.monotonic)) {
                        // 记录恢复时刻，供慢启动窗口内权重线性爬升。
                        node.recovered_at_ns.store(time_util.monotonicNowNs(), .monotonic);
                    }
                } else {
                    // 与数据面同口径：连续 [proxy].unhealthy_after 次失败才置死
                    node.markProbeFailure(proxy.unhealthyAfterForNodePtrFor(self.server_ctx, node));
                    if (!node.is_alive.load(.monotonic)) {
                        std.log.warn("[HEALTH] 节点 {s}:{d} 探测失败，已下线", .{ node.host, node.port });
                    }
                }
            }
        }

        /// 主循环：逐轮探测全局表内全部节点；sleep 以 100ms 分片保证停止响应。
        fn run(self: *Self) void {
            const chunk_ns: u64 = 100 * std.time.ns_per_ms;
            while (!should_stop.load(.acquire)) {
                self.runOnce();
                var slept: u64 = 0;
                const interval: u64 = @intCast(self.interval_ns);
                while (slept < interval and !should_stop.load(.acquire)) : (slept += chunk_ns) {
                    const left: u64 = interval - slept;
                    const slice: u64 = if (left > chunk_ns) chunk_ns else left;
                    const ts = std.os.linux.timespec{ .sec = @intCast(slice / std.time.ns_per_s), .nsec = @intCast(slice % std.time.ns_per_s) };
                    _ = std.os.linux.nanosleep(&ts, null);
                }
            }
            std.log.info("[HEALTH] 健康检查线程已停止", .{});
        }

        /// 对单个节点执行握手探测（支持 TCP/UDP/UDS 与 `h3://` QUIC，并定期刷新 DNS 域名解析缓存）
        fn check(self: *Self, node: *proxy.UpstreamNode) bool {
            const path = proxy.healthCheckPathForNodePtrFor(self.server_ctx, node);
            if (node.proto == .h3) {
                // h3 域名节点在探活线程内周期性刷新解析结果（IPv4 优先，回落 IPv6）。
                if (!isIpLiteral(node.host)) {
                    if (node.has_ipv6.load(.acquire)) {
                        if (proxy.resolveDnsIpv6(node.host, node.port)) |new_ip6| node.resolved_ip6 = new_ip6;
                    } else if (proxy.resolveDnsIpv4(node.host, node.port)) |new_ip| {
                        node.resolved_ip.store(new_ip, .release);
                    }
                }
                return self.checkH3(node, path);
            }
            // 定期异步刷新 DNS 域名缓存（Dynamic TTL Refresh，支持 IPv4 与 IPv6）
            if (node.proto == .tcp or node.proto == .udp) {
                if (node.isIpv6()) {
                    if (proxy.resolveDnsIpv6(node.host, node.port)) |new_ip6| {
                        node.resolved_ip6 = new_ip6;
                    }
                } else {
                    if (proxy.resolveDnsIpv4(node.host, node.port)) |new_ip| {
                        node.resolved_ip.store(new_ip, .release);
                    }
                }
            }
            // HTTP 层主动探活：明文 H1 直接 GET；TLS/H2 上游走协议感知探活。
            if (path.len > 0) {
                if (comptime @hasDecl(Net, "send") and @hasDecl(Net, "recv")) {
                    if (node.tls or node.h2) return self.checkHttpSecure(node, path);
                    return self.checkHttp(node, path);
                }
            }
            if (comptime @hasDecl(Net, "connectWithProto")) {
                const id = Net.connectWithProto(@intFromEnum(node.proto), node.host, node.port) catch return false;
                swallowed.closeQuiet(Net, id);
                return true;
            } else {
                const id = Net.connect(node.host, node.port) catch return false;
                swallowed.closeQuiet(Net, id);
                return true;
            }
        }

        /// 探活轮询节拍：WouldBlock 后小睡再重试（独立健康检查线程，不碰数据面）。
        fn sleepProbeSlice() void {
            const ts = std.os.linux.timespec{ .sec = 0, .nsec = 1_000_000 }; // allow-hardcoded: 探活轮询间隔 1ms
            _ = std.os.linux.nanosleep(&ts, null);
        }

        /// 在超时预算内把探活请求写完整；超时或错误返回 false。
        fn sendProbe(self: *Self, id: u64, req: []const u8, deadline: u64) bool {
            _ = self;
            var sent: usize = 0;
            while (sent < req.len) {
                const w = Net.send(id, req[sent..]) catch |err| switch (err) {
                    error.WouldBlock => {
                        if (time_util.monotonicNowNs() >= deadline) return false;
                        sleepProbeSlice();
                        continue;
                    },
                    else => return false,
                };
                if (w == 0) return false;
                sent += w;
            }
            return true;
        }

        /// HTTP 层探活：发送 `GET <path>` 并读取状态行，2xx/3xx 视为存活。
        fn checkHttp(self: *Self, node: *proxy.UpstreamNode, path: []const u8) bool {
            const timeout_ns: u64 = @intCast(@max(proxy.healthCheckTimeoutForNodePtrFor(self.server_ctx, node), 1));
            const deadline = time_util.monotonicNowNs() + timeout_ns;
            const id = if (comptime @hasDecl(Net, "connectWithProto"))
                (Net.connectWithProto(@intFromEnum(node.proto), node.host, node.port) catch return false)
            else
                (Net.connect(node.host, node.port) catch return false);
            defer swallowed.closeQuiet(Net, id);
            var req_buf: [512]u8 = undefined; // allow-hardcoded: HTTP 探活请求行/头栈缓冲
            const req = std.fmt.bufPrint(&req_buf, "GET {s} HTTP/1.1\r\nHost: {s}\r\nConnection: close\r\n\r\n", .{ path, node.host }) catch return false;
            if (!self.sendProbe(id, req, deadline)) return false;
            var resp_buf: [256]u8 = undefined; // allow-hardcoded: HTTP 探活状态行读取缓冲
            var got: usize = 0;
            while (got < resp_buf.len) {
                const n = Net.recv(id, resp_buf[got..]) catch |err| switch (err) {
                    error.WouldBlock => {
                        if (time_util.monotonicNowNs() >= deadline) return false;
                        sleepProbeSlice();
                        continue;
                    },
                    else => return false,
                };
                if (n == 0) break;
                got += n;
                if (std.mem.indexOf(u8, resp_buf[0..got], "\r\n") != null) break;
            }
            return parseProbeStatus(resp_buf[0..got]);
        }

        /// TLS/H2 上游的协议感知 HTTP 探活：
        /// - `tls + h2`：TLS(ALPN h2) 上发送 H2 请求帧，解析响应 :status；
        /// - `tls + H1`：TLS(ALPN http/1.1) 上发送 H1 GET，解析状态行；
        /// - `h2c`（明文 H2）：直接发送 H2 请求帧并解析响应 :status。
        /// 全程在健康检查线程内以 WouldBlock+小睡驱动，不阻塞 worker 事件循环。
        fn checkHttpSecure(self: *Self, node: *proxy.UpstreamNode, path: []const u8) bool {
            const timeout_ns: u64 = @intCast(@max(proxy.healthCheckTimeoutForNodePtrFor(self.server_ctx, node), 1));
            const deadline = time_util.monotonicNowNs() + timeout_ns;
            const id = if (comptime @hasDecl(Net, "connectWithProto"))
                (Net.connectWithProto(@intFromEnum(node.proto), node.host, node.port) catch return false)
            else
                (Net.connect(node.host, node.port) catch return false);
            defer swallowed.closeQuiet(Net, id);

            var req_buf: [512]u8 = undefined; // allow-hardcoded: 探活请求行/头栈缓冲
            const h1_req = std.fmt.bufPrint(&req_buf, "GET {s} HTTP/1.1\r\nHost: {s}\r\nConnection: close\r\n\r\n", .{ path, node.host }) catch return false;

            const allocator = std.heap.page_allocator;
            var tls_client: ?tls_async.Client = null;
            defer {
                if (tls_client) |*c| c.deinit();
            }
            var h2_client: ?h2client.Client = null;
            defer {
                if (h2_client) |*c| c.deinit();
            }

            if (node.h2) {
                const scheme: []const u8 = if (node.tls) "https" else "http";
                h2_client = h2client.Client.init(allocator, scheme, node.host) catch return false;
                h2_client.?.writeRequest(h1_req) catch return false;
            }
            if (node.tls) {
                const cfg = self.server_ctx.proxy;
                const ca_str = cfg.caFile();
                const ca_opt: ?[]const u8 = if (ca_str.len > 0) ca_str else null;
                const io = std.Io.Threaded.global_single_threaded.io();
                tls_client = tls_async.Client.init(allocator, io, .{
                    .server_name = node.host,
                    .alpn = if (node.h2) "h2" else "http/1.1",
                    .ca_file = ca_opt,
                    .verify_tls = cfg.upstream_verify_tls,
                    .trust = upstream_tls.trustFrom(cfg.upstream_trust),
                    .client_auth = upstream_tls.clientAuthFrom(cfg.upstream_client_creds),
                }) catch return false;
                if (node.h2) {
                    const h2_initial = h2_client.?.pendingOutput();
                    tls_client.?.start(node.host, h2_initial) catch return false;
                    h2_client.?.consumeOutput(h2_initial.len);
                } else {
                    tls_client.?.start(node.host, h1_req) catch return false;
                }
            }

            var resp_buf: [4096]u8 = undefined; // allow-hardcoded: 探活响应读取缓冲
            while (time_util.monotonicNowNs() < deadline) {
                // 1) 推进已解出的明文：TLS→H2 / TLS→H1 / 明文 H2
                if (tls_client) |*tc| {
                    if (node.h2) {
                        const pt = tc.plaintext();
                        if (pt.len > 0) {
                            h2_client.?.feed(pt) catch return false;
                            tc.consumePlaintext(pt.len);
                        }
                        if (h2_client.?.isFinished()) return parseProbeStatus(h2_client.?.plaintext());
                        const h2_out = h2_client.?.pendingOutput();
                        if (h2_out.len > 0) {
                            tc.encryptApp(h2_out) catch return false;
                            h2_client.?.consumeOutput(h2_out.len);
                        }
                    } else {
                        const pt = tc.plaintext();
                        if (std.mem.indexOf(u8, pt, "\r\n") != null) return parseProbeStatus(pt);
                    }
                } else if (h2_client) |*hc| {
                    if (hc.isFinished()) return parseProbeStatus(hc.plaintext());
                }
                // 2) 冲刷待发字节（TLS 优先，其次明文 H2 帧）
                const out_slice: []const u8 = if (tls_client) |*tc|
                    tc.pendingOutput()
                else if (h2_client) |*hc|
                    hc.pendingOutput()
                else
                    &.{};
                if (out_slice.len > 0) {
                    const w = Net.send(id, out_slice) catch |err| switch (err) {
                        error.WouldBlock => {
                            if (time_util.monotonicNowNs() >= deadline) return false;
                            sleepProbeSlice();
                            continue;
                        },
                        else => return false,
                    };
                    if (w == 0) return false;
                    if (tls_client) |*tc| tc.consumeOutput(w) else if (h2_client) |*hc| hc.consumeOutput(w);
                    continue;
                }
                // 3) 读取入站字节并喂给 TLS / H2 解析器
                const n = Net.recv(id, &resp_buf) catch |err| switch (err) {
                    error.WouldBlock => {
                        sleepProbeSlice();
                        continue;
                    },
                    else => return false,
                };
                if (n == 0) break;
                if (tls_client) |*tc| {
                    tc.feed(resp_buf[0..n]) catch return false;
                    tc.pump() catch return false;
                } else if (h2_client) |*hc| {
                    hc.feed(resp_buf[0..n]) catch return false;
                }
            }
            // EOF/超时兜底：已形成状态行/响应头时按已有结果判定。
            if (tls_client) |*tc| {
                if (!node.h2) {
                    const pt = tc.plaintext();
                    if (std.mem.indexOf(u8, pt, "\r\n") != null) return parseProbeStatus(pt);
                } else {
                    const pt = tc.plaintext();
                    if (pt.len > 0) h2_client.?.feed(pt) catch return false;
                    if (h2_client.?.plaintext().len > 0) return parseProbeStatus(h2_client.?.plaintext());
                }
            } else if (h2_client) |*hc| {
                if (hc.plaintext().len > 0) return parseProbeStatus(hc.plaintext());
            }
            return false;
        }

        /// H3/QUIC 节点探活：在健康检查线程内同步驱动一次 HEAD 请求，
        /// 收到完整 HTTP/3 响应（任意状态码）即视为节点存活；超时或握手失败返回 false。
        fn checkH3(self: *Self, node: *proxy.UpstreamNode, path: []const u8) bool {
            const ip4 = node.resolved_ip.load(.acquire);
            const ip6 = node.resolved_ip6;
            const has_v6 = node.has_ipv6.load(.acquire);
            if (ip4 == 0 and !has_v6) return false;
            const family: h3_up.AddrFamily = if (ip4 != 0 or !has_v6) .ipv4 else .ipv6;
            const cfg = self.server_ctx.proxy;
            const ca_str = cfg.caFile();
            const ca_opt: ?[]const u8 = if (ca_str.len > 0) ca_str else null;
            const timeout_ns: u64 = @intCast(@max(proxy.healthCheckTimeoutForNodePtrFor(self.server_ctx, node), 1));
            const allocator = std.heap.page_allocator;
            const start_ns = time_util.monotonicNowNs();
            const probe_path: []const u8 = if (path.len > 0) path else "/";
            const client = h3_up.Client.initTarget(
                allocator,
                family,
                ip4,
                ip6,
                node.port,
                node.host,
                cfg.upstream_verify_tls,
                ca_opt,
                upstream_tls.clientAuthFrom(cfg.upstream_client_creds),
                timeout_ns,
                start_ns,
                .{ .method = "HEAD", .path = probe_path, .authority = node.host },
            ) catch return false;
            const sleep_ts = std.os.linux.timespec{ .sec = 0, .nsec = 1_000_000 }; // allow-hardcoded: H3 探活轮询间隔 1ms
            while (!client.isDone()) {
                client.service(time_util.monotonicNowNs());
                if (client.isDone()) break;
                _ = std.os.linux.nanosleep(&sleep_ts, null);
            }
            var ok = false;
            if (client.getError() == null) {
                var resp = client.takeResponse();
                if (resp) |*r| {
                    ok = true;
                    r.deinit(allocator);
                }
            }
            client.destroy();
            return ok;
        }
    };
}

/// 解析 HTTP 探活状态行：2xx/3xx 视为健康，其余（含畸形/截断）视为失败。
fn parseProbeStatus(resp: []const u8) bool {
    const eol = std.mem.indexOf(u8, resp, "\r\n") orelse resp.len;
    const line = resp[0..eol];
    if (!std.mem.startsWith(u8, line, "HTTP/")) return false;
    const sp = std.mem.indexOfScalar(u8, line, ' ') orelse return false;
    if (sp + 4 > line.len) return false;
    const status = std.fmt.parseUnsigned(u16, line[sp + 1 .. sp + 4], 10) catch return false;
    return status >= 200 and status < 400;
}

fn isIpLiteral(host: []const u8) bool {
    if (proxy.parseIpv4(host) != null) return true;
    return std.mem.indexOfScalar(u8, host, ':') != null;
}

const MockCheckNet = struct {
    var probe_ok: bool = true;
    var closes: usize = 0;
    var connect_calls: usize = 0;

    pub fn connectWithProto(_: u8, _: []const u8, _: u16) !u64 {
        connect_calls += 1;
        if (!probe_ok) return error.ConnectionRefused;
        return 0x5150;
    }

    pub fn close(_: u64) !void {
        closes += 1;
    }
};

test "health_check: successful probe closes connection, failed probe reports false" {
    proxy.resetUpstreamsForTest();
    defer proxy.resetUpstreamsForTest();
    should_stop.store(false, .release);
    defer should_stop.store(false, .release);

    try std.testing.expect(proxy.addUpstream("127.0.0.1", 9));
    const node = proxy.upstreamAt(0).?;
    var checker = HealthChecker(MockCheckNet){};

    MockCheckNet.probe_ok = true;
    MockCheckNet.closes = 0;
    try std.testing.expect(checker.check(node));
    try std.testing.expectEqual(@as(usize, 1), MockCheckNet.closes);

    MockCheckNet.probe_ok = false;
    try std.testing.expect(!checker.check(node));
    try std.testing.expectEqual(@as(usize, 1), MockCheckNet.closes);
}

test "health_check: three failed rounds mark node unhealthy, next success recovers" {
    proxy.resetUpstreamsForTest();
    defer proxy.resetUpstreamsForTest();
    should_stop.store(false, .release);
    defer should_stop.store(false, .release);

    try std.testing.expect(proxy.addUpstream("127.0.0.1", 9));
    const node = proxy.upstreamAt(0).?;
    var checker = HealthChecker(MockCheckNet){};

    MockCheckNet.probe_ok = false;
    checker.runOnce();
    try std.testing.expect(node.is_alive.load(.monotonic));
    checker.runOnce();
    try std.testing.expect(node.is_alive.load(.monotonic));
    checker.runOnce();
    try std.testing.expect(!node.is_alive.load(.monotonic));

    MockCheckNet.probe_ok = true;
    checker.runOnce();
    try std.testing.expect(node.is_alive.load(.monotonic));
    try std.testing.expectEqual(@as(u32, 0), node.fail_count.load(.monotonic));
}

test "health_check: h3 node probe skips TCP connect and fails without resolved IPv4" {
    proxy.resetUpstreamsForTest();
    defer proxy.resetUpstreamsForTest();
    should_stop.store(false, .release);
    defer should_stop.store(false, .release);

    try std.testing.expect(proxy.addUpstreamWithProto(.h3, "127.0.0.1", 18444));
    const node = proxy.upstreamAt(0).?;
    node.resolved_ip.store(0, .release);
    var checker = HealthChecker(MockCheckNet){};
    MockCheckNet.connect_calls = 0;
    try std.testing.expect(!checker.check(node));
    try std.testing.expectEqual(@as(usize, 0), MockCheckNet.connect_calls);
}

test "health_check: requestStop is observable" {
    should_stop.store(false, .release);
    defer should_stop.store(false, .release);

    try std.testing.expect(!stopRequested());
    requestStop();
    try std.testing.expect(stopRequested());
}

test "health_check: h3 numeric host skips DNS refresh path" {
    try std.testing.expect(isIpLiteral("127.0.0.1"));
    try std.testing.expect(isIpLiteral("2001:db8::1"));
    try std.testing.expect(!isIpLiteral("upstream.test"));
}

const MockHttpNet = struct {
    var response: []const u8 = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    var last_req_len: usize = 0;
    var last_req_buf: [512]u8 = undefined;
    var last_req_bytes: usize = 0;
    var recv_done: bool = false;

    pub fn connectWithProto(_: u8, _: []const u8, _: u16) !u64 {
        return 0x6000;
    }

    pub fn send(_: u64, buf: []const u8) !usize {
        last_req_len = buf.len;
        const n = @min(buf.len, last_req_buf.len);
        @memcpy(last_req_buf[0..n], buf[0..n]);
        last_req_bytes = n;
        return buf.len;
    }

    pub fn recv(_: u64, out: []u8) !usize {
        if (recv_done) return 0;
        recv_done = true;
        const n = @min(out.len, response.len);
        @memcpy(out[0..n], response[0..n]);
        return n;
    }

    pub fn close(_: u64) !void {}
};

test "health_check: HTTP probe status parsing accepts 2xx/3xx only" {
    try std.testing.expect(parseProbeStatus("HTTP/1.1 200 OK\r\n"));
    try std.testing.expect(parseProbeStatus("HTTP/1.1 204 No Content\r\n"));
    try std.testing.expect(parseProbeStatus("HTTP/1.1 302 Found\r\n"));
    try std.testing.expect(!parseProbeStatus("HTTP/1.1 404 Not Found\r\n"));
    try std.testing.expect(!parseProbeStatus("HTTP/1.1 500 Internal Server Error\r\n"));
    try std.testing.expect(!parseProbeStatus("garbage"));
    try std.testing.expect(!parseProbeStatus(""));
}

test "health_check: HTTP path probe marks unhealthy on 5xx and recovers after threshold" {
    var sc = server_context.ServerContext{};
    proxy.resetUpstreamsForTestFor(&sc);
    defer proxy.resetUpstreamsForTestFor(&sc);
    try std.testing.expect(proxy.addUpstreamWithProtoFor(&sc, .tcp, "127.0.0.1", 8080));
    const node = proxy.upstreamAtFor(&sc, 0).?;
    proxy.configureHealthPathFor(&sc, "/healthz");
    proxy.setParamsFor(&sc, .{
        .health_check_timeout_ns = 500 * std.time.ns_per_ms, // allow-hardcoded: 测试探活超时
        .health_check_healthy_after = 2,
    });
    var checker = HealthChecker(MockHttpNet){ .server_ctx = &sc };

    MockHttpNet.response = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n";
    MockHttpNet.recv_done = false;
    try std.testing.expect(!checker.check(node));
    checker.runOnce();
    checker.runOnce();
    try std.testing.expect(node.is_alive.load(.monotonic));
    checker.runOnce();
    try std.testing.expect(!node.is_alive.load(.monotonic));

    // 恢复阈值 2：首次成功仍保持下线，第二次成功才恢复并清零失败计数。
    MockHttpNet.response = "HTTP/1.1 204 No Content\r\n\r\n";
    MockHttpNet.recv_done = false;
    checker.runOnce();
    try std.testing.expect(!node.is_alive.load(.monotonic));
    MockHttpNet.recv_done = false;
    checker.runOnce();
    try std.testing.expect(node.is_alive.load(.monotonic));
    try std.testing.expectEqual(@as(u32, 0), node.fail_count.load(.monotonic));
    try std.testing.expect(MockHttpNet.last_req_len > 0);
}

const MockH2Net = struct {
    var response: []const u8 = &.{};
    var recv_done: bool = false;
    var sent_bytes: usize = 0;

    pub fn connectWithProto(_: u8, _: []const u8, _: u16) !u64 {
        return 0x6200;
    }

    pub fn send(_: u64, buf: []const u8) !usize {
        sent_bytes += buf.len;
        return buf.len;
    }

    pub fn recv(_: u64, out: []u8) !usize {
        if (recv_done) return 0;
        recv_done = true;
        const n = @min(out.len, response.len);
        @memcpy(out[0..n], response[0..n]);
        return n;
    }

    pub fn close(_: u64) !void {}
};

test "health_check: plaintext H2 (h2c) HTTP probe accepts 200 :status" {
    var sc = server_context.ServerContext{};
    proxy.resetUpstreamsForTestFor(&sc);
    defer proxy.resetUpstreamsForTestFor(&sc);
    try std.testing.expect(proxy.addUpstreamWithProtoFor(&sc, .tcp, "127.0.0.1", 8080));
    const node = proxy.upstreamAtFor(&sc, 0).?;
    node.h2 = true;
    proxy.configureHealthPathFor(&sc, "/healthz");
    proxy.setParamsFor(&sc, .{
        .health_check_timeout_ns = 500 * std.time.ns_per_ms, // allow-hardcoded: 测试探活超时
        .health_check_healthy_after = 1,
    });
    var checker = HealthChecker(MockH2Net){ .server_ctx = &sc };
    // SETTINGS(空) + HEADERS(stream 1, END_HEADERS|END_STREAM, HPACK 静态索引 8 = :status 200)
    const h2_200 = [_]u8{ 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 1, 1, 5, 0, 0, 0, 1, 0x88 };
    MockH2Net.response = &h2_200;
    MockH2Net.recv_done = false;
    MockH2Net.sent_bytes = 0;
    try std.testing.expect(checker.check(node));
    try std.testing.expect(MockH2Net.sent_bytes > 0);
}

test "health_check: per-group health override applies path, timeout and healthy_after" {
    var sc = server_context.ServerContext{};
    proxy.resetUpstreamsForTestFor(&sc);
    defer proxy.resetUpstreamsForTestFor(&sc);
    const g = proxy.addGroupWithOptionsFor(&sc, "api", .{
        .strategy = .round_robin,
        .unhealthy_after = 3,
        .health_check_path = "/group-healthz",
        .health_check_timeout_ns = 300 * std.time.ns_per_ms, // allow-hardcoded: 测试探活超时
        .health_check_healthy_after = 2,
    }).?;
    try std.testing.expect(proxy.addUpstreamInGroupFor(&sc, g, .tcp, "127.0.0.1", 8080, false, false, 1));
    const node = proxy.upstreamAtFor(&sc, 0).?;
    // 全局配置与组级配置不同：节点必须使用组级探活路径与恢复阈值。
    proxy.configureHealthPathFor(&sc, "/global-healthz");
    proxy.setParamsFor(&sc, .{
        .health_check_timeout_ns = 900 * std.time.ns_per_ms, // allow-hardcoded: 测试探活超时
        .health_check_healthy_after = 1,
    });
    var checker = HealthChecker(MockHttpNet){ .server_ctx = &sc };

    MockHttpNet.response = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    MockHttpNet.recv_done = false;
    MockHttpNet.last_req_len = 0;
    try std.testing.expect(checker.check(node));
    try std.testing.expect(MockHttpNet.last_req_len > 0);
    try std.testing.expect(std.mem.indexOf(u8, MockHttpNet.last_req_buf[0..MockHttpNet.last_req_bytes], "GET /group-healthz HTTP/1.1") != null);
    try std.testing.expectEqualStrings("/group-healthz", proxy.healthCheckPathForNodePtrFor(&sc, node));
    try std.testing.expectEqual(@as(i128, 300 * std.time.ns_per_ms), proxy.healthCheckTimeoutForNodePtrFor(&sc, node)); // allow-hardcoded: 测试探活超时
    try std.testing.expectEqual(@as(u32, 2), proxy.healthCheckHealthyAfterForNodePtrFor(&sc, node));

    // 下线后按组级阈值 2 恢复：一次成功不恢复，两次才恢复。
    node.markProbeFailure(1);
    try std.testing.expect(!node.is_alive.load(.monotonic));
    MockHttpNet.recv_done = false;
    checker.runOnce();
    try std.testing.expect(!node.is_alive.load(.monotonic));
    MockHttpNet.recv_done = false;
    checker.runOnce();
    try std.testing.expect(node.is_alive.load(.monotonic));
    try std.testing.expect(node.recovered_at_ns.load(.monotonic) > 0);
}
