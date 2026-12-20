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
const time_util = @import("../utils/time.zig");
const h3_up = zlcore.quic.zlquic.http3.upstream_client;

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
                    // 探测恢复：清零失败计数并复活（半开 → 全开）
                    node.markHealthy();
                } else {
                    // 与数据面同口径：连续 [proxy].unhealthy_after 次失败才置死
                    node.markUnhealthy(proxy.unhealthyAfterForNodePtrFor(self.server_ctx, node));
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
            if (node.proto == .h3) {
                // h3 域名节点在探活线程内周期性刷新解析结果（IPv4 优先，回落 IPv6）。
                if (!isIpLiteral(node.host)) {
                    if (node.has_ipv6.load(.acquire)) {
                        if (proxy.resolveDnsIpv6(node.host, node.port)) |new_ip6| node.resolved_ip6 = new_ip6;
                    } else if (proxy.resolveDnsIpv4(node.host, node.port)) |new_ip| {
                        node.resolved_ip.store(new_ip, .release);
                    }
                }
                return self.checkH3(node);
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

        /// H3/QUIC 节点探活：在健康检查线程内同步驱动一次 HEAD / 请求，
        /// 收到完整 HTTP/3 响应（任意状态码）即视为节点存活；超时或握手失败返回 false。
        fn checkH3(self: *Self, node: *proxy.UpstreamNode) bool {
            const ip4 = node.resolved_ip.load(.acquire);
            const ip6 = node.resolved_ip6;
            const has_v6 = node.has_ipv6.load(.acquire);
            if (ip4 == 0 and !has_v6) return false;
            const family: h3_up.AddrFamily = if (ip4 != 0 or !has_v6) .ipv4 else .ipv6;
            const cfg = self.server_ctx.proxy;
            const ca_str = cfg.caFile();
            const ca_opt: ?[]const u8 = if (ca_str.len > 0) ca_str else null;
            const timeout_ns: u64 = @intCast(@max(proxy.paramsFor(self.server_ctx).connect_timeout_ns, 1));
            const allocator = std.heap.page_allocator;
            const start_ns = time_util.monotonicNowNs();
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
                .{ .method = "HEAD", .path = "/", .authority = node.host },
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
