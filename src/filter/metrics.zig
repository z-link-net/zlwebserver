//! 指标收集过滤器。
// ============================================================================
// 指标收集过滤器 (Metrics Filter)
// A 层过滤器：全局指标收集、threadlocal 聚合与 proc 导出。
// 2026-12-05 拆分：每秒诊断报告与聚合输出 → metrics_report.zig。
// ============================================================================
const std = @import("std");
const ctx_mod = @import("../pipeline/context.zig");
const shared = @import("../core/shared_state.zig");
const worker_base = @import("../core/worker_base.zig");
const proc_file = @import("../observability/proc_file.zig");
const report = @import("metrics_report.zig");
const server_context = @import("../core/server_context.zig");

/// 统一 Worker 指标快照，消解底层驱动差异
pub const WorkerStats = struct {
    task_queue: usize,
    conn_map: usize,
    send_queue: usize,
    path_diag: *const worker_base.WorkerPathDiag,
};

/// 外部 Worker 统计读取回调指针
pub var worker_stats_fn: ?*const fn (opaque_ptr: *const anyopaque) WorkerStats = null;

// ── Phase 8 / Task 12.5 埋点：per-worker 请求分布（19-25ms 慢轮定位）──
// 慢轮假说：wrk 轮间连接重建时内核 hash 把连接分到不同 worker，慢轮 =
// 连接落到特定慢 worker。每请求完成时按 worker 累计计数/耗时/慢请求数，
// logReport 周期输出分布（读走重置，窗口 = 打印周期 1s）。
pub const MAX_PIPELINE_WORKERS: usize = 64;
const SLOW_REQ_THRESHOLD_NS: u64 = 5 * std.time.ns_per_ms;

const WorkerRequestSlot = struct {
    count: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    slow: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    ns_sum: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    _pad: [40]u8 = [_]u8{0} ** 40,
};

var worker_req_slots = [_]WorkerRequestSlot{.{}} ** MAX_PIPELINE_WORKERS;

/// 线程本地请求分布累计；由 flushWorkerRequestSample 周期批量提交，
/// 避免每个请求 3 次跨核原子操作（默认 8 worker 时同一 slot 无竞争但仍耗指令）。
threadlocal var tl_worker_req_count: u64 = 0;
threadlocal var tl_worker_req_ns: u64 = 0;
threadlocal var tl_worker_req_slow: u64 = 0;

pub fn noteWorkerRequest(req_ns: u64) void {
    tl_worker_req_count += 1;
    tl_worker_req_ns += req_ns;
    if (req_ns > SLOW_REQ_THRESHOLD_NS) tl_worker_req_slow += 1;
}

fn flushWorkerRequestSample() void {
    if (tl_worker_req_count == 0) return;
    const idx = @min(worker_base.pipeline_worker_index, MAX_PIPELINE_WORKERS - 1);
    const slot = &worker_req_slots[idx];
    _ = slot.count.fetchAdd(tl_worker_req_count, .monotonic);
    _ = slot.ns_sum.fetchAdd(tl_worker_req_ns, .monotonic);
    if (tl_worker_req_slow != 0) _ = slot.slow.fetchAdd(tl_worker_req_slow, .monotonic);
    tl_worker_req_count = 0;
    tl_worker_req_ns = 0;
    tl_worker_req_slow = 0;
}

pub fn takeWorkerRequestSample(buf: []u8) []const u8 {
    var pos: usize = 0;
    var any = false;
    for (0..MAX_PIPELINE_WORKERS) |idx| {
        const slot = &worker_req_slots[idx];
        const n = slot.count.swap(0, .monotonic);
        if (n == 0) continue;
        any = true;
        const s = slot.ns_sum.swap(0, .monotonic);
        const slow = slot.slow.swap(0, .monotonic);
        const avg_us = s / n / 1000;
        const written = std.fmt.bufPrint(buf[pos..], "w{d}:{d}req/{d}us/slow{d} ", .{ idx, n, avg_us, slow }) catch break;
        pos += written.len;
    }
    if (!any) return "none";
    return buf[0..pos];
}

const is_test = @import("builtin").is_test;

threadlocal var tl_requests: usize = 0;
threadlocal var tl_rx_bytes: usize = 0;
threadlocal var tl_tx_bytes: usize = 0;

/// 指标收集过滤器 (A)
pub const MetricsFilter = struct {
    /// 请求预处理：递增总请求计数器
    pub fn preHandle(ctx: *ctx_mod.RequestContext) bool {
        _ = ctx;
        if (comptime is_test) {
            _ = shared.global_state.total_requests.fetchAdd(1, .monotonic);
        } else {
            tl_requests += 1;
            if (tl_requests >= 64) {
                _ = shared.global_state.total_requests.fetchAdd(@intCast(tl_requests), .monotonic);
                tl_requests = 0;
            }
        }
        return true;
    }

    /// 请求后置处理：累计接收和发送字节数到全局计数器
    pub fn postHandle(ctx: *ctx_mod.RequestContext) void {
        postHandleSized(ctx, ctx.req_len, ctx.tx_off);
    }

    /// 显式字节数的后置处理（pipelining 攒批时单响应计数不依赖 ctx 偏移）。
    pub fn postHandleSized(ctx: *ctx_mod.RequestContext, req_bytes: usize, tx_bytes: usize) void {
        _ = ctx;
        if (comptime is_test) {
            _ = shared.global_state.rx_bytes.fetchAdd(req_bytes, .monotonic);
            _ = shared.global_state.tx_bytes.fetchAdd(tx_bytes, .monotonic);
        } else {
            tl_rx_bytes += req_bytes;
            tl_tx_bytes += tx_bytes;
            if (tl_rx_bytes >= 65536 or tl_tx_bytes >= 65536) {
                flushLocalBytes();
            }
        }
    }

    pub fn flushLocalMetrics() void {
        if (tl_requests > 0) {
            _ = shared.global_state.total_requests.fetchAdd(@intCast(tl_requests), .monotonic);
            tl_requests = 0;
        }
        flushLocalBytes();
        flushWorkerRequestSample();
    }

    inline fn flushLocalBytes() void {
        if (tl_rx_bytes > 0) {
            _ = shared.global_state.rx_bytes.fetchAdd(@intCast(tl_rx_bytes), .monotonic);
            tl_rx_bytes = 0;
        }
        if (tl_tx_bytes > 0) {
            _ = shared.global_state.tx_bytes.fetchAdd(@intCast(tl_tx_bytes), .monotonic);
            tl_tx_bytes = 0;
        }
    }

    /// 定时打印系统运行快照（实现见 metrics_report.zig）。
    pub fn logReport() void {
        report.logReport();
    }

    /// 将诊断指标快照写入 proc 文件系统 (例如 /var/run/zlwebserver/metrics)
    /// 确保在 std_options.log_level = .err 时依然可以通过文件系统完整观测系统运行指标
    pub fn writeProcFile(proc_dir: []const u8) !void {
        const stats = shared.global_state.getSnapshot();
        const lifecycle = shared.global_state.lifecycleSnapshot();

        var out: [1024]u8 = undefined;
        const msg = try std.fmt.bufPrint(
            &out,
            "active_connections={d}\n" ++
                "total_requests={d}\n" ++
                "rx_bytes={d}\n" ++
                "tx_bytes={d}\n" ++
                "connections_created={d}\n" ++
                "connections_destroyed={d}\n" ++
                "accepts={d}\n" ++
                "connected={d}\n" ++
                "recv_ready={d}\n" ++
                "send_ready={d}\n" ++
                "responses={d}\n" ++
                "closed={d}\n" ++
                "errors={d}\n",
            .{
                stats.active,
                stats.total,
                stats.rx,
                stats.tx,
                shared.global_state.connections_created.load(.monotonic),
                shared.global_state.connections_destroyed.load(.monotonic),
                lifecycle.accept_contexts,
                lifecycle.completion_connected,
                lifecycle.completion_recv_ready,
                lifecycle.completion_send_ready,
                lifecycle.response_complete,
                lifecycle.completion_closed,
                lifecycle.completion_err,
            },
        );
        try proc_file.write(proc_dir, "metrics", msg);
    }
};

// ============================================================================
// Prometheus 文本端点（[metrics].http_enabled / http_path / allowlist）
// ============================================================================

const max_allow = 16;
var g_http_enabled = std.atomic.Value(bool).init(false);
var g_http_path: [128]u8 = undefined;
var g_http_path_len = std.atomic.Value(usize).init(0);
var g_allow: [max_allow]u32 = undefined;
var g_allow_n = std.atomic.Value(usize).init(0);
var g_allow_unknown = std.atomic.Value(bool).init(false);

fn parseIpv4(s: []const u8) ?u32 {
    var parts: [4]u32 = undefined;
    var n: usize = 0;
    var start: usize = 0;
    var i: usize = 0;
    while (i <= s.len) : (i += 1) {
        if (i == s.len or s[i] == '.') {
            if (n >= 4) return null;
            const seg = s[start..i];
            if (seg.len == 0) return null;
            const v = std.fmt.parseUnsigned(u32, seg, 10) catch return null;
            if (v > 255) return null;
            parts[n] = v;
            n += 1;
            start = i + 1;
        }
    }
    if (n != 4) return null;
    // 与 RequestContext.peer_ip4 / firewall.parseIp4 同字节序（sockaddr_in.addr 原生序）。
    const b = [4]u8{ @intCast(parts[0]), @intCast(parts[1]), @intCast(parts[2]), @intCast(parts[3]) };
    return std.mem.readInt(u32, &b, .little);
}

/// 配置 Prometheus 端点（启动与 SIGHUP 热加载）；allowlist 为逗号分隔 IPv4。
pub fn configureHttp(enabled: bool, path: []const u8, allowlist: []const u8, allow_unknown: bool) void {
    const use_path = if (path.len > 0 and path[0] == '/' and path.len <= g_http_path.len) path else "/metrics";
    @memcpy(g_http_path[0..use_path.len], use_path);

    var n: usize = 0;
    var it = std.mem.splitScalar(u8, allowlist, ',');
    while (it.next()) |raw| {
        const tok = std.mem.trim(u8, raw, " \t");
        if (tok.len == 0) continue;
        if (parseIpv4(tok)) |ip| {
            if (n < max_allow) {
                g_allow[n] = ip;
                n += 1;
            }
        } else {
            std.log.warn("metrics: invalid allowlist entry {s}, ignored", .{tok});
        }
    }
    g_allow_n.store(n, .monotonic);
    g_allow_unknown.store(allow_unknown, .monotonic);
    g_http_path_len.store(use_path.len, .monotonic);
    g_http_enabled.store(enabled, .monotonic);
}

fn peerAllowed(ctx: *ctx_mod.RequestContext) bool {
    if (!ctx.peer_known) return g_allow_unknown.load(.monotonic);
    const n = g_allow_n.load(.monotonic);
    if (n == 0) return true;
    for (g_allow[0..n]) |a| {
        if (a == ctx.peer_ip4) return true;
    }
    return false;
}

fn renderPrometheus(sc: *const server_context.ServerContext, buf: []u8) ?[]const u8 {
    const stats = shared.global_state.getSnapshot();
    const lc = shared.global_state.lifecycleSnapshot();
    const base = std.fmt.bufPrint(
        buf,
        "# HELP zlwebserver_active_connections Current active connections\n" ++
            "# TYPE zlwebserver_active_connections gauge\n" ++
            "zlwebserver_active_connections {d}\n" ++
            "# HELP zlwebserver_total_requests Total HTTP requests\n" ++
            "# TYPE zlwebserver_total_requests counter\n" ++
            "zlwebserver_total_requests {d}\n" ++
            "# HELP zlwebserver_rx_bytes_total Total bytes received\n" ++
            "# TYPE zlwebserver_rx_bytes_total counter\n" ++
            "zlwebserver_rx_bytes_total {d}\n" ++
            "# HELP zlwebserver_tx_bytes_total Total bytes sent\n" ++
            "# TYPE zlwebserver_tx_bytes_total counter\n" ++
            "zlwebserver_tx_bytes_total {d}\n" ++
            "# HELP zlwebserver_connections_created_total Total connections created\n" ++
            "# TYPE zlwebserver_connections_created_total counter\n" ++
            "zlwebserver_connections_created_total {d}\n" ++
            "# HELP zlwebserver_connections_destroyed_total Total connections destroyed\n" ++
            "# TYPE zlwebserver_connections_destroyed_total counter\n" ++
            "zlwebserver_connections_destroyed_total {d}\n" ++
            "# HELP zlwebserver_responses_total Total responses completed\n" ++
            "# TYPE zlwebserver_responses_total counter\n" ++
            "zlwebserver_responses_total {d}\n" ++
            "# HELP zlwebserver_errors_total Total completion errors\n" ++
            "# TYPE zlwebserver_errors_total counter\n" ++
            "zlwebserver_errors_total {d}\n",
        .{
            stats.active,
            stats.total,
            stats.rx,
            stats.tx,
            shared.global_state.connections_created.load(.monotonic),
            shared.global_state.connections_destroyed.load(.monotonic),
            lc.response_complete,
            lc.completion_err,
        },
    ) catch return null;
    var pos: usize = base.len;
    // 上游组健康水位（代理高可用观测）：按组输出节点总数与存活数。
    const s = &sc.tables().upstreams;
    if (s.group_count > 0) {
        const hdr = "# HELP zlwebserver_upstreams_total Upstream nodes per group\n" ++
            "# TYPE zlwebserver_upstreams_total gauge\n" ++
            "# HELP zlwebserver_upstreams_healthy Healthy upstream nodes per group\n" ++
            "# TYPE zlwebserver_upstreams_healthy gauge\n";
        if (pos + hdr.len > buf.len) return null;
        @memcpy(buf[pos..][0..hdr.len], hdr);
        pos += hdr.len;
        for (s.groups[0..s.group_count]) |g| {
            const line = std.fmt.bufPrint(buf[pos..], "zlwebserver_upstreams_total{{group=\"{s}\"}} {d}\n", .{ g.name, g.node_count }) catch return null;
            pos += line.len;
        }
        for (s.groups[0..s.group_count]) |g| {
            var healthy: usize = 0;
            const start: usize = g.node_start;
            const count: usize = g.node_count;
            if (start + count <= s.count) {
                for (s.nodes[start..][0..count]) |*n| {
                    if (n.is_alive.load(.monotonic)) healthy += 1;
                }
            }
            const line = std.fmt.bufPrint(buf[pos..], "zlwebserver_upstreams_healthy{{group=\"{s}\"}} {d}\n", .{ g.name, healthy }) catch return null;
            pos += line.len;
        }
    }
    return buf[0..pos];
}

fn writeStatus(ctx: *ctx_mod.RequestContext, code: u16) void {
    const reason: []const u8 = if (code == 403) "Forbidden" else "Internal Server Error";
    var b: [128]u8 = undefined;
    const t = std.fmt.bufPrint(&b, "HTTP/1.1 {d} {s}\r\nContent-Length: 0\r\nConnection: {s}\r\n\r\n", .{
        code, reason, if (ctx.keep_alive) "keep-alive" else "close",
    }) catch return;
    if (t.len > ctx.tx_buffer.len) {
        ctx.tx_len = 0;
        return;
    }
    @memcpy(ctx.tx_buffer[0..t.len], t);
    ctx.tx_len = t.len;
}

fn writeText(ctx: *ctx_mod.RequestContext, body: []const u8) void {
    var hb: [256]u8 = undefined;
    const hdr = std.fmt.bufPrint(&hb, "HTTP/1.1 200 OK\r\n" ++
        "Content-Type: text/plain; version=0.0.4\r\n" ++
        "Content-Length: {d}\r\nConnection: {s}\r\n\r\n", .{
        body.len, if (ctx.keep_alive) "keep-alive" else "close",
    }) catch {
        writeStatus(ctx, 500);
        return;
    };
    if (hdr.len + body.len > ctx.tx_buffer.len) {
        writeStatus(ctx, 500);
        return;
    }
    @memcpy(ctx.tx_buffer[0..hdr.len], hdr);
    @memcpy(ctx.tx_buffer[hdr.len .. hdr.len + body.len], body);
    ctx.tx_len = hdr.len + body.len;
}

/// 若本次请求命中已启用的 Prometheus 端点则写出并返回 true。
pub fn handleHttp(ctx: *ctx_mod.RequestContext) bool {
    if (!g_http_enabled.load(.monotonic)) return false;
    const plen = g_http_path_len.load(.monotonic);
    const raw = if (std.mem.indexOfScalar(u8, ctx.path, '?')) |q| ctx.path[0..q] else ctx.path;
    if (!std.mem.eql(u8, raw, g_http_path[0..plen])) return false;
    if (!peerAllowed(ctx)) {
        writeStatus(ctx, 403);
        return true;
    }
    var body_buf: [8192]u8 = undefined; // allow-hardcoded: Prometheus 文本栈上限
    const body = renderPrometheus(ctx.server_ctx, &body_buf) orelse {
        writeStatus(ctx, 500);
        return true;
    };
    writeText(ctx, body);
    return true;
}

test "metrics: MetricsFilter preHandle and postHandle count requests and bytes" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx_buf: [128]u8 = undefined;
    var tx_buf: [128]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 1,
        .arena = arena,
        .rx_buffer = rx_buf[0..],
        .tx_buffer = tx_buf[0..],
    };
    defer ctx.deinit();

    ctx.req_len = 42;
    ctx.tx_off = 120;

    const req_before = shared.global_state.total_requests.load(.monotonic);
    const rx_before = shared.global_state.rx_bytes.load(.monotonic);
    const tx_before = shared.global_state.tx_bytes.load(.monotonic);

    try std.testing.expect(MetricsFilter.preHandle(&ctx));
    MetricsFilter.postHandle(&ctx);

    try std.testing.expectEqual(req_before + 1, shared.global_state.total_requests.load(.monotonic));
    try std.testing.expectEqual(rx_before + 42, shared.global_state.rx_bytes.load(.monotonic));
    try std.testing.expectEqual(tx_before + 120, shared.global_state.tx_bytes.load(.monotonic));
}

test "metrics: Prometheus endpoint gated by enable and allowlist" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx_buf: [16]u8 = undefined;
    var tx_buf: [2048]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 1,
        .arena = arena,
        .rx_buffer = rx_buf[0..],
        .tx_buffer = tx_buf[0..],
        .peer_known = true,
        .peer_ip4 = std.mem.readInt(u32, &[4]u8{ 127, 0, 0, 1 }, .little),
    };
    defer ctx.deinit();
    ctx.path = "/metrics";

    configureHttp(true, "/metrics", "127.0.0.1", false);
    defer configureHttp(false, "/metrics", "", false);
    try std.testing.expect(handleHttp(&ctx));
    try std.testing.expect(std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "zlwebserver_total_requests") != null);

    // 非白名单 IP → 403
    var denied = ctx;
    denied.tx_len = 0;
    denied.peer_ip4 = std.mem.readInt(u32, &[4]u8{ 8, 8, 8, 8 }, .little);
    try std.testing.expect(handleHttp(&denied));
    try std.testing.expect(std.mem.indexOf(u8, denied.tx_buffer[0..denied.tx_len], "403") != null);

    // 关闭后不接管
    configureHttp(false, "/metrics", "", false);
    try std.testing.expect(!handleHttp(&ctx));
}

test "metrics: unknown peer gated by allow_unknown_peer" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx_buf: [16]u8 = undefined;
    var tx_buf: [2048]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 2,
        .arena = arena,
        .rx_buffer = rx_buf[0..],
        .tx_buffer = tx_buf[0..],
        .peer_known = false,
    };
    defer ctx.deinit();
    ctx.path = "/metrics";

    configureHttp(true, "/metrics", "", false);
    try std.testing.expect(handleHttp(&ctx));
    try std.testing.expect(std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "403") != null);

    configureHttp(true, "/metrics", "", true);
    defer configureHttp(false, "/metrics", "", false);
    ctx.tx_len = 0;
    try std.testing.expect(handleHttp(&ctx));
    try std.testing.expect(std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "200 OK") != null);
}

test "metrics: upstream health gauges reflect group nodes" {
    const proxy_mod = @import("../handler/proxy.zig");
    var sc = server_context.ServerContext{};
    proxy_mod.resetUpstreamsForTestFor(&sc);
    defer proxy_mod.resetUpstreamsForTestFor(&sc);
    const g = proxy_mod.addGroupWithOptionsFor(&sc, "api", .{ .strategy = .round_robin, .unhealthy_after = 3 }).?;
    try std.testing.expect(proxy_mod.addUpstreamInGroupFor(&sc, g, .tcp, "127.0.0.1", 9000, false, false, 1));
    try std.testing.expect(proxy_mod.addUpstreamInGroupFor(&sc, g, .tcp, "127.0.0.1", 9001, false, false, 1));
    proxy_mod.upstreamAtFor(&sc, 1).?.is_alive.store(false, .monotonic);

    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx_buf: [16]u8 = undefined;
    var tx_buf: [8192]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 3,
        .arena = arena,
        .rx_buffer = rx_buf[0..],
        .tx_buffer = tx_buf[0..],
        .server_ctx = &sc,
        .peer_known = true,
        .peer_ip4 = std.mem.readInt(u32, &[4]u8{ 127, 0, 0, 1 }, .little),
    };
    defer ctx.deinit();
    ctx.path = "/metrics";
    configureHttp(true, "/metrics", "127.0.0.1", false);
    defer configureHttp(false, "/metrics", "", false);
    try std.testing.expect(handleHttp(&ctx));
    const body = ctx.tx_buffer[0..ctx.tx_len];
    try std.testing.expect(std.mem.indexOf(u8, body, "zlwebserver_upstreams_total{group=\"api\"} 2") != null);
    try std.testing.expect(std.mem.indexOf(u8, body, "zlwebserver_upstreams_healthy{group=\"api\"} 1") != null);
}
