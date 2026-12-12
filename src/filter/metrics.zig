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
