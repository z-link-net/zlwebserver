//! 指标报告与诊断输出。
// ============================================================================
// 指标报告与诊断输出（Metrics Report）
//
// 自 metrics.zig 拆分（2026-12-05）：每秒诊断报告、连接/Worker/后端 poll
// 聚合、per-worker 请求分布与 WORKER_PATH_DIAG。MetricsFilter 的采集
// 与 proc 导出仍保留在 metrics.zig。
// ============================================================================
const std = @import("std");
const shared = @import("../core/shared_state.zig");
const build_options = @import("build_options");
const zlcore = @import("zlcore");
const socket = zlcore.impl.socket;
const metrics = @import("metrics.zig");

/// 高频诊断日志开关：默认关闭，仅在显式设置 ZLWEBSERVER_PATH_DIAG 时输出。
/// 仅在每秒报告点调用，直接查询环境变量，不新增模块级缓存状态。
fn pathDiagEnabled() bool {
    return std.c.getenv("ZLWEBSERVER_PATH_DIAG") != null;
}

var prev_created: u64 = 0;
var prev_destroyed: u64 = 0;
var prev_rx_packets: u64 = 0;
var prev_rx_drops: u64 = 0;
var last_report_time_ms: i64 = 0;

fn milliTimestamp() i64 {
    var ts: std.os.linux.timespec = .{ .sec = 0, .nsec = 0 };
    const rc = std.os.linux.clock_gettime(std.os.linux.CLOCK.REALTIME, &ts);
    if (std.os.linux.errno(rc) == .SUCCESS) {
        return @intCast(ts.sec * 1000 + @divTrunc(ts.nsec, std.time.ns_per_ms));
    }
    return 0;
}

/// 定时打印系统运行快照 (A: 自查逻辑)
/// 输出活跃连接数、总请求数、RX/TX 吞吐量及各生命周期阶段的详细统计
pub fn logReport() void {
    const elapsed_s = elapsedSinceLastReport();

    // Phase 8 / Task 12.5 埋点：per-worker 请求分布（读走重置，窗口 1s）。
    emitWorkerRequestDist();

    const stats = shared.global_state.getSnapshot();
    const lifecycle = shared.global_state.lifecycleSnapshot();

    const conn = sampleConnectionRates(elapsed_s);

    var task_q_buf: [256]u8 = undefined;
    var worker_conn_buf: [256]u8 = undefined;
    var worker_q_buf: [256]u8 = undefined;
    const agg = collectWorkerAggregates(task_q_buf[0..], worker_conn_buf[0..], worker_q_buf[0..]);

    // 5. task_queue_enqueue_fail
    const task_queue_enqueue_fail = shared.global_state.task_queue_enqueue_failed.load(.monotonic);

    const backend = sampleBackendPollStats(elapsed_s);

    logDiagnosticMetrics(stats.active, conn, agg, task_queue_enqueue_fail, backend);
    logLifecycleMetrics(lifecycle);
    if (pathDiagEnabled()) logWorkerPathDiag(shared.global_state.workers);
}

/// 距上次报告的时间窗口（秒）；首次调用固定按 1s 计算。
fn elapsedSinceLastReport() f64 {
    const now_ms = milliTimestamp();
    const elapsed_s = if (last_report_time_ms == 0) 1.0 else @as(f64, @floatFromInt(now_ms - last_report_time_ms)) / 1000.0;
    last_report_time_ms = now_ms;
    return elapsed_s;
}

/// Phase 8 / Task 12.5 埋点：per-worker 请求分布（读走重置，窗口 1s）。
/// 慢轮假说验证：wrk 轮间连接重建后连接落到不同 worker——慢轮 =
/// 特定慢 worker（该 worker 的 avg_us/slow 显著高于其他）。
fn emitWorkerRequestDist() void {
    var wdist_buf: [1024]u8 = undefined;
    const wdist = metrics.takeWorkerRequestSample(&wdist_buf);
    std.log.debug("[PIPELINE_WORKER_DIST] {s}", .{wdist});
}

const ConnectionRates = struct {
    create_rate: f64,
    destroy_rate: f64,
    created_total: u64,
    destroyed_total: u64,
};

/// 2 & 3. 连接创建/销毁速率。
fn sampleConnectionRates(elapsed_s: f64) ConnectionRates {
    const cur_created = shared.global_state.connections_created.load(.monotonic);
    const cur_destroyed = shared.global_state.connections_destroyed.load(.monotonic);
    const rates = ConnectionRates{
        .create_rate = @as(f64, @floatFromInt(cur_created - prev_created)) / elapsed_s,
        .destroy_rate = @as(f64, @floatFromInt(cur_destroyed - prev_destroyed)) / elapsed_s,
        .created_total = cur_created,
        .destroyed_total = cur_destroyed,
    };
    prev_created = cur_created;
    prev_destroyed = cur_destroyed;
    return rates;
}

const WorkerAggregates = struct {
    total_task_q: usize,
    total_worker_conn: usize,
    total_worker_q: usize,
    task_q_str: []const u8,
    worker_conn_str: []const u8,
    worker_q_str: []const u8,
};

/// 4, 6 & 7. task_queue_depth / worker_connections / worker_queue_depth 聚合。
fn collectWorkerAggregates(task_q_buf: []u8, worker_conn_buf: []u8, worker_q_buf: []u8) WorkerAggregates {
    var task_q_slice: []u8 = task_q_buf;
    var worker_conn_slice: []u8 = worker_conn_buf;
    var worker_q_slice: []u8 = worker_q_buf;

    var total_task_q: usize = 0;
    var total_worker_conn: usize = 0;
    var total_worker_q: usize = 0;

    const workers = shared.global_state.workers;
    for (workers, 0..) |worker_opaque, i| {
        var tqd: usize = 0;
        var wcn: usize = 0;
        var wqd: usize = 0;
        if (metrics.worker_stats_fn) |sfn| {
            const s = sfn(worker_opaque);
            tqd = s.task_queue;
            wcn = s.conn_map;
            wqd = s.send_queue;
        }

        total_task_q += tqd;
        total_worker_conn += wcn;
        total_worker_q += wqd;

        if (i > 0) {
            task_q_slice = if (std.fmt.bufPrint(task_q_slice, ", ", .{})) |s| task_q_slice[s.len..] else |_| task_q_slice;
            worker_conn_slice = if (std.fmt.bufPrint(worker_conn_slice, ", ", .{})) |s| worker_conn_slice[s.len..] else |_| worker_conn_slice;
            worker_q_slice = if (std.fmt.bufPrint(worker_q_slice, ", ", .{})) |s| worker_q_slice[s.len..] else |_| worker_q_slice;
        }
        task_q_slice = if (std.fmt.bufPrint(task_q_slice, "w{d}={d}", .{ i, tqd })) |s| task_q_slice[s.len..] else |_| task_q_slice;
        worker_conn_slice = if (std.fmt.bufPrint(worker_conn_slice, "w{d}={d}", .{ i, wcn })) |s| worker_conn_slice[s.len..] else |_| worker_conn_slice;
        worker_q_slice = if (std.fmt.bufPrint(worker_q_slice, "w{d}={d}", .{ i, wqd })) |s| worker_q_slice[s.len..] else |_| worker_q_slice;
    }

    return .{
        .total_task_q = total_task_q,
        .total_worker_conn = total_worker_conn,
        .total_worker_q = total_worker_q,
        .task_q_str = task_q_buf[0 .. task_q_buf.len - task_q_slice.len],
        .worker_conn_str = worker_conn_buf[0 .. worker_conn_buf.len - worker_conn_slice.len],
        .worker_q_str = worker_q_buf[0 .. worker_q_buf.len - worker_q_slice.len],
    };
}

const BackendPollStats = struct {
    rx_pkts: u64 = 0,
    rx_drops: u64 = 0,
    rx_pkts_rate: f64 = 0,
    rx_drops_rate: f64 = 0,
    poll_calls: u64 = 0,
    poll_sys_calls: u64 = 0,
    poll_sys_time_total_ms: f64 = 0,
    poll_sys_time_avg_us: f64 = 0,
    poll_sys_time_max_ms: f64 = 0,
};

/// 第 8、9、10 项：rx_packets / rx_drops / backend_poll_time_breakdown。
fn sampleBackendPollStats(elapsed_s: f64) BackendPollStats {
    var out = BackendPollStats{};
    if (comptime build_options.enable_zlstack) {
        if (comptime @hasDecl(socket, "getXdpDebugInfo")) {
            if (socket.getXdpDebugInfo()) |af_ptr| {
                const AfDebugInfo = extern struct {
                    rx_seen_packets: u64,
                    rx_dropped_sys: u64,
                    poll_calls: u64,
                    poll_sys_calls: u64,
                    poll_sys_time_total_ns: u64,
                    poll_sys_time_max_ns: u64,
                };
                const af = @as(*const AfDebugInfo, @ptrCast(@alignCast(af_ptr)));
                out.rx_pkts = af.rx_seen_packets;
                out.rx_drops = af.rx_dropped_sys;

                out.poll_calls = af.poll_calls;
                out.poll_sys_calls = af.poll_sys_calls;
                out.poll_sys_time_total_ms = @as(f64, @floatFromInt(af.poll_sys_time_total_ns)) / 1_000_000.0;
                out.poll_sys_time_max_ms = @as(f64, @floatFromInt(af.poll_sys_time_max_ns)) / 1_000_000.0;
                if (af.poll_sys_calls > 0) {
                    out.poll_sys_time_avg_us = @as(f64, @floatFromInt(af.poll_sys_time_total_ns)) / @as(f64, @floatFromInt(af.poll_sys_calls)) / 1000.0;
                }

                out.rx_pkts_rate = @as(f64, @floatFromInt(out.rx_pkts - prev_rx_packets)) / elapsed_s;
                out.rx_drops_rate = @as(f64, @floatFromInt(out.rx_drops - prev_rx_drops)) / elapsed_s;

                prev_rx_packets = out.rx_pkts;
                prev_rx_drops = out.rx_drops;
            }
        }
    }
    return out;
}

/// 打印 DIAGNOSTIC METRICS 主报告。
fn logDiagnosticMetrics(active_connections: usize, conn: ConnectionRates, agg: WorkerAggregates, task_queue_enqueue_fail: u64, backend: BackendPollStats) void {
    std.log.info("\n=== DIAGNOSTIC METRICS ===\n" ++
        "1. active_connections: {d}\n" ++
        "2. connection_create_rate: {d:.2}/s (total={d})\n" ++
        "3. connection_destroy_rate: {d:.2}/s (total={d})\n" ++
        "4. task_queue_depth: total={d} [{s}]\n" ++
        "5. task_queue_enqueue_fail: {d}\n" ++
        "6. worker_connections: total={d} [{s}]\n" ++
        "7. worker_queue_depth: total={d} [{s}]\n" ++
        "8. rx_packets: {d:.2}/s (total={d})\n" ++
        "9. rx_drops: {d:.2}/s (total={d})\n" ++
        "10. backend_poll_time_breakdown: calls={d}, sys_polls={d}, sys_time_total={d:.3} ms, sys_time_avg={d:.2} us, sys_time_max={d:.3} ms\n" ++
        "==========================", .{
        active_connections,
        conn.create_rate,
        conn.created_total,
        conn.destroy_rate,
        conn.destroyed_total,
        agg.total_task_q,
        agg.task_q_str,
        task_queue_enqueue_fail,
        agg.total_worker_conn,
        agg.worker_conn_str,
        agg.total_worker_q,
        agg.worker_q_str,
        backend.rx_pkts_rate,
        backend.rx_pkts,
        backend.rx_drops_rate,
        backend.rx_drops,
        backend.poll_calls,
        backend.poll_sys_calls,
        backend.poll_sys_time_total_ms,
        backend.poll_sys_time_avg_us,
        backend.poll_sys_time_max_ms,
    });
}

/// 打印生命周期与 APP 管线指标（兼容旧格式）。
fn logLifecycleMetrics(lifecycle: shared.GlobalState.LifecycleSnapshot) void {
    // 打印原始生命周期统计以保持兼容
    const total_req_on_close = lifecycle.total_request_count_on_close;
    const closed_conns = lifecycle.connections_closed_for_avg;
    const avg_requests_per_conn = if (closed_conns > 0) total_req_on_close / closed_conns else 0;
    const ss = socket.globalStageStats();
    const parse_ok = ss.app_parse_ok.load(.monotonic);
    const handler_begin = ss.app_handler_begin.load(.monotonic);
    const handler_end = ss.app_handler_end.load(.monotonic);
    std.log.info("[LIFECYCLE_METRICS] accepts={d} connected={d} recv_ready={d} send_ready={d} pipeline_steps={d} send_attempts={d} send_wouldblock={d} responses={d} response_single_send={d} response_partial_send={d} closed={d} errs={d} closes={d} close_completion_closed={d} close_pipeline={d} close_timeout={d} close_error={d} avg_requests_per_conn={d} | APP_PIPELINE[rx={d} parse_ok={d} hbegin={d} hend={d} enq={d} txpush={d}]", .{
        lifecycle.accept_contexts,
        lifecycle.completion_connected,
        lifecycle.completion_recv_ready,
        lifecycle.completion_send_ready,
        lifecycle.pipeline_steps,
        lifecycle.app_send_attempts,
        lifecycle.app_send_wouldblock,
        lifecycle.response_complete,
        lifecycle.response_single_send,
        lifecycle.response_partial_send,
        lifecycle.completion_closed,
        lifecycle.completion_err,
        lifecycle.close_calls,
        lifecycle.close_completion_closed,
        lifecycle.close_pipeline,
        lifecycle.close_timeout,
        lifecycle.close_error,
        avg_requests_per_conn,
        lifecycle.stage_rx_from_shm,
        parse_ok,
        handler_begin,
        handler_end,
        lifecycle.stage_enqueue_tx,
        lifecycle.stage_tx_push_ok,
    });
}

/// 打印每个 Worker 的值级事件路径诊断。
fn logWorkerPathDiag(workers: []const *anyopaque) void {
    // 仅值的 event-path 记账：仅有队列 push/pop
    // 不足以证明 worker 到达了 conn_map、pipeline 或 TX。
    for (workers, 0..) |worker_opaque, i| {
        if (metrics.worker_stats_fn) |sfn| {
            const s = sfn(worker_opaque);
            const d = s.path_diag;
            std.log.warn("[WORKER_PATH_DIAG] worker={} events={} accept_ready={} connected={} recv_ready={} send_ready={} closed={} errors={} conn_map_miss={} late_accept={}/{} pipeline={}/{} pipeline_close={} send={}/{} send_errors={} responses={} short_hdr={} long_hdr_fwd={} peer_fwd={} peer_fail={} peer_no_ring={} peer_bad={} peer_recv={}", .{
                i,
                d.events_consumed.load(.monotonic),
                d.accept_ready_consumed.load(.monotonic),
                d.connected_consumed.load(.monotonic),
                d.recv_ready_consumed.load(.monotonic),
                d.send_ready_consumed.load(.monotonic),
                d.closed_consumed.load(.monotonic),
                d.error_consumed.load(.monotonic),
                d.conn_map_miss.load(.monotonic),
                d.late_accept_attempts.load(.monotonic),
                d.late_accept_failures.load(.monotonic),
                d.pipeline_calls.load(.monotonic),
                d.pipeline_errors.load(.monotonic),
                d.pipeline_closes.load(.monotonic),
                d.send_attempts.load(.monotonic),
                d.send_wouldblock.load(.monotonic),
                d.send_errors.load(.monotonic),
                d.response_completions.load(.monotonic),
                // QUIC UDP 快路径（events_* 不覆盖这一段）：peer_fwd==0 且 peer_recv==0
                // 才是「daemon 投递已对齐连接归属 worker」的正向证据。
                d.short_header.load(.monotonic),
                d.long_header_forwarded.load(.monotonic),
                d.peer_forwarded.load(.monotonic),
                d.peer_push_failed.load(.monotonic),
                d.peer_ring_unavailable.load(.monotonic),
                d.peer_route_invalid.load(.monotonic),
                d.peer_consumed.load(.monotonic),
            });
        }
    }
}
