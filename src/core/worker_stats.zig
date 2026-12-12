//! Worker 线程本地计数器与路径诊断。
// ============================================================================
// Worker 线程本地计数器与路径诊断 (Worker Local Stats)
//
// Phase 1 拆分（2026-10-29）自 core/worker.zig 外提，字段与注释逐行保留：
// - LocalStats：P1-3 线程本地计数器，定期批量汇总到 global_state，降低全局
//   原子操作竞争；
// - WorkerPathDiag：只读事件路径计数器，暴露"进度停在哪一步"，不改变队列
//   归属、调度或协议行为。
// ============================================================================

const shared = @import("shared_state.zig");
const metrics = @import("../filter/metrics.zig");
const worker_base = @import("worker_base.zig");

/// 线程本地计数器结构（P1-3）
/// 每个 Worker 维护本地计数器，定期批量汇总到 global_state
pub const FLUSH_THRESHOLD: usize = 1000;

pub const LocalStats = struct {
    // 高频计数器（每请求更新）
    pipeline_steps: usize = 0,
    rx_bytes: usize = 0,
    tx_bytes: usize = 0,
    app_send_attempts: usize = 0,
    app_send_wouldblock: usize = 0,
    response_single_send: usize = 0,
    response_partial_send: usize = 0,
    response_complete: usize = 0,
    completion_recv_ready: usize = 0,
    completion_connected: usize = 0,
    completion_send_ready: usize = 0,
    completion_closed: usize = 0,
    completion_err: usize = 0,
    total_requests: usize = 0,
    // APP_PIPELINE：各阶段生命周期计数器
    stage_rx_from_shm: usize = 0,
    stage_http_parse_ok: usize = 0,
    stage_handler_begin: usize = 0,
    stage_handler_end: usize = 0,
    stage_enqueue_tx: usize = 0,
    stage_tx_push_ok: usize = 0,

    /// 检查是否需要刷新到全局
    pub fn needsFlush(self: *const LocalStats) bool {
        return self.pipeline_steps >= FLUSH_THRESHOLD or self.completion_recv_ready >= FLUSH_THRESHOLD or self.completion_send_ready >= FLUSH_THRESHOLD or self.response_complete > 0;
    }

    /// 批量刷新到 global_state
    pub fn flush(self: *LocalStats) void {
        if (self.pipeline_steps > 0) {
            _ = shared.global_state.pipeline_steps.fetchAdd(@intCast(self.pipeline_steps), .monotonic);
            self.pipeline_steps = 0;
        }
        if (self.completion_recv_ready > 0) {
            _ = shared.global_state.completion_recv_ready.fetchAdd(@intCast(self.completion_recv_ready), .monotonic);
            self.completion_recv_ready = 0;
        }
        if (self.completion_send_ready > 0) {
            _ = shared.global_state.completion_send_ready.fetchAdd(@intCast(self.completion_send_ready), .monotonic);
            self.completion_send_ready = 0;
        }
        if (self.app_send_wouldblock > 0) {
            _ = shared.global_state.app_send_wouldblock.fetchAdd(@intCast(self.app_send_wouldblock), .monotonic);
            self.app_send_wouldblock = 0;
        }
        if (self.completion_connected > 0) {
            _ = shared.global_state.completion_connected.fetchAdd(@intCast(self.completion_connected), .monotonic);
            self.completion_connected = 0;
        }
        if (self.completion_closed > 0) {
            _ = shared.global_state.completion_closed.fetchAdd(@intCast(self.completion_closed), .monotonic);
            self.completion_closed = 0;
        }
        if (self.completion_err > 0) {
            _ = shared.global_state.completion_err.fetchAdd(@intCast(self.completion_err), .monotonic);
            self.completion_err = 0;
        }
        if (self.rx_bytes > 0) {
            _ = shared.global_state.rx_bytes.fetchAdd(@intCast(self.rx_bytes), .monotonic);
            self.rx_bytes = 0;
        }
        if (self.tx_bytes > 0) {
            _ = shared.global_state.tx_bytes.fetchAdd(@intCast(self.tx_bytes), .monotonic);
            self.tx_bytes = 0;
        }
        if (self.app_send_attempts > 0) {
            _ = shared.global_state.app_send_attempts.fetchAdd(@intCast(self.app_send_attempts), .monotonic);
            self.app_send_attempts = 0;
        }
        if (self.response_single_send > 0) {
            _ = shared.global_state.response_single_send.fetchAdd(@intCast(self.response_single_send), .monotonic);
            self.response_single_send = 0;
        }
        if (self.response_partial_send > 0) {
            _ = shared.global_state.response_partial_send.fetchAdd(@intCast(self.response_partial_send), .monotonic);
            self.response_partial_send = 0;
        }
        if (self.response_complete > 0) {
            _ = shared.global_state.response_complete.fetchAdd(@intCast(self.response_complete), .monotonic);
            self.response_complete = 0;
        }
        if (self.total_requests > 0) {
            _ = shared.global_state.total_requests.fetchAdd(@intCast(self.total_requests), .monotonic);
            self.total_requests = 0;
        }
        if (self.stage_rx_from_shm > 0) {
            _ = shared.global_state.stage_rx_from_shm.fetchAdd(@intCast(self.stage_rx_from_shm), .monotonic);
            self.stage_rx_from_shm = 0;
        }
        if (self.stage_http_parse_ok > 0) {
            _ = shared.global_state.stage_http_parse_ok.fetchAdd(@intCast(self.stage_http_parse_ok), .monotonic);
            self.stage_http_parse_ok = 0;
        }
        if (self.stage_handler_begin > 0) {
            _ = shared.global_state.stage_handler_begin.fetchAdd(@intCast(self.stage_handler_begin), .monotonic);
            self.stage_handler_begin = 0;
        }
        if (self.stage_handler_end > 0) {
            _ = shared.global_state.stage_handler_end.fetchAdd(@intCast(self.stage_handler_end), .monotonic);
            self.stage_handler_end = 0;
        }
        if (self.stage_enqueue_tx > 0) {
            _ = shared.global_state.stage_enqueue_tx.fetchAdd(@intCast(self.stage_enqueue_tx), .monotonic);
            self.stage_enqueue_tx = 0;
        }
        if (self.stage_tx_push_ok > 0) {
            _ = shared.global_state.stage_tx_push_ok.fetchAdd(@intCast(self.stage_tx_push_ok), .monotonic);
            self.stage_tx_push_ok = 0;
        }
        metrics.MetricsFilter.flushLocalMetrics();
    }

    /// 清空所有本地计数器
    pub fn reset(self: *LocalStats) void {
        self.* = .{};
    }
};

/// 结构定义已下沉到叶子模块 worker_base.zig（供 metrics 直接引用，
/// 避免 metrics → worker_stats → metrics 的循环）；此处保留 re-export。
pub const WorkerPathDiag = worker_base.WorkerPathDiag;
