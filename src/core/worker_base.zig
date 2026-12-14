//! Worker 基础定义叶子模块。
// ============================================================================
// Worker 基础定义（叶子模块）
//
// 只依赖 std 与编译期 build_options（-D 容量选项），不引用任何 Worker 子系统。
// worker.zig / worker_stats.zig / worker_ops_*.zig / filter/metrics.zig 共同引用
// 本模块，用于打破 “worker ⇄ 操作群” 与 “worker ⇄ metrics” 的循环 import。
// ============================================================================

const std = @import("std");
const build_options = @import("build_options");

/// 单 Worker 缓冲池容量（连接表 / 发送队列 / RX·TX 池的统一上限）。
pub const WORKER_BUFFER_POOL_SIZE: usize = build_options.worker_buffer_pool;

/// 单连接 RX/TX 缓冲块大小（BufferPool 元素大小）。
pub const WORKER_IO_BUFFER_SIZE: usize = 4096; // allow-hardcoded: 容量默认值，改动需同步池容量评估
/// 跨 Worker 任务队列容量（-Dworker-task-queue）。
pub const WORKER_TASK_QUEUE_CAPACITY: usize = build_options.worker_task_queue;
/// QUIC UDP 事件队列容量（-Dworker-udp-queue）。
pub const WORKER_UDP_QUEUE_CAPACITY: usize = build_options.worker_udp_queue;

/// Phase 8 / Task 12.5 埋点：pipeline per-worker 请求分布的线程标识
/// （Worker.run 设置；pipeline 完成请求时读取）。
/// 必须全仓唯一定义，重复定义会静默失效。
pub threadlocal var pipeline_worker_index: usize = 0;

/// 仅值的 event-path 计数器。它们揭示进度在哪里停止，而不
/// 改变队列所有权、调度或协议行为。
pub const WorkerPathDiag = struct {
    events_consumed: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    accept_ready_consumed: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    connected_consumed: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    recv_ready_consumed: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    send_ready_consumed: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    closed_consumed: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    error_consumed: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    conn_map_miss: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    late_accept_attempts: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    late_accept_failures: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    pipeline_calls: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    pipeline_errors: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    pipeline_closes: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    send_attempts: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    send_wouldblock: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    send_errors: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    response_completions: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    /// QUIC UDP 快路径的跨 worker 移交计数（P3-ROUTING）。
    /// 上一组 events_* 只覆盖解耦事件队列，不含 SHM sub-ring 直投的 QUIC 报文
    /// （见 zlstack 评审稿 20261105 F18），因此「daemon 是否把包投给了连接归属
    /// worker」只能由这一组判定：short_header 是分母，forwarded == 0 才是零错跳。
    short_header: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    /// 长头 v1 Handshake 按 DCID 纠正到归属 worker 的转发计数（P1-2）。
    /// 与 peer_forwarded 分开统计：后者仍以 short_header 为分母。
    long_header_forwarded: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    peer_forwarded: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    peer_push_failed: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    /// 目标 worker 的 udp_peer_ring 不存在（HTTP/3 初始化失败）时的计数。
    /// 这类包回退本核 ingest，由引擎按 DCID miss 丢弃。
    peer_ring_unavailable: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    peer_route_invalid: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    peer_consumed: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
};
