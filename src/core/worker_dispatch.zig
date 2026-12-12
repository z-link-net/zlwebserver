//! Worker 事件分发门面。
// ============================================================================
// Worker 事件分发门面（Worker Dispatch）
//
// 自 core/worker.zig 拆分（2026-12-05），并二次拆分：
//   - 跨 Worker 任务队列 → worker_dispatch_tasks.zig
//   - Socket 事件路由/晚接受/桥接 → worker_dispatch_events.zig
// 本文件保留门面 re-export，worker.zig 调用点与热路径节拍不变。
// ============================================================================

const tasks = @import("worker_dispatch_tasks.zig");
const events = @import("worker_dispatch_events.zig");

/// 阶段 1：处理跨 Worker 移交队列。
pub const drainTaskQueue = tasks.drainTaskQueue;

/// 阶段 2：Socket 事件批分发。
pub const handleEventBatch = events.handleEventBatch;
