//! 全局共享状态。
// ============================================================================
// 全局共享状态 (Shared State)
//
// 基于 zlcore 的泛型全局状态，跨所有 Worker 可见。
// 包含 Worker 指针数组、运行时计数器等运行时元数据。
// 所有字段通过 std.atomic.Value 实现无锁并发访问。
// ============================================================================
const std = @import("std");
const zlcore = @import("zlcore");

/// 全局状态类型（泛型化，anyopaque 以支持任意字段扩展）
pub const GlobalState = zlcore.utils.shared_state.GenericGlobalState(anyopaque);

/// 全局单例状态实例，所有 Worker 共享访问
pub var global_state: GlobalState = .{};
