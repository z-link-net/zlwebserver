//! Pipeline 性能采样辅助。
// ============================================================================
// Pipeline 性能采样辅助（Pipeline Stats Helpers）
//
// 自 pipeline.zig 冷辅助抽取（2026-12-05）：profile 采样门控、阶段时钟与
// 解析耗时记录。热路径状态机仍保留在 pipeline.zig；本模块仅提供零分配、
// 可内联的小工具，不改变任何采样语义。
// ============================================================================
const std = @import("std");
const path_stage_export = @import("../observability/path_stage_export.zig");

/// profile 采样计数器：每 rate 次 step 命中一次（rate=0 关闭采样）。
var g_profile_sample_counter: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);

/// profile 采样门控：rate 由调用方传入（pipeline.profile_sample_rate 保持可热配）。
pub inline fn shouldSampleProfile(rate: u32) bool {
    if (rate == 0) return false;
    return (g_profile_sample_counter.fetchAdd(1, .monotonic) % rate) == 0;
}

/// 获取当前时间戳（纳秒），用于各阶段耗时统计。
pub inline fn stageNowNs() u64 {
    return @intCast(@import("../utils/time.zig").nanoTimestamp());
}

/// 记录解析阶段耗时（profile 采样 + 全局阶段统计）。
pub fn recordParseTiming(comptime Net: type, comptime has_stats: bool, dt: u64) void {
    path_stage_export.recordParse(dt);
    if (comptime has_stats) {
        _ = Net.globalStageStats().app_parse_calls.fetchAdd(1, .monotonic);
        _ = Net.globalStageStats().app_parse_ns.fetchAdd(dt, .monotonic);
    }
}
