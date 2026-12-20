//! 高性能时间工具函数。
// ============================================================================
// 时间工具函数 (Time Utilities)
// 高性能时间戳获取
//
// 提供两个核心函数：
// - nanoTimestamp: 获取挂钟时间（wall-clock time），适用于日志记录和超时计算
// - monotonicNowNs: 获取单调递增时间（不受系统时间跳变影响），适用于性能计时
//
// 底层使用 libc clock_gettime（通过 vDSO 加速，避免 raw syscall 开销）
// ============================================================================
const std = @import("std");

/// 获取当前挂钟时间戳（纳秒，自 1970-01-01）
/// 适用于 HTTP 日期头生成、日志时间戳、超时截止时间计算
/// 使用 vDSO 加速（std.c.clock_gettime），避免 raw syscall 的 entry/exit 开销
pub fn nanoTimestamp() i128 {
    var ts: std.c.timespec = .{ .sec = 0, .nsec = 0 };
    const rc = std.c.clock_gettime(std.c.CLOCK.REALTIME, &ts);
    if (rc == 0) {
        return @as(i128, ts.sec) * std.time.ns_per_s + ts.nsec;
    }
    return 0;
}

/// 获取当前 Unix 秒时间戳（JWT exp/nbf 校验等）。
pub fn epochSecs() i64 {
    return @intCast(@divFloor(nanoTimestamp(), std.time.ns_per_s));
}

/// 获取单调时间戳（纳秒，自系统启动）
/// 不受系统时间调整（NTP、手动设置）影响，适用于性能测量和耗时统计
/// 使用 vDSO 加速（std.c.clock_gettime），避免 raw syscall 的 entry/exit 开销
pub fn monotonicNowNs() u64 {
    var ts: std.c.timespec = .{ .sec = 0, .nsec = 0 };
    const rc = std.c.clock_gettime(std.c.CLOCK.MONOTONIC, &ts);
    if (rc == 0) {
        return @intCast(@as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec)));
    }
    return 0;
}
