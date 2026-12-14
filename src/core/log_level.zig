//! 运行期日志级别过滤（[logging].level）。
// ============================================================================
// 运行期日志级别（Runtime Log Level）
//
// 编译期 log_level 上限为 info（见 main.zig std_options）；本模块提供运行期
// 可调级别（默认 warn），供 [logging].level 与 SIGHUP 热加载设置。debug/trace
// 未编入二进制，会被钳制到 info。
// ============================================================================
const std = @import("std");

pub const Level = std.log.Level;
/// 编译期上限（main.zig std_options.log_level）。
pub const max_supported: Level = .info;

var g_level = std.atomic.Value(u8).init(@intFromEnum(Level.warn));

/// 设置运行期级别；超出编译期上限时钳制到 info。返回实际生效级别。
pub fn set(level: Level) Level {
    const eff: Level = if (@intFromEnum(level) > @intFromEnum(max_supported)) max_supported else level;
    g_level.store(@intFromEnum(eff), .monotonic);
    return eff;
}

pub fn get() Level {
    return @enumFromInt(g_level.load(.monotonic));
}

/// 解析配置名；未知返回 null。
pub fn fromName(name: []const u8) ?Level {
    if (std.mem.eql(u8, name, "error") or std.mem.eql(u8, name, "err")) return .err;
    if (std.mem.eql(u8, name, "warn") or std.mem.eql(u8, name, "warning")) return .warn;
    if (std.mem.eql(u8, name, "info")) return .info;
    if (std.mem.eql(u8, name, "debug") or std.mem.eql(u8, name, "trace")) return .debug;
    return null;
}

test "log_level: fromName and clamp to compile-time max" {
    try std.testing.expectEqual(Level.err, fromName("error").?);
    try std.testing.expectEqual(Level.warn, fromName("warning").?);
    try std.testing.expectEqual(Level.info, fromName("info").?);
    try std.testing.expectEqual(Level.debug, fromName("debug").?);
    try std.testing.expect(fromName("verbose") == null);

    const before = get();
    defer _ = set(before);
    try std.testing.expectEqual(Level.info, set(.debug)); // 钳制到 info
    try std.testing.expectEqual(Level.info, get());
    try std.testing.expectEqual(Level.warn, set(.warn));
    try std.testing.expectEqual(Level.warn, get());
}
