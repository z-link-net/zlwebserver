//! 静态文件条件请求与 Range 元数据。
// ============================================================================
// 静态文件条件请求与 Range 元数据（Static Conditional / Range）
//
// 自 static.zig 抽出（P0）：纯函数，无 ctx/内存分配依赖，便于单测。
// - ETag 生成（mtime+size，与既有格式保持一致）
// - Last-Modified / Date 的 IMF-fixdate 格式化与解析
// - If-None-Match / If-Modified-Since 判定
// - 单段 Range 解析（bytes=start-end / start- / -suffix）
// ============================================================================
const std = @import("std");

const weekday_names = [_][]const u8{ "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
const month_names = [_][]const u8{ "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };

/// 已解析的 GMT 日期分量（用于 Last-Modified 与 If-Modified-Since 比较）。
pub const DateParts = struct {
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
};

/// 单段 Range：`end_exclusive` 为开区间右端。
pub const Range = struct { start: usize, end_exclusive: usize };

/// Range 解析结果。
pub const RangeParse = union(enum) {
    none, // 非单段/语法非法：按无 Range 处理（回 200）
    satisfiable: Range,
    unsatisfiable, // 越界：回 416
};

/// ETag：与旧实现 `"{x}-{x}"`（mtime_ns, size 十六进制）完全一致。
pub fn makeEtag(mtime_ns: i128, size: usize, out: *[64]u8) []const u8 {
    return std.fmt.bufPrint(out, "\"{x}-{x}\"", .{ mtime_ns, size }) catch "";
}

/// epoch 秒 → GMT 日期分量；负值钳到 0。
pub fn partsFromEpoch(epoch_secs: i64) DateParts {
    const secs: u64 = if (epoch_secs <= 0) 0 else @intCast(epoch_secs);
    const es = std.time.epoch.EpochSeconds{ .secs = secs };
    const yd = es.getEpochDay().calculateYearDay();
    const md = yd.calculateMonthDay();
    const ds = es.getDaySeconds();
    return .{
        .year = yd.year,
        .month = @intCast(md.month.numeric()),
        .day = @intCast(md.day_index + 1),
        .hour = @intCast(ds.getHoursIntoDay()),
        .minute = @intCast(ds.getMinutesIntoHour()),
        .second = @intCast(ds.getSecondsIntoMinute()),
    };
}

/// epoch 秒 → IMF-fixdate（`Sun, 06 Nov 1994 08:49:37 GMT`，固定 29 字节）。
pub fn formatHttpDate(epoch_secs: i64, out: *[29]u8) []const u8 {
    const p = partsFromEpoch(epoch_secs);
    const secs: u64 = if (epoch_secs <= 0) 0 else @intCast(epoch_secs);
    const es = std.time.epoch.EpochSeconds{ .secs = secs };
    const day_index: u64 = @intCast(es.getEpochDay().day);
    const wd: usize = @intCast((day_index + 4) % 7); // 1970-01-01 为周四
    const written = std.fmt.bufPrint(out, "{s}, {d:0>2} {s} {d:0>4} {d:0>2}:{d:0>2}:{d:0>2} GMT", .{
        weekday_names[wd],
        p.day,
        month_names[p.month - 1],
        p.year,
        p.hour,
        p.minute,
        p.second,
    }) catch return out[0..0];
    return out[0..written.len];
}

/// 秒级 Date 缓存（threadlocal）：同一秒内的多次响应复用已格式化结果，
/// 避免高并发静态小响应上的重复日期计算/格式化。
const DateThreadCache = struct {
    threadlocal var secs: i64 = -1;
    threadlocal var buf: [29]u8 = undefined;
};

pub fn formatHttpDateCached(epoch_secs: i64, out: *[29]u8) []const u8 {
    if (DateThreadCache.secs != epoch_secs) {
        _ = formatHttpDate(epoch_secs, &DateThreadCache.buf);
        DateThreadCache.secs = epoch_secs;
    }
    @memcpy(out, &DateThreadCache.buf);
    return out[0..];
}

fn monthFromName(name: []const u8) ?u8 {
    for (month_names, 0..) |m, i| {
        if (std.mem.eql(u8, m, name)) return @intCast(i + 1);
    }
    return null;
}

fn twoDigits(value: []const u8) ?u8 {
    if (value.len != 2) return null;
    if (!std.ascii.isDigit(value[0]) or !std.ascii.isDigit(value[1])) return null;
    return std.fmt.parseInt(u8, value, 10) catch null;
}

/// 解析 IMF-fixdate（仅 H1 常见的 29 字节格式）；非法返回 null。
pub fn parseHttpDate(value: []const u8) ?DateParts {
    if (value.len != 29) return null;
    if (value[3] != ',' or value[4] != ' ' or value[7] != ' ' or value[11] != ' ' or
        value[16] != ' ' or value[19] != ':' or value[22] != ':' or value[25] != ' ') return null;
    if (!std.mem.eql(u8, value[26..29], "GMT")) return null;
    const day = twoDigits(value[5..7]) orelse return null;
    const month = monthFromName(value[8..11]) orelse return null;
    if (!std.ascii.isDigit(value[12]) or !std.ascii.isDigit(value[13]) or
        !std.ascii.isDigit(value[14]) or !std.ascii.isDigit(value[15])) return null;
    const year = std.fmt.parseInt(u16, value[12..16], 10) catch return null;
    const hour = twoDigits(value[17..19]) orelse return null;
    const minute = twoDigits(value[20..22]) orelse return null;
    const second = twoDigits(value[23..25]) orelse return null;
    if (day < 1 or day > 31 or hour > 23 or minute > 59 or second > 60) return null;
    return .{ .year = year, .month = month, .day = day, .hour = hour, .minute = minute, .second = second };
}

fn compareParts(a: DateParts, b: DateParts) i8 {
    if (a.year != b.year) return if (a.year < b.year) -1 else 1;
    if (a.month != b.month) return if (a.month < b.month) -1 else 1;
    if (a.day != b.day) return if (a.day < b.day) -1 else 1;
    if (a.hour != b.hour) return if (a.hour < b.hour) -1 else 1;
    if (a.minute != b.minute) return if (a.minute < b.minute) -1 else 1;
    if (a.second != b.second) return if (a.second < b.second) -1 else 1;
    return 0;
}

/// If-Modified-Since 命中：资源 mtime 不晚于所给时间 → 304。
pub fn notModifiedSince(file: DateParts, ims: DateParts) bool {
    return compareParts(file, ims) <= 0;
}

/// If-None-Match 判定；支持逗号分隔列表、弱校验前缀 `W/` 与 `*`。
pub fn ifNoneMatchMatches(value: []const u8, etag: []const u8) bool {
    var it = std.mem.splitScalar(u8, value, ',');
    while (it.next()) |raw| {
        var tok = std.mem.trim(u8, raw, " \t");
        if (tok.len == 0) continue;
        if (std.mem.eql(u8, tok, "*")) return true;
        if (std.mem.startsWith(u8, tok, "W/")) tok = tok[2..];
        var e = etag;
        if (std.mem.startsWith(u8, e, "W/")) e = e[2..];
        if (std.mem.eql(u8, tok, e)) return true;
    }
    return false;
}

/// 解析单段 Range。多段/语法非法 → `.none`；越界 → `.unsatisfiable`。
pub fn parseRange(value: []const u8, size: usize) RangeParse {
    if (!std.mem.startsWith(u8, value, "bytes=")) return .none;
    const spec = std.mem.trim(u8, value[6..], " \t");
    if (spec.len == 0) return .none;
    if (std.mem.indexOfScalar(u8, spec, ',') != null) return .none; // 仅支持单段
    const dash = std.mem.indexOfScalar(u8, spec, '-') orelse return .none;
    const start_s = std.mem.trim(u8, spec[0..dash], " \t");
    const end_s = std.mem.trim(u8, spec[dash + 1 ..], " \t");
    if (start_s.len == 0) {
        if (end_s.len == 0 or size == 0) return if (end_s.len == 0) .none else .unsatisfiable;
        const suffix = parseUsize(end_s) orelse return .none;
        if (suffix == 0) return .unsatisfiable;
        const start = if (suffix >= size) 0 else size - suffix;
        return .{ .satisfiable = .{ .start = start, .end_exclusive = size } };
    }
    const start = parseUsize(start_s) orelse return .none;
    if (end_s.len == 0) {
        if (start >= size) return .unsatisfiable;
        return .{ .satisfiable = .{ .start = start, .end_exclusive = size } };
    }
    const end = parseUsize(end_s) orelse return .none;
    if (end < start) return .none;
    if (start >= size) return .unsatisfiable;
    const clamped = if (end >= size) size - 1 else end;
    return .{ .satisfiable = .{ .start = start, .end_exclusive = clamped + 1 } };
}

fn parseUsize(value: []const u8) ?usize {
    if (value.len == 0) return null;
    for (value) |ch| {
        if (!std.ascii.isDigit(ch)) return null;
    }
    return std.fmt.parseInt(usize, value, 10) catch null;
}

// ============================================================================
// 单元测试
// ============================================================================

test "static_meta: formatHttpDate matches RFC 9110 example" {
    var buf: [29]u8 = undefined;
    try std.testing.expectEqualStrings("Sun, 06 Nov 1994 08:49:37 GMT", formatHttpDate(784111777, &buf));
    try std.testing.expectEqualStrings("Thu, 01 Jan 1970 00:00:00 GMT", formatHttpDate(0, &buf));
}

test "static_meta: parseHttpDate round-trips formatHttpDate" {
    const secs = [_]i64{ 0, 784111777, 1700000000, 1735689599 };
    for (secs) |s| {
        var buf: [29]u8 = undefined;
        const text = formatHttpDate(s, &buf);
        const parts = parseHttpDate(text) orelse return error.ParseFailed;
        const round = partsFromEpoch(s);
        try std.testing.expectEqual(round.year, parts.year);
        try std.testing.expectEqual(round.month, parts.month);
        try std.testing.expectEqual(round.day, parts.day);
        try std.testing.expectEqual(round.hour, parts.hour);
        try std.testing.expectEqual(round.minute, parts.minute);
        try std.testing.expectEqual(round.second, parts.second);
    }
    try std.testing.expect(parseHttpDate("not a date") == null);
    try std.testing.expect(parseHttpDate("Sun, 06 Nov 1994 08:49:37 UTC") == null);
}

test "static_meta: notModifiedSince compares mtime against if-modified-since" {
    const file = partsFromEpoch(1_000_000_000);
    try std.testing.expect(notModifiedSince(file, partsFromEpoch(1_000_000_000)));
    try std.testing.expect(notModifiedSince(file, partsFromEpoch(1_000_000_001)));
    try std.testing.expect(!notModifiedSince(file, partsFromEpoch(999_999_999)));
}

test "static_meta: ifNoneMatchMatches handles list, weak and star" {
    try std.testing.expect(ifNoneMatchMatches("\"a-1\"", "\"a-1\""));
    try std.testing.expect(ifNoneMatchMatches("\"x\", \"a-1\"", "\"a-1\""));
    try std.testing.expect(ifNoneMatchMatches("W/\"a-1\"", "\"a-1\""));
    try std.testing.expect(ifNoneMatchMatches("*", "\"a-1\""));
    try std.testing.expect(!ifNoneMatchMatches("\"other\"", "\"a-1\""));
    try std.testing.expect(!ifNoneMatchMatches("", "\"a-1\""));
}

test "static_meta: parseRange single segment forms" {
    try expectRange("bytes=0-9", 100, 0, 10);
    try expectRange("bytes=90-", 100, 90, 100);
    try expectRange("bytes=-10", 100, 90, 100);
    try expectRange("bytes=-200", 100, 0, 100);
    try expectRange("bytes=95-999", 100, 95, 100);
    try expectKind("bytes=100-", 100, .unsatisfiable);
    try expectKind("bytes=-0", 100, .unsatisfiable);
    try expectKind("bytes=5-3", 100, .none);
    try expectKind("bytes=0-1,3-4", 100, .none);
    try expectKind("items=0-1", 100, .none);
    try expectKind("bytes=abc", 100, .none);
}

fn expectRange(spec: []const u8, size: usize, start: usize, end_exclusive: usize) !void {
    switch (parseRange(spec, size)) {
        .satisfiable => |r| {
            try std.testing.expectEqual(start, r.start);
            try std.testing.expectEqual(end_exclusive, r.end_exclusive);
        },
        else => return error.ExpectedSatisfiable,
    }
}

fn expectKind(spec: []const u8, size: usize, kind: std.meta.Tag(RangeParse)) !void {
    const got = std.meta.activeTag(parseRange(spec, size));
    try std.testing.expectEqual(kind, got);
}

test "static_meta: makeEtag keeps legacy format" {
    var buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings("\"10-20\"", makeEtag(0x10, 0x20, &buf));
}
