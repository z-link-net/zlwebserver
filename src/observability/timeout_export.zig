//! 超时清理扫描统计的 proc 导出。
const std = @import("std");
const shared = @import("../core/shared_state.zig");
const test_support = @import("test_support.zig");
const proc_file = @import("proc_file.zig");

/// 定时导出超时清理线程的扫描统计到 proc 文件系统
/// 记录扫描次数、连接数、关闭数及耗时
/// 将超时扫描快照写入 proc 文件系统
/// 创建/覆盖 {proc_dir}/timeout 文件
pub fn writeProcFile(proc_dir: []const u8) !void {
    const snap = shared.global_state.timeoutSnapshot();
    var out: [256]u8 = undefined;
    const msg = try std.fmt.bufPrint(
        &out,
        "scan_calls={d}\nscan_conns={d}\nscan_closed={d}\nscan_ns_total={d}\nscan_ns_max={d}\n",
        .{
            snap.scan_calls,
            snap.scan_conns,
            snap.scan_closed,
            snap.scan_ns_total,
            snap.scan_ns_max,
        },
    );
    try proc_file.write(proc_dir, "timeout", msg);
}

// ============================================================================
// 边界测试：全零/最大值格式化、proc 文件内容与错误路径
// ============================================================================

const testing = std.testing;

const TimeoutState = struct {
    calls: u64,
    conns: u64,
    closed: u64,
    total: u64,
    max: u64,
};

/// 保存并清零全局超时计数，保证用例从确定状态开始。
fn resetTimeoutState() TimeoutState {
    return .{
        .calls = shared.global_state.timeout_scan_calls.swap(0, .monotonic),
        .conns = shared.global_state.timeout_scan_conns.swap(0, .monotonic),
        .closed = shared.global_state.timeout_scan_closed.swap(0, .monotonic),
        .total = shared.global_state.timeout_scan_ns_total.swap(0, .monotonic),
        .max = shared.global_state.timeout_scan_ns_max.swap(0, .monotonic),
    };
}

fn restoreTimeoutState(s: TimeoutState) void {
    shared.global_state.timeout_scan_calls.store(s.calls, .monotonic);
    shared.global_state.timeout_scan_conns.store(s.conns, .monotonic);
    shared.global_state.timeout_scan_closed.store(s.closed, .monotonic);
    shared.global_state.timeout_scan_ns_total.store(s.total, .monotonic);
    shared.global_state.timeout_scan_ns_max.store(s.max, .monotonic);
}

test "timeout_export: writes all-zero snapshot" {
    const old = resetTimeoutState();
    defer restoreTimeoutState(old);

    const dir: [*:0]const u8 = "/tmp/zlws-obs-timeout-test";
    const file: [*:0]const u8 = "/tmp/zlws-obs-timeout-test/timeout";
    try test_support.ensureTestDir(dir);
    defer _ = std.os.linux.rmdir(dir);
    defer _ = std.os.linux.unlink(file);

    try writeProcFile("/tmp/zlws-obs-timeout-test");

    var buf: [256]u8 = undefined;
    const n = test_support.readTestFile(file, &buf);
    try testing.expectEqualStrings(
        "scan_calls=0\nscan_conns=0\nscan_closed=0\nscan_ns_total=0\nscan_ns_max=0\n",
        buf[0..n],
    );
}

test "timeout_export: writes u64 max values" {
    const old = resetTimeoutState();
    defer restoreTimeoutState(old);

    const max = std.math.maxInt(u64);
    shared.global_state.timeout_scan_calls.store(max, .monotonic);
    shared.global_state.timeout_scan_conns.store(max, .monotonic);
    shared.global_state.timeout_scan_closed.store(max, .monotonic);
    shared.global_state.timeout_scan_ns_total.store(max, .monotonic);
    shared.global_state.timeout_scan_ns_max.store(max, .monotonic);

    const dir: [*:0]const u8 = "/tmp/zlws-obs-timeout-test";
    const file: [*:0]const u8 = "/tmp/zlws-obs-timeout-test/timeout";
    try test_support.ensureTestDir(dir);
    defer _ = std.os.linux.rmdir(dir);
    defer _ = std.os.linux.unlink(file);

    try writeProcFile("/tmp/zlws-obs-timeout-test");

    var expect_buf: [256]u8 = undefined;
    const expected = try std.fmt.bufPrint(
        &expect_buf,
        "scan_calls={d}\nscan_conns={d}\nscan_closed={d}\nscan_ns_total={d}\nscan_ns_max={d}\n",
        .{ max, max, max, max, max },
    );

    var buf: [256]u8 = undefined;
    const n = test_support.readTestFile(file, &buf);
    try testing.expectEqualStrings(expected, buf[0..n]);
}

test "timeout_export: proc dir length boundary" {
    // 247 + len("/timeout") == 255，恰好填满 256 字节（含 sentinel）。
    var fits: [247]u8 = undefined;
    @memcpy(fits[0..5], "/tmp/");
    @memset(fits[5..], 'a');
    try writeProcFile(&fits);

    var over: [248]u8 = undefined;
    @memcpy(over[0..5], "/tmp/");
    @memset(over[5..], 'a');
    try testing.expectError(error.NoSpaceLeft, writeProcFile(&over));
}

test "timeout_export: proc target existing as directory is best-effort" {
    const dir: [*:0]const u8 = "/tmp/zlws-obs-timeout-eisdir";
    const target: [*:0]const u8 = "/tmp/zlws-obs-timeout-eisdir/timeout";
    try test_support.ensureTestDir(dir);
    defer _ = std.os.linux.rmdir(dir);
    _ = std.os.linux.mkdir(target, 0o755);
    defer _ = std.os.linux.rmdir(target);

    try writeProcFile("/tmp/zlws-obs-timeout-eisdir");
    const rc = std.os.linux.rmdir(target);
    try testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(rc));
}

test "timeout_export: EACCES is best-effort (non-root child)" {
    try @import("test_support.zig").expectEaccesBestEffort(
        writeProcFile,
        "/tmp/zlws-obs-timeout-eacces",
        "/tmp/zlws-obs-timeout-eacces",
        "/tmp/zlws-obs-timeout-eacces/timeout",
    );
}

test "timeout_export: proc parent as regular file is best-effort" {
    const parent: [*:0]const u8 = "/tmp/zlws-obs-timeout-notdir";
    const rc = std.os.linux.open(parent, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    if (std.os.linux.errno(rc) != .SUCCESS) return error.SkipZigTest;
    _ = std.os.linux.close(@intCast(rc));
    defer _ = std.os.linux.unlink(parent);

    try writeProcFile("/tmp/zlws-obs-timeout-notdir");
}

test "timeout_export: symlink target is not followed" {
    const dir: [*:0]const u8 = "/tmp/zlws-obs-timeout-symlink";
    const link: [*:0]const u8 = "/tmp/zlws-obs-timeout-symlink/timeout";
    const victim: [*:0]const u8 = "/tmp/zlws-obs-timeout-symlink/victim";
    try test_support.ensureTestDir(dir);
    defer _ = std.os.linux.rmdir(dir);

    const wrc = std.os.linux.open(victim, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    if (std.os.linux.errno(wrc) != .SUCCESS) return error.SkipZigTest;
    {
        const fd: i32 = @intCast(wrc);
        defer _ = std.os.linux.close(fd);
        const payload = "KEEP";
        _ = std.os.linux.write(fd, payload.ptr, payload.len);
    }
    defer _ = std.os.linux.unlink(victim);

    const src = std.os.linux.symlink(victim, link);
    if (std.os.linux.errno(src) != .SUCCESS) return error.SkipZigTest;
    defer _ = std.os.linux.unlink(link);

    try writeProcFile("/tmp/zlws-obs-timeout-symlink");

    var buf: [16]u8 = undefined;
    const n = test_support.readTestFile(victim, &buf);
    try testing.expectEqualStrings("KEEP", buf[0..n]);
}

test "timeout_export: missing proc dir is best-effort" {
    try writeProcFile("/tmp/zlws-obs-timeout-missing-dir");
}

test "timeout_export: concurrent snapshot never tears counter relations" {
    const old = resetTimeoutState();
    defer restoreTimeoutState(old);

    const before = shared.global_state.timeoutSnapshot();
    const Runner = struct {
        fn run() void {
            for (0..500) |_| shared.global_state.recordTimeoutScan(2, 1, 5);
        }
    };

    var threads: [4]std.Thread = undefined;
    for (&threads) |*t| t.* = try std.Thread.spawn(.{}, Runner.run, .{});

    // 每次记录固定 calls+1/conns+2/closed+1/ns_total+5，一致快照必然满足比例关系；
    // 出现撕裂则断言失败。重试耗尽的 best-effort 快照跳过校验。
    var i: usize = 0;
    while (i < 2000) : (i += 1) {
        const fb_before = shared.global_state.timeout_snapshot_fallbacks.load(.monotonic);
        const s = shared.global_state.timeoutSnapshot();
        const fb_after = shared.global_state.timeout_snapshot_fallbacks.load(.monotonic);
        if (fb_after == fb_before) {
            const dc = s.scan_calls - before.scan_calls;
            try testing.expectEqual(2 * dc, s.scan_conns - before.scan_conns);
            try testing.expectEqual(dc, s.scan_closed - before.scan_closed);
            try testing.expectEqual(5 * dc, s.scan_ns_total - before.scan_ns_total);
        }
    }

    for (&threads) |t| t.join();
    const after = shared.global_state.timeoutSnapshot();
    try testing.expectEqual(before.scan_calls + 2000, after.scan_calls);
    try testing.expectEqual(before.scan_conns + 4000, after.scan_conns);
    try testing.expectEqual(before.scan_closed + 2000, after.scan_closed);
    try testing.expectEqual(before.scan_ns_total + 10_000, after.scan_ns_total);
    try testing.expectEqual(@as(u64, 5), after.scan_ns_max);
}

test "timeout_export: snapshot falls back after bounded retries" {
    const fb_before = shared.global_state.timeout_snapshot_fallbacks.load(.monotonic);
    _ = shared.global_state.timeout_seq.fetchAdd(1, .seq_cst); // 模拟写入进行中（序号保持奇数）
    defer _ = shared.global_state.timeout_seq.fetchAdd(1, .release);

    _ = shared.global_state.timeoutSnapshot(); // 重试耗尽后返回 best-effort，不得无限自旋
    try testing.expectEqual(fb_before + 1, shared.global_state.timeout_snapshot_fallbacks.load(.monotonic));
}

test "timeout_export: recordTimeoutScan keeps ns_max monotonic" {
    const old = resetTimeoutState();
    defer restoreTimeoutState(old);

    shared.global_state.timeout_scan_ns_max.store(100, .monotonic);
    shared.global_state.recordTimeoutScan(1, 0, 50); // 小耗时不得覆盖已有最大值
    var s = shared.global_state.timeoutSnapshot();
    try testing.expectEqual(@as(u64, 100), s.scan_ns_max);
    try testing.expectEqual(@as(u64, 50), s.scan_ns_total);

    shared.global_state.recordTimeoutScan(0, 1, 150); // 更大耗时提升最大值
    s = shared.global_state.timeoutSnapshot();
    try testing.expectEqual(@as(u64, 150), s.scan_ns_max);
    try testing.expectEqual(@as(u64, 2), s.scan_calls);
    try testing.expectEqual(@as(u64, 200), s.scan_ns_total);
}

test "timeout_export: recordTimeoutScan accepts all-zero values" {
    const old = resetTimeoutState();
    defer restoreTimeoutState(old);

    shared.global_state.recordTimeoutScan(0, 0, 0);
    const s = shared.global_state.timeoutSnapshot();
    try testing.expectEqual(@as(u64, 1), s.scan_calls);
    try testing.expectEqual(@as(u64, 0), s.scan_conns);
    try testing.expectEqual(@as(u64, 0), s.scan_closed);
    try testing.expectEqual(@as(u64, 0), s.scan_ns_total);
    try testing.expectEqual(@as(u64, 0), s.scan_ns_max);
}

test "timeout_export: FIFO target does not block the exporter" {
    const dir: [*:0]const u8 = "/tmp/zlws-obs-timeout-fifo";
    const target: [*:0]const u8 = "/tmp/zlws-obs-timeout-fifo/timeout";
    try test_support.ensureTestDir(dir);
    defer _ = std.os.linux.rmdir(dir);
    _ = std.os.linux.unlink(target);
    const mrc = std.os.linux.mknod(target, 0o010644, 0);
    if (std.os.linux.errno(mrc) != .SUCCESS) return error.SkipZigTest;
    defer _ = std.os.linux.unlink(target);

    // O_NONBLOCK：FIFO 无读者时 open 返回 ENXIO，走 best-effort 立即返回而非阻塞。
    try writeProcFile("/tmp/zlws-obs-timeout-fifo");

    var stx: std.os.linux.Statx = undefined;
    const src = std.os.linux.statx(std.os.linux.AT.FDCWD, target, 0, .{ .TYPE = true }, &stx);
    try testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(src));
    try testing.expect(stx.mode & 0o170000 == 0o010000); // 仍是 FIFO，未被替换为普通文件
}
