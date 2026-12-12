//! Pipeline 各阶段耗时统计与 proc 导出。
const std = @import("std");
const atomic = std.atomic;
const test_support = @import("test_support.zig");
const proc_file = @import("proc_file.zig");

/// 记录 Pipeline 各阶段耗时并写入 proc 文件系统
/// 提供 parse → handler → response_build → send_prepare 四个阶段的调用次数和总耗时统计
/// Pipeline 各阶段快照，原子变量的一次性读取结果
pub const AppStageSnapshot = struct {
    parse_calls: u64,
    parse_ns: u64,
    handler_calls: u64,
    handler_ns: u64,
    response_build_calls: u64,
    response_build_ns: u64,
    send_prepare_calls: u64,
    send_prepare_ns: u64,
};

var g_parse_calls: atomic.Value(u64) = atomic.Value(u64).init(0);
var g_parse_ns: atomic.Value(u64) = atomic.Value(u64).init(0);
var g_handler_calls: atomic.Value(u64) = atomic.Value(u64).init(0);
var g_handler_ns: atomic.Value(u64) = atomic.Value(u64).init(0);
var g_response_build_calls: atomic.Value(u64) = atomic.Value(u64).init(0);
var g_response_build_ns: atomic.Value(u64) = atomic.Value(u64).init(0);
var g_send_prepare_calls: atomic.Value(u64) = atomic.Value(u64).init(0);
var g_send_prepare_ns: atomic.Value(u64) = atomic.Value(u64).init(0);

// seqlock：8 个计数原本被独立读取，快照可能看到「calls 已加、ns 未加」的撕裂状态。
// 写入侧用自旋锁串行化并维护奇数/偶数序号，读取侧校验前后序号一致才接受。
// 写入频率受 pipeline 采样率限制（约 1/128 请求），锁开销可忽略。
var g_write_lock: atomic.Value(bool) = atomic.Value(bool).init(false);
var g_seq: atomic.Value(u64) = atomic.Value(u64).init(0);
/// 有限重试后仍拿不到一致快照的次数（高并发下兜底为 best-effort，供诊断）。
var g_snapshot_fallbacks: atomic.Value(u64) = atomic.Value(u64).init(0);
const snapshot_max_retries: usize = 16;

fn beginWrite() void {
    while (g_write_lock.cmpxchgWeak(false, true, .acquire, .monotonic) != null) {
        std.atomic.spinLoopHint();
    }
    _ = g_seq.fetchAdd(1, .seq_cst); // 奇数：写入进行中
}

fn endWrite() void {
    _ = g_seq.fetchAdd(1, .release); // 偶数：写入完成
    g_write_lock.store(false, .release);
}

/// 记录解析阶段的耗时 (seqlock 保护，保证 calls/ns 成对可见)
pub fn recordParse(ns: u64) void {
    beginWrite();
    defer endWrite();
    _ = g_parse_calls.fetchAdd(1, .monotonic);
    _ = g_parse_ns.fetchAdd(ns, .monotonic);
}

/// 记录 handler 处理阶段的耗时
pub fn recordHandler(ns: u64) void {
    beginWrite();
    defer endWrite();
    _ = g_handler_calls.fetchAdd(1, .monotonic);
    _ = g_handler_ns.fetchAdd(ns, .monotonic);
}

/// 记录响应构建阶段的耗时
pub fn recordResponseBuild(ns: u64) void {
    beginWrite();
    defer endWrite();
    _ = g_response_build_calls.fetchAdd(1, .monotonic);
    _ = g_response_build_ns.fetchAdd(ns, .monotonic);
}

/// 记录发送准备阶段的耗时
pub fn recordSendPrepare(ns: u64) void {
    beginWrite();
    defer endWrite();
    _ = g_send_prepare_calls.fetchAdd(1, .monotonic);
    _ = g_send_prepare_ns.fetchAdd(ns, .monotonic);
}

fn readFields() AppStageSnapshot {
    // seq_cst 加载：与前后序号读取构成全序，编译器不得把字段读取重排到第二次
    // 序号读取之后（x86 上仍为普通 mov，无额外屏障开销）。
    return .{
        .parse_calls = g_parse_calls.load(.seq_cst),
        .parse_ns = g_parse_ns.load(.seq_cst),
        .handler_calls = g_handler_calls.load(.seq_cst),
        .handler_ns = g_handler_ns.load(.seq_cst),
        .response_build_calls = g_response_build_calls.load(.seq_cst),
        .response_build_ns = g_response_build_ns.load(.seq_cst),
        .send_prepare_calls = g_send_prepare_calls.load(.seq_cst),
        .send_prepare_ns = g_send_prepare_ns.load(.seq_cst),
    };
}

/// 读取所有原子变量的一致性快照（seqlock 序号校验）
/// 有限重试避免导出线程在高并发写入下无限自旋；耗尽后返回 best-effort 快照。
pub fn snapshot() AppStageSnapshot {
    var attempt: usize = 0;
    while (attempt < snapshot_max_retries) : (attempt += 1) {
        const s1 = g_seq.load(.seq_cst);
        if (s1 & 1 != 0) continue; // 写入进行中
        const snap = readFields();
        const s2 = g_seq.load(.seq_cst);
        if (s1 == s2) return snap;
    }
    _ = g_snapshot_fallbacks.fetchAdd(1, .monotonic);
    return readFields();
}

/// 将快照写入 proc 文件系统 (用于外部监控读取)
/// 创建/覆盖 {proc_dir}/app_stage 文件
pub fn writeProcFile(proc_dir: []const u8) !void {
    const s = snapshot();
    var out: [512]u8 = undefined;
    const msg = try std.fmt.bufPrint(
        &out,
        "parse_calls={d}\nparse_ns={d}\nhandler_calls={d}\nhandler_ns={d}\nresponse_build_calls={d}\nresponse_build_ns={d}\nsend_prepare_calls={d}\nsend_prepare_ns={d}\n",
        .{
            s.parse_calls,
            s.parse_ns,
            s.handler_calls,
            s.handler_ns,
            s.response_build_calls,
            s.response_build_ns,
            s.send_prepare_calls,
            s.send_prepare_ns,
        },
    );
    try proc_file.write(proc_dir, "app_stage", msg);
}

// ============================================================================
// 边界测试：计数隔离、零/大值、并发累加、proc 文件内容与错误路径
// ============================================================================

const testing = std.testing;

test "path_stage_export: zero-duration records still count calls" {
    const before = snapshot();
    recordParse(0);
    recordHandler(0);
    recordResponseBuild(0);
    recordSendPrepare(0);
    const after = snapshot();

    try testing.expectEqual(before.parse_calls + 1, after.parse_calls);
    try testing.expectEqual(before.parse_ns, after.parse_ns);
    try testing.expectEqual(before.handler_calls + 1, after.handler_calls);
    try testing.expectEqual(before.handler_ns, after.handler_ns);
    try testing.expectEqual(before.response_build_calls + 1, after.response_build_calls);
    try testing.expectEqual(before.response_build_ns, after.response_build_ns);
    try testing.expectEqual(before.send_prepare_calls + 1, after.send_prepare_calls);
    try testing.expectEqual(before.send_prepare_ns, after.send_prepare_ns);
}

test "path_stage_export: record functions update only their own stage" {
    const before = snapshot();
    recordHandler(7);
    const after = snapshot();

    try testing.expectEqual(before.handler_calls + 1, after.handler_calls);
    try testing.expectEqual(before.handler_ns + 7, after.handler_ns);
    try testing.expectEqual(before.parse_calls, after.parse_calls);
    try testing.expectEqual(before.parse_ns, after.parse_ns);
    try testing.expectEqual(before.response_build_calls, after.response_build_calls);
    try testing.expectEqual(before.send_prepare_calls, after.send_prepare_calls);
}

test "path_stage_export: large duration accumulates without loss" {
    const before = snapshot();
    const big: u64 = 1 << 62;
    recordResponseBuild(big);
    const after = snapshot();

    try testing.expectEqual(before.response_build_calls + 1, after.response_build_calls);
    try testing.expectEqual(before.response_build_ns + big, after.response_build_ns);
}

test "path_stage_export: concurrent records are lossless" {
    const before = snapshot();
    const Runner = struct {
        fn run() void {
            for (0..1000) |_| recordParse(1);
        }
    };

    var threads: [4]std.Thread = undefined;
    for (&threads) |*t| t.* = try std.Thread.spawn(.{}, Runner.run, .{});
    for (&threads) |t| t.join();

    const after = snapshot();
    try testing.expectEqual(before.parse_calls + 4000, after.parse_calls);
    try testing.expectEqual(before.parse_ns + 4000, after.parse_ns);
}

test "path_stage_export: snapshot never exposes a torn calls/ns pair" {
    const before = snapshot();
    const Runner = struct {
        fn run() void {
            for (0..1000) |_| recordParse(1);
        }
    };

    var threads: [4]std.Thread = undefined;
    for (&threads) |*t| t.* = try std.Thread.spawn(.{}, Runner.run, .{});

    // 写侧持续 4000 次记录期间反复取快照：每次记录 calls+1 且 ns+1，
    // 因此一致快照必然满足两个增量相等；出现撕裂则该断言失败。
    var i: usize = 0;
    while (i < 2000) : (i += 1) {
        const fb_before = g_snapshot_fallbacks.load(.monotonic);
        const s = snapshot();
        const fb_after = g_snapshot_fallbacks.load(.monotonic);
        if (fb_after == fb_before) { // 跳过重试耗尽的 best-effort 快照
            try testing.expectEqual(s.parse_calls - before.parse_calls, s.parse_ns - before.parse_ns);
        }
    }

    for (&threads) |t| t.join();
    const after = snapshot();
    try testing.expectEqual(before.parse_calls + 4000, after.parse_calls);
    try testing.expectEqual(before.parse_ns + 4000, after.parse_ns);
}

test "path_stage_export: snapshot falls back after bounded retries" {
    const fb_before = g_snapshot_fallbacks.load(.monotonic);
    beginWrite(); // 模拟长时间写入：序号保持奇数
    defer endWrite();

    _ = snapshot(); // 重试耗尽后返回 best-effort，不得无限自旋
    try testing.expectEqual(fb_before + 1, g_snapshot_fallbacks.load(.monotonic));
}

test "path_stage_export: writeProcFile emits exact snapshot" {
    const dir: [*:0]const u8 = "/tmp/zlws-obs-stage-test";
    const file: [*:0]const u8 = "/tmp/zlws-obs-stage-test/app_stage";
    try test_support.ensureTestDir(dir);
    defer _ = std.os.linux.rmdir(dir);
    defer _ = std.os.linux.unlink(file);

    recordParse(11);
    recordHandler(22);
    recordResponseBuild(33);
    recordSendPrepare(44);

    try writeProcFile("/tmp/zlws-obs-stage-test");
    const s = snapshot();

    var actual_buf: [512]u8 = undefined;
    const n = test_support.readTestFile(file, &actual_buf);
    try testing.expect(n > 0);

    var expect_buf: [512]u8 = undefined;
    const expected = try std.fmt.bufPrint(
        &expect_buf,
        "parse_calls={d}\nparse_ns={d}\nhandler_calls={d}\nhandler_ns={d}\nresponse_build_calls={d}\nresponse_build_ns={d}\nsend_prepare_calls={d}\nsend_prepare_ns={d}\n",
        .{
            s.parse_calls,
            s.parse_ns,
            s.handler_calls,
            s.handler_ns,
            s.response_build_calls,
            s.response_build_ns,
            s.send_prepare_calls,
            s.send_prepare_ns,
        },
    );
    try testing.expectEqualStrings(expected, actual_buf[0..n]);
}

test "path_stage_export: proc dir length boundary" {
    // 245 + len("/app_stage") == 255，恰好填满 256 字节（含 sentinel）。
    var fits: [245]u8 = undefined;
    @memcpy(fits[0..5], "/tmp/");
    @memset(fits[5..], 'a');
    try writeProcFile(&fits);

    var over: [246]u8 = undefined;
    @memcpy(over[0..5], "/tmp/");
    @memset(over[5..], 'a');
    try testing.expectError(error.NoSpaceLeft, writeProcFile(&over));
}

test "path_stage_export: proc target existing as directory is best-effort" {
    const dir: [*:0]const u8 = "/tmp/zlws-obs-stage-eisdir";
    const target: [*:0]const u8 = "/tmp/zlws-obs-stage-eisdir/app_stage";
    try test_support.ensureTestDir(dir);
    defer _ = std.os.linux.rmdir(dir);
    _ = std.os.linux.mkdir(target, 0o755);
    defer _ = std.os.linux.rmdir(target);

    try writeProcFile("/tmp/zlws-obs-stage-eisdir");
    // 目标仍是目录（未被 TRUNC 成普通文件）
    const rc = std.os.linux.rmdir(target);
    try testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(rc));
}

test "path_stage_export: EACCES is best-effort (non-root child)" {
    try @import("test_support.zig").expectEaccesBestEffort(
        writeProcFile,
        "/tmp/zlws-obs-stage-eacces",
        "/tmp/zlws-obs-stage-eacces",
        "/tmp/zlws-obs-stage-eacces/app_stage",
    );
}

test "path_stage_export: proc parent as regular file is best-effort" {
    const parent: [*:0]const u8 = "/tmp/zlws-obs-stage-notdir";
    const rc = std.os.linux.open(parent, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    if (std.os.linux.errno(rc) != .SUCCESS) return error.SkipZigTest;
    _ = std.os.linux.close(@intCast(rc));
    defer _ = std.os.linux.unlink(parent);

    try writeProcFile("/tmp/zlws-obs-stage-notdir");
}

test "path_stage_export: symlink target is not followed" {
    const dir: [*:0]const u8 = "/tmp/zlws-obs-stage-symlink";
    const link: [*:0]const u8 = "/tmp/zlws-obs-stage-symlink/app_stage";
    const victim: [*:0]const u8 = "/tmp/zlws-obs-stage-symlink/victim";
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

    try writeProcFile("/tmp/zlws-obs-stage-symlink");

    var buf: [16]u8 = undefined;
    const n = test_support.readTestFile(victim, &buf);
    try testing.expectEqualStrings("KEEP", buf[0..n]);
}

test "path_stage_export: missing proc dir is best-effort" {
    try writeProcFile("/tmp/zlws-obs-stage-missing-dir");
}

test "path_stage_export: FIFO target does not block the exporter" {
    const dir: [*:0]const u8 = "/tmp/zlws-obs-stage-fifo";
    const target: [*:0]const u8 = "/tmp/zlws-obs-stage-fifo/app_stage";
    try test_support.ensureTestDir(dir);
    defer _ = std.os.linux.rmdir(dir);
    _ = std.os.linux.unlink(target);
    const mrc = std.os.linux.mknod(target, 0o010644, 0);
    if (std.os.linux.errno(mrc) != .SUCCESS) return error.SkipZigTest;
    defer _ = std.os.linux.unlink(target);

    // O_NONBLOCK：FIFO 无读者时 open 返回 ENXIO，走 best-effort 立即返回而非阻塞。
    try writeProcFile("/tmp/zlws-obs-stage-fifo");

    var stx: std.os.linux.Statx = undefined;
    const src = std.os.linux.statx(std.os.linux.AT.FDCWD, target, 0, .{ .TYPE = true }, &stx);
    try testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(src));
    try testing.expect(stx.mode & 0o170000 == 0o010000); // 仍是 FIFO，未被替换为普通文件
}
