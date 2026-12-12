//! observability 测试辅助。
// ============================================================================
// observability 测试辅助（仅测试引用）
//
// writeProcFile 对文件系统错误采取 best-effort（open 失败直接返回）。
// 本辅助通过 fork + setuid(nobody) 构造真实 EACCES：
//   1. 父进程创建 root 所有、0555 的目录；
//   2. 子进程降权后确认 open 返回 EACCES，再调用被测 writeProcFile；
//   3. 以退出码回传结果，父进程解码断言。
// 非 root 环境（降权失败）或内核未返回 EACCES 时返回 SkipZigTest。
// ============================================================================

const std = @import("std");

const CHILD_NOBODY: u32 = 65534;

pub fn expectEaccesBestEffort(
    comptime write_fn: anytype,
    dir: []const u8,
    dir_z: [*:0]const u8,
    target: [*:0]const u8,
) !void {
    // 清理可能残留的目录后，创建 root 所有、不可写的目录。
    _ = std.os.linux.rmdir(dir_z);
    const mrc = std.os.linux.mkdir(dir_z, 0o555);
    if (std.os.linux.errno(mrc) != .SUCCESS) return error.SkipZigTest;
    defer _ = std.os.linux.rmdir(dir_z);

    const pid_rc = std.os.linux.fork();
    if (std.os.linux.errno(pid_rc) != .SUCCESS) return error.SkipZigTest;
    const pid: i32 = @intCast(pid_rc);

    if (pid == 0) {
        // 子进程：仅使用无分配/无锁的系统调用，避免 fork 后触碰父进程状态。
        if (std.os.linux.errno(std.os.linux.setgid(CHILD_NOBODY)) != .SUCCESS) std.os.linux.exit(2);
        if (std.os.linux.errno(std.os.linux.setuid(CHILD_NOBODY)) != .SUCCESS) std.os.linux.exit(3);

        const probe = std.os.linux.open(target, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
        const pe = std.os.linux.errno(probe);
        if (pe == .SUCCESS) {
            _ = std.os.linux.close(@intCast(probe));
            std.os.linux.exit(42); // 未拿到 EACCES（环境不支持本用例）
        }
        if (pe != .ACCES) std.os.linux.exit(41);

        // 真正被测路径：EACCES 必须被吞掉并正常返回。
        write_fn(dir) catch std.os.linux.exit(4);
        std.os.linux.exit(0);
    }

    var status: u32 = 0;
    const wrc = std.os.linux.wait4(pid, &status, 0, null);
    if (std.os.linux.errno(wrc) != .SUCCESS) return error.SkipZigTest;
    if ((status & 0x7f) != 0) return error.ChildSignaled;

    const code = (status >> 8) & 0xff;
    switch (code) {
        0 => {},
        // 2/3=降权失败；42=EACCES 未复现 → 环境不满足，跳过。
        2, 3, 42 => return error.SkipZigTest,
        else => return error.UnexpectedChildExit,
    }
}

/// 创建测试目录；已存在视为成功，其他错误交给测试框架跳过。
pub fn ensureTestDir(dir: [*:0]const u8) !void {
    const rc = std.os.linux.mkdir(dir, 0o755);
    const e = std.os.linux.errno(rc);
    if (e != .SUCCESS and e != .EXIST) return error.SkipZigTest;
}

/// 读取测试文件全部内容；open 失败返回 0。
pub fn readTestFile(path: [*:0]const u8, buf: []u8) usize {
    const rc = std.os.linux.open(path, .{ .ACCMODE = .RDONLY }, 0);
    if (std.os.linux.errno(rc) != .SUCCESS) return 0;
    const fd: i32 = @intCast(rc);
    defer _ = std.os.linux.close(fd);
    var total: usize = 0;
    while (total < buf.len) {
        const n = std.os.linux.read(fd, buf[total..].ptr, buf.len - total);
        if (std.os.linux.errno(n) != .SUCCESS) break;
        const got: usize = @intCast(n);
        if (got == 0) break;
        total += got;
    }
    return total;
}
