//! proc 文件 best-effort 写入共享实现。
// ============================================================================
// Proc 文件 best-effort 写入（共享实现）
//
// P2 收敛（2026-12-05）：metrics / timeout_export / path_stage_export 各自
// 维护一份 open+write 逻辑。本模块统一安全策略：
//   - O_NOFOLLOW：末组件为符号链接时返回 ELOOP，避免写入被重定向；
//   - O_NONBLOCK：目标被替换为 FIFO/设备时无读者也不阻塞导出线程；
//   - 0644 + O_TRUNC：覆盖写、权限固定；
//   - open 失败静默返回（观测导出不得影响主流程）。
// ============================================================================
const std = @import("std");

pub fn write(proc_dir: []const u8, name: []const u8, payload: []const u8) !void {
    var path_buf: [256:0]u8 = [_:0]u8{0} ** 256;
    const path = try std.fmt.bufPrintZ(&path_buf, "{s}/{s}", .{ proc_dir, name });
    const fd_rc = std.os.linux.open(path, .{
        .ACCMODE = .WRONLY,
        .CREAT = true,
        .TRUNC = true,
        .NOFOLLOW = true,
        .NONBLOCK = true,
    }, 0o644);
    if (std.os.linux.errno(fd_rc) != .SUCCESS) return;
    const fd: i32 = @intCast(fd_rc);
    defer _ = std.os.linux.close(fd);
    _ = std.os.linux.write(fd, payload.ptr, payload.len);
}
