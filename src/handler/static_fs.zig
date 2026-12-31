//! 静态文件安全打开与内容编码变体解析。
// ============================================================================
// 静态文件系统辅助（Static FS）
//
// 自 handler/static.zig 内聚拆分（P1 压缩）：逐级 openat + O_NOFOLLOW 的安全
// 打开（防软链逃逸/非常规文件），以及按 Accept-Encoding 选择预压缩 sidecar
// （`<file>.gz`/`.br`/`.zst`）。运行期 br/zstd/gzip 兜底见 runtime_compress.zig。
// ============================================================================
const std = @import("std");
const static_encoding = @import("static_encoding.zig");

pub const OpenedFile = struct { fd: i32, stx: std.os.linux.Statx };

/// 校验相对安全路径：不含 `..` 目录段、不含嵌入 NUL。
pub fn isSafeRelPath(p: []const u8) bool {
    if (p.len == 0) return false;
    if (std.mem.indexOfScalar(u8, p, 0) != null) return false;
    var it = std.mem.splitScalar(u8, p, '/');
    while (it.next()) |comp| {
        if (std.mem.eql(u8, comp, "..")) return false;
    }
    return true;
}

/// 逐级 openat + O_NOFOLLOW 打开 root 下的相对路径，返回已验证为常规文件的 fd。
/// root 本身允许为软链（部署配置显式指定，视为可信）。调用方负责 close。
pub fn openNoSymlink(root_z: [*:0]const u8, rel: []const u8) ?OpenedFile {
    const fd_root = std.os.linux.open(root_z, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (std.os.linux.errno(fd_root) != .SUCCESS) return null;
    var fd: i32 = @intCast(fd_root);

    var comps: [64][]const u8 = undefined;
    var ncomp: usize = 0;
    var it = std.mem.splitScalar(u8, rel, '/');
    while (it.next()) |comp| {
        if (comp.len == 0 or std.mem.eql(u8, comp, ".")) continue;
        if (ncomp >= comps.len) {
            _ = std.os.linux.close(fd);
            return null;
        }
        comps[ncomp] = comp;
        ncomp += 1;
    }
    if (ncomp == 0) {
        _ = std.os.linux.close(fd);
        return null;
    }

    var i: usize = 0;
    while (i < ncomp) : (i += 1) {
        const comp = comps[i];
        var seg_buf: [256]u8 = undefined;
        if (comp.len > seg_buf.len - 1) {
            _ = std.os.linux.close(fd);
            return null;
        }
        const seg_z = std.fmt.bufPrintZ(&seg_buf, "{s}", .{comp}) catch {
            _ = std.os.linux.close(fd);
            return null;
        };
        const last = (i + 1 == ncomp);
        const flags: std.os.linux.O = if (last)
            .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true }
        else
            .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .DIRECTORY = true, .CLOEXEC = true };
        const nf = std.os.linux.openat(fd, seg_z.ptr, flags, 0);
        if (std.os.linux.errno(nf) != .SUCCESS) {
            _ = std.os.linux.close(fd);
            return null;
        }
        _ = std.os.linux.close(fd);
        fd = @intCast(nf);
    }

    // 末对象必须是常规文件（拒绝目录/设备/FIFO）。
    // AT_EMPTY_PATH = 0x00001000（linux 常量，对空路径使用 fd 自身）
    var stx: std.os.linux.Statx = undefined;
    const mask: std.os.linux.STATX = .{ .TYPE = true, .MODE = true, .INO = true, .SIZE = true, .MTIME = true, .CTIME = true };
    const stat_rc = std.os.linux.statx(fd, "", 0x00001000, mask, &stx);
    if (std.os.linux.errno(stat_rc) != .SUCCESS or stx.mode & 0o170000 != 0o100000) {
        _ = std.os.linux.close(fd);
        return null;
    }
    return .{ .fd = fd, .stx = stx };
}

/// 变体解析结果：打开的 fd（或原文件）、选中的相对路径、内容编码。
pub const Variant = struct {
    opened: OpenedFile,
    rel: []const u8,
    coding: []const u8,
};

/// 按 `Accept-Encoding` 优先选择存在的预压缩 sidecar；否则回退原文件。
/// `rel_buf` 用于拼接 sidecar 相对路径，返回的 `rel` 可能指向它（调用方栈缓冲）。
pub fn resolve(root_z: [*:0]const u8, clean_path: []const u8, accept: []const u8, rel_buf: []u8) ?Variant {
    if (accept.len != 0) {
        for (static_encoding.preference) |enc| {
            const code = static_encoding.coding(enc);
            if (!static_encoding.accepts(accept, code)) continue;
            const rel = std.fmt.bufPrint(rel_buf, "{s}{s}", .{ clean_path, static_encoding.suffix(enc) }) catch continue;
            if (openNoSymlink(root_z, rel)) |o| {
                return .{ .opened = o, .rel = rel, .coding = code };
            }
        }
    }
    const o = openNoSymlink(root_z, clean_path) orelse return null;
    return .{ .opened = o, .rel = clean_path, .coding = "" };
}
