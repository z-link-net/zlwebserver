//! 静态文件缓存初始化与预热。
// ============================================================================
// 静态文件缓存初始化与预热（Static File Cache）
//
// 自 static.zig 拆分（2026-12-05）：全局 FileCache 懒加载/创建/释放，
// 以及启动期 root 目录递归预热。StaticHandler 的值级缓存仍保留在 static.zig。
// ============================================================================
const std = @import("std");
const fc_mod = @import("../core/file_cache.zig");
const server_context = @import("../core/server_context.zig");

/// 预热文件总数上限（防巨大静态树导致 mmap 地址空间膨胀；超出者仍由
/// 请求路径 getOrLoad 懒加载，正确性不受影响）
const max_preload_files: usize = 1024;
/// 根目录递归深度预算（根 + 2 层子目录，覆盖常见静态资源布局）
const max_preload_depth: u8 = 2;

/// 指定上下文的文件缓存实例。
pub fn cacheFor(server_ctx: *server_context.ServerContext) ?*fc_mod.FileCache {
    return server_ctx.static_cache.cache;
}

/// 确保指定上下文的 FileCache 已就绪（兜底懒加载，防止未显式 init 时静态读取泄漏）。
pub fn ensureFileCacheFor(server_ctx: *server_context.ServerContext) void {
    if (server_ctx.static_cache.cache != null) return;
    initFileCacheFor(server_ctx, std.heap.c_allocator);
}

/// 创建指定上下文的 FileCache（启动期调用一次；已存在则幂等跳过）。
pub fn initFileCacheFor(server_ctx: *server_context.ServerContext, allocator: std.mem.Allocator) void {
    if (server_ctx.static_cache.cache != null) return;
    const cache = allocator.create(fc_mod.FileCache) catch return;
    cache.* = fc_mod.FileCache.init(allocator);
    server_ctx.static_cache.cache = cache;
    server_ctx.static_cache.allocator = allocator;
    server_ctx.static_cache.owned = true;
}

/// 释放指定上下文的 FileCache（清理所有映射资源）。
pub fn deinitFileCacheFor(server_ctx: *server_context.ServerContext) void {
    if (server_ctx.static_cache.cache) |cache| {
        cache.deinit();
        if (server_ctx.static_cache.owned) {
            if (server_ctx.static_cache.allocator) |alloc| alloc.destroy(cache);
        }
        server_ctx.static_cache.cache = null;
        server_ctx.static_cache.owned = false;
        server_ctx.static_cache.allocator = null;
    }
}

pub fn ensureFileCache() void {
    ensureFileCacheFor(&server_context.global);
}

pub fn initFileCache(allocator: std.mem.Allocator) void {
    initFileCacheFor(&server_context.global, allocator);
}

pub fn deinitFileCache() void {
    deinitFileCacheFor(&server_context.global);
}

/// 将静态根目录下文件全部预热进 FileCache（mmap 拉暖），返回预热文件数。
/// 走 getdents64 直读目录（不依赖 std.fs 遍历 API 的版本变迁）；
/// DT_UNKNOWN 条目跳过（该文件请求时懒加载，仍正确）。
pub fn preloadTreeFor(server_ctx: *server_context.ServerContext, root: []const u8) usize {
    const cache = server_ctx.static_cache.cache orelse return 0;
    var zbuf: [4096:0]u8 = undefined;
    const zroot = std.fmt.bufPrintZ(&zbuf, "{s}", .{root}) catch return 0;
    const fd_rc = std.os.linux.open(zroot.ptr, .{ .ACCMODE = .RDONLY }, 0);
    if (std.os.linux.errno(fd_rc) != .SUCCESS) return 0;
    const dfd: i32 = @intCast(fd_rc);
    defer _ = std.os.linux.close(dfd);
    var count: usize = 0;
    preloadDir(cache, dfd, root, max_preload_depth, &count);
    return count;
}

pub fn preloadTree(root: []const u8) usize {
    return preloadTreeFor(&server_context.global, root);
}

/// dirent64 记录布局: d_ino(0..8) d_off(8..16) d_reclen(16..18) d_type(18) name(19.., NUL 结尾)
const DT_DIR: u8 = 4;
const DT_REG: u8 = 8;

fn preloadDir(cache: *fc_mod.FileCache, dfd: i32, prefix: []const u8, depth_left: u8, count: *usize) void {
    if (depth_left == 0) return;
    var dbuf: [4096]u8 align(8) = undefined;
    var path_buf: [1024]u8 = undefined;
    var name_z: [512:0]u8 = undefined;
    while (true) {
        const nrc = std.os.linux.getdents64(dfd, &dbuf, dbuf.len);
        if (std.os.linux.errno(nrc) != .SUCCESS) break;
        const n: usize = @intCast(nrc);
        if (n == 0) break;
        var off: usize = 0;
        while (off + 19 <= n) {
            const rec = dbuf[off..];
            const reclen: usize = std.mem.readInt(u16, rec[16..18], .little);
            if (reclen < 19 or off + reclen > n) break;
            const dtype = rec[18];
            const raw_name = rec[19..reclen];
            off += reclen;
            const zpos = std.mem.indexOfScalar(u8, raw_name, 0) orelse continue;
            const name = raw_name[0..zpos];
            if (name.len == 0) continue;
            if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) continue;
            if (count.* >= max_preload_files) return;

            if (dtype == DT_DIR) {
                if (depth_left <= 1) continue;
                const name0 = std.fmt.bufPrintZ(&name_z, "{s}", .{name}) catch continue;
                const sub_rc = std.os.linux.openat(dfd, name0.ptr, .{ .ACCMODE = .RDONLY }, 0);
                if (std.os.linux.errno(sub_rc) != .SUCCESS) continue;
                const sfd: i32 = @intCast(sub_rc);
                defer _ = std.os.linux.close(sfd);
                const sub_path = std.fmt.bufPrint(&path_buf, "{s}/{s}", .{ prefix, name }) catch continue;
                preloadDir(cache, sfd, sub_path, depth_left - 1, count);
            } else if (dtype == DT_REG) {
                const file_path = std.fmt.bufPrint(&path_buf, "{s}/{s}", .{ prefix, name }) catch continue;
                if (cache.getOrLoad(file_path)) |_| {
                    count.* += 1;
                } else |_| {}
            }
        }
    }
}
