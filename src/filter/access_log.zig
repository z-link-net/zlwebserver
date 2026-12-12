//! 访问日志过滤器。
// ============================================================================
// 访问日志过滤器 (Access Log Filter)
// A 层过滤器：将 HTTP 访问记录落盘，便于直接确认请求是否真正到达
//
// 说明：
// - 这里不再依赖异步日志队列，改为直接写入配置指定文件
// - 文件路径默认 `/tmp/zlwebserver_access.log`，可由 [access_log].path 覆盖
// - 采用全局互斥锁串行化写入，避免多 Worker 并发交错
// - 使用底层 Linux syscall 避免 Zig 0.16 std.fs.File 移除带来的影响
// ============================================================================
const std = @import("std");
const ctx_mod = @import("../pipeline/context.zig");
const config_types = @import("../core/config_types.zig");
const server_context = @import("../core/server_context.zig");
const zlcore = @import("zlcore");
const Mutex = zlcore.utils.mutex.Mutex;

const default_path = config_types.default_access_log_path;

fn stateFor(ctx_ptr: *server_context.ServerContext) *server_context.AccessLogState {
    return &ctx_ptr.access_log;
}

fn pathFor(state: *const server_context.AccessLogState) []const u8 {
    if (state.path_len == 0) return default_path;
    return state.path_buf[0..state.path_len];
}

pub fn configureFor(server_ctx: *server_context.ServerContext, enabled: bool, path: []const u8) void {
    const state = stateFor(server_ctx);
    state.mutex.lock();
    defer state.mutex.unlock();

    const use_path = if (path.len > 0 and path.len <= state.path_buf.len) path else default_path;
    if (state.fd >= 0) {
        _ = std.os.linux.close(state.fd);
        state.fd = -1;
    }
    std.mem.copyForwards(u8, state.path_buf[0..use_path.len], use_path);
    state.path_len = use_path.len;
    state.enabled.store(enabled, .monotonic);
}

pub fn configure(enabled: bool, path: []const u8) void {
    configureFor(&server_context.global, enabled, path);
}

pub fn configuredPathFor(server_ctx: *const server_context.ServerContext) []const u8 {
    return pathFor(&server_ctx.access_log);
}

pub fn configuredPath() []const u8 {
    return configuredPathFor(&server_context.global);
}

pub inline fn isEnabledFor(server_ctx: *const server_context.ServerContext) bool {
    return server_ctx.access_log.enabled.load(.monotonic);
}

pub inline fn isEnabled() bool {
    return isEnabledFor(&server_context.global);
}

fn openAccessLogFileFor(state: *server_context.AccessLogState) i32 {
    if (state.fd >= 0) return state.fd;
    const path = pathFor(state);
    if (path.len == 0 or path.len > std.fs.max_path_bytes) return -1;

    const o_rdwr = @as(u32, 2);
    const o_creat = @as(u32, 64);
    const o_append = @as(u32, 1024);
    const o_nofollow = @as(u32, 0o400000);
    var path_buf: [std.fs.max_path_bytes:0]u8 = undefined;
    @memcpy(path_buf[0..path.len], path);
    path_buf[path.len] = 0;

    const fd_raw = std.os.linux.open(
        &path_buf,
        @bitCast(o_rdwr | o_creat | o_append | o_nofollow),
        0o644,
    );
    if (std.os.linux.errno(fd_raw) != .SUCCESS) return -1;
    state.fd = @intCast(fd_raw);
    return state.fd;
}

fn writeLineFor(server_ctx: *server_context.ServerContext, line: []const u8) void {
    const state = stateFor(server_ctx);
    state.mutex.lock();
    defer state.mutex.unlock();

    const fd = openAccessLogFileFor(state);
    const path = pathFor(state);
    if (fd < 0) {
        std.log.warn("access_log: open failed path={s}", .{path});
        return;
    }

    var written: usize = 0;
    while (written < line.len) {
        const n = std.os.linux.write(fd, line.ptr + written, line.len - written);
        if (std.os.linux.errno(n) != .SUCCESS) {
            std.log.warn("access_log: write failed path={s}", .{path});
            return;
        }
        written += @intCast(n);
        if (n == 0) break;
    }
}

pub const AccessLogFilter = struct {
    /// 记录一次请求已到达 worker 的事实。
    pub fn logIngress(ctx: *ctx_mod.RequestContext) void {
        if (!isEnabledFor(ctx.server_ctx)) return;
        const now = @import("../utils/time.zig").nanoTimestamp();
        const method = if (ctx.method.len == 0) "-" else ctx.method;
        const path = if (ctx.path.len == 0) "-" else ctx.path;
        const req_seq = ctx.request_count + 1;

        var buf: [512]u8 = undefined;
        const line = std.fmt.bufPrint(
            &buf,
            "ts={d} phase=ingress conn={d} req_seq={d} method={s} path={s} keep_alive={} rx_len={} tx_len={}\n",
            .{ now, ctx.id, req_seq, method, path, ctx.keep_alive, ctx.rx_len, ctx.tx_len },
        ) catch return;

        writeLineFor(ctx.server_ctx, line);
    }

    /// 保留旧接口：如果外部仍按 postHandle 调用，也会写入完成日志。
    pub fn postHandle(_: *AccessLogFilter, ctx: *ctx_mod.RequestContext) void {
        logComplete(ctx);
    }

    /// 记录一次请求完成（响应已生成并开始走完成路径）。
    pub fn logComplete(ctx: *ctx_mod.RequestContext) void {
        if (!isEnabledFor(ctx.server_ctx)) return;
        const now = @import("../utils/time.zig").nanoTimestamp();
        const duration_ns: i128 = if (now >= ctx.last_active) now - ctx.last_active else 0;
        const method = if (ctx.method.len == 0) "-" else ctx.method;
        const path = if (ctx.path.len == 0) "-" else ctx.path;
        const req_seq = ctx.request_count + 1;

        var buf: [512]u8 = undefined;
        const line = std.fmt.bufPrint(
            &buf,
            "ts={d} phase=complete conn={d} req_seq={d} method={s} path={s} keep_alive={} rx_len={} tx_len={} duration_ns={}\n",
            .{ now, ctx.id, req_seq, method, path, ctx.keep_alive, ctx.rx_len, ctx.tx_len, duration_ns },
        ) catch return;

        writeLineFor(ctx.server_ctx, line);
    }
};

test "access_log: disabled by default and configure toggles" {
    const before = isEnabled();
    const before_path = configuredPath();
    defer configure(before, before_path);

    configure(false, default_path);
    try std.testing.expect(!isEnabled());
    configure(true, default_path);
    try std.testing.expect(isEnabled());
}

test "access_log: configure copies path and falls back for empty path" {
    const before = isEnabled();
    const before_path = configuredPath();
    defer configure(before, before_path);

    configure(true, "/tmp/zlwebserver_access_test.log");
    try std.testing.expectEqualStrings("/tmp/zlwebserver_access_test.log", configuredPath());
    configure(true, "");
    try std.testing.expectEqualStrings(default_path, configuredPath());
}
