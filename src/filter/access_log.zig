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

/// 配置轮转参数（大小阈值/保留数/按时间清理）；0 表示对应维度关闭。
pub fn configureRotationFor(server_ctx: *server_context.ServerContext, max_size_bytes: usize, keep_files: u32, max_age_secs: u32) void {
    const state = stateFor(server_ctx);
    state.mutex.lock();
    defer state.mutex.unlock();
    state.max_size_bytes = max_size_bytes;
    state.keep_files = @min(keep_files, 1000); // allow-hardcoded: 保留文件数防御上限，非调优项
    state.max_age_secs = max_age_secs;
}

const suffix_buf_len = std.fs.max_path_bytes + 16;

fn unlinkSuffix(path: []const u8, idx: u32) void {
    var buf: [suffix_buf_len]u8 = undefined;
    const z = std.fmt.bufPrintZ(buf[0..], "{s}.{d}", .{ path, idx }) catch return;
    _ = std.os.linux.unlink(z);
}

fn renameSuffix(path: []const u8, from: u32, to: u32) void {
    var b_from: [suffix_buf_len]u8 = undefined;
    var b_to: [suffix_buf_len]u8 = undefined;
    const z_from = std.fmt.bufPrintZ(b_from[0..], "{s}.{d}", .{ path, from }) catch return;
    const z_to = std.fmt.bufPrintZ(b_to[0..], "{s}.{d}", .{ path, to }) catch return;
    _ = std.os.linux.rename(z_from, z_to);
}

fn renameBaseToSuffix(base_z: [*:0]const u8, path: []const u8, idx: u32) void {
    var buf: [suffix_buf_len]u8 = undefined;
    const z = std.fmt.bufPrintZ(buf[0..], "{s}.{d}", .{ path, idx }) catch return;
    _ = std.os.linux.rename(base_z, z);
}

fn cleanupAged(path: []const u8, keep: u32, max_age_secs: u32) void {
    const now: i128 = @divFloor(@import("../utils/time.zig").nanoTimestamp(), std.time.ns_per_s);
    var idx: u32 = 1;
    while (idx <= keep) : (idx += 1) {
        var buf: [suffix_buf_len]u8 = undefined;
        const z = std.fmt.bufPrintZ(buf[0..], "{s}.{d}", .{ path, idx }) catch continue;
        var stx: std.os.linux.Statx = undefined;
        const mask: std.os.linux.STATX = .{ .MTIME = true };
        const rc = std.os.linux.statx(std.os.linux.AT.FDCWD, z, 0, mask, &stx);
        if (std.os.linux.errno(rc) != .SUCCESS) continue;
        const age: i128 = now - @as(i128, stx.mtime.sec);
        if (age > @as(i128, max_age_secs)) _ = std.os.linux.unlink(z);
    }
}

/// 超过大小上限时滚动：path→.1、.1→.2…，丢弃最旧，并清理超龄文件。
fn rotateFor(state: *server_context.AccessLogState) void {
    if (state.fd >= 0) {
        _ = std.os.linux.close(state.fd);
        state.fd = -1;
    }
    const path = pathFor(state);
    if (path.len == 0 or path.len > std.fs.max_path_bytes) return;
    var base_buf: [std.fs.max_path_bytes:0]u8 = undefined;
    @memcpy(base_buf[0..path.len], path);
    base_buf[path.len] = 0;

    const keep = state.keep_files;
    if (keep == 0) {
        _ = std.os.linux.unlink(&base_buf);
        return;
    }
    unlinkSuffix(path, keep);
    var i: u32 = keep;
    while (i > 1) : (i -= 1) renameSuffix(path, i - 1, i);
    renameBaseToSuffix(&base_buf, path, 1);
    if (state.max_age_secs != 0) cleanupAged(path, keep, state.max_age_secs);
}

fn maybeRotateFor(state: *server_context.AccessLogState, incoming: usize) void {
    if (state.max_size_bytes == 0 or state.fd < 0) return;
    const end = std.os.linux.lseek(state.fd, 0, 2); // SEEK_END
    if (std.os.linux.errno(end) != .SUCCESS) return;
    const size: usize = @intCast(end);
    if (size + incoming <= state.max_size_bytes) return;
    rotateFor(state);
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

    const o_rdwr = @as(u32, 2); // allow-hardcoded: Linux O_RDWR
    const o_creat = @as(u32, 64); // allow-hardcoded: Linux O_CREAT
    const o_append = @as(u32, 1024); // allow-hardcoded: Linux O_APPEND
    const o_nofollow = @as(u32, 0o400000); // allow-hardcoded: Linux O_NOFOLLOW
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
    maybeRotateFor(state, line.len);
    const write_fd = openAccessLogFileFor(state); // 轮转后重开
    if (write_fd < 0) {
        std.log.warn("access_log: reopen after rotate failed path={s}", .{path});
        return;
    }

    var written: usize = 0;
    while (written < line.len) {
        const n = std.os.linux.write(write_fd, line.ptr + written, line.len - written);
        if (std.os.linux.errno(n) != .SUCCESS) {
            std.log.warn("access_log: write failed path={s}", .{path});
            return;
        }
        written += @intCast(n);
        if (n == 0) break;
    }
}

/// 对端 IPv4 文本化（网络序低字节在前）；未知来源输出 "-"。
fn formatPeer(buf: []u8, ip4: u32, known: bool) []const u8 {
    if (!known) return "-";
    return std.fmt.bufPrint(buf, "{d}.{d}.{d}.{d}", .{
        @as(u8, @truncate(ip4)),
        @as(u8, @truncate(ip4 >> 8)),
        @as(u8, @truncate(ip4 >> 16)),
        @as(u8, @truncate(ip4 >> 24)),
    }) catch "-";
}

/// 请求上下文对端文本化（IPv4/IPv6 均支持）；未知来源输出 "-"。
fn formatPeerForCtx(ctx: *const ctx_mod.RequestContext, buf: *[64]u8) []const u8 {
    if (!ctx.peer_known) return "-";
    const text = ctx.formatPeer(buf);
    return if (text.len > 0) text else "-";
}

/// 从 H1 响应缓冲区首行提取状态码；非 H1 报文或未就绪返回 0。
fn responseStatus(ctx: *const ctx_mod.RequestContext) u16 {
    const wire = ctx.tx_buffer[0..@min(ctx.tx_len, ctx.tx_buffer.len)];
    if (!std.mem.startsWith(u8, wire, "HTTP/")) return 0;
    const sp = std.mem.indexOfScalar(u8, wire, ' ') orelse return 0;
    const rest = wire[sp + 1 ..];
    const end = std.mem.indexOfScalar(u8, rest, ' ') orelse rest.len;
    return std.fmt.parseUnsigned(u16, rest[0..end], 10) catch 0;
}

pub const AccessLogFilter = struct {
    /// 记录一次请求已到达 worker 的事实。
    pub fn logIngress(ctx: *ctx_mod.RequestContext) void {
        if (!isEnabledFor(ctx.server_ctx)) return;
        const now = @import("../utils/time.zig").nanoTimestamp();
        const method = if (ctx.method.len == 0) "-" else ctx.method;
        const path = if (ctx.path.len == 0) "-" else ctx.path;
        const req_seq = ctx.request_count + 1;
        var peer_buf: [64]u8 = undefined;
        const peer = formatPeerForCtx(ctx, &peer_buf);

        var buf: [640]u8 = undefined;
        const line = std.fmt.bufPrint(
            &buf,
            "ts={d} phase=ingress conn={d} req_seq={d} peer={s} method={s} path={s} keep_alive={} rx_len={} tx_len={}\n",
            .{ now, ctx.id, req_seq, peer, method, path, ctx.keep_alive, ctx.rx_len, ctx.tx_len },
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
        var peer_buf: [64]u8 = undefined;
        const peer = formatPeerForCtx(ctx, &peer_buf);
        const status = responseStatus(ctx);

        var buf: [640]u8 = undefined;
        const line = std.fmt.bufPrint(
            &buf,
            "ts={d} phase=complete conn={d} req_seq={d} peer={s} status={d} method={s} path={s} keep_alive={} rx_len={} tx_len={} duration_ns={}\n",
            .{ now, ctx.id, req_seq, peer, status, method, path, ctx.keep_alive, ctx.rx_len, ctx.tx_len, duration_ns },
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

fn fileExistsZ(p: []const u8) bool {
    var b: [std.fs.max_path_bytes:0]u8 = undefined;
    if (p.len == 0 or p.len > std.fs.max_path_bytes) return false;
    @memcpy(b[0..p.len], p);
    b[p.len] = 0;
    const fd = std.os.linux.open(&b, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (std.os.linux.errno(fd) != .SUCCESS) return false;
    _ = std.os.linux.close(@intCast(fd));
    return true;
}

fn unlinkZ(p: []const u8) void {
    var b: [std.fs.max_path_bytes:0]u8 = undefined;
    if (p.len == 0 or p.len > std.fs.max_path_bytes) return;
    @memcpy(b[0..p.len], p);
    b[p.len] = 0;
    _ = std.os.linux.unlink(&b);
}

test "access_log: size-based rotation creates rotated files" {
    const a = std.testing.allocator;
    const sc = try a.create(server_context.ServerContext);
    sc.* = .{};
    defer a.destroy(sc);

    var path_buf: [128]u8 = undefined;
    const path = try std.fmt.bufPrint(&path_buf, "/tmp/zlw_access_rot_{d}.log", .{std.os.linux.getpid()});
    unlinkZ(path);
    var p1_buf: [160]u8 = undefined;
    const p1 = try std.fmt.bufPrint(&p1_buf, "{s}.1", .{path});
    unlinkZ(p1);
    var p2_buf: [160]u8 = undefined;
    const p2 = try std.fmt.bufPrint(&p2_buf, "{s}.2", .{path});
    unlinkZ(p2);
    defer {
        configureFor(sc, false, path);
        unlinkZ(path);
        unlinkZ(p1);
        unlinkZ(p2);
    }

    configureFor(sc, true, path);
    configureRotationFor(sc, 40, 2, 0);

    const arena = std.heap.ArenaAllocator.init(a);
    var rx: [16]u8 = undefined;
    var tx: [16]u8 = undefined;
    var ctx = ctx_mod.RequestContext{ .id = 1, .arena = arena, .rx_buffer = rx[0..], .tx_buffer = tx[0..], .server_ctx = sc };
    defer ctx.deinit();
    ctx.method = "GET";
    ctx.path = "/some/long/path/that/forces/line/over/limit";

    AccessLogFilter.logIngress(&ctx);
    AccessLogFilter.logIngress(&ctx);
    AccessLogFilter.logIngress(&ctx);

    try std.testing.expect(fileExistsZ(path));
    try std.testing.expect(fileExistsZ(p1));
}

fn readFileZ(p: []const u8, out: []u8) ?[]const u8 {
    var b: [std.fs.max_path_bytes:0]u8 = undefined;
    if (p.len == 0 or p.len > std.fs.max_path_bytes) return null;
    @memcpy(b[0..p.len], p);
    b[p.len] = 0;
    const fd = std.os.linux.open(&b, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (std.os.linux.errno(fd) != .SUCCESS) return null;
    defer _ = std.os.linux.close(@intCast(fd));
    const n = std.os.linux.read(@intCast(fd), out.ptr, out.len);
    if (std.os.linux.errno(n) != .SUCCESS) return null;
    return out[0..@intCast(n)];
}

test "access_log: peer and response status are recorded" {
    var peer_buf: [16]u8 = undefined;
    try std.testing.expectEqualStrings("-", formatPeer(&peer_buf, 0, false));
    const ip_bytes = [_]u8{ 10, 1, 2, 3 };
    const ip4 = std.mem.readInt(u32, &ip_bytes, .little);
    try std.testing.expectEqualStrings("10.1.2.3", formatPeer(&peer_buf, ip4, true));

    // IPv6 对端日志文本化
    var ctx6: ctx_mod.RequestContext = undefined;
    ctx6.peer_known = true;
    ctx6.peer_is_v6 = true;
    ctx6.peer_ip6 = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    var buf6: [64]u8 = undefined;
    try std.testing.expectEqualStrings("2001:db8:0:0:0:0:0:1", formatPeerForCtx(&ctx6, &buf6));

    const a = std.testing.allocator;
    const sc = try a.create(server_context.ServerContext);
    sc.* = .{};
    defer a.destroy(sc);

    var path_buf: [128]u8 = undefined;
    const path = try std.fmt.bufPrint(&path_buf, "/tmp/zlw_access_fields_{d}.log", .{std.os.linux.getpid()});
    unlinkZ(path);
    defer {
        configureFor(sc, false, path);
        unlinkZ(path);
    }
    configureFor(sc, true, path);

    const arena = std.heap.ArenaAllocator.init(a);
    var rx: [32]u8 = undefined;
    var tx: [64]u8 = undefined;
    var ctx = ctx_mod.RequestContext{ .id = 7, .arena = arena, .rx_buffer = rx[0..], .tx_buffer = tx[0..], .server_ctx = sc };
    defer ctx.deinit();
    ctx.method = "GET";
    ctx.path = "/x";
    ctx.peer_ip4 = ip4;
    ctx.peer_known = true;
    const resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    @memcpy(ctx.tx_buffer[0..resp.len], resp);
    ctx.tx_len = resp.len;
    try std.testing.expectEqual(@as(u16, 200), responseStatus(&ctx));

    AccessLogFilter.logComplete(&ctx);
    var out: [512]u8 = undefined;
    const line = readFileZ(path, &out) orelse return error.TestUnexpectedResult;
    try std.testing.expect(std.mem.indexOf(u8, line, "peer=10.1.2.3") != null);
    try std.testing.expect(std.mem.indexOf(u8, line, "status=200") != null);
}
