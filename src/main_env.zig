//! 启动环境与配置入口。
// ============================================================================
// 启动环境与配置入口（Main Env）
//
// 自 main.zig 拆分（2026-12-05）：命令行/环境变量/配置路径解析与运行时长、
// 排空超时、绑定延迟等启动参数；main_boot / main_lifecycle 共用。
// ============================================================================
const std = @import("std");
const build_options = @import("build_options");
const config = @import("core/config.zig");

pub var cli_config_path: ?[]const u8 = null;

/// `-d <dir>` 展开后的配置文件路径缓冲；仅启动期写入，长度受 max_path_bytes 限制。
var cli_config_dir_buf: [std.fs.max_path_bytes]u8 = undefined;

pub fn envValue(name: [:0]const u8) ?[]const u8 {
    const raw = std.c.getenv(name) orelse return null;
    return std.mem.span(raw);
}

/// 解析 CLI 覆盖：`-c/--config <file>` 优先于 `-d/--config-dir <dir>`。
/// `-d` 等价于 `<dir>/zlwebserver.toml`。
pub fn parseCliConfig(args: std.process.Args) ?[]const u8 {
    return parseCliArgv(args.vector);
}

fn parseCliArgv(argv: []const [*:0]const u8) ?[]const u8 {
    var file: ?[]const u8 = null;
    var dir: ?[]const u8 = null;
    var i: usize = 1;
    while (i < argv.len) : (i += 1) {
        const arg = std.mem.span(argv[i]);
        if (std.mem.eql(u8, arg, "-c") or std.mem.eql(u8, arg, "--config")) {
            if (i + 1 < argv.len) {
                i += 1;
                file = std.mem.span(argv[i]);
            }
            continue;
        }
        if (std.mem.startsWith(u8, arg, "--config=")) {
            file = arg["--config=".len..];
            continue;
        }
        if (std.mem.eql(u8, arg, "-d") or std.mem.eql(u8, arg, "--config-dir")) {
            if (i + 1 < argv.len) {
                i += 1;
                dir = std.mem.span(argv[i]);
            }
            continue;
        }
        if (std.mem.startsWith(u8, arg, "--config-dir=")) {
            dir = arg["--config-dir=".len..];
        }
    }
    if (file) |path| return path;
    if (dir) |directory| return joinConfigDir(directory);
    return null;
}

fn joinConfigDir(directory: []const u8) ?[]const u8 {
    const trimmed = std.mem.trimEnd(u8, directory, "/");
    if (trimmed.len == 0) return null;
    return std.fmt.bufPrint(&cli_config_dir_buf, "{s}/zlwebserver.toml", .{trimmed}) catch null;
}

pub fn configPath() []const u8 {
    if (cli_config_path) |path| return path;
    if (envValue("ZLWEBSERVER_CONFIG")) |path| return path;
    if (envValue("ZLWEBSERVER_CONFIG_FILE")) |path| return path;
    return config.detectConfigPath();
}

/// 构建形态对应的默认驱动。
pub fn defaultDriver() config.NetworkDriver {
    return if (build_options.enable_zlstack) .user_direct else .kernel;
}

/// 当前构建是否包含指定驱动。
pub fn driverSupportedByBuild(driver: config.NetworkDriver) bool {
    if (comptime !build_options.enable_zlstack) {
        return driver == .kernel;
    }
    return true;
}

/// 解析实际生效的网络驱动。
/// 优先级：配置文件 driver 键 > ZLWEBSERVER_DRIVER（兼容兜底，告警）> 构建默认值。
/// 构建未包含所需驱动时 fail-closed，禁止静默降级到其它驱动。
pub fn resolveDriver(cfg: *const config.Config) !config.NetworkDriver {
    const driver = if (cfg.driver != .auto)
        cfg.driver
    else if (envValue("ZLWEBSERVER_DRIVER")) |raw| blk: {
        std.log.warn("ZLWEBSERVER_DRIVER 已弃用，请改用配置文件中的 driver 键", .{});
        break :blk try config.NetworkDriver.parse(raw);
    } else defaultDriver();

    if (!driverSupportedByBuild(driver)) {
        std.log.err("driver '{s}' 需要 -Denable-zlstack=true 构建，本二进制仅支持 'kernel'", .{driver.name()});
        return error.DriverUnavailableInBuild;
    }
    return driver;
}

/// 环境变量覆盖声明：新增变量只需加一行，解析失败保留旧值。
const EnvSpec = union(enum) {
    u16: struct { names: []const [:0]const u8, ptr: *u16 },
    u32: struct { names: []const [:0]const u8, ptr: *u32 },
    u64: struct { names: []const [:0]const u8, ptr: *u64 },
    usize: struct { names: []const [:0]const u8, ptr: *usize },
    boolean: struct { names: []const [:0]const u8, ptr: *bool },
    string: struct { names: []const [:0]const u8, ptr: *[]const u8 },
};

fn lookupEnv(names: []const [:0]const u8) ?[]const u8 {
    for (names) |name| {
        if (envValue(name)) |value| return value;
    }
    return null;
}

pub fn applyEnvOverrides(cfg: *config.Config) void {
    const specs = [_]EnvSpec{
        .{ .u16 = .{ .names = &.{"ZLWEBSERVER_PORT"}, .ptr = &cfg.port } },
        .{ .u16 = .{ .names = &.{ "ZLWEBSERVER_HTTP2_PORT", "ZLWEBSERVER_TLS_PORT" }, .ptr = &cfg.tls.port } },
        .{ .u16 = .{ .names = &.{ "ZLWEBSERVER_HTTP3_PORT", "ZLWEBSERVER_QUIC_PORT" }, .ptr = &cfg.quic_port } },
        .{ .u16 = .{ .names = &.{"ZLWEBSERVER_WORKERS"}, .ptr = &cfg.workers } },
        .{ .u32 = .{ .names = &.{"ZLWEBSERVER_MAX_CONCURRENT_STREAMS"}, .ptr = &cfg.max_concurrent_streams } },
        .{ .u32 = .{ .names = &.{"ZLWEBSERVER_WORKER_CAPACITY"}, .ptr = &cfg.worker_capacity } },
        .{ .u32 = .{ .names = &.{"ZLWEBSERVER_MAX_CONNS_PER_WORKER"}, .ptr = &cfg.max_conns_per_worker } },
        .{ .usize = .{ .names = &.{"ZLWEBSERVER_SPIN_COUNT"}, .ptr = &cfg.tuning.adaptive_spin_count } },
        .{ .usize = .{ .names = &.{ "ZLWEBSERVER_SHM_MAGAZINE_CAPACITY", "ZLCORE_SHM_MAGAZINE_CAPACITY" }, .ptr = &cfg.tuning.shm_magazine_capacity } },
        .{ .usize = .{ .names = &.{ "ZLWEBSERVER_SHM_MAGAZINE_REFILL", "ZLCORE_SHM_MAGAZINE_REFILL" }, .ptr = &cfg.tuning.shm_magazine_batch_refill } },
        .{ .boolean = .{ .names = &.{"ZLWEBSERVER_ENABLE_TLS"}, .ptr = &cfg.tls.enabled } },
        .{ .boolean = .{ .names = &.{"ZLWEBSERVER_ENABLE_HTTP3"}, .ptr = &cfg.enable_http3 } },
        .{ .boolean = .{ .names = &.{"ZLWEBSERVER_ZERO_COPY_TX"}, .ptr = &cfg.tuning.zero_copy_tx } },
        .{ .boolean = .{ .names = &.{"ZLWEBSERVER_ACCESS_LOG"}, .ptr = &cfg.access_log.enabled } },
        .{ .string = .{ .names = &.{"ZLWEBSERVER_ACCESS_LOG_PATH"}, .ptr = &cfg.access_log.path } },
        .{ .string = .{ .names = &.{"ZLWEBSERVER_TLS_CERT_FILE"}, .ptr = &cfg.tls.cert_file } },
        .{ .string = .{ .names = &.{"ZLWEBSERVER_TLS_KEY_FILE"}, .ptr = &cfg.tls.key_file } },
        .{ .usize = .{ .names = &.{"ZLWEBSERVER_MAX_HEADER_BYTES"}, .ptr = &cfg.max_header_bytes } },
        .{ .u32 = .{ .names = &.{"ZLWEBSERVER_STATIC_MAX_AGE_SECS"}, .ptr = &cfg.static_max_age_secs } },
        .{ .u32 = .{ .names = &.{"ZLWEBSERVER_ALT_SVC_MAX_AGE_SECS"}, .ptr = &cfg.alt_svc_max_age_secs } },
        .{ .u32 = .{ .names = &.{"ZLWEBSERVER_DNS_TIMEOUT_MS"}, .ptr = &cfg.proxy.dns_timeout_ms } },
        .{ .usize = .{ .names = &.{"ZLWEBSERVER_PROXY_MAX_UPSTREAMS"}, .ptr = &cfg.proxy.max_upstreams } },
        .{ .u32 = .{ .names = &.{"ZLWEBSERVER_PROXY_UNHEALTHY_AFTER"}, .ptr = &cfg.proxy.unhealthy_after } },
        .{ .u32 = .{ .names = &.{"ZLWEBSERVER_PROXY_DNS_POLL_INTERVAL_US"}, .ptr = &cfg.proxy.dns_poll_interval_us } },
        .{ .u32 = .{ .names = &.{"ZLWEBSERVER_PROXY_DNS_RETRY_INTERVAL_US"}, .ptr = &cfg.proxy.dns_retry_interval_us } },
        .{ .usize = .{ .names = &.{"ZLWEBSERVER_GUARD_PER_IP_SLOTS"}, .ptr = &cfg.guard.per_ip_slots } },
        .{ .usize = .{ .names = &.{"ZLWEBSERVER_GUARD_PER_IP_PROBE"}, .ptr = &cfg.guard.per_ip_probe } },
        .{ .usize = .{ .names = &.{"ZLWEBSERVER_FIREWALL_MAX_ENTRIES"}, .ptr = &cfg.firewall.max_entries } },
        .{ .usize = .{ .names = &.{"ZLWEBSERVER_H2_MAX_HEADERS"}, .ptr = &cfg.tuning.h2_max_headers } },
        .{ .usize = .{ .names = &.{"ZLWEBSERVER_H2_MAX_HEADER_BLOCK_BYTES"}, .ptr = &cfg.tuning.h2_max_header_block_bytes } },
        .{ .usize = .{ .names = &.{"ZLWEBSERVER_H3_MAX_REQUEST_HEADERS"}, .ptr = &cfg.tuning.h3_max_request_headers } },
        .{ .usize = .{ .names = &.{"ZLWEBSERVER_H3_MAX_RESPONSE_HEADERS"}, .ptr = &cfg.tuning.h3_max_response_headers } },
        .{ .u32 = .{ .names = &.{"ZLWEBSERVER_METRICS_INTERVAL_MS"}, .ptr = &cfg.tuning.metrics_interval_ms } },
        .{ .u32 = .{ .names = &.{"ZLWEBSERVER_MALLOC_TRIM_TICKS"}, .ptr = &cfg.tuning.malloc_trim_every_ticks } },
        .{ .u32 = .{ .names = &.{"ZLWEBSERVER_DRAIN_POLL_INTERVAL_MS"}, .ptr = &cfg.tuning.drain_poll_interval_ms } },
        .{ .u32 = .{ .names = &.{"ZLWEBSERVER_TCP_CLEANUP_INTERVAL_MS"}, .ptr = &cfg.tuning.tcp_cleanup_interval_ms } },
        .{ .u32 = .{ .names = &.{"ZLWEBSERVER_QUIC_CLEANUP_INTERVAL_MS"}, .ptr = &cfg.tuning.quic_cleanup_interval_ms } },
        .{ .boolean = .{ .names = &.{"ZLWEBSERVER_ALT_SVC_PERSIST"}, .ptr = &cfg.alt_svc_persist } },
        .{ .u64 = .{ .names = &.{"ZLWEBSERVER_QUIC_IDLE_TIMEOUT_MS"}, .ptr = &cfg.quic.idle_timeout_ms } },
        .{ .u64 = .{ .names = &.{"ZLWEBSERVER_QUIC_INITIAL_RTT_MS"}, .ptr = &cfg.quic.initial_rtt_ms } },
        .{ .u64 = .{ .names = &.{"ZLWEBSERVER_QUIC_MAX_ACK_DELAY_MS"}, .ptr = &cfg.quic.max_ack_delay_ms } },
        .{ .u32 = .{ .names = &.{"ZLWEBSERVER_QUIC_ACK_FREQUENCY"}, .ptr = &cfg.quic.ack_frequency } },
        .{ .boolean = .{ .names = &.{"ZLWEBSERVER_QUIC_ENABLE_PACING"}, .ptr = &cfg.quic.enable_pacing } },
        .{ .u16 = .{ .names = &.{"ZLWEBSERVER_QUIC_PACING_BURST_PACKETS"}, .ptr = &cfg.quic.pacing_burst_packets } },
        .{ .u16 = .{ .names = &.{"ZLWEBSERVER_QUIC_INITIAL_PTU"}, .ptr = &cfg.quic.initial_ptu } },
        .{ .u16 = .{ .names = &.{"ZLWEBSERVER_QUIC_MAX_PTU"}, .ptr = &cfg.quic.max_ptu } },
    };
    for (specs) |spec| switch (spec) {
        .u16 => |s| {
            if (lookupEnv(s.names)) |raw| s.ptr.* = std.fmt.parseUnsigned(u16, raw, 10) catch s.ptr.*;
        },
        .u32 => |s| {
            if (lookupEnv(s.names)) |raw| s.ptr.* = std.fmt.parseUnsigned(u32, raw, 10) catch s.ptr.*;
        },
        .u64 => |s| {
            if (lookupEnv(s.names)) |raw| s.ptr.* = std.fmt.parseUnsigned(u64, raw, 10) catch s.ptr.*;
        },
        .usize => |s| {
            if (lookupEnv(s.names)) |raw| s.ptr.* = std.fmt.parseUnsigned(usize, raw, 10) catch s.ptr.*;
        },
        .boolean => |s| {
            if (lookupEnv(s.names)) |raw| s.ptr.* = std.mem.eql(u8, raw, "true") or std.mem.eql(u8, raw, "1");
        },
        .string => |s| {
            if (lookupEnv(s.names)) |raw| s.ptr.* = raw;
        },
    };
}

/// 解析 ZLWEBSERVER_MAX_RUNTIME_SECS；0 表示不限制。
pub fn parseMaxRuntimeNs() i128 {
    const raw = envValue("ZLWEBSERVER_MAX_RUNTIME_SECS") orelse return 0;
    const secs = std.fmt.parseUnsigned(u64, raw, 10) catch return 0;
    return @as(i128, @intCast(secs)) * std.time.ns_per_s;
}

/// 解析排空超时秒数；env `ZLWEBSERVER_DRAIN_TIMEOUT_SECS` 优先于配置值。
pub fn parseDrainTimeoutSecs(configured_secs: u64) u64 {
    const raw = envValue("ZLWEBSERVER_DRAIN_TIMEOUT_SECS") orelse return configured_secs;
    return std.fmt.parseUnsigned(u64, raw, 10) catch configured_secs;
}

/// 可选启动延迟，用于等待底层驱动就绪。
pub fn waitBindDelay() void {
    const raw = envValue("ZLWEBSERVER_BIND_DELAY_MS") orelse return;
    const delay_ms = std.fmt.parseUnsigned(u64, raw, 10) catch 0;
    if (delay_ms == 0) return;
    const req = std.os.linux.timespec{
        .sec = @intCast(delay_ms / 1000),
        .nsec = @intCast((delay_ms % 1000) * std.time.ns_per_ms),
    };
    _ = std.os.linux.nanosleep(&req, null);
}

test "main_env: CLI -c prefers config file" {
    const argv = [_][*:0]const u8{ "zlwebserver", "-c", "/tmp/a.toml" };
    try std.testing.expectEqualStrings("/tmp/a.toml", parseCliArgv(&argv).?);
}

test "main_env: CLI --config= accepts inline path" {
    const argv = [_][*:0]const u8{ "zlwebserver", "--config=/etc/zlwebserver.toml" };
    try std.testing.expectEqualStrings("/etc/zlwebserver.toml", parseCliArgv(&argv).?);
}

test "main_env: CLI -d expands directory to zlwebserver.toml" {
    const argv = [_][*:0]const u8{ "zlwebserver", "-d", "/etc/zlwebserver/" };
    try std.testing.expectEqualStrings("/etc/zlwebserver/zlwebserver.toml", parseCliArgv(&argv).?);
}

test "main_env: CLI -c wins over -d regardless of order" {
    const argv_a = [_][*:0]const u8{ "zlwebserver", "-d", "/etc/zlwebserver", "-c", "/tmp/a.toml" };
    try std.testing.expectEqualStrings("/tmp/a.toml", parseCliArgv(&argv_a).?);
    const argv_b = [_][*:0]const u8{ "zlwebserver", "-c", "/tmp/a.toml", "-d", "/etc/zlwebserver" };
    try std.testing.expectEqualStrings("/tmp/a.toml", parseCliArgv(&argv_b).?);
}

test "main_env: CLI missing option value is ignored" {
    const argv = [_][*:0]const u8{ "zlwebserver", "-c" };
    try std.testing.expect(parseCliArgv(&argv) == null);
    const argv_dir = [_][*:0]const u8{ "zlwebserver", "-d" };
    try std.testing.expect(parseCliArgv(&argv_dir) == null);
}
