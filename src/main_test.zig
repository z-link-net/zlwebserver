//! main 模块测试。
// ============================================================================
// main 模块测试（Main Tests）
//
// 自 main.zig 拆分（2026-12-05）：入口层测试独立成文件，经 main_env /
// main_boot / main_lifecycle 的公开 API 断言；main.zig 的匿名 test 聚合
// 显式 import 本文件以纳入测试图。
// ============================================================================
const std = @import("std");
const build_options = @import("build_options");
const worker_mod = @import("core/worker.zig");
const config_mod = @import("core/config.zig");
const shared = @import("core/shared_state.zig");
const env = @import("main_env.zig");
const boot = @import("main_boot.zig");
const lifecycle = @import("main_lifecycle.zig");

test "main: accepted conn should route to worker by direct routing or decouple" {
    try std.testing.expectEqual(@as(usize, if (build_options.enable_zlstack) 0 else 1), worker_mod.targetWorkerForAcceptedConn(6, 1, 4));
    try std.testing.expectEqual(@as(usize, if (build_options.enable_zlstack) 0 else 2), worker_mod.targetWorkerForAcceptedConn(1 << 48 | 6, 2, 4));
}

test "main: worker join count uses worker count" {
    try std.testing.expectEqual(@as(usize, 1), lifecycle.workerJoinCount(8, 1));
    try std.testing.expectEqual(@as(usize, 4), lifecycle.workerJoinCount(8, 4));
}

test "main: publishWorkers updates shared global worker slice" {
    const Net = @import("zlcore").impl.posix_socket;
    const WorkerType = worker_mod.Worker(Net);
    var dummy: WorkerType = undefined;
    var opaque_workers = [_]*anyopaque{&dummy};
    var runnings = [_]*std.atomic.Value(bool){&dummy.hot.running};
    boot.publishWorkers(opaque_workers[0..], runnings[0..]);
    defer boot.publishWorkers(&.{}, &.{});
    try std.testing.expectEqual(@as(usize, 1), boot.global_worker_runnings.len);
    try std.testing.expectEqual(@as(usize, 1), shared.global_state.workers.len);
}

test "main: config path prefers CLI override" {
    const saved = env.cli_config_path;
    defer env.cli_config_path = saved;
    env.cli_config_path = "/tmp/zlwebserver-cli.toml";
    try std.testing.expectEqualStrings("/tmp/zlwebserver-cli.toml", env.configPath());
}

test "main: config path prefers env override" {
    if (env.envValue("ZLWEBSERVER_CONFIG")) |env_path| {
        try std.testing.expectEqualStrings(env_path, env.configPath());
    } else {
        const p = env.configPath();
        try std.testing.expect(std.mem.eql(u8, p, "zlwebserver.toml") or std.mem.eql(u8, p, "zlwebserver/zlwebserver.toml"));
    }
}

test "main: shouldMarkServerNoProgress true when active>0 and counters unchanged" {
    try std.testing.expect(lifecycle.shouldMarkServerNoProgress(100, 100, 42, 42, 10, 10, 20, 20));
}

test "main: shouldMarkServerNoProgress false when active is zero or counters changed" {
    try std.testing.expect(!lifecycle.shouldMarkServerNoProgress(100, 100, 0, 0, 10, 10, 20, 20));
    try std.testing.expect(!lifecycle.shouldMarkServerNoProgress(100, 101, 42, 42, 10, 10, 20, 20));
    try std.testing.expect(!lifecycle.shouldMarkServerNoProgress(100, 100, 42, 43, 10, 10, 20, 20));
    // 桥接流量：total/active 不变但字节推进 → 不算停滞
    try std.testing.expect(!lifecycle.shouldMarkServerNoProgress(100, 100, 42, 42, 10, 11, 20, 20));
    try std.testing.expect(!lifecycle.shouldMarkServerNoProgress(100, 100, 42, 42, 10, 10, 20, 21));
}

test "main: worker count must fit QUIC DCID worker_id width" {
    try boot.validateWorkerCount(1);
    try boot.validateWorkerCount(worker_mod.max_routable_workers);
    try std.testing.expectError(error.TooManyWorkers, boot.validateWorkerCount(worker_mod.max_routable_workers + 1));
}

const EnvApi = struct {
    extern "c" fn setenv(name: [*:0]const u8, value: [*:0]const u8, overwrite: c_int) c_int;
    extern "c" fn unsetenv(name: [*:0]const u8) c_int;
};

test "main: applyEnvOverrides maps environment to config fields" {
    _ = EnvApi.setenv("ZLWEBSERVER_PORT", "9999", 1);
    _ = EnvApi.setenv("ZLWEBSERVER_ENABLE_TLS", "true", 1);
    _ = EnvApi.setenv("ZLWEBSERVER_WORKERS", "3", 1);
    _ = EnvApi.setenv("ZLWEBSERVER_ACCESS_LOG", "1", 1);
    _ = EnvApi.setenv("ZLWEBSERVER_ACCESS_LOG_PATH", "/var/log/zlwebserver_access.log", 1);
    _ = EnvApi.setenv("ZLWEBSERVER_MAX_HEADER_BYTES", "32768", 1);
    _ = EnvApi.setenv("ZLWEBSERVER_STATIC_MAX_AGE_SECS", "600", 1);
    _ = EnvApi.setenv("ZLWEBSERVER_ALT_SVC_MAX_AGE_SECS", "120", 1);
    _ = EnvApi.setenv("ZLWEBSERVER_ALT_SVC_PERSIST", "false", 1);
    _ = EnvApi.setenv("ZLWEBSERVER_DNS_TIMEOUT_MS", "2500", 1);
    _ = EnvApi.setenv("ZLWEBSERVER_TCP_CLEANUP_INTERVAL_MS", "20", 1);
    _ = EnvApi.setenv("ZLWEBSERVER_QUIC_CLEANUP_INTERVAL_MS", "3", 1);
    _ = EnvApi.setenv("ZLWEBSERVER_QUIC_IDLE_TIMEOUT_MS", "20000", 1);
    _ = EnvApi.setenv("ZLWEBSERVER_QUIC_INITIAL_RTT_MS", "5", 1);
    _ = EnvApi.setenv("ZLWEBSERVER_QUIC_MAX_ACK_DELAY_MS", "2", 1);
    _ = EnvApi.setenv("ZLWEBSERVER_QUIC_ACK_FREQUENCY", "8", 1);
    _ = EnvApi.setenv("ZLWEBSERVER_QUIC_INITIAL_PTU", "1400", 1);
    _ = EnvApi.setenv("ZLWEBSERVER_QUIC_MAX_PTU", "1500", 1);
    _ = EnvApi.setenv("ZLWEBSERVER_PROXY_MAX_UPSTREAMS", "12", 1);
    _ = EnvApi.setenv("ZLWEBSERVER_PROXY_UNHEALTHY_AFTER", "7", 1);
    _ = EnvApi.setenv("ZLWEBSERVER_PROXY_DNS_POLL_INTERVAL_US", "1500", 1);
    _ = EnvApi.setenv("ZLWEBSERVER_PROXY_DNS_RETRY_INTERVAL_US", "800", 1);
    _ = EnvApi.setenv("ZLWEBSERVER_GUARD_PER_IP_SLOTS", "512", 1);
    _ = EnvApi.setenv("ZLWEBSERVER_GUARD_PER_IP_PROBE", "8", 1);
    _ = EnvApi.setenv("ZLWEBSERVER_FIREWALL_MAX_ENTRIES", "256", 1);
    _ = EnvApi.setenv("ZLWEBSERVER_H2_MAX_HEADERS", "64", 1);
    _ = EnvApi.setenv("ZLWEBSERVER_H2_MAX_HEADER_BLOCK_BYTES", "32768", 1);
    _ = EnvApi.setenv("ZLWEBSERVER_H3_MAX_REQUEST_HEADERS", "32", 1);
    _ = EnvApi.setenv("ZLWEBSERVER_H3_MAX_RESPONSE_HEADERS", "16", 1);
    _ = EnvApi.setenv("ZLWEBSERVER_METRICS_INTERVAL_MS", "500", 1);
    _ = EnvApi.setenv("ZLWEBSERVER_MALLOC_TRIM_TICKS", "9", 1);
    _ = EnvApi.setenv("ZLWEBSERVER_DRAIN_POLL_INTERVAL_MS", "50", 1);
    defer {
        _ = EnvApi.unsetenv("ZLWEBSERVER_PORT");
        _ = EnvApi.unsetenv("ZLWEBSERVER_ENABLE_TLS");
        _ = EnvApi.unsetenv("ZLWEBSERVER_WORKERS");
        _ = EnvApi.unsetenv("ZLWEBSERVER_ACCESS_LOG");
        _ = EnvApi.unsetenv("ZLWEBSERVER_ACCESS_LOG_PATH");
        _ = EnvApi.unsetenv("ZLWEBSERVER_MAX_HEADER_BYTES");
        _ = EnvApi.unsetenv("ZLWEBSERVER_STATIC_MAX_AGE_SECS");
        _ = EnvApi.unsetenv("ZLWEBSERVER_ALT_SVC_MAX_AGE_SECS");
        _ = EnvApi.unsetenv("ZLWEBSERVER_ALT_SVC_PERSIST");
        _ = EnvApi.unsetenv("ZLWEBSERVER_DNS_TIMEOUT_MS");
        _ = EnvApi.unsetenv("ZLWEBSERVER_TCP_CLEANUP_INTERVAL_MS");
        _ = EnvApi.unsetenv("ZLWEBSERVER_QUIC_CLEANUP_INTERVAL_MS");
        _ = EnvApi.unsetenv("ZLWEBSERVER_QUIC_IDLE_TIMEOUT_MS");
        _ = EnvApi.unsetenv("ZLWEBSERVER_QUIC_INITIAL_RTT_MS");
        _ = EnvApi.unsetenv("ZLWEBSERVER_QUIC_MAX_ACK_DELAY_MS");
        _ = EnvApi.unsetenv("ZLWEBSERVER_QUIC_ACK_FREQUENCY");
        _ = EnvApi.unsetenv("ZLWEBSERVER_QUIC_INITIAL_PTU");
        _ = EnvApi.unsetenv("ZLWEBSERVER_QUIC_MAX_PTU");
        _ = EnvApi.unsetenv("ZLWEBSERVER_PROXY_MAX_UPSTREAMS");
        _ = EnvApi.unsetenv("ZLWEBSERVER_PROXY_UNHEALTHY_AFTER");
        _ = EnvApi.unsetenv("ZLWEBSERVER_PROXY_DNS_POLL_INTERVAL_US");
        _ = EnvApi.unsetenv("ZLWEBSERVER_PROXY_DNS_RETRY_INTERVAL_US");
        _ = EnvApi.unsetenv("ZLWEBSERVER_GUARD_PER_IP_SLOTS");
        _ = EnvApi.unsetenv("ZLWEBSERVER_GUARD_PER_IP_PROBE");
        _ = EnvApi.unsetenv("ZLWEBSERVER_FIREWALL_MAX_ENTRIES");
        _ = EnvApi.unsetenv("ZLWEBSERVER_H2_MAX_HEADERS");
        _ = EnvApi.unsetenv("ZLWEBSERVER_H2_MAX_HEADER_BLOCK_BYTES");
        _ = EnvApi.unsetenv("ZLWEBSERVER_H3_MAX_REQUEST_HEADERS");
        _ = EnvApi.unsetenv("ZLWEBSERVER_H3_MAX_RESPONSE_HEADERS");
        _ = EnvApi.unsetenv("ZLWEBSERVER_METRICS_INTERVAL_MS");
        _ = EnvApi.unsetenv("ZLWEBSERVER_MALLOC_TRIM_TICKS");
        _ = EnvApi.unsetenv("ZLWEBSERVER_DRAIN_POLL_INTERVAL_MS");
    }

    var cfg = config_mod.Config.init(std.testing.allocator);
    defer cfg.deinit();
    env.applyEnvOverrides(&cfg);
    try std.testing.expectEqual(@as(u16, 9999), cfg.port);
    try std.testing.expect(cfg.tls.enabled);
    try std.testing.expectEqual(@as(u16, 3), cfg.workers);
    try std.testing.expect(cfg.access_log.enabled);
    try std.testing.expectEqualStrings("/var/log/zlwebserver_access.log", cfg.access_log.path);
    try std.testing.expectEqual(@as(usize, 32768), cfg.max_header_bytes);
    try std.testing.expectEqual(@as(u32, 600), cfg.static_max_age_secs);
    try std.testing.expectEqual(@as(u32, 120), cfg.alt_svc_max_age_secs);
    try std.testing.expect(!cfg.alt_svc_persist);
    try std.testing.expectEqual(@as(u32, 2500), cfg.proxy.dns_timeout_ms);
    try std.testing.expectEqual(@as(u32, 20), cfg.tuning.tcp_cleanup_interval_ms);
    try std.testing.expectEqual(@as(u32, 3), cfg.tuning.quic_cleanup_interval_ms);
    try std.testing.expectEqual(@as(u64, 20000), cfg.quic.idle_timeout_ms);
    try std.testing.expectEqual(@as(u64, 5), cfg.quic.initial_rtt_ms);
    try std.testing.expectEqual(@as(u64, 2), cfg.quic.max_ack_delay_ms);
    try std.testing.expectEqual(@as(u32, 8), cfg.quic.ack_frequency);
    try std.testing.expectEqual(@as(u16, 1400), cfg.quic.initial_ptu);
    try std.testing.expectEqual(@as(u16, 1500), cfg.quic.max_ptu);
    try std.testing.expectEqual(@as(usize, 12), cfg.proxy.max_upstreams);
    try std.testing.expectEqual(@as(u32, 7), cfg.proxy.unhealthy_after);
    try std.testing.expectEqual(@as(u32, 1500), cfg.proxy.dns_poll_interval_us);
    try std.testing.expectEqual(@as(u32, 800), cfg.proxy.dns_retry_interval_us);
    try std.testing.expectEqual(@as(usize, 512), cfg.guard.per_ip_slots);
    try std.testing.expectEqual(@as(usize, 8), cfg.guard.per_ip_probe);
    try std.testing.expectEqual(@as(usize, 256), cfg.firewall.max_entries);
    try std.testing.expectEqual(@as(usize, 64), cfg.tuning.h2_max_headers);
    try std.testing.expectEqual(@as(usize, 32768), cfg.tuning.h2_max_header_block_bytes);
    try std.testing.expectEqual(@as(usize, 32), cfg.tuning.h3_max_request_headers);
    try std.testing.expectEqual(@as(usize, 16), cfg.tuning.h3_max_response_headers);
    try std.testing.expectEqual(@as(u32, 500), cfg.tuning.metrics_interval_ms);
    try std.testing.expectEqual(@as(u32, 9), cfg.tuning.malloc_trim_every_ticks);
    try std.testing.expectEqual(@as(u32, 50), cfg.tuning.drain_poll_interval_ms);
}

test "main: driver prefers config key over deprecated env" {
    _ = EnvApi.setenv("ZLWEBSERVER_DRIVER", "user", 1);
    defer _ = EnvApi.unsetenv("ZLWEBSERVER_DRIVER");

    var cfg = config_mod.Config.init(std.testing.allocator);
    defer cfg.deinit();
    cfg.driver = .kernel;
    try std.testing.expectEqual(config_mod.NetworkDriver.kernel, try env.resolveDriver(&cfg));
}

test "main: driver falls back to env when config key absent" {
    _ = EnvApi.setenv("ZLWEBSERVER_DRIVER", "kernel", 1);
    defer _ = EnvApi.unsetenv("ZLWEBSERVER_DRIVER");

    var cfg = config_mod.Config.init(std.testing.allocator);
    defer cfg.deinit();
    try std.testing.expectEqual(config_mod.NetworkDriver.kernel, try env.resolveDriver(&cfg));
}

test "main: driver build capability is fail-closed" {
    if (comptime build_options.enable_zlstack) {
        try std.testing.expect(env.driverSupportedByBuild(.user));
        return;
    }
    try std.testing.expect(!env.driverSupportedByBuild(.user));
    try std.testing.expect(env.driverSupportedByBuild(.kernel));
}

test "main: invalid env driver fails closed" {
    _ = EnvApi.setenv("ZLWEBSERVER_DRIVER", "bogus", 1);
    defer _ = EnvApi.unsetenv("ZLWEBSERVER_DRIVER");

    var cfg = config_mod.Config.init(std.testing.allocator);
    defer cfg.deinit();
    try std.testing.expectError(error.InvalidDriver, env.resolveDriver(&cfg));
}

test "main: runtime env parsers fall back safely" {
    _ = EnvApi.unsetenv("ZLWEBSERVER_MAX_RUNTIME_SECS");
    _ = EnvApi.unsetenv("ZLWEBSERVER_DRAIN_TIMEOUT_SECS");
    try std.testing.expectEqual(@as(i128, 0), env.parseMaxRuntimeNs());
    try std.testing.expectEqual(@as(u64, 5), env.parseDrainTimeoutSecs(5));

    _ = EnvApi.setenv("ZLWEBSERVER_MAX_RUNTIME_SECS", "abc", 1);
    _ = EnvApi.setenv("ZLWEBSERVER_DRAIN_TIMEOUT_SECS", "abc", 1);
    defer {
        _ = EnvApi.unsetenv("ZLWEBSERVER_MAX_RUNTIME_SECS");
        _ = EnvApi.unsetenv("ZLWEBSERVER_DRAIN_TIMEOUT_SECS");
    }
    try std.testing.expectEqual(@as(i128, 0), env.parseMaxRuntimeNs());
    try std.testing.expectEqual(@as(u64, 5), env.parseDrainTimeoutSecs(5));

    _ = EnvApi.setenv("ZLWEBSERVER_MAX_RUNTIME_SECS", "12", 1);
    _ = EnvApi.setenv("ZLWEBSERVER_DRAIN_TIMEOUT_SECS", "7", 1);
    try std.testing.expectEqual(@as(i128, 12) * std.time.ns_per_s, env.parseMaxRuntimeNs());
    try std.testing.expectEqual(@as(u64, 7), env.parseDrainTimeoutSecs(5));
}
