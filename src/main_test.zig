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
    defer {
        _ = EnvApi.unsetenv("ZLWEBSERVER_PORT");
        _ = EnvApi.unsetenv("ZLWEBSERVER_ENABLE_TLS");
        _ = EnvApi.unsetenv("ZLWEBSERVER_WORKERS");
        _ = EnvApi.unsetenv("ZLWEBSERVER_ACCESS_LOG");
        _ = EnvApi.unsetenv("ZLWEBSERVER_ACCESS_LOG_PATH");
    }

    var cfg = config_mod.Config.init(std.testing.allocator);
    defer cfg.deinit();
    env.applyEnvOverrides(&cfg);
    try std.testing.expectEqual(@as(u16, 9999), cfg.port);
    try std.testing.expect(cfg.tls.enabled);
    try std.testing.expectEqual(@as(u16, 3), cfg.workers);
    try std.testing.expect(cfg.access_log.enabled);
    try std.testing.expectEqualStrings("/var/log/zlwebserver_access.log", cfg.access_log.path);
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
    try std.testing.expectEqual(@as(u64, 5), env.parseDrainTimeoutSecs());

    _ = EnvApi.setenv("ZLWEBSERVER_MAX_RUNTIME_SECS", "abc", 1);
    _ = EnvApi.setenv("ZLWEBSERVER_DRAIN_TIMEOUT_SECS", "abc", 1);
    defer {
        _ = EnvApi.unsetenv("ZLWEBSERVER_MAX_RUNTIME_SECS");
        _ = EnvApi.unsetenv("ZLWEBSERVER_DRAIN_TIMEOUT_SECS");
    }
    try std.testing.expectEqual(@as(i128, 0), env.parseMaxRuntimeNs());
    try std.testing.expectEqual(@as(u64, 5), env.parseDrainTimeoutSecs());

    _ = EnvApi.setenv("ZLWEBSERVER_MAX_RUNTIME_SECS", "12", 1);
    _ = EnvApi.setenv("ZLWEBSERVER_DRAIN_TIMEOUT_SECS", "7", 1);
    try std.testing.expectEqual(@as(i128, 12) * std.time.ns_per_s, env.parseMaxRuntimeNs());
    try std.testing.expectEqual(@as(u64, 7), env.parseDrainTimeoutSecs());
}
