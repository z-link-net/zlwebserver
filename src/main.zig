//! zlwebserver 进程入口。
// ============================================================================
// zlwebserver 进程入口（Main）
//
// 2026-12-05 拆分：环境/配置 → main_env.zig，启动装配 → main_boot.zig，
// 运行期生命周期 → main_lifecycle.zig；本文件仅保留 std_options、信号安装、
// 驱动选择与测试聚合。
// ============================================================================
const std = @import("std");
const build_options = @import("build_options");
const config_man = @import("core/config_manager.zig");
const decouple_mod = @import("core/decouple.zig");
const log_level = @import("core/log_level.zig");
const env = @import("main_env.zig");
const lifecycle = @import("main_lifecycle.zig");

/// 运行期过滤：comptime 上限 info；实际级别由 [logging].level 经 log_level 控制。
fn filterLog(comptime level: std.log.Level, comptime scope: @TypeOf(.enum_literal), comptime format: []const u8, args: anytype) void {
    if (@intFromEnum(level) > @intFromEnum(log_level.get())) return;
    std.log.defaultLog(level, scope, format, args);
}

/// 全局日志选项：编译期保留到 info，运行期默认 warn（见 log_level.zig）。
/// debug/trace 未编入（避免历史 per-request 日志拖慢 QPS 的问题）。
pub const std_options: std.Options = .{
    .log_level = .info,
    .logFn = filterLog,
};

pub fn main(init: std.process.Init) !void {
    env.cli_config_path = env.parseCliConfig(init.minimal.args);
    const allocator = std.heap.c_allocator;
    const cpu_count = try std.Thread.getCpuCount();

    var act = std.os.linux.Sigaction{
        .handler = .{ .handler = lifecycle.sigHandler },
        .mask = std.os.linux.sigemptyset(),
        .flags = 0,
    };
    _ = std.os.linux.sigaction(.INT, &act, null);
    _ = std.os.linux.sigaction(.TERM, &act, null);
    // P2-3: 注册 SIGHUP 信号处理器，用于配置热加载
    _ = std.os.linux.sigaction(.HUP, &act, null);

    std.log.info("检测到 {} 个 CPU 核心，准备启动多线程 Worker...", .{cpu_count});

    // 启动期统一加载配置：driver 键决定后端，未配置时兼容 ZLWEBSERVER_DRIVER 兜底。
    // 配置对象由 ConfigManager 持有，随主循环生命周期存活以支持 SIGHUP 热加载。
    const cfg_man = try config_man.ConfigManager.init(allocator, env.configPath());
    defer cfg_man.deinit();
    const cfg = cfg_man.get();
    env.applyEnvOverrides(cfg);
    try cfg.validate();
    const driver = try env.resolveDriver(cfg);

    if (comptime build_options.enable_zlstack) {
        switch (driver) {
            .user => try lifecycle.mainWithNet(allocator, cpu_count, decouple_mod.DecoupledSocketAdapter, cfg_man),
            .user_direct => try lifecycle.mainWithNet(allocator, cpu_count, @import("zlcore").impl.socket, cfg_man),
            .kernel => {
                std.log.info("driver={s}: 启动 Linux 内核 POSIX 容灾协议栈驱动", .{driver.name()});
                try lifecycle.mainWithNet(allocator, cpu_count, @import("zlcore").impl.posix_socket, cfg_man);
            },
            .auto => unreachable,
        }
    } else {
        // resolveDriver 已 fail-closed 限定此构建只能落到 kernel 驱动。
        try lifecycle.mainWithNet(allocator, cpu_count, @import("zlcore").impl.posix_socket, cfg_man);
    }
}

test {
    _ = @import("protocol/tls/tls_engine.zig");
    _ = @import("protocol/tls/tls_engine_test.zig");
    _ = @import("core/http_types.zig");
    _ = @import("core/http_error.zig");
    _ = @import("protocol/http1/parser_gen.zig");
    _ = @import("protocol/http1/upgrade_parse_test.zig");
    _ = @import("protocol/http1/response_parse.zig");
    _ = @import("protocol/http1/response_write.zig");
    _ = @import("pipeline/pipeline.zig");
    _ = @import("pipeline/pipeline_test.zig");
    _ = @import("pipeline/context.zig");
    _ = @import("protocol/http2/session.zig");
    _ = @import("protocol/http2/session_test.zig");
    _ = @import("protocol/http2/client.zig");
    _ = @import("protocol/http2/client_test.zig");
    _ = @import("protocol/http2/client_session.zig");
    _ = @import("filter/guard.zig");
    _ = @import("handler/static.zig");
    _ = @import("handler/static_conn_test.zig");
    _ = @import("handler/proxy.zig");
    _ = @import("handler/proxy_sticky.zig");
    _ = @import("handler/proxy_hash.zig");
    _ = @import("handler/proxy_retry.zig");
    _ = @import("handler/proxy_test.zig");
    _ = @import("handler/proxy_request.zig");
    _ = @import("handler/proxy_cache.zig");
    _ = @import("router/radix_router.zig");
    _ = @import("router/router_gen.zig");
    _ = @import("filter/rate_limit.zig");
    _ = @import("filter/firewall.zig");
    _ = @import("filter/auth.zig");
    _ = @import("core/ip_acl.zig");
    _ = @import("core/auth_store.zig");
    _ = @import("filter/preflight.zig");
    _ = @import("filter/metrics.zig");
    _ = @import("core/config_manager.zig");
    _ = @import("core/runtime_tuning.zig");
    _ = @import("core/config_test.zig");
    _ = @import("core/routes_config_test.zig");
    _ = @import("core/server_instance.zig");
    _ = @import("observability/path_stage_export.zig");
    _ = @import("observability/timeout_export.zig");
    _ = @import("core/task_pool.zig");
    _ = @import("main_test.zig");
    // 未接线（保留）模块的编译见证：无生产调用方，但必须保持可编译，
    // 避免接口漂移在无人发现的情况下腐烂。
    _ = @import("core/health_check.zig");
    _ = @import("core/quic_credentials.zig");
    _ = @import("core/trace.zig");
    _ = @import("core/worker_ops_lifecycle.zig");
    _ = @import("core/worker_dispatch.zig");
    _ = @import("core/worker_dispatch_tasks.zig");
    _ = @import("core/worker_dispatch_events.zig");
    _ = @import("core/worker_wait.zig");
    _ = @import("core/worker_quic.zig");
    _ = @import("core/io.zig");
    _ = @import("core/logger_thread.zig");
    _ = @import("protocol/tls/sm_crypto.zig");
    _ = @import("filter/plugins.zig");
    _ = @import("core/worker_ops_udp.zig");
    _ = @import("core/worker_ops_udp_route.zig");
    _ = @import("core/worker_test.zig");
    _ = @import("core/worker_ops_test.zig");
    _ = @import("core/worker_ops_send.zig");
    _ = @import("core/worker_ops_accept.zig");
    _ = @import("core/h2_proxy.zig");
    if (build_options.enable_zlstack) {
        _ = @import("core/decouple_test.zig");
    }
    if (build_options.http3) _ = @import("protocol/http3/adapter.zig");
}
