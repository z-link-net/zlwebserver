//! 运行期可热更参数快照。
// ============================================================================
// 运行期参数快照（Runtime Tuning）
//
// 自 main_boot.zig `wireBodyAndAltSvc` 抽取（2026-12-14）：启动装配与 SIGHUP
// 热加载共用同一份应用逻辑，避免两处漂移。这里只包含可随请求/新连接即时
// 生效的参数；端口、workers、upstreams、path_prefix 与后台线程节拍仍需重启。
// ============================================================================
const std = @import("std");
const build_options = @import("build_options");
const config = @import("config.zig");
const server_context = @import("server_context.zig");
const ctx_mod = @import("../pipeline/context.zig");
const parser_gen = @import("../protocol/http1/parser_gen.zig");
const router_gen = @import("../router/router_gen.zig");
const proxy_mod = @import("../handler/proxy.zig");
const proxy_retry = @import("../handler/proxy_retry.zig");
const runtime_compress = @import("../handler/runtime_compress.zig");
const worker_wait = @import("worker_wait.zig");
const log_level = @import("log_level.zig");
const pipeline = @import("../pipeline/pipeline.zig");

/// 写入运行期参数；调用方保证 cfg 已通过 validate()。
pub fn apply(server_ctx: *server_context.ServerContext, cfg: *const config.Config) void {
    // 运行期日志级别（[logging].level）：最早应用，后续日志即按新级别过滤。
    const eff_level = log_level.set(cfg.logging.level);
    if (eff_level != cfg.logging.level) {
        std.log.warn("logging: level {s} 未编入二进制（max info），已钳制为 {s}", .{ @tagName(cfg.logging.level), @tagName(eff_level) });
    }
    // H1 请求头/体上限：pipeline 每个请求读取。
    parser_gen.max_header_bytes = cfg.max_header_bytes;
    parser_gen.max_body_bytes = cfg.max_body_bytes;

    // Pipeline 阶段 profiling 采样率。此前该键只在 main_boot.resolveWorkerCount 的
    // decoupled(.user) 分支写入，导致 user_direct / kernel 两个驱动下
    // [tuning].profile_sample_rate 被静默忽略、恒用编译期默认 128：
    // 压测里写 profile_sample_rate = 0 并不能真正关闭阶段打点，
    // 且 app_stage 的阶段均值会被 1/128 采样窗口的抢占污染。
    // 与 max_header_bytes 一样在此统一应用（启动 + SIGHUP 热更均生效）。
    pipeline.profile_sample_rate = cfg.tuning.profile_sample_rate;

    // Alt-Svc 端口与缓存策略：静态模板在下次渲染时生效。
    const quic_alt_port: u16 = if (cfg.enable_http3) cfg.quic_port else 0;
    router_gen.configureAltSvcFor(server_ctx, quic_alt_port, cfg.alt_svc_max_age_secs, cfg.alt_svc_persist);
    if (build_options.http3) {
        @import("../protocol/http3/adapter.zig").configureAltSvcFor(server_ctx, quic_alt_port, cfg.alt_svc_max_age_secs, cfg.alt_svc_persist);
    }

    // 静态响应 Cache-Control：头部缓存按 max-age 参与命中判断。
    server_ctx.setStaticCacheMaxAgeSecs(cfg.static_max_age_secs);

    // 运行期静态压缩：上限钳制到每线程输出缓冲容量，避免请求侧再判一次。
    server_ctx.runtime_compress_enabled = cfg.static_runtime_compress;
    server_ctx.runtime_compress_min_bytes = cfg.static_runtime_compress_min_bytes;
    server_ctx.runtime_compress_max_bytes = @min(cfg.static_runtime_compress_max_bytes, runtime_compress.scratch_capacity);

    // H2 流上限对新连接生效；头字段/头块与 H3 头条目上限对后续请求立即生效。
    const h2_cap: u16 = @intCast(ctx_mod.h2_max_streams);
    const h2_req = cfg.tuning.h2_max_streams;
    server_ctx.h2_max_streams = if (h2_req == 0) h2_cap else @max(1, @min(h2_req, h2_cap));
    server_ctx.h2_header_limit = @max(1, @min(cfg.tuning.h2_max_headers, ctx_mod.h2_max_headers));
    server_ctx.h2_header_block_limit = @max(1, cfg.tuning.h2_max_header_block_bytes);
    server_ctx.h3_request_header_limit = @max(1, @min(cfg.tuning.h3_max_request_headers, 64));
    server_ctx.h3_response_header_limit = @max(1, @min(cfg.tuning.h3_max_response_headers, 32));

    // 后台维护/排空节拍在启动时已传入线程，这里同步快照供诊断读取。
    server_ctx.lifecycle_metrics_interval_ms.store(cfg.tuning.metrics_interval_ms, .monotonic);
    server_ctx.lifecycle_malloc_trim_ticks.store(cfg.tuning.malloc_trim_every_ticks, .monotonic);

    // 空闲退避阈值：worker wait 热路径经原子读取，SIGHUP 即时生效。
    worker_wait.setIdleThresholds(cfg.tuning.idle_sleep_5us_threshold, cfg.tuning.idle_sleep_20us_threshold, cfg.tuning.idle_sleep_100us_threshold);
    worker_wait.setActiveSpinCount(cfg.tuning.active_spin_count);
    server_ctx.lifecycle_drain_poll_ms = cfg.tuning.drain_poll_interval_ms;
    server_ctx.lifecycle_drain_timeout_secs = cfg.tuning.drain_timeout_secs;

    // 代理运行参数：worker 建桥与健康检查每次读取。
    proxy_mod.configureDnsTimeout(cfg.proxy.dns_timeout_ms);
    proxy_mod.configureDnsPacing(cfg.proxy.dns_poll_interval_us, cfg.proxy.dns_retry_interval_us);
    proxy_mod.configureHealthPathFor(server_ctx, cfg.proxy.health_check_path);
    proxy_mod.setParamsFor(server_ctx, .{
        .connect_timeout_ns = @as(i128, @intCast(cfg.proxy.connect_timeout_ms)) * std.time.ns_per_ms,
        .max_buffered_request = cfg.proxy.max_buffered_request,
        .bridge_idle_ns = @as(i128, @intCast(cfg.proxy.bridge_idle_timeout_ms)) * std.time.ns_per_ms,
        .unhealthy_after = cfg.proxy.unhealthy_after,
        .health_check_timeout_ns = @as(i128, @intCast(cfg.proxy.health_check_timeout_ms)) * std.time.ns_per_ms,
        .health_check_healthy_after = cfg.proxy.health_check_healthy_after,
        .retry = proxy_retry.parsePolicy(cfg.proxy.next_upstream_status) orelse .{},
    });
}

test "runtime_tuning: applies limits, static age and proxy params" {
    var server_ctx = server_context.ServerContext{};
    var cfg = config.Config.init(std.testing.allocator);
    defer cfg.deinit();
    defer proxy_mod.configureDnsPacing(1000, 500); // allow-hardcoded: 恢复默认轮询节拍

    cfg.static_max_age_secs = 600;
    cfg.tuning.h2_max_headers = 64;
    cfg.tuning.h2_max_header_block_bytes = 32768;
    cfg.tuning.h3_max_request_headers = 48;
    cfg.tuning.h3_max_response_headers = 24;
    cfg.tuning.metrics_interval_ms = 500;
    cfg.tuning.malloc_trim_every_ticks = 9;
    cfg.tuning.drain_poll_interval_ms = 50;
    cfg.proxy.unhealthy_after = 7;
    cfg.proxy.connect_timeout_ms = 1500;
    cfg.proxy.dns_poll_interval_us = 2000;
    cfg.proxy.dns_retry_interval_us = 750;

    apply(&server_ctx, &cfg);

    try std.testing.expectEqual(@as(u32, 600), server_ctx.staticCacheMaxAgeSecs());
    try std.testing.expectEqual(@as(usize, 64), server_ctx.h2_header_limit);
    try std.testing.expectEqual(@as(usize, 32768), server_ctx.h2_header_block_limit);
    try std.testing.expectEqual(@as(usize, 48), server_ctx.h3_request_header_limit);
    try std.testing.expectEqual(@as(usize, 24), server_ctx.h3_response_header_limit);
    try std.testing.expectEqual(@as(u32, 500), server_ctx.lifecycle_metrics_interval_ms.load(.monotonic));
    try std.testing.expectEqual(@as(u32, 9), server_ctx.lifecycle_malloc_trim_ticks.load(.monotonic));
    try std.testing.expectEqual(@as(u32, 50), server_ctx.lifecycle_drain_poll_ms);
    try std.testing.expectEqual(@as(u32, 7), proxy_mod.paramsFor(&server_ctx).unhealthy_after);
    try std.testing.expectEqual(@as(i128, 1500) * std.time.ns_per_ms, proxy_mod.paramsFor(&server_ctx).connect_timeout_ns);
    try std.testing.expect(server_ctx.h2_max_streams > 0);
}

test "runtime_tuning: applies profile_sample_rate for every driver" {
    // 回归护栏：该键曾只在 main_boot.resolveWorkerCount 的 decoupled(.user) 分支写入，
    // 导致 user_direct / kernel 驱动下 [tuning].profile_sample_rate 被静默忽略、
    // 恒用编译期默认 128（压测里写 0 也关不掉阶段打点）。
    const saved = pipeline.profile_sample_rate;
    defer pipeline.profile_sample_rate = saved;

    var server_ctx = server_context.ServerContext{};
    var cfg = config.Config.init(std.testing.allocator);
    defer cfg.deinit();
    defer proxy_mod.configureDnsPacing(1000, 500); // allow-hardcoded: 恢复默认轮询节拍

    cfg.tuning.profile_sample_rate = 0; // 0 = 关闭阶段打点
    apply(&server_ctx, &cfg);
    try std.testing.expectEqual(@as(u32, 0), pipeline.profile_sample_rate);

    cfg.tuning.profile_sample_rate = 4096;
    apply(&server_ctx, &cfg);
    try std.testing.expectEqual(@as(u32, 4096), pipeline.profile_sample_rate);
}
