//! 运行期生命周期管理。
// ============================================================================
// 运行期生命周期（Main Lifecycle）
//
// 自 main.zig 拆分（2026-12-05）：进程级运行标志与信号处理、主循环（热加载/
// 排空/watchdog/运行时长上限）、后台维护线程、关停收敛与 Worker 回收。
// ============================================================================
const std = @import("std");
const config_man = @import("core/config_manager.zig");
const shared = @import("core/shared_state.zig");
const build_options = @import("build_options");
const decouple_mod = @import("core/decouple.zig");
const trace = @import("core/trace.zig");
const health_mod = @import("core/health_check.zig");
const server_instance = @import("core/server_instance.zig");
const server_context = @import("core/server_context.zig");
const runtime_tuning = @import("core/runtime_tuning.zig");
const guard_mod = @import("filter/guard.zig");
const firewall_mod = @import("filter/firewall.zig");
const access_log_mod = @import("filter/access_log.zig");
const metrics_mod = @import("filter/metrics.zig");
const tls_engine_mod = @import("protocol/tls/tls_engine.zig");
const swallowed = @import("core/swallowed.zig");
const env = @import("main_env.zig");
const config_mod = @import("core/config.zig");
const boot = @import("main_boot.zig");
const proxy_mod = @import("handler/proxy.zig");
const proxy_retry = @import("handler/proxy_retry.zig");

/// 毫秒 → timespec（0 按 1ms 处理，避免忙等）。
fn msToTimespec(ms: u32) std.os.linux.timespec {
    const value: u64 = @max(ms, 1);
    return .{
        .sec = @intCast(value / std.time.ms_per_s),
        .nsec = @intCast((value % std.time.ms_per_s) * std.time.ns_per_ms),
    };
}

var global_cfg_man: ?*config_man.ConfigManager = null;
var g_running = std.atomic.Value(bool).init(true);
/// 排空模式标志：收到终止信号后先进入排空阶段，等待活跃连接完成
var g_draining = std.atomic.Value(bool).init(false);
/// SIGHUP 只置此标志（async-signal-safe），实际热加载由主循环执行，（P0-fix）
/// 避免在信号上下文里做 malloc/文件 IO 造成死锁或堆损坏。
var g_reload_requested = std.atomic.Value(bool).init(false);

/// 运行时状态目录：优先配置 [metrics].proc_dir，其次环境变量 ZLWEBSERVER_RUN_DIR，
/// 否则按是否嵌入 zlstack 选择默认目录。
var g_run_dir_buf: [256]u8 = undefined;
var g_run_dir: []const u8 = "";

/// 将配置中的 proc 目录复制到稳定缓冲，避免热加载释放配置后悬垂。
pub fn setConfiguredRunDir(dir: []const u8) void {
    if (dir.len == 0 or dir.len > g_run_dir_buf.len) return;
    @memcpy(g_run_dir_buf[0..dir.len], dir);
    g_run_dir = g_run_dir_buf[0..dir.len];
}

pub fn resolveRunDir() []const u8 {
    if (g_run_dir.len > 0) return g_run_dir;
    if (std.c.getenv("ZLWEBSERVER_RUN_DIR")) |p| {
        const span = std.mem.span(p);
        if (span.len > 0) return span;
    }
    // allow-hardcoded: 默认运行目录，可经 [metrics].proc_dir 或 ZLWEBSERVER_RUN_DIR 覆盖
    return if (comptime build_options.enable_zlstack) "/var/run/zlstack" else "/var/run/zlwebserver";
}

pub fn sigHandler(sig: std.os.linux.SIG) callconv(.c) void {
    if (sig == .HUP) {
        // P0-fix: 信号处理函数只置原子标志，实际 reload 移到主循环（非信号上下文）
        g_reload_requested.store(true, .release);
        return;
    }
    // 优雅关闭：先进入排空模式，由主循环等待活跃连接结束后再停止 Worker
    if (!g_draining.load(.acquire)) {
        g_draining.store(true, .release);
        shared.global_state.draining.store(true, .release);
        std.log.info("[SHUTDOWN] 收到信号 {s}，进入连接排空模式...", .{@tagName(sig)});
    } else {
        // 二次信号强制退出
        std.log.info("[SHUTDOWN] 收到二次信号，强制退出", .{});
        g_running.store(false, .release);
        for (boot.global_worker_runnings) |r| {
            r.store(false, .monotonic);
        }
    }
}

pub fn workerJoinCount(cpu_count: usize, worker_count: usize) usize {
    _ = cpu_count;
    return worker_count;
}

/// no-progress 判定：total_requests 只在 HTTP 管线完成响应时递增，
/// 反向代理桥接流量不经过管线，故必须同时观察 rx/tx 字节推进，
/// 否则正常桥接吞吐会被误判为停滞（持续刷 WATCHDOG 告警）。
pub fn shouldMarkServerNoProgress(
    prev_total: u64,
    curr_total: u64,
    prev_active: usize,
    curr_active: usize,
    prev_rx: u64,
    curr_rx: u64,
    prev_tx: u64,
    curr_tx: u64,
) bool {
    if (curr_active == 0) return false;
    if (curr_total != prev_total) return false;
    if (curr_active != prev_active) return false;
    if (curr_rx != prev_rx) return false;
    if (curr_tx != prev_tx) return false;
    return true;
}

/// 读取单调时钟纳秒时间戳。
pub fn monotonicNowNs() i128 {
    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(std.os.linux.CLOCK.MONOTONIC, &ts);
    return @as(i128, @intCast(ts.sec)) * std.time.ns_per_s + ts.nsec;
}

/// 运行时长基准：未设置运行上限时返回 0。
fn runtimeStartNs(max_runtime_ns: i128) i128 {
    if (max_runtime_ns <= 0) return 0;
    return monotonicNowNs();
}

/// 是否已达运行时长上限（到点记录日志并返回 true）。
fn runtimeExpired(start_ns: i128, max_runtime_ns: i128) bool {
    if (monotonicNowNs() - start_ns >= max_runtime_ns) {
        std.log.info("运行时间已达上限，正在退出...", .{});
        return true;
    }
    return false;
}

/// 后台维护线程：按 [tuning].metrics_interval_ms 刷新指标并周期性 malloc_trim。
/// 线程句柄存放在 ServerContext，关停时 join 后再销毁上下文（避免 UAF）。
fn spawnTimerThread(server_ctx: *server_context.ServerContext) !void {
    server_ctx.timer_thread = try std.Thread.spawn(.{}, struct {
        extern "c" fn malloc_trim(pad: usize) c_int;

        fn run(ctx: *server_context.ServerContext) void {
            var trim_tick: usize = 0;
            while (g_running.load(.acquire)) {
                const interval_ts = msToTimespec(ctx.lifecycle_metrics_interval_ms.load(.monotonic));
                _ = std.os.linux.nanosleep(&interval_ts, null);
                @import("filter/metrics.zig").MetricsFilter.logReport();
                const path = resolveRunDir();
                @import("filter/metrics.zig").MetricsFilter.writeProcFile(path) catch {
                    swallowed.note(.write_proc);
                };
                @import("observability/timeout_export.zig").writeProcFile(path) catch {
                    swallowed.note(.write_proc);
                };
                @import("observability/path_stage_export.zig").writeProcFile(path) catch {
                    swallowed.note(.write_proc);
                };

                trim_tick += 1;
                if (trim_tick >= @max(ctx.lifecycle_malloc_trim_ticks.load(.monotonic), 1)) {
                    trim_tick = 0;
                    _ = malloc_trim(0);
                }
            }
        }
    }.run, .{server_ctx});
}

/// 停止并等待后台维护线程退出。
fn stopTimerThread(server_ctx: *server_context.ServerContext) void {
    g_running.store(false, .release);
    if (server_ctx.timer_thread) |thread| {
        thread.join();
        server_ctx.timer_thread = null;
    }
}

/// 从新配置构建独立运行时表快照（路由/上游组/站点/重定向/头规则/鉴权/ACL）。
/// 构建期使用临时 ServerContext 承载装配函数；快照发布前对数据面无可见性。
fn buildRuntimeTables(
    allocator: std.mem.Allocator,
    cfg: *const config_mod.Config,
    server_ctx: *server_context.ServerContext,
) ?*server_context.RuntimeTables {
    const next = allocator.create(server_context.RuntimeTables) catch return null;
    next.* = .{};
    const tmp = allocator.create(server_context.ServerContext) catch {
        allocator.destroy(next);
        return null;
    };
    defer allocator.destroy(tmp);
    tmp.* = .{};
    tmp.proxy = server_ctx.proxy;
    tmp.proxy.enabled = cfg.proxy.enabled;
    tmp.proxy.setPrefix(cfg.proxy.path_prefix);
    tmp.tables_pub.store(next, .release);
    boot.wireAuthPolicies(tmp, cfg);
    boot.wireProxyGroups(tmp, cfg);
    boot.wireLocations(tmp, cfg);
    boot.wireRedirects(tmp, cfg);
    boot.wireResponseHeaders(tmp, cfg);
    boot.wireRewrites(tmp, cfg);
    boot.wireSites(tmp, cfg);
    return next;
}

/// 执行配置热加载并重放可热更参数快照。
fn applyHotReload(server_ctx: *server_context.ServerContext) void {
    if (global_cfg_man) |mgr| {
        if (mgr.reload()) |_| {
            // P2: reload 成功后重放可热更参数快照
            // （upstreams/static_root 仍按 V1 决策需重启生效）
            const nc = mgr.get();
            // 路由/上游/站点/重定向/头规则/鉴权/ACL 以新快照原子换代；
            // 在途请求按 ctx.table_gen 继续读旧快照（旧快照保留到关停统一释放）。
            if (buildRuntimeTables(mgr.allocator, nc, server_ctx)) |next| {
                if (server_ctx.snapshot_allocator == null) server_ctx.snapshot_allocator = mgr.allocator;
                server_ctx.publishTables(next);
                proxy_mod.configureProxyFor(server_ctx, nc.proxy.enabled, nc.proxy.path_prefix);
                proxy_mod.setParamsFor(server_ctx, .{
                    .connect_timeout_ns = @as(i128, nc.proxy.connect_timeout_ms) * std.time.ns_per_ms,
                    .bridge_idle_ns = @as(i128, nc.proxy.bridge_idle_timeout_ms) * std.time.ns_per_ms,
                    .max_buffered_request = nc.proxy.max_buffered_request,
                    .unhealthy_after = nc.proxy.unhealthy_after,
                    .health_check_timeout_ns = @as(i128, nc.proxy.health_check_timeout_ms) * std.time.ns_per_ms,
                    .health_check_healthy_after = nc.proxy.health_check_healthy_after,
                    .retry = proxy_retry.parsePolicy(nc.proxy.next_upstream_status) orelse .{},
                });
                proxy_mod.configureHealthPathFor(server_ctx, nc.proxy.health_check_path);
                std.log.info("[CONFIG] 运行时表快照已换代 generation={d} groups={d} locations={d}", .{
                    server_ctx.tablesGeneration(),
                    @import("handler/proxy_upstreams.zig").groupCountFor(server_ctx),
                    server_ctx.tables().locations.count,
                });
            } else {
                std.log.err("[CONFIG] 运行时表快照构建失败，保留旧快照继续运行", .{});
            }
            guard_mod.global.configure(nc.guard.enabled, nc.guard.rate, nc.guard.burst);
            guard_mod.global.configurePerIpLimits(nc.guard.per_ip_slots, nc.guard.per_ip_probe);
            guard_mod.global.configurePerIp(nc.guard.per_ip_rate, nc.guard.per_ip_burst);
            firewall_mod.global.setMaxEntries(nc.firewall.max_entries);
            firewall_mod.global.configureRules(nc.firewall.enabled, nc.firewall.blacklist, nc.firewall.allowlist, nc.firewall.unknown_peer);
            if (nc.firewall.enabled and nc.firewall.unknown_peer == .allow) std.log.warn("firewall: unknown peer identities are explicitly allowed to bypass the blacklist", .{});
            if (nc.firewall.enabled and nc.firewall.unknown_peer == .reject) std.log.warn("firewall: rejecting peers without peer identity; zlstack paths must provide peer metadata or explicitly set unknown_peer=allow", .{});
            if (nc.guard.per_ip_rate > 0) std.log.warn("guard: per-IP limiting applies a shared bucket to requests with unknown peer identity", .{});
            runtime_tuning.apply(server_ctx, nc);
            server_ctx.lifecycle_drain_timeout_secs = env.parseDrainTimeoutSecs(nc.tuning.drain_timeout_secs);
            access_log_mod.configureFor(server_ctx, nc.access_log.enabled, nc.access_log.path);
            metrics_mod.configureHttp(nc.metrics.http_enabled, nc.metrics.http_path, nc.metrics.allowlist, nc.metrics.allow_unknown_peer);
            access_log_mod.configureRotationFor(server_ctx, nc.access_log.max_size_bytes, nc.access_log.keep_files, nc.access_log.max_age_secs);
            if (tls_engine_mod.engineFor(server_ctx)) |engine| {
                if (nc.tls.enabled) {
                    const ocsp_path: ?[]const u8 = if (nc.tls.ocsp_file.len > 0) nc.tls.ocsp_file else null;
                    engine.reloadCredentials(nc.tls.cert_file, nc.tls.key_file, ocsp_path) catch |err| {
                        std.log.err("[CONFIG] TLS 证书热加载失败: {s}，继续使用旧凭据", .{@errorName(err)});
                    };
                    var site_specs: [server_context.max_sites]tls_engine_mod.SiteCertSpec = undefined;
                    var site_count: usize = 0;
                    for (nc.sites.items) |site| {
                        if (site.cert_file.len == 0 or site.key_file.len == 0) continue;
                        if (site_count >= site_specs.len) break;
                        site_specs[site_count] = .{
                            .host = site.host,
                            .cert_file = site.cert_file,
                            .key_file = site.key_file,
                            .ocsp_file = site.ocsp_file,
                        };
                        site_count += 1;
                    }
                    engine.setSiteCredentials(site_specs[0..site_count]) catch |err| {
                        std.log.err("[CONFIG] TLS 站点证书热加载失败: {s}，继续使用旧集合", .{@errorName(err)});
                    };
                    // HTTP/3：各 Worker 轮询该代际后重建 QUIC provider（不重建引擎）。
                    server_ctx.publishTlsCertReload(nc.tls.cert_file, nc.tls.key_file, nc.tls.ocsp_file);
                } else {
                    std.log.warn("[CONFIG] TLS 启停需重启，当前继续使用既有 TLS 监听", .{});
                }
            }
            std.log.info("[CONFIG] hot reload applied: guard={s} firewall={s} max_header_bytes={d} max_body_bytes={d} http3={s}", .{ if (nc.guard.enabled) "on" else "off", if (nc.firewall.enabled) "on" else "off", nc.max_header_bytes, nc.max_body_bytes, if (nc.enable_http3) "on" else "off" });
        } else |err| {
            std.log.err("[CONFIG] 热加载失败: {s}", .{@errorName(err)});
        }
    }
}

/// 排空阶段决策：未排空 → 继续正常阶段；排空中 → 跳过本轮；退出 → 结束主循环。
const DrainStageResult = enum { not_draining, draining, exit };

/// 处理优雅关闭的排空阶段。
fn handleDrainStage(ctx: *server_context.ServerContext, drain_start_ns: *i128) DrainStageResult {
    if (!g_draining.load(.acquire)) return .not_draining;
    if (drain_start_ns.* == 0) {
        drain_start_ns.* = monotonicNowNs();
        std.log.info("[SHUTDOWN] 开始排空，活跃连接数={d}", .{shared.global_state.active_conns.load(.monotonic)});
    }

    const active = shared.global_state.active_conns.load(.monotonic);
    if (active == 0) {
        std.log.info("[SHUTDOWN] 所有活跃连接已排空，准备退出", .{});
        return .exit;
    }

    // 检查排空超时（热加载可更新）
    const drain_timeout_secs = ctx.lifecycle_drain_timeout_secs;
    const now_ns = monotonicNowNs();
    const elapsed_secs = @as(u64, @intCast(@divTrunc(now_ns - drain_start_ns.*, std.time.ns_per_s)));
    if (elapsed_secs >= drain_timeout_secs) {
        std.log.warn("[SHUTDOWN] 排空超时（{d}s），强制关闭剩余 {d} 个连接", .{ drain_timeout_secs, active });
        return .exit;
    }

    // 排空中每秒报告进度
    const drain_log_window_ns = @as(u64, ctx.lifecycle_drain_poll_ms) * std.time.ns_per_ms;
    if (elapsed_secs > 0 and @mod(now_ns - drain_start_ns.*, std.time.ns_per_s) < drain_log_window_ns) {
        std.log.info("[SHUTDOWN] 排空中... 活跃连接={d} 已等待={d}s/{d}s", .{ active, elapsed_secs, drain_timeout_secs });
    }

    const poll_ts = msToTimespec(ctx.lifecycle_drain_poll_ms);
    _ = std.os.linux.nanosleep(&poll_ts, null);
    return .draining;
}

/// 无进展看门狗状态与采样逻辑。
const WatchdogState = struct {
    prev_total: u64,
    prev_active: usize,
    prev_rx: u64,
    prev_tx: u64,
    streak: u32 = 0,
    last_log_ns: i128 = 0,

    fn init() WatchdogState {
        return .{
            .prev_total = shared.global_state.total_requests.load(.monotonic),
            .prev_active = shared.global_state.active_conns.load(.monotonic),
            .prev_rx = shared.global_state.rx_bytes.load(.monotonic),
            .prev_tx = shared.global_state.tx_bytes.load(.monotonic),
        };
    }

    fn sample(self: *WatchdogState) void {
        const snap = shared.global_state.getSnapshot();
        if (shouldMarkServerNoProgress(
            self.prev_total,
            snap.total,
            self.prev_active,
            snap.active,
            self.prev_rx,
            snap.rx,
            self.prev_tx,
            snap.tx,
        )) {
            self.streak +%= 1;
            if (self.streak >= 20) {
                const now_ns = monotonicNowNs();
                if (now_ns - self.last_log_ns >= std.time.ns_per_s) {
                    self.last_log_ns = now_ns;
                    std.log.warn(
                        "ZLWEBSERVER_WATCHDOG|streak={d}|active={d}|total={d}|rx={d}|tx={d}",
                        .{ self.streak, snap.active, snap.total, snap.rx, snap.tx },
                    );
                }
            }
        } else {
            self.streak = 0;
        }
        self.prev_total = snap.total;
        self.prev_active = snap.active;
        self.prev_rx = snap.rx;
        self.prev_tx = snap.tx;
    }
};

/// 停止 Worker、回收资源并结束后端运行时。
pub fn shutdownWorkers(comptime Net: type, allocator: std.mem.Allocator, handles: boot.WorkerHandles(Net), cpu_count: usize) void {
    // 停止所有 Worker
    g_running.store(false, .release);
    for (boot.global_worker_runnings) |r| {
        r.store(false, .monotonic);
    }

    std.log.info("ZLWebServer 正在等待 Worker 线程退出...", .{});
    for (0..workerJoinCount(cpu_count, handles.threads.len)) |i| {
        handles.threads[i].join();
    }

    // P1-fix: Worker 线程已全部停止，安全回收各 Worker 资源。
    // deinit 会刷出线程本地统计到 global_state（否则低流量/提前停机时丢失完成计数），
    // 并释放连接上下文、缓冲区池、队列等。原实现从不 deinit，导致关停泄漏 + 统计丢失。
    for (handles.workers) |w| {
        w.deinit();
    }

    if (comptime build_options.enable_zlstack) {
        if (Net == decouple_mod.DecoupledSocketAdapter) {
            decouple_mod.DecoupledSocketAdapter.globalDeinit(allocator);
        }
    }

    std.log.info("ZLWebServer 已优雅退出", .{});
}

pub fn mainWithNet(allocator: std.mem.Allocator, cpu_count: usize, comptime Net: type, cfg_man: *config_man.ConfigManager) !void {
    trace.initShm();
    // 配置由入口层加载并校验，此处接管生命周期内的热加载所有权。
    global_cfg_man = cfg_man;
    const cfg = cfg_man.get();

    const instance = try server_instance.ServerInstance.create(allocator, .{
        .static_root = cfg.static_root,
        .proxy_enabled = cfg.proxy.enabled,
        .proxy_prefix = cfg.proxy.path_prefix,
        .alt_svc_port = if (cfg.enable_http3) cfg.quic_port else 0,
    });
    defer instance.destroy();

    // 访问日志开关（默认关闭；修改需重启）
    instance.configureAccessLog(cfg.access_log.enabled, cfg.access_log.path, cfg.access_log.max_size_bytes, cfg.access_log.keep_files, cfg.access_log.max_age_secs);
    metrics_mod.configureHttp(cfg.metrics.http_enabled, cfg.metrics.http_path, cfg.metrics.allowlist, cfg.metrics.allow_unknown_peer);

    boot.wireStaticServing(&instance.ctx, allocator, cfg);
    boot.wireFilters(&instance.ctx, cfg);
    try boot.wireProxy(&instance.ctx, allocator, cfg);
    boot.wireAuthPolicies(&instance.ctx, cfg);
    boot.wireLocations(&instance.ctx, cfg);
    boot.wireRedirects(&instance.ctx, cfg);
    boot.wireResponseHeaders(&instance.ctx, cfg);
    boot.wireRewrites(&instance.ctx, cfg);
    boot.wireSites(&instance.ctx, cfg);
    boot.wireDynamicRoutes(&instance.ctx, allocator, cfg);
    runtime_tuning.apply(&instance.ctx, cfg);
    instance.ctx.lifecycle_drain_timeout_secs = env.parseDrainTimeoutSecs(cfg.tuning.drain_timeout_secs);
    boot.wireTuning(Net, cfg);

    const max_runtime_ns = env.parseMaxRuntimeNs();
    setConfiguredRunDir(cfg.metrics.proc_dir);
    try spawnTimerThread(&instance.ctx);
    defer stopTimerThread(&instance.ctx);

    const worker_count = try boot.resolveWorkerCount(Net, allocator, cfg);
    try boot.ensureNetRuntime(Net);
    try boot.startHealthChecker(Net, allocator, cfg, &instance.ctx);

    const handles = try boot.initWorkerHandles(Net, allocator, worker_count, cfg, &instance.ctx);
    try boot.initTlsEngine(allocator, cfg, &instance.ctx);
    try boot.spawnWorkerThreads(Net, handles);
    defer boot.deinitTlsEngine(allocator, &instance.ctx);

    try boot.startListeners(Net, cfg);

    const start_ns = runtimeStartNs(max_runtime_ns);
    var watchdog = WatchdogState.init();
    var drain_start_ns: i128 = 0;

    // 主循环：正常运行 + 排空阶段
    while (g_running.load(.acquire)) {
        // P0-fix: 在主线程安全地执行配置热加载（信号处理器仅置标志）
        if (g_reload_requested.swap(false, .acq_rel)) applyHotReload(&instance.ctx);
        if (max_runtime_ns > 0 and runtimeExpired(start_ns, max_runtime_ns)) break;

        // ============================================================================
        // 排空阶段处理
        // ============================================================================
        switch (handleDrainStage(&instance.ctx, &drain_start_ns)) {
            .exit => break,
            .draining => continue,
            .not_draining => {},
        }

        // ============================================================================
        // 正常运行阶段：watchdog 监控
        // ============================================================================
        watchdog.sample();
        const poll_ts = msToTimespec(instance.ctx.lifecycle_drain_poll_ms);
        _ = std.os.linux.nanosleep(&poll_ts, null);
    }

    // P3: 停止健康检查线程（模块级 should_stop 收敛，分片 sleep 保证响应；
    // 线程 detach 运行，退出前最后一轮探测由进程回收，不阻断优雅关闭）
    health_mod.requestStop();

    // 先停后台维护/指标线程：它每轮经 readStatsErased 读取 Worker 指针，
    // 若与 shutdownWorkers 内的 w.deinit() 并发即为 UAF（干净 SIGTERM 可复现
    // 段错误）。join 后 timer_thread 置空，defer 里的同调用是幂等 no-op。
    stopTimerThread(&instance.ctx);

    shutdownWorkers(Net, allocator, handles, cpu_count);
    instance.ctx.freePublishedTables();
}
