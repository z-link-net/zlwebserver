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
const guard_mod = @import("filter/guard.zig");
const firewall_mod = @import("filter/firewall.zig");
const parser_gen_mod = @import("protocol/http1/parser_gen.zig");
const router_gen_mod = @import("router/router_gen.zig");
const swallowed = @import("core/swallowed.zig");
const env = @import("main_env.zig");
const boot = @import("main_boot.zig");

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

/// 后台维护线程：每秒刷新指标并周期性 malloc_trim。
fn spawnTimerThread() !void {
    const timer_thread = try std.Thread.spawn(.{}, struct {
        extern "c" fn malloc_trim(pad: usize) c_int;

        // #region debug-point timer-stall
        fn dbgNs() i128 {
            var ts: std.os.linux.timespec = .{ .sec = 0, .nsec = 0 };
            _ = std.os.linux.clock_gettime(std.os.linux.CLOCK.MONOTONIC, &ts);
            return @as(i128, ts.sec) * 1_000_000_000 + ts.nsec;
        }

        fn dbgMark(label: []const u8, t0: i128) void {
            const dt = dbgNs() - t0;
            if (dt > 50 * std.time.ns_per_ms) {
                std.log.warn("[DBG_STALL] {s} {d}ms", .{ label, @divTrunc(dt, std.time.ns_per_ms) });
            }
        }
        // #endregion

        fn run() void {
            var trim_tick: usize = 0;
            while (g_running.load(.acquire)) {
                _ = std.os.linux.nanosleep(&.{ .sec = 1, .nsec = 0 }, null);
                // #region debug-point timer-stall
                var _dbg_t = dbgNs();
                // #endregion
                @import("filter/metrics.zig").MetricsFilter.logReport();
                // #region debug-point timer-stall
                dbgMark("logReport", _dbg_t);
                _dbg_t = dbgNs();
                // #endregion
                const path = resolveRunDir();
                @import("filter/metrics.zig").MetricsFilter.writeProcFile(path) catch {
                    swallowed.note(.write_proc);
                };
                // #region debug-point timer-stall
                dbgMark("metricsProc", _dbg_t);
                _dbg_t = dbgNs();
                // #endregion
                @import("observability/timeout_export.zig").writeProcFile(path) catch {
                    swallowed.note(.write_proc);
                };
                // #region debug-point timer-stall
                dbgMark("timeoutProc", _dbg_t);
                _dbg_t = dbgNs();
                // #endregion
                @import("observability/path_stage_export.zig").writeProcFile(path) catch {
                    swallowed.note(.write_proc);
                };
                // #region debug-point timer-stall
                dbgMark("pathStageProc", _dbg_t);
                _dbg_t = dbgNs();
                // #endregion

                trim_tick += 1;
                if (trim_tick >= 5) {
                    trim_tick = 0;
                    _ = malloc_trim(0);
                    // #region debug-point timer-stall
                    dbgMark("malloc_trim", _dbg_t);
                    // #endregion
                }
            }
        }
    }.run, .{});
    timer_thread.detach();
}

/// 执行配置热加载并重放可热更参数快照。
fn applyHotReload() void {
    if (global_cfg_man) |mgr| {
        if (mgr.reload()) |_| {
            // P2: reload 成功后重放可热更参数快照
            // （upstreams/static_root 仍按 V1 决策需重启生效）
            const nc = mgr.get();
            guard_mod.global.configure(nc.guard.enabled, nc.guard.rate, nc.guard.burst);
            guard_mod.global.configurePerIp(nc.guard.per_ip_rate, nc.guard.per_ip_burst);
            firewall_mod.global.configure(nc.firewall.enabled, nc.firewall.blacklist, nc.firewall.unknown_peer);
            if (nc.firewall.enabled and nc.firewall.unknown_peer == .allow) std.log.warn("firewall: unknown peer identities bypass the IPv4 blacklist", .{});
            if (nc.firewall.enabled and nc.firewall.unknown_peer == .reject) std.log.warn("firewall: rejecting peers without IPv4 identity; zlstack and unsupported IPv6 paths may all receive 403", .{});
            if (nc.guard.per_ip_rate > 0) std.log.warn("guard: per-IP limiting does not protect requests with unknown peer identity", .{});
            parser_gen_mod.max_body_bytes = nc.max_body_bytes;
            const reload_quic_port = if (nc.enable_http3) nc.quic_port else 0;
            router_gen_mod.setAltSvcPort(reload_quic_port);
            if (build_options.http3) {
                @import("protocol/http3/adapter.zig").setAltSvcPort(reload_quic_port);
            }
            std.log.info("[CONFIG] hot reload applied: guard={s} firewall={s} max_body_bytes={d} http3={s}", .{ if (nc.guard.enabled) "on" else "off", if (nc.firewall.enabled) "on" else "off", nc.max_body_bytes, if (nc.enable_http3) "on" else "off" });
        } else |err| {
            std.log.err("[CONFIG] 热加载失败: {s}", .{@errorName(err)});
        }
    }
}

/// 排空阶段决策：未排空 → 继续正常阶段；排空中 → 跳过本轮；退出 → 结束主循环。
const DrainStageResult = enum { not_draining, draining, exit };

/// 处理优雅关闭的排空阶段。
fn handleDrainStage(drain_start_ns: *i128, drain_timeout_secs: u64) DrainStageResult {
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

    // 检查排空超时
    const now_ns = monotonicNowNs();
    const elapsed_secs = @as(u64, @intCast(@divTrunc(now_ns - drain_start_ns.*, std.time.ns_per_s)));
    if (elapsed_secs >= drain_timeout_secs) {
        std.log.warn("[SHUTDOWN] 排空超时（{d}s），强制关闭剩余 {d} 个连接", .{ drain_timeout_secs, active });
        return .exit;
    }

    // 排空中每秒报告进度
    if (elapsed_secs > 0 and @mod(now_ns - drain_start_ns.*, std.time.ns_per_s) < 100 * std.time.ns_per_ms) {
        std.log.info("[SHUTDOWN] 排空中... 活跃连接={d} 已等待={d}s/{d}s", .{ active, elapsed_secs, drain_timeout_secs });
    }

    _ = std.os.linux.nanosleep(&.{ .sec = 0, .nsec = 100 * 1000 * 1000 }, null);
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
    instance.configureAccessLog(cfg.access_log.enabled, cfg.access_log.path);

    boot.wireStaticServing(&instance.ctx, allocator, cfg);
    boot.wireFilters(&instance.ctx, cfg);
    boot.wireBodyAndAltSvc(&instance.ctx, cfg);
    boot.wireProxy(&instance.ctx, cfg);
    boot.wireTuning(Net, cfg);

    const max_runtime_ns = env.parseMaxRuntimeNs();
    setConfiguredRunDir(cfg.metrics.proc_dir);
    try spawnTimerThread();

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
    const drain_timeout_secs = env.parseDrainTimeoutSecs();
    var drain_start_ns: i128 = 0;

    // 主循环：正常运行 + 排空阶段
    while (g_running.load(.acquire)) {
        // P0-fix: 在主线程安全地执行配置热加载（信号处理器仅置标志）
        if (g_reload_requested.swap(false, .acq_rel)) applyHotReload();
        if (max_runtime_ns > 0 and runtimeExpired(start_ns, max_runtime_ns)) break;

        // ============================================================================
        // 排空阶段处理
        // ============================================================================
        switch (handleDrainStage(&drain_start_ns, drain_timeout_secs)) {
            .exit => break,
            .draining => continue,
            .not_draining => {},
        }

        // ============================================================================
        // 正常运行阶段：watchdog 监控
        // ============================================================================
        watchdog.sample();
        _ = std.os.linux.nanosleep(&.{ .sec = 0, .nsec = 100 * 1000 * 1000 }, null);
    }

    // P3: 停止健康检查线程（模块级 should_stop 收敛，分片 sleep 保证响应；
    // 线程 detach 运行，退出前最后一轮探测由进程回收，不阻断优雅关闭）
    health_mod.requestStop();

    shutdownWorkers(Net, allocator, handles, cpu_count);
}
