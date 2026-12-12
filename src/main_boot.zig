//! 启动装配层。
// ============================================================================
// 启动装配层（Main Boot）
//
// 自 main.zig 拆分（2026-12-05）：配置落地后的所有装配动作——静态/过滤/
// 代理/调优接线、Worker 句柄创建与线程启动、TLS 引擎、监听器、健康检查。
// 本文件不持有运行期控制流（主循环/排空/信号在 main_lifecycle.zig）。
// ============================================================================
const std = @import("std");
const worker_mod = @import("core/worker.zig");
const config = @import("core/config.zig");
const shared = @import("core/shared_state.zig");
const build_options = @import("build_options");
const decouple_mod = @import("core/decouple.zig");
const static_mod = @import("handler/static.zig");
const proxy_mod = @import("handler/proxy.zig");
const health_mod = @import("core/health_check.zig");
const guard_mod = @import("filter/guard.zig");
const firewall_mod = @import("filter/firewall.zig");
const parser_gen_mod = @import("protocol/http1/parser_gen.zig");
const ctx_mod = @import("pipeline/context.zig");
const router_gen_mod = @import("router/router_gen.zig");
const env = @import("main_env.zig");
const server_context = @import("core/server_context.zig");

var global_opaque_workers: []const *anyopaque = &.{};
/// Worker 运行标志视图：信号处理与关停收敛共用（只读发布，原子字段可变）。
pub var global_worker_runnings: []const *std.atomic.Value(bool) = &.{};

pub fn publishWorkers(opaque_workers: []const *anyopaque, runnings: []const *std.atomic.Value(bool)) void {
    global_opaque_workers = opaque_workers;
    global_worker_runnings = runnings;
    shared.global_state.workers = opaque_workers;
}

pub fn workerRunWrapper(comptime Net: type, worker: *worker_mod.Worker(Net)) void {
    worker.run() catch |err| {
        std.log.err("[Worker {}] 发生严重错误: {}", .{ worker.cpu_id, err });
    };
}

/// 监听 HTTP/TLS 端口：多 Shard 后端走 listenOnAllShards，其余回退 Net.listen。
pub fn startListeners(comptime Net: type, cfg: *const config.Config) !void {
    if (comptime !(build_options.http1 or build_options.http2)) return;
    env.waitBindDelay();
    if (comptime @hasDecl(Net, "listenOnAllShards")) {
        if (comptime @hasDecl(Net, "waitForWorkerCount")) {
            Net.waitForWorkerCount(1);
        } else {
            const socket = @import("zlcore").impl.socket;
            if (comptime @hasDecl(socket, "waitForWorkerCount")) {
                socket.waitForWorkerCount(1);
            }
        }
        _ = Net.listenOnAllShards(cfg.port) catch |err| {
            std.log.err("main: listenOnAllShards failed port={} err={any}", .{ cfg.port, err });
            return err;
        };
        std.log.info("listenOnAllShards: SUCCESS port={}", .{cfg.port});

        if (cfg.tls.enabled) {
            _ = Net.listenOnAllShards(cfg.tls.port) catch |err| {
                std.log.err("main: listenOnAllShards failed TLS port={} err={any}", .{ cfg.tls.port, err });
                return err;
            };
            std.log.info("listenOnAllShards: SUCCESS TLS port={}", .{cfg.tls.port});
        }

        if (env.envValue("ZLWEBSERVER_HANDOFF_OLD_PID")) |raw_pid| {
            if (std.fmt.parseInt(i32, raw_pid, 10)) |old_pid| {
                if (comptime @hasDecl(Net, "handoffTakeover")) {
                    const migrated = Net.handoffTakeover(old_pid, cfg.port) catch |err| blk: {
                        std.log.warn("main: handoffTakeover failed: {any}", .{err});
                        break :blk @as(u32, 0);
                    };
                    std.log.info("main: handoffTakeover migrated {} connections from old pid {}", .{ migrated, old_pid });
                }
            } else |_| {}
        }
    } else {
        std.log.debug("listen: Net has no listenOnAllShards, falling back to listen port={}", .{cfg.port});
        _ = try Net.listen(cfg.port);
        std.log.info("内核态 TCP 网络驱动已监听端口 {}", .{cfg.port});

        if (cfg.tls.enabled) {
            _ = try Net.listen(cfg.tls.port);
            std.log.info("内核态 TCP 网络驱动已监听 TLS 端口 {}", .{cfg.tls.port});
        }
    }
}

/// 静态文件服务：快照根目录、初始化 FileCache 并预热。
pub fn wireStaticServing(server_ctx: *server_context.ServerContext, allocator: std.mem.Allocator, cfg: *const config.Config) void {
    server_ctx.setStaticRoot(cfg.static_root);
    static_mod.initFileCacheFor(server_ctx, allocator);
    const static_preloaded = static_mod.preloadRootFor(server_ctx);
    std.log.info("static: FileCache ready, prewarmed {d} files", .{static_preloaded});
}

/// 限流与防火墙接线（默认关闭 → 零影响）。
pub fn wireFilters(server_ctx: *server_context.ServerContext, cfg: *const config.Config) void {
    const guard = guard_mod.forContext(server_ctx);
    const firewall = firewall_mod.forContext(server_ctx);
    guard.configure(cfg.guard.enabled, cfg.guard.rate, cfg.guard.burst);
    guard.configurePerIp(cfg.guard.per_ip_rate, cfg.guard.per_ip_burst);
    if (cfg.guard.enabled) {
        std.log.info("guard: rate limiting enabled rate={d:.0} burst={d:.0}", .{ cfg.guard.rate, cfg.guard.burst });
    }
    if (cfg.guard.per_ip_rate > 0) {
        std.log.info("guard: per-IP limiting enabled rate={d:.0}/s burst={d:.0}", .{ cfg.guard.per_ip_rate, cfg.guard.per_ip_burst });
        std.log.warn("guard: per-IP limiting does not protect requests with unknown peer identity", .{});
    }
    // WAF L3/L4：未知对端默认放行，可通过 [firewall].unknown_peer 显式拒绝。
    firewall.configure(cfg.firewall.enabled, cfg.firewall.blacklist, cfg.firewall.unknown_peer);
    if (cfg.firewall.enabled and cfg.firewall.unknown_peer == .allow) {
        std.log.warn("firewall: unknown peer identities bypass the IPv4 blacklist, including unsupported IPv6 or backend paths", .{});
    } else if (cfg.firewall.enabled and cfg.firewall.unknown_peer == .reject) {
        std.log.warn("firewall: rejecting peers without IPv4 identity; zlstack and unsupported IPv6 paths may all receive 403", .{});
    }
}

/// 请求体上限与 Alt-Svc 通告端口接线。
pub fn wireBodyAndAltSvc(server_ctx: *server_context.ServerContext, cfg: *const config.Config) void {
    // P2-config: 请求体上限 / Alt-Svc 通告端口从硬编码改为配置驱动。
    // 当 HTTP/3 关闭时通告端口传 0，避免响应头携带无效 Alt-Svc 导致客户端尝试不可达的 QUIC。
    parser_gen_mod.max_body_bytes = cfg.max_body_bytes;
    const quic_alt_port = if (cfg.enable_http3) cfg.quic_port else 0;
    router_gen_mod.setAltSvcPortFor(server_ctx, quic_alt_port);
    if (build_options.http3) {
        @import("protocol/http3/adapter.zig").setAltSvcPortFor(server_ctx, quic_alt_port);
    }
    // H2 运行时流上限：0 = 使用构建期容量，否则钳制到 [1, 构建期容量]。
    const h2_cap: u16 = @intCast(ctx_mod.h2_max_streams);
    const h2_req = cfg.tuning.h2_max_streams;
    server_ctx.h2_max_streams = if (h2_req == 0) h2_cap else @max(1, @min(h2_req, h2_cap));
}

/// 反向代理接线：路由开关/前缀与运行参数快照进 proxy 全局表。
pub fn wireProxy(server_ctx: *server_context.ServerContext, cfg: *const config.Config) void {
    // 接线反向代理（P3，docs/08 §4）：路由开关/前缀与运行参数快照进 proxy 全局表。
    // upstreams 与 path_prefix 均拷贝进静态池，不持有 config allocator 切片 →
    // config reload 悬垂消除；V1 决策 upstreams 不参与热加载（变更需重启）。
    proxy_mod.configureProxyFor(server_ctx, cfg.proxy.enabled, cfg.proxy.path_prefix);
    proxy_mod.setParamsFor(server_ctx, .{
        .connect_timeout_ns = @as(i128, @intCast(cfg.proxy.connect_timeout_ms)) * std.time.ns_per_ms,
        .max_buffered_request = cfg.proxy.max_buffered_request,
        .bridge_idle_ns = @as(i128, @intCast(cfg.proxy.bridge_idle_timeout_ms)) * std.time.ns_per_ms,
    });
    if (cfg.proxy.enabled) {
        for (cfg.upstreams.items) |u| {
            if (!proxy_mod.addUpstreamWithProtoFor(server_ctx, u.proto, u.host, u.port)) {
                std.log.warn("proxy: 上游节点快照失败(表满/host空): proto={} {s}:{d}", .{ u.proto, u.host, u.port });
            }
        }
        std.log.info("proxy: 已启用 prefix={s} nodes={d}", .{ proxy_mod.pathPrefixFor(server_ctx), proxy_mod.upstreamCountFor(server_ctx) });
    }
}

/// 后端相关的零拷贝 / SHM Magazine 调优。
pub fn wireTuning(comptime Net: type, cfg: *const config.Config) void {
    if (comptime @hasDecl(Net, "setZeroCopyTx")) {
        Net.setZeroCopyTx(cfg.tuning.zero_copy_tx);
    }
    if (comptime @hasDecl(Net, "configureShmMagazine")) {
        Net.configureShmMagazine(cfg.tuning.shm_magazine_capacity, cfg.tuning.shm_magazine_batch_refill);
        std.log.info("applied shm magazine tuning: capacity={} batch_refill={}", .{
            cfg.tuning.shm_magazine_capacity,
            cfg.tuning.shm_magazine_batch_refill,
        });
    }
}

/// 根据驱动后端解析 Worker 数，并在 decoupled 模式下完成适配层初始化。
pub fn resolveWorkerCount(comptime Net: type, allocator: std.mem.Allocator, cfg: *const config.Config) !usize {
    // 确定 worker 数量
    var worker_count: usize = cfg.workers;
    if (comptime build_options.enable_zlstack) {
        const socket = @import("zlcore").impl.socket;
        if (Net == socket) {
            const zlstack_workers = socket.getWorkersCount(allocator);
            if (cfg.workers > 0) {
                worker_count = cfg.workers;
                if (comptime @hasDecl(socket, "setWorkersCount")) {
                    socket.setWorkersCount(worker_count);
                } else if (comptime @hasDecl(socket, "runtime")) {
                    socket.runtime.default_runtime.worker_count = worker_count;
                }
            } else {
                worker_count = zlstack_workers;
            }
            std.log.info("zlstack mode: zlstack_workers={} zlwebserver_workers={}", .{ zlstack_workers, worker_count });
        } else if (Net == decouple_mod.DecoupledSocketAdapter) {
            const count = socket.getWorkersCount(allocator);
            std.log.info("decoupled mode: zlstack_shards={} zlwebserver_workers={}", .{
                count, cfg.workers,
            });
            decouple_mod.applyTuning(cfg.tuning);
            @import("pipeline/pipeline.zig").profile_sample_rate = cfg.tuning.profile_sample_rate;
            std.log.info("applied tuning: reap={} accept={} outgoing={} busy_poll={} profile_sample={}", .{
                cfg.tuning.control_reap_budget,
                cfg.tuning.control_accept_budget,
                cfg.tuning.control_outgoing_budget,
                cfg.tuning.control_busy_poll_interval,
                cfg.tuning.profile_sample_rate,
            });
            try decouple_mod.DecoupledSocketAdapter.globalInit(allocator, cfg.workers);
        }
    }
    return worker_count;
}

/// 确保后端已初始化（UDS 连接、共享内存池），避免 Worker 线程竞态及 UDP 早期 bind 失败。
pub fn ensureNetRuntime(comptime Net: type) !void {
    if (comptime @hasDecl(Net, "initRuntime")) {
        const ret_ty = @typeInfo(@TypeOf(Net.initRuntime)).@"fn".return_type orelse @TypeOf(void);
        if (@typeInfo(ret_ty) == .error_union) {
            Net.initRuntime() catch |err| {
                std.log.err("Net.initRuntime failed: {}", .{err});
                return err;
            };
        } else {
            Net.initRuntime();
        }
    }
}

/// 主动健康检查：仅在启用且有节点时启动，运行在独立低频线程。
pub fn startHealthChecker(comptime Net: type, allocator: std.mem.Allocator, cfg: *const config.Config, server_ctx: *server_context.ServerContext) !void {
    // P3: 主动健康检查——仅在启用且有节点时启动；探测走同步 connect 但运行在
    // 独立低频线程，不触碰 worker 事件循环（数据面禁阻塞纪律不受影响）。
    if (cfg.proxy.enabled and proxy_mod.upstreamCountFor(server_ctx) > 0 and
        comptime @hasDecl(Net, "connect") and @hasDecl(Net, "close"))
    {
        const checker = try allocator.create(health_mod.HealthChecker(Net));
        checker.* = .{
            .interval_ns = @as(i128, @intCast(cfg.proxy.health_check_interval_ms)) * std.time.ns_per_ms,
            .server_ctx = server_ctx,
        };
        try checker.start();
        std.log.info("proxy: 健康检查线程已启动 interval_ms={d}", .{cfg.proxy.health_check_interval_ms});
    }
}

/// Worker 句柄集合（线程、实例、运行标志）。
pub fn WorkerHandles(comptime Net: type) type {
    return struct {
        threads: []std.Thread,
        workers: []*worker_mod.Worker(Net),
        runnings: []*std.atomic.Value(bool),
    };
}

/// Worker 下标同时被编码为 QUIC DCID 首字节（u8），超出 256 会静默复用 worker_id。
pub fn validateWorkerCount(worker_count: usize) !void {
    if (worker_count > worker_mod.max_routable_workers) return error.TooManyWorkers;
}

/// 分配并初始化 Worker 实例，同时发布全局 Worker 视图。
pub fn initWorkerHandles(comptime Net: type, allocator: std.mem.Allocator, worker_count: usize, cfg: *const config.Config, server_ctx: *server_context.ServerContext) !WorkerHandles(Net) {
    validateWorkerCount(worker_count) catch |err| {
        std.log.err("worker count {d} exceeds QUIC DCID worker_id capacity ({d})", .{ worker_count, worker_mod.max_routable_workers });
        return err;
    };
    const WorkerType = worker_mod.Worker(Net);
    const threads = try allocator.alloc(std.Thread, worker_count);
    const workers = try allocator.alloc(*WorkerType, worker_count);
    const opaque_workers = try allocator.alloc(*anyopaque, worker_count);
    const runnings = try allocator.alloc(*std.atomic.Value(bool), worker_count);

    for (0..worker_count) |i| {
        workers[i] = try WorkerType.init(allocator, i, cfg.worker_capacity, cfg.port, cfg.quic_port, cfg.max_concurrent_streams, cfg, server_ctx);
        workers[i].server_ctx = server_ctx;
        // DCID 首字节 = worker_id 必须与 workers 数组下标一一对应（routeUdpBatch 依赖该契约）。
        std.debug.assert(workers[i].cpu_id == i);
        opaque_workers[i] = workers[i];
        runnings[i] = &workers[i].hot.running;
    }
    publishWorkers(opaque_workers, runnings);
    @import("filter/metrics.zig").worker_stats_fn = WorkerType.readStatsErased;
    return .{ .threads = threads, .workers = workers, .runnings = runnings };
}

/// 启动 Worker 线程。
pub fn spawnWorkerThreads(comptime Net: type, handles: WorkerHandles(Net)) !void {
    for (0..handles.workers.len) |i| {
        std.log.info("main: spawning Worker {}", .{i});
        handles.threads[i] = std.Thread.spawn(.{}, workerRunWrapper, .{ Net, handles.workers[i] }) catch |err| {
            std.log.err("main: spawn Worker {} failed: {any}", .{ i, err });
            return err;
        };
        std.log.info("main: spawned Worker {}", .{i});
    }
}

/// 初始化 TLS 终止引擎（若已配置启用）（P3）。
pub fn initTlsEngine(allocator: std.mem.Allocator, cfg: *const config.Config, server_ctx: *server_context.ServerContext) !void {
    const tls_engine_mod = @import("protocol/tls/tls_engine.zig");
    if (cfg.tls.enabled) {
        const eng = try allocator.create(tls_engine_mod.TlsEngine);
        eng.* = tls_engine_mod.TlsEngine.init(allocator);
        errdefer {
            eng.deinit();
            allocator.destroy(eng);
        }
        const ocsp_path: ?[]const u8 = if (cfg.tls.ocsp_file.len > 0) cfg.tls.ocsp_file else null;
        try eng.setup(cfg.tls.cert_file, cfg.tls.key_file, ocsp_path, cfg.tls.port, cfg.tls.cipher_suite);
        tls_engine_mod.setEngineFor(server_ctx, eng);
    }
}

/// 回收 TLS 终止引擎。
pub fn deinitTlsEngine(allocator: std.mem.Allocator, server_ctx: *server_context.ServerContext) void {
    const tls_engine_mod = @import("protocol/tls/tls_engine.zig");
    if (tls_engine_mod.engineFor(server_ctx)) |eng| {
        eng.deinit();
        allocator.destroy(eng);
        tls_engine_mod.setEngineFor(server_ctx, null);
    }
}
