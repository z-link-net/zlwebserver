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
const proxy_retry = @import("handler/proxy_retry.zig");
const redirects_mod = @import("handler/redirects.zig");
const response_headers_mod = @import("handler/response_headers.zig");
const rewrites_mod = @import("handler/rewrites.zig");
const sites_mod = @import("handler/sites.zig");
const dynamic_routes_mod = @import("router/dynamic_routes.zig");
const route_table_mod = @import("router/route_table.zig");
const health_mod = @import("core/health_check.zig");
const guard_mod = @import("filter/guard.zig");
const firewall_mod = @import("filter/firewall.zig");
const env = @import("main_env.zig");
const server_context = @import("core/server_context.zig");
const upstream_tls = @import("core/upstream_tls.zig");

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

/// 启动/热加载组合校验：zlstack 后端需要 daemon 支持 peer passthrough v2
/// 才有对端身份；旧 daemon / IPv6 连接下 peer_known=false，blacklist 不生效，
/// unknown_peer=reject 或非空 allowlist 会拒绝这些请求。
pub fn warnFirewallPeerIdentityGap(cfg: *const config.Config) void {
    if (!cfg.firewall.enabled) return;
    if (comptime !build_options.enable_zlstack) return;
    const has_blacklist = cfg.firewall.blacklist.len > 0;
    const has_allowlist = cfg.firewall.allowlist.len > 0;
    switch (cfg.firewall.unknown_peer) {
        .reject => std.log.warn(
            "[WARN] firewall: backend=zlstack requires daemon peer passthrough v2; when unavailable (old daemon/IPv6) peer_known=false, blacklist is ineffective, and unknown_peer=reject/allowlist={} rejects those TCP requests",
            .{has_allowlist},
        ),
        .allow => std.log.warn(
            "[WARN] firewall: backend=zlstack requires daemon peer passthrough v2; when unavailable (old daemon/IPv6) peer_known=false, blacklist is ineffective (blacklist_configured={}), allowlist={} rejects unknown peers, unknown_peer=allow passes them",
            .{ has_blacklist, has_allowlist },
        ),
    }
}

/// 限流与防火墙接线（默认关闭 → 零影响）。
pub fn wireFilters(server_ctx: *server_context.ServerContext, cfg: *const config.Config) void {
    const guard = guard_mod.forContext(server_ctx);
    const firewall = firewall_mod.forContext(server_ctx);
    guard.configure(cfg.guard.enabled, cfg.guard.rate, cfg.guard.burst);
    guard.configurePerIpLimits(cfg.guard.per_ip_slots, cfg.guard.per_ip_probe);
    guard.configurePerIp(cfg.guard.per_ip_rate, cfg.guard.per_ip_burst);
    if (cfg.guard.enabled) {
        std.log.info("guard: rate limiting enabled rate={d:.0} burst={d:.0}", .{ cfg.guard.rate, cfg.guard.burst });
    }
    if (cfg.guard.per_ip_rate > 0) {
        std.log.info("guard: per-IP limiting enabled rate={d:.0}/s burst={d:.0}", .{ cfg.guard.per_ip_rate, cfg.guard.per_ip_burst });
        std.log.warn("guard: per-IP limiting applies a shared bucket to requests with unknown peer identity", .{});
    }
    // WAF L3/L4：未知对端默认拒绝；确需放行时显式配置 [firewall].unknown_peer = "allow"。
    firewall.setMaxEntries(cfg.firewall.max_entries);
    firewall.configureRules(cfg.firewall.enabled, cfg.firewall.blacklist, cfg.firewall.allowlist, cfg.firewall.unknown_peer);
    warnFirewallPeerIdentityGap(cfg);
}

/// 静态重定向接线（[[redirects]]）：规则快照进 ServerContext 静态池（重启生效）。
pub fn wireRedirects(server_ctx: *server_context.ServerContext, cfg: *const config.Config) void {
    var loaded: usize = 0;
    for (cfg.redirects.items) |r| {
        if (redirects_mod.addFor(server_ctx, r.from, r.to, r.status)) {
            loaded += 1;
        } else {
            std.log.warn("redirects: 规则快照失败(表满/池满/非法): {s} -> {s}", .{ r.from, r.to });
        }
    }
    if (loaded > 0) std.log.info("redirects: 已装载 {d} 条规则", .{loaded});
}

/// 静态响应头注入接线（[[headers]]）：规则快照进 ServerContext 静态池（重启生效）。
pub fn wireResponseHeaders(server_ctx: *server_context.ServerContext, cfg: *const config.Config) void {
    var loaded: usize = 0;
    for (cfg.headers.items) |r| {
        if (r.name.len == 0) {
            std.log.warn("headers: 规则缺少 name，忽略 (match={s})", .{r.match});
            continue;
        }
        if (response_headers_mod.addFor(server_ctx, r.match, r.name, r.value)) {
            loaded += 1;
        } else {
            std.log.warn("headers: 规则快照失败(表满/池满/非法): {s}: {s}", .{ r.name, r.value });
        }
    }
    if (loaded > 0) std.log.info("headers: 已装载 {d} 条规则", .{loaded});
}

/// 路径重写接线（[[rewrites]]）：规则快照进 ServerContext 静态池（重启生效）。
pub fn wireRewrites(server_ctx: *server_context.ServerContext, cfg: *const config.Config) void {
    var loaded: usize = 0;
    for (cfg.rewrites.items) |r| {
        if (r.to.len == 0) {
            std.log.warn("rewrites: 规则缺少 to，忽略 (from={s})", .{r.from});
            continue;
        }
        if (rewrites_mod.addFor(server_ctx, r.from, r.to)) {
            loaded += 1;
        } else {
            std.log.warn("rewrites: 规则快照失败(表满/池满/非法): {s} -> {s}", .{ r.from, r.to });
        }
    }
    if (loaded > 0) std.log.info("rewrites: 已装载 {d} 条规则", .{loaded});
}

/// 多站点接线（[[sites]]）：Host→根目录快照进 ServerContext 静态池（重启生效）。
pub fn wireSites(server_ctx: *server_context.ServerContext, cfg: *const config.Config) void {
    var loaded: usize = 0;
    for (cfg.sites.items) |s| {
        if (s.root.len == 0 and s.proxy_prefix.len == 0) {
            std.log.warn("sites: 规则缺少 root/proxy_prefix，忽略 (host={s})", .{s.host});
            continue;
        }
        if (sites_mod.addFor(server_ctx, s.host, s.root, s.proxy_prefix)) {
            loaded += 1;
        } else {
            std.log.warn("sites: 规则快照失败(表满/池满/非法): {s} -> root={s} proxy={s}", .{ s.host, s.root, s.proxy_prefix });
        }
    }
    if (loaded > 0) std.log.info("sites: 已装载 {d} 个站点", .{loaded});
}

/// 动态路由接线（[[routes]]）：装配 radix 表；空配置零影响。
pub fn wireDynamicRoutes(server_ctx: *server_context.ServerContext, allocator: std.mem.Allocator, cfg: *const config.Config) void {
    if (cfg.routes.items.len == 0) return;
    const table = dynamic_routes_mod.Table.init(allocator) catch |err| {
        std.log.err("routes: 初始化失败: {s}", .{@errorName(err)});
        return;
    };
    for (cfg.routes.items) |route| {
        table.add(route.path, route.status, route.body, route.content_type) catch |err| {
            std.log.warn("routes: 跳过 {s}: {s}", .{ route.path, @errorName(err) });
        };
    }
    dynamic_routes_mod.setFor(server_ctx, table);
    std.log.info("routes: 已装载 {d} 条动态路由", .{table.routes.items.len});
}

/// 鉴权策略接线（[[auth_policies]]）：装入运行时表静态池（可热加载）。
pub fn wireAuthPolicies(server_ctx: *server_context.ServerContext, cfg: *const config.Config) void {
    const auth = &server_ctx.tablesMut().auth;
    var loaded: usize = 0;
    for (cfg.auth_policies.items) |*p| {
        if (auth.addFor(p)) {
            loaded += 1;
        } else {
            std.log.warn("auth: 策略快照失败(表满/重名/池满/非法): {s}", .{p.name});
        }
    }
    if (loaded > 0) std.log.info("auth: 已装载 {d} 条鉴权策略", .{loaded});
}

/// 上游组/节点快照装配（不触碰 ProxyState 全局开关/证书，热加载重建复用）。
pub fn wireProxyGroups(server_ctx: *server_context.ServerContext, cfg: *const config.Config) void {
    proxy_mod.setMaxUpstreamsFor(server_ctx, cfg.proxy.max_upstreams);
    proxy_mod.setLbStrategyFor(server_ctx, cfg.proxy.lb);
    proxy_mod.setParamsFor(server_ctx, .{
        .connect_timeout_ns = @as(i128, cfg.proxy.connect_timeout_ms) * std.time.ns_per_ms,
        .bridge_idle_ns = @as(i128, cfg.proxy.bridge_idle_timeout_ms) * std.time.ns_per_ms,
        .max_buffered_request = cfg.proxy.max_buffered_request,
        .unhealthy_after = cfg.proxy.unhealthy_after,
        .health_check_timeout_ns = @as(i128, cfg.proxy.health_check_timeout_ms) * std.time.ns_per_ms,
        .health_check_healthy_after = cfg.proxy.health_check_healthy_after,
        .retry = proxy_retry.parsePolicy(cfg.proxy.next_upstream_status) orelse .{},
    });
    proxy_mod.configureHealthPathFor(server_ctx, cfg.proxy.health_check_path);
    if (!cfg.proxy.enabled) return;
    // 先按配置顺序装配显式上游组（每组节点连续存放），最后装配隐式默认组。
    for (cfg.upstream_groups.items) |g| {
        const strategy = g.lb orelse cfg.proxy.lb;
        const unhealthy = g.unhealthy_after orelse cfg.proxy.unhealthy_after;
        const sticky_name = g.sticky_cookie orelse cfg.proxy.sticky_cookie;
        const sticky_ttl = g.sticky_ttl_secs orelse cfg.proxy.sticky_ttl_secs;
        const hash_key = g.hash_key orelse cfg.proxy.hash_key;
        const hc_path = g.health_check_path orelse cfg.proxy.health_check_path;
        const hc_timeout_ms = g.health_check_timeout_ms orelse cfg.proxy.health_check_timeout_ms;
        const hc_healthy = g.health_check_healthy_after orelse cfg.proxy.health_check_healthy_after;
        const slow_start = g.slow_start_secs orelse cfg.proxy.slow_start_secs;
        const gidx = proxy_mod.addGroupWithOptionsFor(server_ctx, g.name, .{
            .strategy = strategy,
            .unhealthy_after = unhealthy,
            .sticky_cookie = sticky_name,
            .sticky_ttl_secs = sticky_ttl,
            .hash_key = hash_key,
            .health_check_path = hc_path,
            .health_check_timeout_ns = @as(i128, hc_timeout_ms) * std.time.ns_per_ms,
            .health_check_healthy_after = hc_healthy,
            .slow_start_secs = slow_start,
        }) orelse {
            std.log.warn("proxy: 上游组快照失败(表满/重名/池满): {s}", .{g.name});
            continue;
        };
        for (cfg.upstreams.items) |u| {
            if (!std.mem.eql(u8, u.group, g.name)) continue;
            if (!proxy_mod.addUpstreamInGroupFor(server_ctx, gidx, u.proto, u.host, u.port, u.tls, u.h2, u.weight)) {
                std.log.warn("proxy: 上游节点快照失败(表满/host空): group={s} proto={} {s}:{d}", .{ g.name, u.proto, u.host, u.port });
            }
        }
    }
    var has_default = false;
    for (cfg.upstreams.items) |u| {
        if (u.group.len == 0 or std.mem.eql(u8, u.group, "default")) has_default = true;
    }
    if (has_default) {
        if (proxy_mod.addGroupWithOptionsFor(server_ctx, "default", .{
            .strategy = cfg.proxy.lb,
            .unhealthy_after = cfg.proxy.unhealthy_after,
            .sticky_cookie = cfg.proxy.sticky_cookie,
            .sticky_ttl_secs = cfg.proxy.sticky_ttl_secs,
            .hash_key = cfg.proxy.hash_key,
            .health_check_path = cfg.proxy.health_check_path,
            .health_check_timeout_ns = @as(i128, cfg.proxy.health_check_timeout_ms) * std.time.ns_per_ms,
            .health_check_healthy_after = cfg.proxy.health_check_healthy_after,
            .slow_start_secs = cfg.proxy.slow_start_secs,
        })) |dg| {
            for (cfg.upstreams.items) |u| {
                if (u.group.len != 0 and !std.mem.eql(u8, u.group, "default")) continue;
                if (!proxy_mod.addUpstreamInGroupFor(server_ctx, dg, u.proto, u.host, u.port, u.tls, u.h2, u.weight)) {
                    std.log.warn("proxy: 上游节点快照失败(表满/host空): group=default proto={} {s}:{d}", .{ u.proto, u.host, u.port });
                }
            }
        } else {
            std.log.warn("proxy: 默认上游组快照失败(表满/池满)", .{});
        }
    }
    std.log.info("proxy: 已启用 prefix={s} lb={s} groups={d} nodes={d}", .{
        proxy_mod.pathPrefixFor(server_ctx), @tagName(cfg.proxy.lb), proxy_mod.groupCountFor(server_ctx), proxy_mod.upstreamCountFor(server_ctx),
    });
}

/// 反向代理接线：路由开关/前缀与运行参数快照进 proxy 全局表。
pub fn wireProxy(server_ctx: *server_context.ServerContext, allocator: std.mem.Allocator, cfg: *const config.Config) !void {
    // 接线反向代理（P3，docs/08 §4）：路由开关/前缀与运行参数快照进 proxy 全局表。
    // upstreams 与 path_prefix 均拷贝进静态池，不持有 config allocator 切片 →
    // config reload 悬垂消除。
    proxy_mod.configureProxyFor(server_ctx, cfg.proxy.enabled, cfg.proxy.path_prefix);
    proxy_mod.configureUpstreamTlsFor(server_ctx, cfg.proxy.upstream_verify_tls, cfg.proxy.upstream_ca_file);
    var has_tls_upstream = false;
    for (cfg.upstreams.items) |u| {
        if (u.tls) has_tls_upstream = true;
    }
    if (cfg.proxy.enabled and has_tls_upstream) {
        const peer_verify = @import("zlcore").quic.zlquic.client_peer_verify;
        const io = std.Io.Threaded.global_single_threaded.io();
        const trust = try allocator.create(peer_verify.TrustStore);
        errdefer allocator.destroy(trust);
        const ca: ?[]const u8 = if (cfg.proxy.upstream_ca_file.len > 0) cfg.proxy.upstream_ca_file else null;
        trust.* = try peer_verify.loadTrust(io, allocator, ca);
        server_ctx.proxy.upstream_trust = trust;
        server_ctx.proxy.upstream_trust_deinit = deinitUpstreamTrust;
    }
    if (cfg.proxy.upstream_client_cert_file.len > 0) {
        const creds = try upstream_tls.loadClientCreds(allocator, cfg.proxy.upstream_client_cert_file, cfg.proxy.upstream_client_key_file);
        errdefer upstream_tls.deinitClientCreds(creds, allocator);
        server_ctx.proxy.upstream_client_creds = creds;
        server_ctx.proxy.upstream_client_deinit = upstream_tls.deinitClientCreds;
    }
    wireProxyGroups(server_ctx, cfg);
}

/// location 路由接线（[[locations]]）：装配进 ServerContext 静态池（重启生效）。
pub fn wireLocations(server_ctx: *server_context.ServerContext, cfg: *const config.Config) void {
    if (cfg.locations.items.len == 0) return;
    if (!cfg.proxy.enabled) {
        std.log.warn("locations: [proxy].enabled=false，已忽略 {d} 条 location 规则", .{cfg.locations.items.len});
        return;
    }
    const defaults = route_table_mod.LocationDefaults{
        .connect_timeout_ms = cfg.proxy.connect_timeout_ms,
        .bridge_idle_timeout_ms = cfg.proxy.bridge_idle_timeout_ms,
        .max_buffered_request = cfg.proxy.max_buffered_request,
    };
    var loaded: usize = 0;
    for (cfg.locations.items) |*loc| {
        if (route_table_mod.addLocationFor(server_ctx, loc, defaults)) {
            loaded += 1;
        } else {
            std.log.warn("locations: 规则快照失败(表满/池满/组缺失/头操作超限): match={s} group={s}", .{ loc.match, loc.upstream_group });
        }
    }
    if (loaded > 0) std.log.info("locations: 已装载 {d} 条路由", .{loaded});
}

fn deinitUpstreamTrust(raw: ?*anyopaque, allocator: std.mem.Allocator) void {
    const peer_verify = @import("zlcore").quic.zlquic.client_peer_verify;
    const trust: *peer_verify.TrustStore = @ptrCast(@alignCast(raw orelse return));
    trust.deinit();
    allocator.destroy(trust);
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
            // profile_sample_rate 已改由 runtime_tuning.apply 统一应用（全驱动 + SIGHUP），
            // 不再在此按驱动分支写入，避免 user_direct / kernel 下被静默忽略。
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
        try eng.setClientAuth(cfg.tls.client_auth_required, cfg.tls.client_ca_file);
        eng.setEarlyData(cfg.tls.enable_0rtt, cfg.tls.max_early_data);
        var site_specs: [server_context.max_sites]tls_engine_mod.SiteCertSpec = undefined;
        var site_count: usize = 0;
        for (cfg.sites.items) |site| {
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
        try eng.setSiteCredentials(site_specs[0..site_count]);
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
