//! Worker 构造、拆卸与环境辅助操作群。
// ============================================================================
// Worker 构造 / 拆卸与环境辅助操作群 (Init / Deinit / Env Helpers)
//
// Phase 2 拆分（2026-10-29）：自 core/worker.zig 的 Worker(Net) 结构体内
// 外提「env 读取辅助 / NUMA 探测 / 类型擦除指标读取 / Worker 构造 / Worker 拆卸」
// 职责。函数体逐行原样搬运，仅做机械改写：
//   - 静态纯函数 envSeconds/envU32/envU32Override/detectWorkerNumaNode 原样外提
//     （不依赖 Worker 实例，无需 Net 参数）；
//   - readStatsErased/init 额外接收 `comptime Self: type`（由 worker.zig 传入），
//     其余函数 `self` 参数改为 anytype（类型由调用方推导）；
//   - worker.zig 文件级符号 WORKER_BUFFER_POOL_SIZE 改为直接引用 worker_base.zig。
// worker.zig 内保留同名薄转发（init/deinit/readStatsErased 对外可见保持 pub，
// detectWorkerNumaNode 供 startup 复用保持私有），调用图与对外 API 不变。
//
// 依赖方向：worker.zig → 本模块单向依赖，避免 worker ⇄ 操作群的循环 import。
// ============================================================================

const std = @import("std");
const worker_base = @import("worker_base.zig");
const el = @import("event_loop.zig");
const server_context = @import("server_context.zig");
const conn_pool = @import("conn_pool.zig");
const buffer_pool = @import("buffer_pool.zig");
const ring = @import("../utils/ring_buffer.zig");
const mpsc_queue = @import("../utils/mpsc_queue.zig");
const zlcore = @import("zlcore");
const ctx_mod = @import("../pipeline/context.zig");
const config = @import("config.zig");
const build_options = @import("build_options");
const h2_proxy_mod = @import("h2_proxy.zig");
const worker_proxy_types_mod = @import("worker_proxy_types.zig");
const time_util = @import("../utils/time.zig");

/// 服务端签发/解析 Connection ID 的固定长度。
/// QuicConfig 构造与 worker_ops_udp 短头路由门槛共用此单一来源，避免两处口径漂移。
pub const quic_cid_len: u8 = @as(zlcore.quic.config.QuicConfig, .{}).max_connection_id_length;

/// 从环境变量读取秒数，转换为纳秒
pub fn envSeconds(name: [:0]const u8, default_secs: u64) i128 {
    const raw = std.c.getenv(name) orelse return @as(i128, @intCast(default_secs)) * std.time.ns_per_s;
    const text = std.mem.span(raw);
    const secs = std.fmt.parseUnsigned(u64, text, 10) catch default_secs;
    return @as(i128, @intCast(secs)) * std.time.ns_per_s;
}

/// 从环境变量读取 U32 值
pub fn envU32(name: [:0]const u8, default_value: u32) u32 {
    const raw = std.c.getenv(name) orelse return default_value;
    const text = std.mem.span(raw);
    return std.fmt.parseUnsigned(u32, text, 10) catch default_value;
}

/// 环境变量覆盖配置值；环境变量未设置时返回配置值
pub fn envU32Override(name: [:0]const u8, cfg_value: u32) u32 {
    const raw = std.c.getenv(name) orelse return cfg_value;
    const text = std.mem.span(raw);
    return std.fmt.parseUnsigned(u32, text, 10) catch cfg_value;
}

fn effectiveConnectionLimit(configured: u32, capacity: usize) usize {
    return @min(configured, capacity, worker_base.WORKER_BUFFER_POOL_SIZE);
}

test "worker: connection limit respects configuration and pool capacity" {
    try std.testing.expectEqual(@as(usize, 3), effectiveConnectionLimit(3, 8));
    try std.testing.expectEqual(@as(usize, 8), effectiveConnectionLimit(10, 8));
    try std.testing.expectEqual(worker_base.WORKER_BUFFER_POOL_SIZE, effectiveConnectionLimit(131072, 131072));
}

/// 类型擦除的 Worker 监控指标读取函数（供 metrics 定时器安全调用，杜绝野指针强转）
pub fn readStatsErased(comptime Net: type, comptime Self: type, opaque_ptr: *const anyopaque) @import("../filter/metrics.zig").WorkerStats {
    _ = Net;
    const self: *const Self = @ptrCast(@alignCast(opaque_ptr));
    return .{
        .task_queue = self.task_queue.count(),
        .conn_map = self.conn_map.count(),
        .send_queue = self.send_queue.count(),
        .path_diag = &self.path_diag,
    };
}

/// 动态检测当前 Worker 亲和核心所在的物理 NUMA Node
pub fn detectWorkerNumaNode() u32 {
    if (std.c.getenv("ZLSTACK_NUMA_NODE")) |_| {
        return envU32("ZLSTACK_NUMA_NODE", 0);
    }
    var cpu: usize = 0;
    var node: usize = 0;
    const rc = std.os.linux.getcpu(&cpu, &node);
    if (std.os.linux.errno(rc) == .SUCCESS) {
        return @intCast(node);
    }
    return 0;
}

/// 初始化 Worker：分配资源池、队列、连接映射表
pub fn init(comptime Net: type, comptime Self: type, allocator: std.mem.Allocator, cpu_id: usize, capacity: usize, port: u16, quic_port: u16, max_concurrent_streams: u32, cfg: *const config.Config, server_ctx: *server_context.ServerContext) !*Self {
    const self = try allocator.create(Self);
    errdefer allocator.destroy(self);

    // allocator.create 不会套用字段默认值；必须在 initHttp3Resources 之前显式
    // 绑定 server_ctx，否则 QUIC dispatcher 会捕获未定义指针（Debug 下 0xaa）。
    self.server_ctx = server_ctx;

    const numa_node = detectWorkerNumaNode();

    self.cpu_id = cpu_id;
    self.allocator = allocator;
    self.event_loop = try el.EventLoop(Net).init(cpu_id);
    self.port = port;
    self.quic_port = quic_port;
    self.max_concurrent_streams = max_concurrent_streams;
    self.worker_count = cfg.workers;

    self.tcp_pool = try conn_pool.TcpConnPool(ctx_mod.RequestContext).init(allocator, capacity);
    errdefer self.tcp_pool.deinit(allocator);

    self.rx_pool = try buffer_pool.BufferPool(worker_base.WORKER_IO_BUFFER_SIZE, worker_base.WORKER_BUFFER_POOL_SIZE).init();
    errdefer self.rx_pool.deinit();
    self.tx_pool = try buffer_pool.BufferPool(worker_base.WORKER_IO_BUFFER_SIZE, worker_base.WORKER_BUFFER_POOL_SIZE).init();
    errdefer self.tx_pool.deinit();

    self.task_queue = try allocator.create(mpsc_queue.MpscQueue(u64));
    errdefer allocator.destroy(self.task_queue);
    self.task_queue.* = try mpsc_queue.MpscQueue(u64).init(allocator, worker_base.WORKER_TASK_QUEUE_CAPACITY);
    errdefer self.task_queue.deinit(allocator);

    self.send_queue = try allocator.create(ring.SpscRing(u64, worker_base.WORKER_BUFFER_POOL_SIZE));
    errdefer allocator.destroy(self.send_queue);
    self.send_queue.* = ring.SpscRing(u64, worker_base.WORKER_BUFFER_POOL_SIZE).init();

    self.conn_map = std.AutoHashMap(u64, *ctx_mod.RequestContext).init(allocator);
    errdefer self.conn_map.deinit();
    const now_ms = @as(u64, @intCast(@max(0, @divFloor(time_util.nanoTimestamp(), std.time.ns_per_ms))));
    self.timer_wheel = zlcore.timer_wheel.TimerWheel.init(now_ms);
    self.expired_conns = .empty;

    // 注意：以上 errdefer 必须保持在本函数作用域。后续 initHttp3Resources 失败时，
    // 由这里的 errdefer 回收已分配资源（errdefer 不跨函数生效）。
    initRuntimeDefaults(Net, self, cpu_id, capacity, cfg);
    try initHttp3Resources(Net, self, allocator, cpu_id, quic_port, max_concurrent_streams, cfg);
    initProxyState(Net, self);

    std.log.info("Worker.init: cpu={} numa={} port={} quic_port={} http3={}", .{ cpu_id, numa_node, port, quic_port, (comptime build_options.http3) and cfg.enable_http3 });

    return self;
}

/// 运行期默认值：连接上限/超时/热状态/空指针初值（无分配、不可失败）。
fn initRuntimeDefaults(comptime Net: type, self: anytype, cpu_id: usize, capacity: usize, cfg: *const config.Config) void {
    _ = Net;
    const requested_conn_limit = envU32Override("ZLWEBSERVER_MAX_CONNS_PER_WORKER", cfg.max_conns_per_worker);
    self.max_conns_per_worker = effectiveConnectionLimit(requested_conn_limit, capacity);
    if (self.max_conns_per_worker < requested_conn_limit) {
        std.log.warn("worker {d}: connection limit {d} capped at {d} by worker or buffer capacity", .{
            cpu_id, requested_conn_limit, self.max_conns_per_worker,
        });
    }
    // 历史 env 已废弃：清理节拍改由 [tuning] 配置驱动。
    if (cpu_id == 0 and std.c.getenv("ZLWEBSERVER_CLEANUP_INTERVAL_SECS") != null) {
        std.log.warn("ZLWEBSERVER_CLEANUP_INTERVAL_SECS is deprecated; use [tuning].tcp_cleanup_interval_ms or ZLWEBSERVER_TCP_CLEANUP_INTERVAL_MS", .{});
    }
    self.idle_timeout_ns = envSeconds("ZLWEBSERVER_IDLE_TIMEOUT_SECS", cfg.keepalive.idle_timeout_secs);
    self.keepalive_max_requests = envU32Override("ZLWEBSERVER_KEEPALIVE_MAX_REQUESTS", cfg.keepalive.max_requests);
    self.keepalive_timeout_ns = envSeconds("ZLWEBSERVER_KEEPALIVE_TIMEOUT_SECS", cfg.keepalive.idle_timeout_secs);
    self.cleanup_interval_ns = @as(i128, cfg.tuning.tcp_cleanup_interval_ms) * std.time.ns_per_ms;
    self.quic_cleanup_interval_ns = @as(i128, cfg.tuning.quic_cleanup_interval_ms) * std.time.ns_per_ms;
    self.idle_count = 0;
    self.active_count = std.atomic.Value(usize).init(0);
    self.hot.active_tcp_conns = 0;
    self.hot.cached_quic_has_deadline = true;
    self.hot.running = std.atomic.Value(bool).init(true);
    self.hot.udp_pending = std.atomic.Value(bool).init(false);
    self.hot.udp_check_tick = 0;
    self.hot.last_quic_mono_ns = 0;
    self.hot.assigned_udp_sub_rings_count = 0;
    self.last_cleanup = 0;
    self.last_quic_cleanup = 0;
    self.udp_transport = null;
    self.quic_engine = null;
    self.quic_tp_provider = null;
    self.quic_cert_provider = null;
    self.tls_cert_reload_seq = self.server_ctx.tlsCertReloadSeq();
    self.udp_peer_ring = null;
    self.udp_ingest_failed = 0;
    self.local_stats = .{};
    self.path_diag = .{};
}

/// HTTP/3 / QUIC 资源初始化。本函数内 errdefer 只清理本阶段部分资源，
/// 更早的 Worker 资源仍由 init 作用域的 errdefer 兜底。
fn initHttp3Resources(comptime Net: type, self: anytype, allocator: std.mem.Allocator, cpu_id: usize, quic_port: u16, max_concurrent_streams: u32, cfg: *const config.Config) !void {
    // HTTP/3 模式下初始化 QUIC UDP Transport 和 ngtcp2 Engine（仅在编译期开启且配置 enable_http3 时初始化）
    if (comptime build_options.http3) {
        if (cfg.enable_http3) {
            initUdpPeerRing(Net, self, allocator);
            errdefer if (self.udp_peer_ring) |pr| {
                pr.deinit(allocator);
                allocator.destroy(pr);
            };
            std.log.info("[WORKER_INIT] Worker {} initializing http3 quic_port={}", .{ cpu_id, quic_port });
            if (comptime build_options.enable_zlstack) {
                const tp_instance = try zlcore.quic.transport_provider.QuicTransportProvider.create(allocator);
                self.quic_tp_provider = tp_instance;
                self.udp_transport = zlcore.quic.transport.UdpTransport.initWithProvider(tp_instance.provider(), quic_port) catch |err| {
                    tp_instance.destroy();
                    self.quic_tp_provider = null;
                    std.log.err("[WORKER_INIT] Worker {} initWithProvider failed: {any}", .{ cpu_id, err });
                    return err;
                };
                std.log.info("[WORKER_INIT] Worker {} udp_transport created successfully! handle={}", .{ cpu_id, self.udp_transport.?.udp_handle });
            } else {
                self.udp_transport = try zlcore.quic.transport.UdpTransport.init(quic_port);
            }
            errdefer if (comptime build_options.enable_zlstack) {
                if (self.quic_tp_provider) |p| p.destroy();
            };
            errdefer if (self.udp_transport) |*t| t.deinit();

            if (self.udp_transport != null) {
                // 引擎选择已收敛到 zlcore 工厂：本处只把"配置 / 环境变量"映射为期望种类
                // (zlcore.quic.EngineKind)，native/hybrid 的编译期可用性判断与"hybrid 未链接
                // 则回退 native 并告警"全部交给 zlcore.quic.createEngine，has_ngtcp2_engine
                // 门控不再散落在 worker。
                // 拥塞控制算法：配置文件 quic_cc / quic_congestion_control，
                // 环境变量 ZLWEBSERVER_QUIC_CC (cubic|reno|bbr|bbr2|bbr3) 优先级更高。
                const quic_cc = resolveQuicCongestionControl(cfg);
                std.log.warn("[WORKER_INIT] QUIC congestion control: {s}", .{@tagName(quic_cc)});

                // 引擎种类偏好：仅当配置请求 hybrid 且环境未显式要求 native 时选 hybrid，否则 native。
                const want = resolveQuicEngineKind(cfg);

                const http3_adapter = @import("../protocol/http3/adapter.zig");
                // 注入 QUIC TLS 1.3 握手提供者（由 zlcore 实现，复用 TCP TLS 引擎原语）
                const ocsp_path: ?[]const u8 = if (cfg.tls.ocsp_file.len > 0) cfg.tls.ocsp_file else null;
                const hs_provider = try @import("quic_credentials.zig").createWithOcsp(allocator, cfg.tls.cert_file, cfg.tls.key_file, ocsp_path);
                const cert_provider_mod = @import("quic_cert_provider.zig");
                const wrapper = allocator.create(cert_provider_mod.SwappableProvider) catch |err| {
                    hs_provider.destroy();
                    return err;
                };
                wrapper.* = cert_provider_mod.SwappableProvider.init(allocator, hs_provider);
                wrapper.setCipherSuite(@import("../protocol/tls/tls_engine.zig").TlsEngine.parseCipherSuite(cfg.tls.cipher_suite));
                self.quic_cert_provider = wrapper;
                errdefer {
                    wrapper.deinit();
                    allocator.destroy(wrapper);
                    self.quic_cert_provider = null;
                }
                // per-site SNI：启动期装载站点证书；默认证书仍可 SIGHUP 热加载。
                for (cfg.sites.items) |site| {
                    if (site.cert_file.len == 0 or site.key_file.len == 0) continue;
                    const site_ocsp: ?[]const u8 = if (site.ocsp_file.len > 0) site.ocsp_file else null;
                    const site_provider = @import("quic_credentials.zig").createWithOcsp(allocator, site.cert_file, site.key_file, site_ocsp) catch |err| {
                        std.log.err("[WORKER_INIT] Worker {} site cert load failed host={s}: {any}", .{ cpu_id, site.host, err });
                        return err;
                    };
                    wrapper.addSite(site.host, site_provider, site.cert_file, site.key_file, site.ocsp_file) catch |err| {
                        site_provider.destroy();
                        return err;
                    };
                }
                // QUIC/HTTP3 mTLS：把 [tls].client_auth/client_ca_file 应用到默认与站点 provider。
                if (cfg.tls.client_auth_required) {
                    wrapper.setClientAuth(true, cfg.tls.client_ca_file) catch |err| {
                        std.log.err("[WORKER_INIT] Worker {} QUIC mTLS 配置失败: {any}", .{ cpu_id, err });
                        return err;
                    };
                }
                // QUIC 会话恢复/0-RTT：与 TCP/TLS 共用同一份 [tls] 0-RTT 开关。
                wrapper.setEarlyData(cfg.tls.enable_0rtt, cfg.tls.max_early_data);

                const quic_params = cfg.quic;
                const quic_cfg = zlcore.quic.config.QuicConfig{
                    .max_streams_bidi = max_concurrent_streams,
                    .max_streams_uni = max_concurrent_streams,
                    .idle_timeout_ms = quic_params.idle_timeout_ms,
                    .local_port = quic_port,
                    .initial_rtt_ms = quic_params.initial_rtt_ms,
                    .max_ack_delay_ms = quic_params.max_ack_delay_ms,
                    .ack_frequency = @intCast(quic_params.ack_frequency),
                    .enable_pacing = quic_params.enable_pacing,
                    .pacing_burst_packets = quic_params.pacing_burst_packets,
                    .initial_ptu = quic_params.initial_ptu,
                    .max_ptu = quic_params.max_ptu,
                    .max_connection_id_length = quic_cid_len,
                    .worker_id = @intCast(cpu_id % 256),
                    .congestion_control = quic_cc,
                };
                const dispatcher = zlcore.quic.engine.Http3Dispatcher{
                    .ctx = self.server_ctx,
                    .dispatch_fn = http3_adapter.Http3Adapter.dispatch,
                    .tunnel = .{
                        .on_data = http3_adapter.Http3Adapter.onTunnelData,
                        .on_end = http3_adapter.Http3Adapter.onTunnelEnd,
                        .on_reset = http3_adapter.Http3Adapter.onTunnelReset,
                    },
                };
                std.log.warn("[WORKER_INIT] Worker {} creating QUIC engine (want={s})...", .{ cpu_id, @tagName(want) });
                self.quic_engine = zlcore.quic.createEngine(allocator, quic_cfg, want, wrapper.provider(), dispatcher) catch |err| {
                    std.log.err("[WORKER_INIT] Worker {} createEngine failed: {any}", .{ cpu_id, err });
                    return err;
                };
                std.log.warn("[WORKER_INIT] Worker {} QUIC engine and Http3Adapter initialized successfully!", .{cpu_id});

                initQuicTxSlots(Net, self);
            }
        }
    }
}

/// 创建 Worker 间 UDP 数据报移交环。分配失败时保持 null（与既有降级语义一致）。
fn initUdpPeerRing(comptime Net: type, self: anytype, allocator: std.mem.Allocator) void {
    _ = Net;
    if (allocator.create(mpsc_queue.MpscQueue(zlcore.quic.transport.UdpDatagramView))) |pr| {
        if (mpsc_queue.MpscQueue(zlcore.quic.transport.UdpDatagramView).init(allocator, worker_base.WORKER_UDP_QUEUE_CAPACITY)) |q| {
            pr.* = q;
            self.udp_peer_ring = pr;
        } else |_| {
            allocator.destroy(pr);
            self.udp_peer_ring = null;
        }
    } else |_| {
        self.udp_peer_ring = null;
    }
}

/// 解析 QUIC 拥塞控制算法：环境变量 ZLWEBSERVER_QUIC_CC 优先于配置文件。
fn resolveQuicCongestionControl(cfg: *const config.Config) zlcore.quic.config.QuicConfig.CongestionControl {
    if (std.c.getenv("ZLWEBSERVER_QUIC_CC")) |env| {
        return zlcore.quic.config.QuicConfig.CongestionControl.parse(std.mem.span(env));
    }
    return zlcore.quic.config.QuicConfig.CongestionControl.parse(@tagName(cfg.quic_congestion_control));
}

/// 解析引擎种类偏好：仅当配置请求 hybrid 且环境未显式要求 native 时选 hybrid。
fn resolveQuicEngineKind(cfg: *const config.Config) zlcore.quic.EngineKind {
    const env_says_native = if (std.c.getenv("ZLWEBSERVER_QUIC_ENGINE")) |env|
        std.mem.eql(u8, std.mem.span(env), "native")
    else
        false;
    return if (cfg.quic_engine_type == .hybrid and !env_says_native) .hybrid else .native;
}

/// V2 出站槽位接线：优先使用 SHM 零拷贝缓冲；不可用则回退 Worker 持有的定长报文缓冲。
fn initQuicTxSlots(comptime Net: type, self: anytype) void {
    for (&self.quic_tx_slots, 0..) |*slot, i| {
        var buf: []u8 = &self.quic_tx_slot_buf[i];
        if (comptime @hasDecl(Net, "udpAllocTxBuffer")) {
            if (Net.udpAllocTxBuffer()) |shm_buf| {
                buf = shm_buf;
            }
        }
        slot.* = .{ .data = buf, .dst_addr = .{} };
    }
}

/// 代理槽池与诊断开关初始化（无分配、不可失败）。
fn initProxyState(comptime Net: type, self: anytype) void {
    _ = Net;
    // P2：外联槽池复位（ProxySlot 含原子字段，声明处不做数组字面量默认值）
    for (&self.proxy_slots) |*s| s.* = .{};
    self.proxy_pending_count = 0;
    // H2 流级代理 link 表：allocator.create 不套用字段默认值，必须显式复位，
    // 否则 h2_link_count 为未初始化值会让主循环直接遍历野指针。
    self.h2_link_count = 0;
    self.h2_links = [_]?*h2_proxy_mod.Link{null} ** worker_proxy_types_mod.proxy_slot_capacity;
    // H3 下游流级代理 link 表与 id 计数（同上显式复位）。
    self.h3_link_count = 0;
    self.h3_links = [_]?*@import("h3_proxy.zig").Link{null} ** worker_proxy_types_mod.proxy_slot_capacity;
    self.next_h3_link_id = 1;
    self.h3_up_count = 0;
    self.h3_up_tasks = [_]?*@import("worker_ops_upstream_h3.zig").Task{null} ** worker_proxy_types_mod.proxy_slot_capacity;
    self.h3_session_count = 0;
    self.h3_sessions = [_]?*@import("worker_ops_upstream_h3.zig").Session{null} ** @import("worker_ops_upstream_h3.zig").session_capacity;
    self.h3_session_gens = [_]u64{0} ** @import("worker_ops_upstream_h3.zig").session_capacity;
    // H2 回源复用连接池：同上，字段默认值不生效，逐个复位（in_use/sess 必须为空）。
    self.h2_session_count = 0;
    self.h2_sessions = [_]worker_proxy_types_mod.H2SessionEntry{.{}} ** worker_proxy_types_mod.h2_session_capacity;
    self.proxy_diag_enabled = std.c.getenv("ZWSPROXY_DIAG") != null;
    self.proxy_cache = @import("../handler/proxy_cache.zig").WorkerCache.init(self.allocator) catch null;
}

/// 销毁 Worker：释放所有资源池、队列、连接上下文
pub fn deinit(comptime Net: type, self: anytype) void {
    // Worker 退出前先刷出本地统计，避免低流量或提前停机时丢失完成计数
    self.local_stats.flush();
    @import("hot_counters.zig").flush();

    // 释放 HTTP/3 相关资源
    if (comptime build_options.http3) {
        if (comptime @hasDecl(Net, "udpReleaseTxBuffer")) {
            for (&self.quic_tx_slots, 0..) |*slot, i| {
                if (@intFromPtr(slot.data.ptr) != @intFromPtr(&self.quic_tx_slot_buf[i])) {
                    Net.udpReleaseTxBuffer(slot.data);
                    slot.data = &self.quic_tx_slot_buf[i];
                }
            }
        }
        if (self.udp_peer_ring) |pr| {
            // 关停时排空未消费的跨 worker 数据报并归还 SHM 租约。
            // shutdownWorkers 在 deinit 前已 join 全部 Worker 线程，此处无并发生产者。
            while (pr.pop()) |view_value| {
                var view = view_value;
                view.release();
            }
            pr.deinit(self.allocator);
            self.allocator.destroy(pr);
            self.udp_peer_ring = null;
        }
        if (self.udp_transport) |*t| t.deinit();
        if (self.quic_engine) |e| e.deinit();
        if (self.quic_cert_provider) |p| {
            p.deinit();
            self.allocator.destroy(p);
            self.quic_cert_provider = null;
        }
        if (comptime build_options.enable_zlstack) {
            if (self.quic_tp_provider) |p| p.destroy();
        }
    }
    // 释放 H3 上游任务与会话池（先释放会话内的交换，再销毁会话）
    for (self.h3_up_tasks[0..self.h3_up_count]) |maybe_task| {
        if (maybe_task) |task| {
            if (task.exchange) |ex| {
                if (task.session) |s| s.releaseExchange(ex);
            }
            task.out.deinit(task.allocator);
            task.allocator.destroy(task);
        }
    }
    self.h3_up_count = 0;
    for (&self.h3_sessions) |*slot| {
        if (slot.*) |s| s.destroy();
        slot.* = null;
    }
    self.h3_session_count = 0;
    // 遍历释放所有连接的缓冲区池和上下文
    var it = self.conn_map.iterator();
    while (it.next()) |kv| {
        const ctx = kv.value_ptr.*;
        self.rx_pool.release(ctx.rx_buffer);
        self.tx_pool.release(ctx.tx_buffer);
        ctx.deinit();
        self.allocator.destroy(ctx);
    }
    self.conn_map.deinit();
    if (self.proxy_cache) |cache| {
        cache.deinit();
        self.proxy_cache = null;
    }
    // P2-fix: 归还并 munmap 收发缓冲区池（否则每 worker 数十 MB mmap 常驻泄漏）
    self.rx_pool.deinit();
    self.tx_pool.deinit();
    self.expired_conns.deinit(self.allocator);
    self.tcp_pool.deinit(self.allocator);
    self.task_queue.deinit(self.allocator);
    self.allocator.destroy(self.task_queue);
    self.allocator.destroy(self.send_queue);
    self.allocator.destroy(self);
}
