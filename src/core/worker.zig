//! Worker 线程核心模块。
// ============================================================================
// Worker 线程核心模块 (Worker Thread)
//
// 架构设计：
// - 每个 Worker 绑定一个 CPU 核心，通过 pthread 亲和性实现独占调度
// - 运行独立的事件循环，从 zlstack 的事件队列中收割完成事件
//
// 资源管理：
// - 管理连接池（TCP）、会话池（QUIC）、缓冲区池（RX/TX）等资源
// - 使用 conn_map 哈希表维护连接 ID 到请求上下文的映射
//
// 核心循环流程：
// 1. 从 event_loop.reap() 收割完成事件
// 2. 根据事件类型分发处理：
//    - accept_ready → 接受新连接，支持跨 Worker 分配
//    - recv_ready   → 读取数据并驱动 HTTP Pipeline
//    - send_ready   → 继续发送待响应的数据
//    - connected    → 记录活跃时间并处理连接
//    - closed       → 释放连接资源并关闭
//    - err          → 关闭异常连接
// 3. 从 task_queue 获取跨 Worker 任务
// 4. 支持 Worker 间任务窃取（Task Stealing）优化负载均衡
// 5. 批量刷新发送队列（send_queue）
// 6. 定期清理过期连接（cleanupTimeouts）
//
// HTTP/3 支持：
// - 当 build_options.http3 启用时，额外管理 UDP Transport 和 ngtcp2 Engine
// - 处理 UDP 数据包接收并驱动 QUIC 协议栈
// ============================================================================
const std = @import("std");
const port_defaults = @import("port_defaults.zig");
const server_context = @import("server_context.zig");
const el = @import("event_loop.zig");
const conn_pool = @import("conn_pool.zig");
const buffer_pool = @import("buffer_pool.zig");
const ring = @import("../utils/ring_buffer.zig");
const socket_traits = @import("zlcore").traits.socket;
const zlcore = @import("zlcore");
const ctx_mod = @import("../pipeline/context.zig");
const pl = @import("../pipeline/pipeline.zig");
const metrics = @import("../filter/metrics.zig");
const shared = @import("shared_state.zig");
const time_util = @import("../utils/time.zig");
const mpsc_queue = @import("../utils/mpsc_queue.zig");
/// 单轮批量刷新请求/上下文槽位数（-Dworker-flush-batch）。
const FLUSH_BATCH_CAPACITY: usize = build_options.worker_flush_batch;
/// 单轮事件收割批大小。
const EVENT_BATCH_CAPACITY: usize = 512; // allow-hardcoded: 固定批量
/// 单调时钟刷新节拍：每 128 轮刷新一次。
const CLOCK_REFRESH_STRIDE: usize = 128;
/// 长空闲轮次阈值：超过后每轮刷新单调时钟。
const CLOCK_REFRESH_IDLE_THRESHOLD: usize = 2048; // allow-hardcoded: 调度节拍
/// 单次批量收包的视图槽位数，需 >= QUIC UdpTransport 内部上界；多出的槽位由 recvBatch 夹住。
const UDP_RECV_BATCH = 64;
/// V2 出站批处理：pollTransmit 每轮最多产出的数据报槽位数（≤ native tx_offered[256]，
/// 与 UDP_RECV_BATCH 对齐）。drainQuicTx 循环拉取直至单轮产出为 0，故本值只影响每轮批量、
/// 不影响正确性。
const QUIC_TX_BATCH = 64;
/// 单个出站槽位缓冲字节数：须 ≥ native 报文上界(1500) 且 ≥ ngtcp2 writePacket 下限(1200)，
/// 否则 native pollTransmit 会因 pkt.len > slot.data.len 断流（数据滞留待发队列）。
const QUIC_TX_MTU = port_defaults.max_quic_tx_payload;
const build_options = @import("build_options");
const tls_engine_mod = @import("../protocol/tls/tls_engine.zig");
const proxy_mod = @import("../handler/proxy.zig");
const config = @import("config.zig");
/// 未应用 [tuning] 时的清理节拍兜底值，与配置结构体默认值保持单源。
const tuning_defaults = config.TuningConfig{};
const trace = @import("trace.zig");

// ============================================================================
// Phase 1 拆分（2026-10-29）：不依赖 Worker 实例的纯函数 / DTO / 全局状态
// 已外提为独立模块，此处以 pub re-export 保持既有引用路径不变
// （main.zig / filter/metrics.zig / core/worker_test.zig 均按 worker_mod.* 取用）。
// ============================================================================
const accept_dispatch = @import("accept_dispatch.zig");
const ops_send = @import("worker_ops_send.zig");
const ops_proxy = @import("worker_ops_proxy.zig");
const ops_proxy_h2 = @import("worker_ops_proxy_h2.zig");
const ops_accept = @import("worker_ops_accept.zig");
const ops_lifecycle = @import("worker_ops_lifecycle.zig");
const ops_init = @import("worker_ops_init.zig");
const ops_udp = @import("worker_ops_udp.zig");
const worker_stats_mod = @import("worker_stats.zig");
const worker_base = @import("worker_base.zig");
const worker_bridge_mod = @import("worker_bridge.zig");
const worker_proxy_types_mod = @import("worker_proxy_types.zig");
const h2_proxy_mod = @import("h2_proxy.zig");
const proxy_cache_mod = @import("../handler/proxy_cache.zig");
const h3_proxy_mod = @import("h3_proxy.zig");
const ops_h3_proxy = @import("worker_ops_h3_proxy.zig");
const ops_h3_upstream = @import("worker_ops_h3_upstream.zig");
const h3_proxy_hook = @import("h3_proxy_hook.zig");
const swallowed = @import("swallowed.zig");
/// 2026-12-05 拆分：事件分发 / 空闲等待 / 维护与 QUIC 驱动外提为独立模块。
const dispatch = @import("worker_dispatch.zig");
const wait_mod = @import("worker_wait.zig");
const worker_quic = @import("worker_quic.zig");

pub const targetWorkerForAcceptedConn = accept_dispatch.targetWorkerForAcceptedConn;
pub const targetWorkerForAcceptedConnWithNet = accept_dispatch.targetWorkerForAcceptedConnWithNet;
pub const advanceEventLoopIfHot = accept_dispatch.advanceEventLoopIfHot;
pub const TimedConn = accept_dispatch.TimedConn;
pub const timeoutLessThan = accept_dispatch.timeoutLessThan;

pub const LocalStats = worker_stats_mod.LocalStats;
pub const WorkerPathDiag = worker_stats_mod.WorkerPathDiag;
/// QUIC DCID 首字节可寻址的 worker 数上限（与 worker_ops_udp 的 u8 编码一致）。
pub const max_routable_workers = ops_udp.max_routable_workers;
/// 服务端 Connection ID 长度：QuicConfig 构造与短头路由门槛的唯一来源。
pub const quic_cid_len = ops_init.quic_cid_len;

pub const bridge_idle_ns_default = worker_bridge_mod.bridge_idle_ns_default;
pub const effectiveIdleNs = worker_bridge_mod.effectiveIdleNs;
pub const shouldCascadePeer = worker_bridge_mod.shouldCascadePeer;
pub const bridgeForward = worker_bridge_mod.bridgeForward;

pub const proxy_slot_capacity = worker_proxy_types_mod.proxy_slot_capacity;
pub const ProxySlot = worker_proxy_types_mod.ProxySlot;
pub const ProxyPendingEntry = worker_proxy_types_mod.ProxyPendingEntry;

/// Phase 8 / Task 12.5 埋点：pipeline per-worker 请求分布的线程标识。
/// 定义下沉到叶子模块 worker_base.zig（metrics 直接读取，避免循环 import）；
/// 本文件仅负责写入，重复定义会静默失效。
pub const WORKER_BUFFER_POOL_SIZE: usize = worker_base.WORKER_BUFFER_POOL_SIZE;

// QUIC 引擎已抽象为 zlcore.quic.engine.QuicEngineV2（热路径 VTable）：worker 只持抽象句柄，
// 具体 native / hybrid 引擎由 zlcore 工厂（zlcore.quic.createEngine）在构造期选定并接线
// provider/dispatcher。原 union 分发与散落的 has_ngtcp2_engine comptime 门控已收敛到工厂一处。
const QuicEngineV2 = zlcore.quic.engine.QuicEngineV2;

/// Worker 泛型结构体，Net 为底层 Socket 实现（posix_socket / zlink）
/// 桥正确性纯函数与代理槽 DTO 见 worker_bridge.zig / worker_proxy_types.zig
/// （Phase 1 拆分 2026-10-29；本文件以 pub re-export 暴露，调用点不变）。
pub fn Worker(comptime Net: type) type {
    return struct {
        /// Phase 42 绝对优化：L1 Cache Line 0 (0..64B) 独立封装
        /// 彻底消除 Zig 编译器按 alignment/size 字段重排导致的高频标量落入 157KB~316KB 深渊
        pub const HotState = struct {
            /// 活跃 TCP 连接计数（置于首部 offset 0，消除循环中高频跨行探测）
            active_tcp_conns: usize = 0,
            /// 专属 SHM UDP 子环计数 (8B)
            assigned_udp_sub_rings_count: usize = 0,
            /// 上次采样的 QUIC 单调时钟 (8B, ns)
            last_quic_mono_ns: u64 = 0,
            /// 缓存当前 Worker 关联的专属 SHM UDP 子环指针（最多 4 个，32B）
            assigned_udp_sub_rings: [zlcore.zabi.shm_pool.MAX_SHM_SHARDS]?*const zlcore.zabi.shm_pool.ShmSubRing = [_]?*const zlcore.zabi.shm_pool.ShmSubRing{null} ** zlcore.zabi.shm_pool.MAX_SHM_SHARDS,
            /// UDP 快速检查周期计数器 (4B)（P2-3）
            udp_check_tick: u32 = 0,
            /// 缓存活跃 QUIC 连接存在 deadline 标志，避免空闲自旋时每轮穿透虚函数 (1B)
            cached_quic_has_deadline: bool = true,
            /// Worker 运行标志（设为 false 时退出主循环） (1B)
            running: std.atomic.Value(bool) = std.atomic.Value(bool).init(true),
            /// UDP 报文待处理指示（避免 HTTP/1.1 或空闲时无谓轮询 16 个 SHM sub-ring） (1B)（P2-3）
            udp_pending: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
            /// 1B 填充对齐 64 字节
            _pad: u8 = 0,
        };

        /// L1 Cache Line 0 绝对驻留
        hot: HotState align(64) = .{},

        // ============================================================================
        // 核心控制面与状态 (指针、时间戳、配置、连接表)
        // ============================================================================
        /// 绑定的 CPU 核心编号
        cpu_id: usize,
        /// 内存分配器
        allocator: std.mem.Allocator,
        /// TCP 监听端口
        port: u16,
        /// QUIC 监听端口
        quic_port: u16,
        /// 最大并发 QUIC 流数
        max_concurrent_streams: u32,
        /// 总 Worker 数量
        worker_count: u16 = 1,
        /// QUIC UDP Transport（HTTP/3 时启用）
        udp_transport: ?zlcore.quic.transport.UdpTransport = null,
        /// QUIC 协议引擎（抽象驱动句柄，具体引擎由 zlcore 工厂选定）
        quic_engine: ?QuicEngineV2 = null,
        quic_tp_provider: if (build_options.enable_zlstack) ?*zlcore.quic.transport_provider.QuicTransportProvider else ?*anyopaque = null,
        /// QUIC 握手提供者稳定外壳：证书热加载只替换内部凭据，不重建引擎。
        quic_cert_provider: ?*@import("quic_cert_provider.zig").SwappableProvider = null,
        /// 已应用的证书热加载代际（Worker 本地缓存）。
        tls_cert_reload_seq: u64 = 0,
        /// drain 路径 ingest 硬故障累计计数（首发与每 1024 次告警一次）
        udp_ingest_failed: u64 = 0,
        /// 跨 Worker 对等分发无锁环形队列（UDP/QUIC 数据报在 Worker 间高效派发，多生产单消费）
        udp_peer_ring: ?*mpsc_queue.MpscQueue(zlcore.quic.transport.UdpDatagramView) = null,

        // ============================================================================
        // 运行状态
        // ============================================================================
        /// 上次清理过期连接的时间戳
        last_cleanup: i128 = 0,
        /// 上次清理 QUIC 超时连接的时间戳
        last_quic_cleanup: i128 = 0,
        /// Single-Tick 时钟折叠缓存 (Clock Folding Epoch)（P1-opt）
        loop_mono_ns: u64 = 0,
        loop_mono_iter: usize = std.math.maxInt(usize),
        current_loop_now: i128 = 0,
        /// 上次 QUIC TX 观测诊断转储时间戳（B5：每秒一次，进程级 offer/commit/pacing/cwnd 计数）
        last_quic_tx_diag_ns: i128 = 0,
        /// 连接空闲超时（默认 10 秒，可通过环境变量 ZLWEBSERVER_IDLE_TIMEOUT_SECS 配置）
        idle_timeout_ns: i128 = @as(i128, config.default_keepalive_idle_timeout_secs) * std.time.ns_per_s,
        /// 代理/桥接态诊断（ZWSPROXY_DIAG=1）：每秒转储桥接态连接的内部状态。
        proxy_diag_enabled: bool = false,
        last_proxy_diag_ns: i128 = 0,
        /// 单连接最大请求数（唯一每连接上限；0=不限制）
        keepalive_max_requests: u32 = 0,
        /// Keep-Alive 超时时间（启动期由同一 keepalive 配置键注入）
        keepalive_timeout_ns: i128 = @as(i128, config.default_keepalive_idle_timeout_secs) * std.time.ns_per_s,
        /// TCP 超时清理节拍（[tuning].tcp_cleanup_interval_ms 注入）
        cleanup_interval_ns: i128 = @as(i128, tuning_defaults.tcp_cleanup_interval_ms) * std.time.ns_per_ms,
        /// QUIC 到期清理节拍（[tuning].quic_cleanup_interval_ms 注入）
        quic_cleanup_interval_ns: i128 = @as(i128, tuning_defaults.quic_cleanup_interval_ms) * std.time.ns_per_ms,
        /// 本 Worker 使用的服务上下文；默认进程级，可注入独立实例。
        server_ctx: *server_context.ServerContext = &server_context.global,
        /// 空闲轮数计数
        idle_count: usize = 0,
        /// 当前活跃连接数（原子计数器）
        active_count: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),

        // ============================================================================
        // 跨 Worker 通信队列
        // ============================================================================
        /// 任务输入队列（接受新连接、跨 Worker 移交）——多生产者单消费者
        task_queue: *mpsc_queue.MpscQueue(u64),
        /// 发送队列（批量 flush 待发送的响应）——单线程本地使用，保持 SPSC
        send_queue: *ring.SpscRing(u64, WORKER_BUFFER_POOL_SIZE),

        // ============================================================================
        // 连接映射
        // ============================================================================
        /// 连接 ID → RequestContext 的映射表
        conn_map: std.AutoHashMap(u64, *ctx_mod.RequestContext),
        /// 4 层分级时间轮（256 槽位/层，O(1) 级联与单步 tick 驱动）
        timer_wheel: zlcore.timer_wheel.TimerWheel,
        /// 到期连接临时收集列表
        expired_conns: std.ArrayListUnmanaged(u64) = .empty,
        /// Worker 最大连接上限
        max_conns_per_worker: usize = WORKER_BUFFER_POOL_SIZE,

        // ============================================================================
        // 资源池句柄与统计
        // ============================================================================
        /// TCP 连接池
        tcp_pool: conn_pool.TcpConnPool(ctx_mod.RequestContext),
        /// 线程本地性能计数器，减少全局原子操作竞争
        local_stats: LocalStats = .{},
        /// 每个 worker 的事件/流水线路径诊断。
        path_diag: WorkerPathDiag = .{},

        // ============================================================================
        // 尾部大尺寸缓冲区池与 scratch 数组 (远离 L1 缓存行)
        // ============================================================================
        /// 事件循环实例（对 Net.waitOn/reapOn 的封装）
        event_loop: el.EventLoop(Net),
        /// 接收缓冲区池（4KB 每块，16384 块，7 个 Worker 合计支持 114k+ 高并发）
        rx_pool: buffer_pool.BufferPool(worker_base.WORKER_IO_BUFFER_SIZE, WORKER_BUFFER_POOL_SIZE),
        /// 发送缓冲区池（4KB 每块，16384 块，7 个 Worker 合计支持 114k+ 高并发）
        tx_pool: buffer_pool.BufferPool(worker_base.WORKER_IO_BUFFER_SIZE, WORKER_BUFFER_POOL_SIZE),
        /// 批量 flush 发送请求（避免 Debug 模式 0xAA 毒药 memset）
        flush_reqs: [FLUSH_BATCH_CAPACITY]socket_traits.SendRequest = undefined,
        /// 批量 flush 对应的上下文指针
        flush_ctxs: [FLUSH_BATCH_CAPACITY]*ctx_mod.RequestContext = undefined,
        /// 代理槽池与 pending 队列
        proxy_slots: [proxy_slot_capacity]ProxySlot = undefined,
        proxy_pending: [proxy_slot_capacity]ProxyPendingEntry = undefined,
        proxy_pending_count: usize = 0,
        /// 每 Worker 独立的有界内存代理缓存（无跨核锁；初始化失败为 null 表示禁用）。
        proxy_cache: ?*proxy_cache_mod.WorkerCache = null,
        /// H2 下游流级代理 link（每轮 serviceH2Proxy 遍历；swap-remove 维护）
        h2_links: [proxy_slot_capacity]?*h2_proxy_mod.Link = [_]?*h2_proxy_mod.Link{null} ** proxy_slot_capacity,
        h2_link_count: usize = 0,
        /// H3 下游流级代理 link（每轮 serviceH3Proxy 遍历；swap-remove 维护）
        h3_links: [proxy_slot_capacity]?*h3_proxy_mod.Link = [_]?*h3_proxy_mod.Link{null} ** proxy_slot_capacity,
        h3_link_count: usize = 0,
        next_h3_link_id: u64 = 1,
        /// H3/QUIC 上游回源任务（非阻塞 UDP 客户端；每轮 serviceH3Upstream 驱动）
        h3_up_tasks: [proxy_slot_capacity]?*ops_h3_upstream.Task = [_]?*ops_h3_upstream.Task{null} ** proxy_slot_capacity,
        h3_up_count: usize = 0,
        /// H3/QUIC 上游回源会话池（多流共享一条 QUIC 连接；仅 worker 线程访问）
        h3_sessions: [ops_h3_upstream.session_capacity]?*ops_h3_upstream.Session = [_]?*ops_h3_upstream.Session{null} ** ops_h3_upstream.session_capacity,
        h3_session_gens: [ops_h3_upstream.session_capacity]u64 = [_]u64{0} ** ops_h3_upstream.session_capacity,
        h3_session_count: usize = 0,
        h3_tickets: [ops_h3_upstream.ticket_capacity]ops_h3_upstream.TicketEntry = [_]ops_h3_upstream.TicketEntry{.{}} ** ops_h3_upstream.ticket_capacity,
        h3_ticket_next: usize = 0,
        /// H2 回源复用连接池（多流共享一条上游连接；仅 worker 线程访问）
        h2_sessions: [worker_proxy_types_mod.h2_session_capacity]worker_proxy_types_mod.H2SessionEntry = [_]worker_proxy_types_mod.H2SessionEntry{.{}} ** worker_proxy_types_mod.h2_session_capacity,
        h2_session_count: usize = 0,
        /// 预分配 UDP 批量接收视图缓冲 (~11KB)
        udp_recv_views: [UDP_RECV_BATCH]zlcore.quic.transport.UdpDatagramView = undefined,
        /// V2 出站槽位描述符 (~3KB)
        quic_tx_slots: [QUIC_TX_BATCH]zlcore.quic.engine.TransmitDatagram = undefined,
        /// quic_tx_slot_buf 的背靠定长报文缓冲 (~96KB)
        quic_tx_slot_buf: [QUIC_TX_BATCH][QUIC_TX_MTU]u8 = undefined,

        const Self = @This();

        comptime {
            if (@sizeOf(HotState) != 64) {
                @compileError(std.fmt.comptimePrint("HotState size is {} (expected 64)", .{@sizeOf(HotState)}));
            }
            if (@offsetOf(Self, "hot") != 0) {
                @compileError(std.fmt.comptimePrint("hot offset is {} (expected 0)", .{@offsetOf(Self, "hot")}));
            }
        }

        pub inline fn hasActiveTcpConns(self: *const Self) bool {
            return self.hot.active_tcp_conns > 0;
        }

        pub inline fn getMonoTimeNs(self: *Self, loop_iter: usize) u64 {
            if (self.loop_mono_iter != loop_iter) {
                self.loop_mono_iter = loop_iter;
                self.loop_mono_ns = time_util.monotonicNowNs();
                self.hot.last_quic_mono_ns = self.loop_mono_ns;
            }
            return self.loop_mono_ns;
        }

        /// Phase 2 拆分：实现见 worker_ops_init.zig
        pub fn readStatsErased(opaque_ptr: *const anyopaque) @import("../filter/metrics.zig").WorkerStats {
            return ops_init.readStatsErased(Net, Self, opaque_ptr);
        }

        /// Phase 2 拆分：实现见 worker_ops_init.zig
        fn detectWorkerNumaNode() u32 {
            return ops_init.detectWorkerNumaNode();
        }

        /// Phase 2 拆分：实现见 worker_ops_init.zig
        pub fn init(allocator: std.mem.Allocator, cpu_id: usize, capacity: usize, port: u16, quic_port: u16, max_concurrent_streams: u32, cfg: *const config.Config, server_ctx: *server_context.ServerContext) !*Self {
            return ops_init.init(Net, Self, allocator, cpu_id, capacity, port, quic_port, max_concurrent_streams, cfg, server_ctx);
        }

        /// Worker 主入口：设置 CPU 亲和性，注册到 zlstack，进入事件循环
        /// 巨型函数拆分（2026-10-27）：主循环保留于 run，各阶段按自包含边界提取为
        /// 同文件方法（数据面热路径不跨文件约定）；每轮节拍（while self.hot.running /
        /// loop_iter / now 刷新 / has_event 判定）逐句未动，事件分发 for 循环整体搬入。
        pub fn run(self: *Self) !void {
            // 绑定线程本地缓存句柄（H3 适配器无 RequestContext 时按线程取缓存）。
            @import("../handler/proxy_cache.zig").setThreadCache(self.proxy_cache);
            try self.startup();

            var idle_count: usize = 0;
            // P0-PERF 2026-08-01: now 每轮循环调用 nanoTimestamp（vDSO 仍有
            // 调用开销，perf 实测 Worker.run 下 clock_gettime 占 ~19% CPU）。
            // now 仅用于 last_active 更新（1ms 精度足够）与 10ms cleanup 判定，
            // 每 128 轮刷新一次（忙轮询 ~1M 轮/s 时即 ~128µs 精度）。
            var loop_iter: usize = 0;
            // P0-PERF 2026-08-31: busy 控制面轮次计数。decouple 模式下 accept
            // 循环只在 waitOn 中执行，而 waitOn 仅在 !has_event（空闲）分支被调用；
            // 事件密集时 worker 从不调用 waitOn，导致 accept_ready 无人处理、
            // 新连接无法建立（1000 并发只建立 504 连接）。修复：busy 时每
            // control_busy_poll_interval 轮调用一次非阻塞 wait(0) 驱动控制面。
            var busy_control_iter: usize = 0;
            var now: i128 = @intCast(time_util.nanoTimestamp());
            // 将批次存储放在热循环之外。Debug 构建下，
            // 在每次迭代内声明这个 512 事件数组会导致
            // reapBatch 前的大块栈 memset，即使 reapBatch 只
            // 写入返回的前缀。
            var ev_batch: [EVENT_BATCH_CAPACITY]socket_traits.SocketEvent = undefined;
            // ============================================================================
            // 核心事件循环
            // ============================================================================
            while (self.hot.running.load(.monotonic)) {
                loop_iter +%= 1;
                if ((loop_iter & (CLOCK_REFRESH_STRIDE - 1)) == 0 or idle_count >= CLOCK_REFRESH_IDLE_THRESHOLD) now = @intCast(time_util.nanoTimestamp());
                self.current_loop_now = now;
                // 事件收割与跨 Worker 任务检查门控：有活跃 TCP 连接、HTTP/3 UDP 传输
                // 或每 64 轮周期检查时推进（屏蔽每轮原子检查 hasPendingAccepts）。
                // UDP 传输存在时必须每轮收割 epoll：否则纯 H3 只能靠空 recvmmsg
                // 盲轮询，既无法及时驱动握手，又让每个 loop 白付一次 recvmsg 安全钩子。
                const needs_udp_events = self.udp_transport != null and
                    (comptime !@hasDecl(Net, "udpWorkerSubRingHasPending"));
                const should_check_tcp = self.hasActiveTcpConns() or needs_udp_events or ((loop_iter & 63) == 0);
                var has_event = if (should_check_tcp and !self.task_queue.isEmpty()) self.drain_task_queue(now) else false;

                // ============================================================================
                // 阶段 2: 批量收割就绪事件
                // ============================================================================
                // 1. 优先极速收割 UDP / HTTP/3 数据包（0 节流等待）
                if (self.drainUdpPackets(loop_iter)) {
                    has_event = true;
                    idle_count = 0;
                }

                // 2. TCP 事件收割：当有活跃 TCP 连接、待决 accept 或每 64 轮周期检查时才收割，消除纯 UDP 流量下 3.8% 的无效 reapOnBatch 堆栈
                var n_events: usize = 0;
                if (should_check_tcp) {
                    n_events = self.event_loop.reapBatch(&ev_batch);
                    if (n_events > 0) {
                        has_event = true;
                        idle_count = 0;
                        if ((loop_iter & 127) != 0) {
                            now = @intCast(time_util.nanoTimestamp());
                            self.current_loop_now = now;
                        }
                        self.handle_event_batch(ev_batch[0..n_events], now, loop_iter);
                    }
                }

                // Multi-I/O 对等 Reactor: 所有 Worker 均为对等 Reactor，
                // 由各自独立的 waitOn 分区驱动网络 Shard 与事件队列。

                // ============================================================================
                // P4: 后端本地 pending 外联推进（posix 事件驱动收敛；zlstack 适配器无此声明，outgoing drain 已覆盖等价职责）
                // ============================================================================
                if (comptime @hasDecl(Net, "serviceConnects")) Net.serviceConnects();

                // ============================================================================
                // P2: 外联完成/超时驱动（pending 常态为空，O(1) 短路）
                // ============================================================================
                if (self.proxy_pending_count > 0) self.serviceProxyConnects(now);

                // ============================================================================
                // H2 下游流级代理推进（Link 常态为空，O(1) 短路）
                // ============================================================================
                if (self.h2_link_count > 0) self.serviceH2Proxy(now);

                // H3 下游流级代理推进（Link 常态为空，O(1) 短路）
                if (self.h3_link_count > 0) self.serviceH3Proxy(now);

                // H3/QUIC 上游回源任务推进（常态为空，O(1) 短路）
                if (self.h3_up_count > 0 or self.h3_session_count > 0) ops_h3_upstream.service(Net, self, self.getMonoTimeNs(loop_iter));

                // ============================================================================
                // H2 回源复用连接推进（空闲回收/卡死超时/坏连接收敛；常态为空，O(1) 短路）
                // ============================================================================
                if (self.h2_session_count > 0) self.serviceH2Sessions(now);

                // ============================================================================
                // 阶段 3: 仅在发生 TCP 就绪事件时推进 TCP Reactor
                // ============================================================================
                if (n_events > 0) {
                    advanceEventLoopIfHot(Net, &self.event_loop, true, &idle_count);
                }

                // ============================================================================
                // 阶段 4: 批量发送响应
                // ============================================================================
                if (comptime build_options.http1 or build_options.http2) {
                    if (self.hasActiveTcpConns() and self.send_queue.count() > 0) {
                        self.flushSendQueue();
                    }
                }
                if (comptime @hasDecl(Net, "flushPendingTxNotify")) {
                    Net.flushPendingTxNotify();
                }

                // ============================================================================
                // 阶段 5: 等待或让步
                // ============================================================================
                if (self.wait_for_events(has_event, &idle_count, &busy_control_iter, loop_iter) == .cont) continue;

                // ============================================================================
                // 阶段 6/7: 超时清理 / 计数器刷新 / 代理诊断 / QUIC 重传驱动
                // ============================================================================
                self.service_maintenance(now, &idle_count, &has_event, loop_iter);
            }
        }

        /// 启动前言（P2 巨型函数拆分 2026-10-27）：pipeline 线程标识、CPU 亲和、
        /// zlstack Worker 注册、首次 waitOn 等一次性初始化，原 run() 前言逐行搬入，
        /// 无任何控制流逃逸（try 传播语义不变）。
        fn startup(self: *Self) !void {
            std.log.info("[Worker {}] run: entering startup", .{self.cpu_id});

            // Phase 8 / Task 12.5 埋点：pipeline per-worker 请求分布的线程标识。
            worker_base.pipeline_worker_index = self.cpu_id;

            // 在 decouple 与 zlcore UDP 中设置线程本地 worker ID
            const decouple = @import("decouple.zig");
            if (comptime @hasDecl(decouple.decouple_state, "tl_worker_id")) {
                decouple.decouple_state.tl_worker_id = @intCast(self.cpu_id);
            }
            if (comptime @hasDecl(zlcore.protocols.udp, "setThreadWorkerInfo")) {
                zlcore.protocols.udp.setThreadWorkerInfo(@intCast(self.cpu_id), self.worker_count);
            } else {
                zlcore.protocols.udp.setThreadWorkerId(@intCast(self.cpu_id));
            }
            // 设置 IPC 诊断线程标记
            if (comptime @hasDecl(Net, "setThreadTag")) {
                var tag_buf: [16]u8 = undefined;
                const tag = std.fmt.bufPrint(&tag_buf, "w{d}", .{self.cpu_id}) catch "w?";
                Net.setThreadTag(tag);
            }
            // 安装 H3 下游代理线程本地宿主钩子（dispatcher 同步调用时找到当前 Worker）。
            if (comptime build_options.http3) {
                h3_proxy_hook.install(.{
                    .server_ctx = self.server_ctx,
                    .worker = @ptrCast(self),
                    .enqueue = &h3EnqueueTrampoline,
                    .tunnel_data = &h3TunnelDataTrampoline,
                    .tunnel_end = &h3TunnelEndTrampoline,
                    .tunnel_reset = &h3TunnelResetTrampoline,
                });
            }

            // 确保后端已初始化（zlstack UDS 连接、共享内存池）
            if (comptime @hasDecl(Net, "initRuntime")) {
                const ret_ty = @typeInfo(@TypeOf(Net.initRuntime)).@"fn".return_type orelse @TypeOf(void);
                if (@typeInfo(ret_ty) == .error_union) {
                    Net.initRuntime() catch {
                        swallowed.note(.runtime_init);
                    };
                } else {
                    Net.initRuntime();
                }
            }

            // 预缓存 Worker 专属 SHM UDP 子环直接指针
            if (comptime @hasDecl(Net, "getUdpSubRing")) {
                const w_step: usize = if (self.worker_count > 0) @min(@as(usize, self.worker_count), zlcore.zabi.shm_pool.MAX_SHM_SHARDS) else zlcore.zabi.shm_pool.MAX_SHM_SHARDS;
                var s = @as(usize, self.cpu_id);
                self.hot.assigned_udp_sub_rings_count = 0;
                while (s < zlcore.zabi.shm_pool.MAX_SHM_SHARDS) : (s += w_step) {
                    if (Net.getUdpSubRing(s)) |sr| {
                        self.hot.assigned_udp_sub_rings[self.hot.assigned_udp_sub_rings_count] = sr;
                        self.hot.assigned_udp_sub_rings_count += 1;
                    }
                }
            }

            // Step 1: 绑定当前线程到指定 CPU 核心（必须在 initRuntime 之后调用）
            try self.setAffinity();
            std.log.info("[Worker {}] run: affinity set", .{self.cpu_id});

            // Step 2: 绑定核心后探测其精确 NUMA 节点，并向 zlstack 注册此 Worker
            const numa_node = detectWorkerNumaNode();
            std.log.info("[Worker {}] run: registering worker numa_node={}", .{ self.cpu_id, numa_node });
            const queue_id = Net.registerWorker(.{
                .worker_id = @intCast(self.cpu_id),
                .numa_node = numa_node,
                .cpu_id = @intCast(self.cpu_id),
            }) catch @as(u32, @intCast(self.cpu_id));

            std.log.info("Worker.run: cpu={} queue={} numa={} registered", .{ self.cpu_id, queue_id, numa_node });

            // UDP fd 在 init 阶段由主线程创建并注册到主线程 epoll；registerWorker
            // 新建了本 Worker 的 epoll，必须把本 Worker 的 UDP fd 迁移注册过来，
            // 否则纯 H3 收包事件永远无法从 worker epoll 上报。
            if (comptime @hasDecl(Net, "getThreadEpoll")) {
                if (self.udp_transport) |tr| {
                    // 仅内置 POSIX UDP（provider == null）的 handle 是裸 fd；
                    // zlstack 注入的 provider handle 不能当作 epoll fd 注册。
                    if (tr.provider == null) {
                        const epfd = Net.getThreadEpoll();
                        if (epfd != -1) {
                            var uev = std.os.linux.epoll_event{
                                .events = std.os.linux.EPOLL.IN | std.os.linux.EPOLL.PRI,
                                .data = .{ .u64 = tr.udp_handle },
                            };
                            _ = std.os.linux.epoll_ctl(epfd, std.os.linux.EPOLL.CTL_ADD, @intCast(tr.udp_handle), &uev);
                        }
                    }
                }
            }

            // Step 3: 首次等待事件就绪（初始化事件队列绑定）
            std.log.info("[Worker {}] run: initial waitOn", .{self.cpu_id});
            _ = try Net.waitOn(@intCast(self.cpu_id), 0);
            std.log.info("[Worker {}] run: initial waitOn done", .{self.cpu_id});
            std.log.info("[Worker {}] 启动核心循环...", .{self.cpu_id});
        }

        /// Phase 4 拆分：实现见 worker_dispatch.zig
        fn drain_task_queue(self: *Self, now: i128) bool {
            return dispatch.drainTaskQueue(Net, self, now);
        }

        /// Phase 4 拆分：实现见 worker_dispatch.zig
        fn handle_event_batch(self: *Self, events: []socket_traits.SocketEvent, now: i128, loop_iter: usize) void {
            dispatch.handleEventBatch(Net, self, events, now, loop_iter);
        }

        /// Phase 4 拆分：实现见 worker_wait.zig
        fn wait_for_events(self: *Self, has_event: bool, idle_count: *usize, busy_control_iter: *usize, loop_iter: usize) wait_mod.IdleDecision {
            return wait_mod.waitForEvents(Net, self, has_event, idle_count, busy_control_iter, loop_iter);
        }

        /// Phase 4 拆分：实现见 worker_quic.zig
        fn service_maintenance(self: *Self, now: i128, idle_count: *usize, has_event: *bool, loop_iter: usize) void {
            self.maybeReloadQuicCerts();
            worker_quic.serviceMaintenance(Net, self, now, idle_count, has_event, loop_iter);
        }

        /// 证书热加载：主线程发布代际后，Worker 在事件循环边界重建 QUIC provider。
        pub fn maybeReloadQuicCerts(self: *Self) void {
            const seq = self.server_ctx.tlsCertReloadSeq();
            if (seq == self.tls_cert_reload_seq) return;
            const wrapper = self.quic_cert_provider orelse {
                self.tls_cert_reload_seq = seq;
                return;
            };
            var cert_buf: [std.fs.max_path_bytes]u8 = undefined;
            var key_buf: [std.fs.max_path_bytes]u8 = undefined;
            var ocsp_buf: [std.fs.max_path_bytes]u8 = undefined;
            const snap = self.server_ctx.snapshotTlsCertReload(&cert_buf, &key_buf, &ocsp_buf);
            self.tls_cert_reload_seq = snap.seq;
            if (snap.cert_len == 0 or snap.key_len == 0) return;
            const ocsp: ?[]const u8 = if (snap.ocsp_len > 0) ocsp_buf[0..snap.ocsp_len] else null;
            const provider = @import("quic_credentials.zig").createWithOcsp(
                self.allocator,
                cert_buf[0..snap.cert_len],
                key_buf[0..snap.key_len],
                ocsp,
            ) catch |err| {
                std.log.err("[Worker {}] QUIC 证书热加载失败: {s}，继续使用旧凭据", .{ self.cpu_id, @errorName(err) });
                return;
            };
            wrapper.replace(provider);
            wrapper.reloadSites();
            std.log.info("[Worker {}] QUIC 证书热加载成功", .{self.cpu_id});
        }

        /// Phase 3 拆分：实现见 worker_ops_udp.zig（跨文件调用需 pub）
        pub fn drainQuicTx(self: *Self, engine: QuicEngineV2, transport: *zlcore.quic.transport.UdpTransport, now: u64) usize {
            return ops_udp.drainQuicTx(Net, self, engine, transport, now);
        }

        pub inline fn drainUdpPackets(self: *Self, loop_iter: usize) bool {
            return ops_udp.drainUdpPackets(Net, self, loop_iter);
        }

        /// Phase 2 拆分：实现见 worker_ops_udp.zig
        pub inline fn drainUdpEvent(self: *Self, loop_iter: usize) bool {
            return ops_udp.drainUdpEvent(Net, self, loop_iter);
        }

        /// Phase 2 拆分：实现见 worker_ops_init.zig
        pub fn deinit(self: *Self) void {
            ops_init.deinit(Net, self);
        }

        /// Phase 2 拆分：实现见 worker_ops_send.zig
        pub fn enqueueSend(self: *Self, id: u64) void {
            ops_send.enqueueSend(Net, self, id);
        }

        /// Phase 2 拆分：实现见 worker_ops_send.zig
        pub fn flushSendQueue(self: *Self) void {
            ops_send.flushSendQueue(Net, self);
        }

        /// 定时器到期回调：收集到期连接 ID
        pub fn onConnTimeout(node_ctx: *anyopaque) void {
            const ctx: *ctx_mod.RequestContext = @ptrCast(@alignCast(node_ctx));
            if (ctx.worker_ptr) |w_ptr| {
                const self: *Self = @ptrCast(@alignCast(w_ptr));
                self.expired_conns.append(self.allocator, ctx.id) catch {
                    swallowed.note(.conn_queue);
                };
            }
        }

        /// 基于 4 层分级时间轮的高性能超时清理 (O(1) advance 与级联)
        pub fn cleanupTimeouts(self: *Self, now: i128) void {
            ops_lifecycle.cleanupTimeouts(Net, self, now);
        }

        /// 代理/桥接态诊断转储（ZWSPROXY_DIAG=1 时每秒一次，只读本 worker conn_map）。
        /// 关注两类信号：tx_len>0（WouldBlock 暂存待续发）与 state=ProxyConnecting
        /// （异步外联未收敛），二者是"事件循环空闲但连接无进展"的典型卡点。
        pub fn dumpProxyDiag(self: *Self, now: i128) void {
            ops_proxy.dumpProxyDiag(Net, self, now);
        }

        /// 桥接模式：在两个连接之间透传数据（用于反向代理场景）。
        /// P1 加固（docs/08 §3.3）：排空循环（单事件预算 64×8KB）+ POSIX 部分写
        /// 续发 + WouldBlock 暂存，杜绝旧版「单条 send 只写前缀即丢弃剩余」的
        /// 静默丢数据。BadFd/Closed 等错误上抛，由调用方级联关桥。
        pub fn bridgeData(self: *Self, from_id: u64, to_id: u64) !void {
            return ops_proxy.bridgeData(Net, self, from_id, to_id);
        }

        // ============================================================================
        // P2 异步建桥 (docs/08 §3.1/§3.2)
        // ============================================================================

        /// 领取一个空闲外联槽（req 复位为初始值）。池满返回 null → 调用方 fail-closed。
        pub fn acquireProxySlot(self: *Self) ?usize {
            return ops_proxy_h2.acquireProxySlot(Net, self);
        }

        /// 释放槽。前提：req.done 已写回（出站队列可能仍持有其指针，done 前禁止复用）。
        pub fn releaseProxySlot(self: *Self, idx: usize) void {
            ops_proxy_h2.releaseProxySlot(Net, self, idx);
        }

        pub fn addProxyPending(self: *Self, entry: ProxyPendingEntry) bool {
            return ops_proxy_h2.addProxyPending(Net, self, entry);
        }

        pub fn removeProxyPending(self: *Self, i: usize) void {
            ops_proxy_h2.removeProxyPending(Net, self, i);
        }

        /// 终局路径：所有节点失败 / 槽池满 / 后端不支持 → 502（缓冲极小则直接 Close）。
        pub fn proxyFail502(self: *Self, id: u64, dctx: *ctx_mod.RequestContext) void {
            ops_proxy.proxyFail502(Net, self, id, dctx);
        }

        /// 发起一次异步外联尝试；所有失败路径在内部收敛为 proxyFail502（终态保证）。
        pub fn startProxyConnect(self: *Self, down_id: u64, dctx: *ctx_mod.RequestContext) void {
            ops_proxy.startProxyConnect(Net, self, down_id, dctx);
        }

        /// A 层 beginProxy 后 worker 首次接管：缓存请求字节 + 发起异步外联。
        pub fn onProxyIntent(self: *Self, id: u64, dctx: *ctx_mod.RequestContext) void {
            ops_proxy.onProxyIntent(Net, self, id, dctx);
        }

        /// 外联成功后建桥：收编 owner、注册上游 ctx、双向 peer、转发缓存请求。
        pub fn finishProxyBridge(self: *Self, down_id: u64, dctx: *ctx_mod.RequestContext, up_id: u64) !void {
            return ops_proxy.finishProxyBridge(Net, self, down_id, dctx, up_id);
        }

        /// 驱动异步外联的完成/超时判定。主循环每轮调用（pending 常态为空，O(1) 短路）。
        /// 放弃协议（cancelled）保证：槽内存活至 done 写回，UAF 与串扰均不可能。
        pub fn serviceProxyConnects(self: *Self, now: i128) void {
            ops_proxy.serviceProxyConnects(Net, self, now);
        }

        /// H2 下游：把派发阶段标记的代理流升级为 Link 并发起异步建连。
        pub fn startPendingH2Proxies(self: *Self, down_id: u64, dctx: *ctx_mod.RequestContext) void {
            ops_proxy_h2.startPendingH2Proxies(Net, self, down_id, dctx);
        }

        /// H2 下游：上游连接事件入口（recv / send_ready / closed）。
        pub fn h2ProxyOnEvent(self: *Self, up_id: u64, uctx: *ctx_mod.RequestContext, ev: socket_traits.SocketEvent) void {
            ops_proxy.h2ProxyOnEvent(Net, self, up_id, uctx, ev);
        }

        /// H2 下游：每轮推进（请求续发、窗口续发、空闲超时、Link 回收）。
        pub fn serviceH2Proxy(self: *Self, now: i128) void {
            ops_proxy.serviceH2Proxy(Net, self, now);
        }

        /// H2 下游：连接销毁前解绑/关闭关联 Link。
        pub fn detachH2LinksOnClose(self: *Self, closing_id: u64, ctx: *ctx_mod.RequestContext) void {
            ops_proxy.detachH2LinksOnClose(Net, self, closing_id, ctx);
        }

        /// H2 回源复用连接（会话）事件入口：recv / send_ready / closed。
        pub fn h2SessionOnEvent(self: *Self, up_id: u64, uctx: *ctx_mod.RequestContext, ev: socket_traits.SocketEvent) void {
            ops_proxy_h2.h2SessionOnEvent(Net, self, up_id, uctx, ev);
        }

        /// H2 回源复用连接：每轮推进（空闲回收、卡死超时、坏连接收敛）。
        pub fn serviceH2Sessions(self: *Self, now: i128) void {
            ops_proxy_h2.serviceH2Sessions(Net, self, now);
        }

        /// H3 下游代理：adapter 同步回调入口（构建 Link 并入队）。
        fn h3EnqueueTrampoline(worker: *anyopaque, intent: h3_proxy_hook.ProxyIntent) bool {
            const self: *Self = @ptrCast(@alignCast(worker));
            return ops_h3_proxy.enqueueIntent(Net, self, intent);
        }

        /// H3 扩展 CONNECT 隧道：下游 DATA 载荷增量入队。
        fn h3TunnelDataTrampoline(worker: *anyopaque, conn_cid: []const u8, stream_id: i64, data: []const u8) void {
            const self: *Self = @ptrCast(@alignCast(worker));
            ops_h3_proxy.onTunnelData(Net, self, conn_cid, stream_id, data);
        }

        /// H3 扩展 CONNECT 隧道：下游 END_STREAM 半关闭通知。
        fn h3TunnelEndTrampoline(worker: *anyopaque, conn_cid: []const u8, stream_id: i64) void {
            const self: *Self = @ptrCast(@alignCast(worker));
            ops_h3_proxy.onTunnelEnd(Net, self, conn_cid, stream_id);
        }

        /// H3 扩展 CONNECT 隧道：下游 RESET_STREAM 取消通知。
        fn h3TunnelResetTrampoline(worker: *anyopaque, conn_cid: []const u8, stream_id: i64) void {
            const self: *Self = @ptrCast(@alignCast(worker));
            ops_h3_proxy.onTunnelReset(Net, self, conn_cid, stream_id);
        }

        /// H3 下游代理：上游连接事件入口（recv / send_ready / closed）。
        pub fn h3ProxyOnEvent(self: *Self, up_id: u64, uctx: *ctx_mod.RequestContext, ev: socket_traits.SocketEvent) void {
            ops_h3_proxy.h3ProxyOnEvent(Net, self, up_id, uctx, ev);
        }

        /// H3 下游代理：每轮推进（建连、请求续发、响应写回、超时与回收）。
        pub fn serviceH3Proxy(self: *Self, now: i128) void {
            ops_h3_proxy.serviceH3Proxy(Net, self, now);
        }

        pub fn handleAcceptReadyEvent(self: *Self, ev: socket_traits.SocketEvent) void {
            ops_accept.handleAcceptReadyEvent(Net, self, ev);
        }

        /// Phase 2 拆分：实现见 worker_ops_send.zig
        pub fn handleSendReadyEvent(self: *Self, id: u64, ctx: *ctx_mod.RequestContext) void {
            ops_send.handleSendReadyEvent(Net, self, id, ctx);
        }

        /// 处理 connected 完成事件：更新已有连接的活跃时间，或对新连接执行接受
        pub fn handleConnectedCompletion(self: *Self, conn_id: u64, listener_id: ?u64, now: i128) !void {
            return ops_accept.handleConnectedCompletion(Net, self, conn_id, listener_id, now);
        }

        /// 接受新连接：从缓冲区池分配 RX/TX 缓冲区，创建 RequestContext
        pub fn acceptNewConnection(self: *Self, id: u64) !void {
            return ops_accept.acceptNewConnection(Net, self, id);
        }

        /// Pipeline step 辅助函数：执行 pl.step 并统一处理错误
        /// 返回 true 表示成功，false 表示失败（连接已关闭）
        /// 消除 worker.zig 中 8+ 处重复的 pl.step catch 模式
        pub fn stepPipeline(self: *Self, id: u64, ctx: *ctx_mod.RequestContext, tag: []const u8) bool {
            return ops_lifecycle.stepPipeline(Net, self, id, ctx, tag);
        }

        /// TLS Pipeline step 辅助函数：执行 pl.step 并统一处理错误
        /// 用于 TLS 连接的 WriteTxBuffer 阶段，返回 true=成功，false=失败
        pub fn stepPipelineTls(self: *Self, id: u64, ctx: *ctx_mod.RequestContext, tag: []const u8) bool {
            return ops_lifecycle.stepPipelineTls(Net, self, id, ctx, tag);
        }

        /// 关闭连接：从 conn_map 移除，释放缓冲区，归还到池，更新统计计数器
        pub fn closeConnection(self: *Self, id: u64) void {
            ops_lifecycle.closeConnection(Net, self, id);
        }

        /// 设置当前线程的 CPU 亲和性，绑定到指定核心
        ///
        /// CPU 布局（16 核，2 NUMA）：
        ///   CPU 0-3:  zlstackd IO workers（绑核，处理 AF_XDP RX/TX）
        ///   CPU 4-7:  NIC IRQ（TxRx-0..3 中断亲和性）
        ///   CPU 8:    zlstackd processing worker（完成事件卸载）
        ///   CPU 9-15: zlwebserver workers（本进程，无冲突）
        ///
        /// P0-PERF 修复：原公式 (cpu_id + queue_count) % 8 会将 worker 4-7
        /// 回绕到 CPU 0-3，与 zlstackd IO workers 直接竞争 CPU。
        /// 8 个 worker × 99.9% CPU 空转 → IO worker 被抢占 → QPS 受限。
        /// 新公式：跳过 IO workers(0-3) + NIC IRQ(4-7) + processing(8)，
        /// 从 CPU 9 开始分配。
        fn setAffinity(self: *Self) !void {
            return ops_lifecycle.setAffinity(Net, self);
        }
    };
}
