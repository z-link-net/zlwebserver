//! 请求上下文数据结构。
// ============================================================================
// 请求上下文 (Request Context)
// B 层核心数据结构：包含缓冲区、元数据、生命周期管理
//
// 功能说明：
// - 绑定连接 ID、状态机和 Arena 分配器
// - 管理接收/发送缓冲区的读写偏移
// - 零拷贝接收路径支持（recvZc）：避免从内核到用户态的数据拷贝
// - 大文件流式分发支持：通过 tx_file_data 零拷贝文件映射
// - 解析出的 HTTP 元数据（method、path）作为源缓冲区切片
// - Keep-Alive 和 HTTP Pipelining 支持
// - 超时管理和连接关闭原因追踪
// ============================================================================
const std = @import("std");
const zlcore = @import("zlcore");
const build_options = @import("build_options");

/// 连接状态枚举 (Pipeline 状态机)
/// 统一从 state.zig 导入，消除重复定义
pub const ConnectionState = @import("state.zig").ConnectionState;

/// 连接关闭原因枚举
/// 用于记录连接终止的具体原因，辅助调试和指标统计
pub const CloseReason = enum {
    pipeline_close, // 流水线正常关闭（请求处理完毕）
    completion_closed, // IO 完成端口上报关闭事件
    completion_err, // IO 完成端口上报错误事件
    completion_reset, // IO 完成端口上报 RST 事件（对端强制重置连接）
    pipeline_error, // 流水线处理过程出错
    timeout_cleanup, // 连接超时清理
    bridge_error, // 反向代理桥接错误
};

const http_types = @import("../core/http_types.zig");
const server_context = @import("../core/server_context.zig");
const ip_acl = @import("../core/ip_acl.zig");
const hpack = @import("../protocol/http2/hpack.zig");

/// HTTP/2 每连接并发流槽位数。必须与 session 前导 SETTINGS 通告的
/// MAX_CONCURRENT_STREAMS 一致（旧实现通告 1000 而实际仅 4 槽，客户端
/// 开到第 5 条流即悬挂）。扩容只需修改此常量。
/// 2026-10-27 评估：8→16 提升单连接多路复用并发。每连接 H2 驻留内存随槽位线性增长
/// （每槽 ~340B，主要路径缓冲 256B）；如需 >32 应改为按 conn_gpa 惰性堆分配槽位数组
/// 以免 H1/低并发连接空付，属后续项。
pub const h2_max_streams: usize = @max(1, @min(build_options.h2_max_streams, 128));

/// HTTP/2 stream_id → 槽位的小型开放寻址索引（容量 >= 2*并发流上限，2 的幂次）。
/// 线性扫描 16 个 ~472B 槽位会跨多条 cache line；索引表只有 32~512B 且连续。
pub const h2_stream_map_size: usize = blk: {
    var n: usize = 2;
    while (n < h2_max_streams * 2) n <<= 1;
    break :blk n;
};

/// HTTP/2 单头部块解码后的最大头字段数（超限按流级 PROTOCOL_ERROR 拒绝，
/// 不再静默截断为 64 —— fail-closed，防御畸形/超大头部块）。
pub const h2_max_headers: usize = 128;

/// HTTP/2 优先级节点（RFC 7540 §5.3 依赖树）：仅记录最近 PRIORITY/HEADERS
/// 声明的依赖、权重；存在活跃流集合的上限以内，超出后按最近使用淘汰。
pub const H2PriorityEntry = struct {
    stream_id: u32 = 0,
    parent: u32 = 0,
    weight: u16 = 16,
    used_seq: u32 = 0,
};

/// HTTP/2 聚合头部块（HEADERS + CONTINUATION）总字节上限，防无界 CONTINUATION 灌注。
pub const h2_max_header_block_bytes: usize = 64 * 1024;

/// 未命中 [[locations]] 的哨兵索引。
pub const no_location: u16 = 0xffff;
/// 未解析上游组的哨兵索引。
pub const no_group: u8 = 0xff;

/// HTTP/2 汇聚流状态
/// 含每流流控状态（RFC 7540 §5.1/§6.9）：纯 i64/u32 计数，无锁无原子——
/// 每连接单 owner 线程模型下原子操作无意义（原独立的 flow_control.zig
/// 造而未装，已删除，状态内嵌于此）。
pub const H2StreamState = struct {
    stream_id: u32 = 0,
    active: bool = false,
    method: http_types.Method = .GET,
    path_len: usize = 0,
    path_buf: [256]u8 = undefined,
    body: std.ArrayListUnmanaged(u8) = .empty,
    /// 流级发送窗口（openStream 时取连接级 SETTINGS_INITIAL_WINDOW_SIZE）
    tx_window: i64 = 0,
    /// 发送窗口不足时滞留的响应体（由 WINDOW_UPDATE 驱动冲刷）
    pend_tx: std.ArrayListUnmanaged(u8) = .empty,
    /// pend_tx 的读取偏移（顺序推进，避免逐字节弹出）
    pend_off: usize = 0,
    /// 静态文件响应体借用（mmap，生命周期由 FileCache 保证）；优先于 pend_tx
    pend_borrowed: ?[]const u8 = null,
    /// pend_tx 冲刷完毕后是否补 END_STREAM
    pend_fin: bool = false,
    /// 本流已接收、尚未归还窗口的 DATA 字节
    rx_unacked: u32 = 0,
    /// 请求头序列化副本（HPACK 解码切片指向瞬时 rx 缓冲，带 body 的请求需留存到派发）。
    /// 格式：重复 [u32 name_len][name][u32 value_len][value]。
    hdr_blob: std.ArrayListUnmanaged(u8) = .empty,
    hdr_count: usize = 0,
    /// 请求声明的 Content-Length（RFC 9113 §8.1：DATA 总和必须相等，用于防走私）。
    expect_len: ?usize = null,
    /// 响应 trailers 的 HPACK 块（body 完全发出后以 trailing HEADERS 发送）。
    trailer_block: std.ArrayListUnmanaged(u8) = .empty,
    has_trailers: bool = false,
    /// 代理回源意图：H1 请求字节已构造，等待 worker 发起异步建连。
    proxy_intent: bool = false,
    /// 待回源的 H1 请求字节（conn_gpa 持有；建连时所有权移交 h2_proxy.Link）。
    proxy_req: []u8 = &.{},
    /// RFC 8441 扩展 CONNECT(websocket)：本流是双向隧道而非一次性请求/响应。
    proxy_ws: bool = false,
    /// 客户端在 HEADERS 上已 END_STREAM：握手完成后关闭上游（半关闭）。
    proxy_ws_down_end: bool = false,
    /// 代理命中的 [[locations]] 索引（no_location = 旧式默认前缀）。
    proxy_location_idx: u16 = no_location,
    /// H2 流级代理的响应缓存捕获器（*handler/proxy_cache.Capture；流结束/复用时清理）。
    cache_fill: ?*anyopaque = null,
    /// 本流请求开始时捕获的路由快照代际（热加载后在途流继续读旧快照）。
    table_gen: u64 = 0,

    pub fn getPath(self: *const H2StreamState) []const u8 {
        return self.path_buf[0..self.path_len];
    }

    pub fn setPath(self: *H2StreamState, p: []const u8) void {
        const copy_len = @min(p.len, self.path_buf.len);
        @memcpy(self.path_buf[0..copy_len], p[0..copy_len]);
        self.path_len = copy_len;
    }

    pub fn reset(self: *H2StreamState, allocator: std.mem.Allocator) void {
        self.body.deinit(allocator);
        self.body = .empty;
        self.pend_tx.deinit(allocator);
        self.pend_tx = .empty;
        self.hdr_blob.deinit(allocator);
        self.hdr_blob = .empty;
        self.hdr_count = 0;
        self.expect_len = null;
        self.trailer_block.deinit(allocator);
        self.trailer_block = .empty;
        self.has_trailers = false;
        if (self.proxy_req.len > 0) {
            allocator.free(self.proxy_req);
            self.proxy_req = &.{};
        }
        self.proxy_intent = false;
        self.proxy_ws = false;
        self.proxy_ws_down_end = false;
        self.proxy_location_idx = no_location;
        self.cache_fill = null;
        self.table_gen = 0;
        self.pend_borrowed = null;
        self.pend_off = 0;
        self.pend_fin = false;
        self.tx_window = 0;
        self.rx_unacked = 0;
        self.stream_id = 0;
        self.active = false;
        self.method = .GET;
        self.path_len = 0;
    }
};

/// 请求上下文 (B: 核心数据结构)
/// 每个活跃连接对应一个 RequestContext 实例，贯穿整个请求生命周期
fn dummyTimerAction(_: *anyopaque) void {}

/// 连接角色：downstream=被动接受（客户端侧）；upstream=主动外联（反向代理
/// 上游端）。外联端豁免 idle 超时（生命周期跟随桥接的下游），P1 桥加固引入。
pub const ConnRole = enum { downstream, upstream };

/// 显式后端归属（Plan v2.2 P0.2 / P1.1，禁止纯靠位域猜测）
pub const BackendType = enum(u8) {
    zlstack = 0, // 客户端入站：AF_XDP / SHM 连接
    posix = 1, // 上游出站：POSIX TCP / UDS / UDP 套接字
};

/// 上游 POSIX 连接的最高符号位标记，用于与下游 zlstack 句柄在同一个 conn_map 键空间中绝对隔离
pub const UPSTREAM_TAG: u64 = 1 << 63;

pub inline fn isUpstreamHandle(h: u64) bool {
    return (h & UPSTREAM_TAG) != 0;
}

pub const RequestContext = struct {
    /// 路由参数键值对
    pub const Param = struct { key: []const u8, val: []const u8 };
    /// 零拷贝缓冲区释放函数指针类型
    pub const ReleaseFn = *const fn (handle: *anyopaque) void;

    /// 本连接所属的服务上下文；默认进程级实例，Worker 可注入独立实例。
    server_ctx: *server_context.ServerContext = &server_context.global,
    /// 连接唯一标识符
    id: u64,
    /// 显式后端归属
    backend: BackendType = .zlstack,
    /// 连接代次（自增，防 fd 复用 ABA 与迟到事件误关新连接）
    generation: u32 = 0,
    /// 对端连接代次校验（防止对端连接已复用给新请求时发生串流）
    peer_generation: u32 = 0,
    // ============================================================================
    // 对端身份 (WAF L3/L4)
    // ============================================================================
    /// 对端 IPv4（网络序，与 sockaddr_in.addr 同字节序）。peer_known=false 时无意义。
    peer_ip4: u32 = 0,
    /// 对端 IPv6（16 字节网络序）；仅 peer_is_v6=true 时有效。
    peer_ip6: [16]u8 = [_]u8{0} ** 16,
    /// 对端是否为原生 IPv6（IPv4-mapped 已在 accept 阶段归一为 IPv4）。
    peer_is_v6: bool = false,
    /// 对端端口（网络序）。
    peer_port: u16 = 0,
    /// 是否已获取对端地址：posix 后端 true；zlstack（AF_XDP）需 daemon peer passthrough v2；旧 daemon/IPv6 时
    /// null → false（身份未知 → firewall/guard per-IP 一律放行，不误杀）。
    peer_known: bool = false,
    /// 当前流水线状态
    state: ConnectionState = .ReadRxBuffer,

    // ============================================================================
    // 生命周期管理
    // ============================================================================
    /// Arena 分配器，请求生命周期内的所有内存分配均通过此分配器
    /// 请求处理完毕后一次性释放全部内存，避免逐对象释放开销
    arena: std.heap.ArenaAllocator,
    /// 连接级分配器（worker 底层 GPA）：HPACK 动态表 owned 副本之用，随连接关闭释放。
    /// 默认 page_allocator 仅为单测便利；worker 在 acceptNewConnection 覆盖为 self.allocator。
    conn_gpa: std.mem.Allocator = std.heap.page_allocator,

    // ============================================================================
    // 接收缓冲区
    // ============================================================================
    /// 接收缓冲区（从内存池中获取），存放从套接字读取的原始字节流
    rx_buffer: []u8,
    /// 接收缓冲区中有效数据的长度
    rx_len: usize = 0,
    /// 当前请求消耗的字节数（用于 HTTP Pipelining 时区分多个请求的边界）
    req_len: usize = 0,
    /// 客户端请求 `Expect: 100-continue`；continue_sent 防止重复发送。
    expect_continue: bool = false,
    continue_sent: bool = false,
    /// 零拷贝接收数据引用（直接从内核缓冲区映射，避免拷贝）
    rx_zc_data: []const u8 = &.{},
    /// 零拷贝缓冲区句柄，用于释放内核缓冲区
    rx_zc_handle: ?*anyopaque = null,
    /// 零拷贝缓冲区释放回调函数
    rx_zc_release: ?ReleaseFn = null,
    /// 跨 recv 累积缓冲（conn_gpa 持有）：请求总长超过 rx_buffer 时启用
    rx_owned_buf: []u8 = &.{},
    /// 累积缓冲中已填充字节数
    rx_owned_len: usize = 0,

    // ============================================================================
    // 发送缓冲区
    // ============================================================================
    /// 发送缓冲区，存放构造好的 HTTP 响应头部和正文
    tx_buffer: []u8,
    /// 完整发送缓冲区；同连接 pipelining 攒批时 tx_buffer 会临时偏移
    tx_full: []u8 = &.{},
    /// 发送缓冲区中有效数据的长度
    tx_len: usize = 0,
    /// 已发送的字节偏移量（用于部分发送后跟踪进度）
    tx_off: usize = 0,
    /// TLS 连接仍有 WouldBlock 滞留密文等待 send_ready 冲刷
    tls_tx_pending: bool = false,
    /// 当前攒批响应数（0=未攒批）
    pipe_batch: u8 = 0,
    /// 已提前完成计数的响应数
    pipe_pre: u8 = 0,
    /// 攒批中最后一个响应的字节数（finish 计数用）
    pipe_last: usize = 0,

    // ============================================================================
    // 大文件分发
    // ============================================================================
    /// 大文件数据引用（零拷贝文件映射），用于流式分发大文件
    tx_file_data: []const u8 = &.{},
    /// 大文件已发送字节偏移量
    tx_file_off: usize = 0,
    /// 大文件 sendfile 源 fd（posix 明文 h1；-1 表示未启用）
    tx_file_fd: i32 = -1,

    // ============================================================================
    // Keep-Alive
    // ============================================================================
    /// 当前连接上已处理的请求计数
    request_count: u32 = 0,
    /// 最大 Keep-Alive 请求数（0 表示无限制）
    max_keepalive_requests: u32 = 0,

    // ============================================================================
    // 解析元数据
    // ============================================================================
    /// HTTP 方法（指向 rx_buffer 的零拷贝切片，或 detach 后的独立副本）
    method: []const u8 = "",
    /// HTTP 请求路径（指向 rx_buffer 的零拷贝切片，或 detach 后的独立副本）
    path: []const u8 = "",
    /// HTTP/1 请求体（完整 Content-Length body；指向接收缓冲区或 detach 后的副本）
    body: []const u8 = "",
    /// H1 chunked 请求 trailers（解析后暴露给 H1 handler；代理桥仍按原始字节透传）。
    req_trailers: []const http_types.HeaderEntry = &.{},
    /// H1 条件请求 / Range 头（P0）：指向接收缓冲区或 detach 后的副本。
    if_none_match: []const u8 = "",
    if_modified_since: []const u8 = "",
    range: []const u8 = "",
    /// Accept-Encoding（P1 压缩：预压缩 sidecar 协商）
    accept_encoding: []const u8 = "",
    /// Host / :authority（H1；多站点按 Host 选根目录）
    host: []const u8 = "",
    /// 是否保持连接（Connection: keep-alive）
    keep_alive: bool = true,

    // ============================================================================
    // 反向代理
    // ============================================================================
    /// 对端绑定 ID（用于反向代理时记录上游连接 ID）
    peer_id: ?u64 = null,
    /// TLS 回源客户端（worker/upstream_tls.zig）；仅上游桥接连接持有。
    upstream_tls: ?*anyopaque = null,
    upstream_tls_deinit: ?*const fn (?*anyopaque, std.mem.Allocator) void = null,
    /// 连接角色（见顶层 ConnRole 注释）：外联端豁免 idle 超时扫描，
    /// 生命周期跟随其桥接的下游连接（P1 桥加固，docs/08 §3.4）。
    role: ConnRole = .downstream,
    /// 是否为无连接数据报传输（UDP 或 Unix Dgram；上游无 FIN/EOF，依赖空闲超时扫描回收）
    is_dgram: bool = false,
    /// P2 异步建桥（docs/08 §3.2）：arena 拷贝的请求字节缓存，上游 connect 完成
    /// 后原样转发；空串表示尚未发起（worker onProxyIntent 负责填充）。
    proxy_buf: []const u8 = "",
    /// 已尝试的上游建连次数（失败换下一节点，上限为节点数）。
    proxy_tries: u8 = 0,
    /// RR 选点起始下标（同连接的重试序列保持稳定遍历顺序）。
    proxy_start_idx: u16 = 0,
    /// 是否已发起建桥（与 proxy_buf 负载解耦）。旧代码以 proxy_buf.len==0（P4）
    /// 兼作二者，零拷贝 detach 后 rx_buffer 变空导致误判/悬挂。
    proxy_started: bool = false,
    /// 命中的 [[locations]] 索引；0xffff 表示未命中（走旧式默认前缀/默认组）。
    location_idx: u16 = no_location,
    /// 请求开始时捕获的路由快照代际（0 = 当前快照）；热加载后在途请求继续用旧表。
    table_gen: u64 = 0,
    /// 本次代理命中的上游组索引；0xff 表示未解析/不可用。
    proxy_group_idx: u8 = no_group,
    /// 入站 Authorization 头值（零拷贝分离前提取，存活到请求结束；空表示未携带）。
    auth_header: []const u8 = "",
    /// 是否携带 Authorization（区分“无头”与“空值头”）。
    auth_present: bool = false,
    /// 入站请求是否携带 Cookie（默认不参与共享缓存，避免个性化内容跨用户复用）。
    cookie_present: bool = false,
    /// 入站请求是否携带 Upgrade 头（WebSocket 升级不参与缓存）。
    upgrade_present: bool = false,
    /// 入站请求携带 Cache-Control: no-cache/no-store 或 Pragma: no-cache（跳过缓存命中）。
    cache_request_bypass: bool = false,
    /// 所属 Worker 的代理缓存（*handler/proxy_cache.WorkerCache）；未启用/非代理为空。
    proxy_cache: ?*anyopaque = null,
    /// 本请求命中 location 的缓存 TTL（秒，0 = 不缓存）。
    cache_ttl_secs: u32 = 0,
    /// 本请求响应捕获/缓存状态（*handler/proxy_cache.Capture）。
    cache_fill: ?*anyopaque = null,
    /// 本请求是否已由缓存命中响应（供日志/测试观测）。
    cache_hit: bool = false,
    /// 本次桥接命中的上游节点（*UpstreamNode 弱引用；least_conn 计数用）。
    /// 建桥成功时移动到上游 ctx，关闭时据此 active_conns -1。
    proxy_node: ?*anyopaque = null,
    /// H1 透明桥响应压缩状态（*handler/proxy_h1_compress.State，arena 持有）。
    proxy_h1_filter: ?*anyopaque = null,
    /// H1 下游 → H2 上游会话流（*core/h1_proxy.Link）。
    h1_link: ?*anyopaque = null,
    /// 响应级重试挂起：H3 上游任务回收后由 worker 重新发起连接（避免任务内自回收冲突）。
    proxy_retry_pending: bool = false,

    // ============================================================================
    // 路由参数
    // ============================================================================
    /// 路由参数数组（固定槽位，避免堆分配）
    params: [8]Param = undefined,
    /// 实际路由参数数量
    param_count: usize = 0,

    // ============================================================================
    // 超时管理
    // ============================================================================
    /// 分层时间轮节点（直接挂在 worker 的 HierarchicalTimerWheel 上，零额外堆分配）
    timer_node: zlcore.timer_wheel.TimerNode = .{
        .expires = 0,
        .action = dummyTimerAction,
        .ctx = undefined,
    },
    /// 指向 Worker 实例的不透明指针
    worker_ptr: ?*anyopaque = null,
    /// 最后活跃时间戳（用于超时检测）
    last_active: i128 = 0,
    /// Phase 8 / Task 12.5 埋点：请求开始时刻（首字节到达；响应完成时清零）。
    req_t0_ns: u64 = 0,
    /// 连接关闭原因
    close_reason: ?CloseReason = null,
    /// 是否有数据待发送（用于 IO 完成端口的事件注册）
    tx_queued: bool = false,
    /// 跟踪 begin_request 是否已在当前请求生命周期中 emit 过了
    trace_begin_emitted: bool = false,
    /// 预解析的 HTTP 头部结束位置（\r\n\r\n 起始偏移量），避免 ReadRxBuffer 和 parser 重复全量扫描
    header_end_pos: ?usize = null,
    /// 是否为 TLS 连接（缓存标识，避免跨核心高频争抢全局 TLS 锁）
    is_tls: bool = false,
    /// TLS 握手完成标记（连接级缓存，避免每轮事件重复加锁查询 TlsEngine）。
    tls_established: bool = false,
    /// TLS 判定是否已向引擎探测过（负缓存，明文连接不再每请求抢全局锁）
    tls_probed: bool = false,
    /// 是否为 HTTP/2 连接
    is_http2: bool = false,
    /// HTTP/2 客户端前导码是否已接收
    h2_preface_received: bool = false,
    /// h2c Upgrade：101 后待注入的 stream 1 HEADERS 块（HPACK，字面量编码）。
    upgrade_h2c: bool = false,
    h2_upgrade_block_buf: [512]u8 = undefined,
    h2_upgrade_block_len: usize = 0,
    /// HTTP/2 活跃流状态缓存 (支持并发多路复用流请求体汇聚)
    h2_streams: [h2_max_streams]H2StreamState = [1]H2StreamState{.{}} ** h2_max_streams,
    /// HTTP/2 stream_id 槽位索引：0=空，否则 slot+1；与 h2_streams 同生命周期维护。
    h2_stream_map: [h2_stream_map_size]u8 = [_]u8{0} ** h2_stream_map_size,
    /// HTTP/2 连接级发送窗口。初值固定 65535，不受 SETTINGS 影响（RFC 7540 §6.9.2）
    h2_conn_tx_window: i64 = 65535,
    /// SETTINGS_INITIAL_WINDOW_SIZE 的连接级生效值（新流窗口基线）
    h2_stream_init_window: i64 = 65535,
    /// 连接级已接收、尚未归还窗口的 DATA 字节
    h2_rx_conn_unacked: u32 = 0,
    /// 聚合中的对端 SETTINGS_MAX_FRAME_SIZE（默认 16384；据此封顶我们发出的 DATA 帧）
    h2_peer_max_frame_size: u32 = 16384,
    /// HTTP/2 跨 HEADERS/CONTINUATION 聚合的完整头部块字节（RFC 7540 §6.10：
    /// CONTINUATION 必须紧随、同流、无插入帧；未到 END_HEADERS 前先缓冲，
    /// 齐备后交单个 HPACK decoder 整体解码——分块 header 无法分段解码）
    h2_hdr_block: std.ArrayListUnmanaged(u8) = .empty,
    /// 聚合中的头部块所属流 ID（h2_hdr_pending=true 时有效）
    h2_hdr_stream_id: u32 = 0,
    /// HTTP/2 优先级树表（PRIORITY 帧/HEADERS 优先级标志，按最近使用排序）。
    h2_priorities: [h2_max_streams + 8]H2PriorityEntry = [_]H2PriorityEntry{.{}} ** (h2_max_streams + 8),
    h2_priority_count: usize = 0,
    h2_priority_seq: u32 = 0,
    /// 服务端推送：对端 SETTINGS_ENABLE_PUSH（默认允许）与下一个推送流 ID（偶数）。
    h2_peer_enable_push: bool = true,
    /// 对端 SETTINGS_MAX_CONCURRENT_STREAMS（限制服务端发起的推送并发流）。
    h2_peer_max_concurrent_streams: u32 = 0xFFFFFFFF,
    h2_next_push_id: u32 = 2,
    /// 当前请求的 :authority / :scheme（推送 PUSH_PROMISE 复用）。
    h2_authority_buf: [128]u8 = undefined,
    h2_authority_len: usize = 0,
    h2_scheme_https: bool = false,
    /// 是否存在进行中的头部块聚合（收到无 END_HEADERS 的 HEADERS 后置 true）
    h2_hdr_pending: bool = false,
    /// 聚合块的 END_STREAM 标志（仅出现在 HEADERS 帧，CONTINUATION 不携带）
    h2_hdr_end_stream: bool = false,
    /// 连接级 HPACK 解码器（动态表跨请求保持）。惰性分配自 conn_gpa，仅 HTTP/2 连接付出。
    h2_decoder: ?*hpack.Decoder = null,
    /// 下游 H2：按流槽下标持有的代理 link（*h2_proxy.Link，worker 侧解释，
    /// pipeline 层只保存不透明指针以避免反向依赖 core 模块）。
    h2_links: [h2_max_streams]?*anyopaque = [_]?*anyopaque{null} ** h2_max_streams,
    /// 上游 H1 代理连接：指向所属 H2 流级 link 的弱指针（上游关闭时仅解绑）。
    h2_link: ?*anyopaque = null,
    /// H3 下游流级代理的上游连接：指向所属 h3_proxy.Link 的弱指针。
    h3_link: ?*anyopaque = null,
    /// H1 下游经 `h3://` 合成上游（无真实上游连接；recv 事件用于探测客户端关闭）。
    synthetic_upstream: bool = false,
    /// H1 下游命中 h3:// 上游且为 WebSocket 扩展 CONNECT 隧道：客户端字节需转发给上游任务。
    synthetic_tunnel: bool = false,
    /// H2 回源复用连接：会话指针（*client_session.Session，worker 侧解释）。
    /// 非空表示该上游连接被多条下游流共享，事件按会话分发。
    h2_sess: ?*anyopaque = null,
    /// 会话所在的 worker 池槽下标（0xff = 非池化连接）。
    h2_sess_slot: u8 = 0xff,

    // Timeline 采样已完全内化到 trace.zig，RequestContext 不再持有任何 timeline 数据

    /// 获取完整请求数据
    /// 优先返回跨 recv 累积缓冲，其次零拷贝数据，最后 rx_buffer
    pub fn requestBytes(self: *const RequestContext) []const u8 {
        if (self.rx_owned_buf.len != 0) return self.rx_owned_buf[0..self.rx_owned_len];
        if (self.rx_zc_handle != null) return self.rx_zc_data;
        return self.rx_buffer[0..self.rx_len];
    }

    /// 对端身份地址；未知返回 null。IPv4-mapped 已归一为 IPv4。
    pub fn peerAddr(self: *const RequestContext) ?ip_acl.IpAddr {
        if (!self.peer_known) return null;
        if (self.peer_is_v6) return .{ .v6 = self.peer_ip6 };
        return .{ .v4 = self.peer_ip4 };
    }

    /// 格式化对端地址为文本（未知返回空串），用于转发头/日志占位符。
    pub fn formatPeer(self: *const RequestContext, buf: *[64]u8) []const u8 {
        if (!self.peer_known) return "";
        if (self.peer_is_v6) return ip_acl.formatIpv6(buf, self.peer_ip6);
        var small: [16]u8 = undefined;
        const text = ip_acl.formatIpv4(&small, self.peer_ip4);
        @memcpy(buf[0..text.len], text);
        return buf[0..text.len];
    }

    /// 当前是否使用跨 recv 累积缓冲（请求超过 rx_buffer 容量）。
    pub fn hasOwnedRx(self: *const RequestContext) bool {
        return self.rx_owned_buf.len != 0;
    }

    /// 当前请求已缓存字节数（owned / rx_buffer）。
    pub fn rxPendingLen(self: *const RequestContext) usize {
        return if (self.rx_owned_buf.len != 0) self.rx_owned_len else self.rx_len;
    }

    /// 当前接收目标剩余容量；0 表示暂时无法再接收。
    pub fn rxWriteSlice(self: *RequestContext) []u8 {
        if (self.rx_owned_buf.len != 0) return self.rx_owned_buf[self.rx_owned_len..];
        if (self.rx_len < self.rx_buffer.len) return self.rx_buffer[self.rx_len..];
        return &.{};
    }

    /// 提交本次写入的字节数。
    pub fn commitRxWrite(self: *RequestContext, n: usize) void {
        if (self.rx_owned_buf.len != 0) {
            self.rx_owned_len += n;
        } else {
            self.rx_len += n;
        }
    }

    /// 将当前请求视图复制到 conn_gpa 持有的累积缓冲；capacity 为总请求预估。
    fn adoptOwnedCopy(self: *RequestContext, cur: []const u8, capacity: usize) !void {
        const need_cap = @max(capacity, cur.len);
        if (self.rx_owned_buf.len >= need_cap) return;
        const buf = try self.conn_gpa.alloc(u8, need_cap);
        @memcpy(buf[0..cur.len], cur);
        self.releaseRxZeroCopy();
        if (self.rx_owned_buf.len > 0) self.conn_gpa.free(self.rx_owned_buf);
        self.rx_owned_buf = buf;
        self.rx_owned_len = cur.len;
        self.rx_len = 0;
    }

    fn freeOwnedRx(self: *RequestContext) void {
        if (self.rx_owned_buf.len > 0) {
            self.conn_gpa.free(self.rx_owned_buf);
            self.rx_owned_buf = &.{};
        }
        self.rx_owned_len = 0;
    }

    /// 半包推进：请求超过 rx_buffer 时切换到累积缓冲；头部未完成时按 max_header 预留。
    pub fn promotePendingRx(self: *RequestContext, header_capacity: usize) !void {
        if (self.hasZeroCopyRx()) {
            // 大请求/大零拷贝块直接进入累积缓冲，避免先塞进 4KB rx_buffer 再判定无空间。
            if (self.req_len > self.rx_buffer.len or self.rx_zc_data.len > self.rx_buffer.len) {
                try self.adoptOwnedCopy(self.rx_zc_data, @max(self.req_len, self.rx_zc_data.len));
                return;
            }
            try self.promoteZeroCopyToOwned();
            return;
        }
        if (self.req_len == 0) {
            if (self.rx_owned_buf.len == 0 and self.rx_len >= self.rx_buffer.len) {
                try self.adoptOwnedCopy(self.rx_buffer[0..self.rx_len], header_capacity);
            }
            return;
        }
        const cur = self.requestBytes();
        if (cur.len >= self.req_len) return;
        if (self.rx_owned_buf.len == 0 and self.req_len <= self.rx_buffer.len) return;
        try self.adoptOwnedCopy(cur, self.req_len);
    }

    /// 判断当前是否使用零拷贝接收
    pub fn hasZeroCopyRx(self: *const RequestContext) bool {
        return self.rx_zc_handle != null;
    }

    /// 判断当前连接是否属于 POSIX 后端（上游外联）
    pub inline fn isPosix(self: *const RequestContext) bool {
        return self.backend == .posix;
    }

    /// 设置零拷贝接收数据
    /// 将内核缓冲区映射到上下文，避免数据从内核态拷贝到用户态
    /// data: 数据引用，handle: 缓冲区句柄，release: 释放回调
    pub fn setRxZeroCopy(self: *RequestContext, data: []const u8, handle: *anyopaque, release: ?ReleaseFn) void {
        self.releaseRxZeroCopy();
        self.rx_zc_data = data;
        self.rx_zc_handle = handle;
        self.rx_zc_release = release;
    }

    /// 释放零拷贝接收数据
    /// 调用注册的释放回调，并清空零拷贝相关字段
    pub fn releaseRxZeroCopy(self: *RequestContext) void {
        if (self.rx_zc_handle) |handle| {
            if (self.rx_zc_release) |release| release(handle);
        }
        self.rx_zc_data = &.{};
        self.rx_zc_handle = null;
        self.rx_zc_release = null;
    }

    /// 将零拷贝数据提升到自有缓冲区
    /// 小包走 rx_buffer 快路径；超过 rx_buffer 容量时分配累积缓冲。
    pub fn promoteZeroCopyToOwned(self: *RequestContext) !void {
        if (!self.hasZeroCopyRx()) return;
        if (self.rx_zc_data.len <= self.rx_buffer.len) {
            @memcpy(self.rx_buffer[0..self.rx_zc_data.len], self.rx_zc_data);
            self.rx_len = self.rx_zc_data.len;
            self.releaseRxZeroCopy();
            return;
        }
        const need = @max(self.req_len, self.rx_zc_data.len);
        try self.adoptOwnedCopy(self.rx_zc_data, need);
    }

    /// 分离零拷贝元数据（method/path）
    /// 在释放零拷贝缓冲区之前，将解析出的 method 和 path 通过 Arena 分配器复制到独立内存
    pub fn detachZeroCopyMetadata(self: *RequestContext) !void {
        if (!self.hasZeroCopyRx()) return;
        const allocator = self.arena.allocator();
        if (self.method.len != 0) {
            self.method = try allocator.dupe(u8, self.method);
        }
        if (self.path.len != 0) {
            self.path = try allocator.dupe(u8, self.path);
        }
        if (self.body.len != 0) {
            self.body = try allocator.dupe(u8, self.body);
        }
        if (self.if_none_match.len != 0) {
            self.if_none_match = try allocator.dupe(u8, self.if_none_match);
        }
        if (self.if_modified_since.len != 0) {
            self.if_modified_since = try allocator.dupe(u8, self.if_modified_since);
        }
        if (self.range.len != 0) {
            self.range = try allocator.dupe(u8, self.range);
        }
        if (self.accept_encoding.len != 0) {
            self.accept_encoding = try allocator.dupe(u8, self.accept_encoding);
        }
        if (self.host.len != 0) {
            self.host = try allocator.dupe(u8, self.host);
        }
        // P0-BugFix：Pipelining 修复
        // 若 ZC 缓冲区中有多个请求，绝不能丢弃它们！
        // 将剩余字节复制到 rx_buffer 并设置 req_len=0，以便
        // resetForNextRequest() 在下一轮流水线周期正确保留它们。
        if (self.rx_zc_data.len > self.req_len) {
            const remaining = self.rx_zc_data.len - self.req_len;
            if (remaining <= self.rx_buffer.len) {
                @memcpy(self.rx_buffer[0..remaining], self.rx_zc_data[self.req_len..]);
                self.rx_len = remaining;
                self.req_len = 0; // Already consumed
            } else {
                // 超大流水线残余：转入累积缓冲，避免静默丢弃。
                self.adoptOwnedCopy(self.rx_zc_data[self.req_len..], remaining) catch {
                    self.releaseRxZeroCopy();
                    return;
                };
                self.req_len = 0;
            }
        }
        self.releaseRxZeroCopy();
    }

    /// 重置上下文以处理下一个请求（Keep-Alive 复用）
    /// HTTP Pipelining 修复：不直接清空缓冲区，而是将剩余未处理的数据平移到头部
    pub fn resetForNextRequest(self: *RequestContext) void {
        self.closeTxFile();
        // HTTP Pipelining 修复：不直接清空缓冲区，而是将剩余未处理的数据平移到头部
        if (self.rx_owned_buf.len != 0) {
            const remaining = if (self.rx_owned_len > self.req_len) self.rx_owned_len - self.req_len else 0;
            if (remaining == 0) {
                self.freeOwnedRx();
                self.rx_len = 0;
            } else if (remaining <= self.rx_buffer.len) {
                @memcpy(self.rx_buffer[0..remaining], self.rx_owned_buf[self.req_len..self.rx_owned_len]);
                self.freeOwnedRx();
                self.rx_len = remaining;
            } else {
                std.mem.copyForwards(u8, self.rx_owned_buf[0..remaining], self.rx_owned_buf[self.req_len..self.rx_owned_len]);
                self.rx_owned_len = remaining;
                self.rx_len = 0;
            }
        } else if (!self.hasZeroCopyRx() and self.rx_len > self.req_len) {
            const remaining = self.rx_len - self.req_len;
            std.mem.copyForwards(u8, self.rx_buffer[0..remaining], self.rx_buffer[self.req_len..self.rx_len]);
            self.rx_len = remaining;
        } else {
            self.rx_len = 0;
        }
        self.req_len = 0;
        self.releaseRxZeroCopy();
        self.tx_len = 0;
        self.tx_off = 0;
        self.tx_file_data = &.{};
        self.tx_file_off = 0;
        self.method = "";
        self.path = "";
        self.body = "";
        self.req_trailers = &.{};
        self.expect_continue = false;
        self.continue_sent = false;
        self.if_none_match = "";
        self.if_modified_since = "";
        self.range = "";
        self.accept_encoding = "";
        self.host = "";
        // P4: 代理字段随 arena.reset 释放，必须置空防悬垂引用。
        self.proxy_buf = "";
        self.proxy_h1_filter = null;
        self.location_idx = no_location;
        self.table_gen = 0;
        self.proxy_group_idx = no_group;
        self.auth_header = "";
        self.auth_present = false;
        self.cookie_present = false;
        self.upgrade_present = false;
        self.cache_request_bypass = false;
        self.cache_ttl_secs = 0;
        self.cache_fill = null;
        self.cache_hit = false;
        self.h1_link = null;
        self.proxy_retry_pending = false;
        self.proxy_tries = 0;
        self.proxy_started = false;
        self.synthetic_upstream = false;
        self.synthetic_tunnel = false;
        self.keep_alive = true;
        self.upgrade_h2c = false;
        self.trace_begin_emitted = false;
        self.header_end_pos = null;
        if (self.is_http2) {
            // H1 连接从未使用 h2_streams，跳过逐流清理。
            // 合并活跃流判定与空闲槽清理，避免每请求两次遍历 16 槽数组。
            var has_active = false;
            for (&self.h2_streams) |*s| {
                if (s.active) {
                    has_active = true;
                    continue;
                }
                if (s.body.items.len != 0 or s.pend_tx.items.len != 0 or s.pend_off != 0 or s.pend_fin) {
                    s.body.clearRetainingCapacity();
                    s.pend_tx.clearRetainingCapacity();
                    s.pend_off = 0;
                    s.pend_fin = false;
                }
            }
            // 在 HTTP/2 多路复用场景下，如果有活跃流仍在处理中，不能提前重置连接级 arena
            if (!has_active) {
                _ = self.arena.reset(.retain_capacity);
            }
        } else {
            _ = self.arena.reset(.retain_capacity);
        }
    }

    /// HEAD 请求判定（method 为接收缓冲区零拷贝切片或 detach 副本）。
    pub fn isHead(self: *const RequestContext) bool {
        return std.mem.eql(u8, self.method, "HEAD");
    }

    /// HEAD：只发送头部（保留 Content-Length），丢弃正文与流式文件体。
    pub fn trimBodyForHead(self: *RequestContext) void {
        if (!self.isHead()) return;
        if (std.mem.indexOf(u8, self.tx_buffer[0..self.tx_len], "\r\n\r\n")) |i| {
            self.tx_len = i + 4;
        }
        self.tx_file_data = &.{};
        self.tx_file_off = 0;
    }

    inline fn h2StreamMapHash(stream_id: u32) usize {
        return @as(usize, (stream_id *% 2654435761) >> 16) & (h2_stream_map_size - 1);
    }

    pub fn h2StreamMapClear(self: *RequestContext) void {
        @memset(&self.h2_stream_map, 0);
    }

    pub fn h2StreamMapFind(self: *const RequestContext, stream_id: u32) ?usize {
        if (stream_id == 0) return null;
        const mask = h2_stream_map_size - 1;
        var pos = h2StreamMapHash(stream_id);
        var probes: usize = 0;
        while (probes < h2_stream_map_size) : (probes += 1) {
            const v = self.h2_stream_map[pos];
            if (v == 0) return null;
            const slot = @as(usize, v - 1);
            if (slot < self.h2_streams.len) {
                const s = &self.h2_streams[slot];
                if (s.active and s.stream_id == stream_id) return slot;
            }
            pos = (pos + 1) & mask;
        }
        return null;
    }

    pub fn h2StreamMapInsert(self: *RequestContext, stream_id: u32, slot: usize) void {
        if (stream_id == 0 or slot >= self.h2_streams.len) return;
        const mask = h2_stream_map_size - 1;
        var pos = h2StreamMapHash(stream_id);
        var probes: usize = 0;
        while (probes < h2_stream_map_size) : (probes += 1) {
            const v = self.h2_stream_map[pos];
            if (v == 0) {
                self.h2_stream_map[pos] = @intCast(slot + 1);
                return;
            }
            if (@as(usize, v - 1) == slot) return;
            pos = (pos + 1) & mask;
        }
    }

    pub fn h2StreamMapRemove(self: *RequestContext, stream_id: u32) void {
        if (stream_id == 0) return;
        const mask = h2_stream_map_size - 1;
        var pos = h2StreamMapHash(stream_id);
        var probes: usize = 0;
        while (probes < h2_stream_map_size) : (probes += 1) {
            const v = self.h2_stream_map[pos];
            if (v == 0) return;
            const slot = @as(usize, v - 1);
            if (slot < self.h2_streams.len and self.h2_streams[slot].stream_id == stream_id) {
                // backward-shift 删除，避免长连接累积墓碑
                var hole = pos;
                var j = (pos + 1) & mask;
                var guard: usize = 0;
                while (guard < h2_stream_map_size) : (guard += 1) {
                    const nv = self.h2_stream_map[j];
                    if (nv == 0) break;
                    const nslot = @as(usize, nv - 1);
                    if (nslot < self.h2_streams.len) {
                        const nid = self.h2_streams[nslot].stream_id;
                        const home = h2StreamMapHash(nid);
                        const dist_j = (j -% home) & mask;
                        const dist_hole = (j -% hole) & mask;
                        if (dist_j >= dist_hole) {
                            self.h2_stream_map[hole] = nv;
                            hole = j;
                        }
                    }
                    j = (j + 1) & mask;
                }
                self.h2_stream_map[hole] = 0;
                return;
            }
            pos = (pos + 1) & mask;
        }
    }

    /// 检查是否有活跃的 HTTP/2 流
    pub fn hasActiveH2Streams(self: *const RequestContext) bool {
        for (&self.h2_streams) |*s| {
            if (s.active) return true;
        }
        return false;
    }

    /// 释放上下文资源
    /// 释放零拷贝缓冲区并销毁 Arena 分配器
    /// 关闭 sendfile 源 fd（幂等）。响应完成、重置或连接销毁时调用。
    pub fn closeTxFile(self: *RequestContext) void {
        if (self.tx_file_fd >= 0) {
            _ = std.os.linux.close(self.tx_file_fd);
            self.tx_file_fd = -1;
        }
    }

    pub fn deinit(self: *RequestContext) void {
        self.closeTxFile();
        self.releaseRxZeroCopy();
        self.freeOwnedRx();
        if (self.h2_decoder) |d| {
            d.reset();
            self.conn_gpa.destroy(d);
            self.h2_decoder = null;
        }
        for (&self.h2_streams) |*s| {
            s.reset(self.conn_gpa);
        }
        self.h2StreamMapClear();
        self.h2_hdr_block.deinit(self.conn_gpa);
        if (self.upstream_tls_deinit) |deinit_tls| deinit_tls(self.upstream_tls, self.conn_gpa);
        self.upstream_tls = null;
        self.upstream_tls_deinit = null;
        self.arena.deinit();
    }
};

test "context: zero-copy request can be promoted into owned rx buffer" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);

    var rx_storage: [128]u8 = undefined;
    var tx_storage: [128]u8 = undefined;
    var released = false;

    const Hooks = struct {
        fn release(handle: *anyopaque) void {
            const flag: *bool = @ptrCast(@alignCast(handle));
            flag.* = true;
        }
    };

    var ctx = RequestContext{
        .id = 1,
        .arena = arena,
        .rx_buffer = rx_storage[0..],
        .tx_buffer = tx_storage[0..],
    };
    defer ctx.deinit();

    const req = "GET / HTTP/1.1\r\nHost: example";
    ctx.setRxZeroCopy(req, @ptrCast(&released), Hooks.release);
    try std.testing.expectEqualStrings(req, ctx.requestBytes());

    try ctx.promoteZeroCopyToOwned();
    try std.testing.expectEqual(@as(usize, req.len), ctx.rx_len);
    try std.testing.expectEqualStrings(req, ctx.rx_buffer[0..ctx.rx_len]);
    try std.testing.expect(released);
    try std.testing.expectEqualStrings(req, ctx.requestBytes());
}

test "context: large pending request accumulates into owned buffer" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx_storage: [128]u8 = undefined;
    var tx_storage: [64]u8 = undefined;
    var released = false;

    const Hooks = struct {
        fn release(handle: *anyopaque) void {
            const flag: *bool = @ptrCast(@alignCast(handle));
            flag.* = true;
        }
    };

    var ctx = RequestContext{
        .id = 3,
        .arena = arena,
        .rx_buffer = rx_storage[0..],
        .tx_buffer = tx_storage[0..],
        .conn_gpa = std.testing.allocator,
    };
    defer ctx.deinit();

    const first = "A" ** 300; // 超过 rx_buffer(128)
    ctx.req_len = 400;
    ctx.setRxZeroCopy(first, @ptrCast(&released), Hooks.release);
    try ctx.promotePendingRx(16 * 1024);
    try std.testing.expect(ctx.hasOwnedRx());
    try std.testing.expect(released);
    try std.testing.expectEqual(@as(usize, 300), ctx.rxPendingLen());

    const write_slice = ctx.rxWriteSlice();
    try std.testing.expectEqual(@as(usize, 100), write_slice.len);
    @memset(write_slice, 'B');
    ctx.commitRxWrite(100);
    try std.testing.expectEqual(@as(usize, 400), ctx.requestBytes().len);

    ctx.req_len = 400;
    ctx.resetForNextRequest();
    try std.testing.expect(!ctx.hasOwnedRx());
}

test "context: parsed zero-copy metadata can be detached before releasing packet" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);

    var rx_storage: [128]u8 = undefined;
    var tx_storage: [128]u8 = undefined;
    var released = false;

    const Hooks = struct {
        fn release(handle: *anyopaque) void {
            const flag: *bool = @ptrCast(@alignCast(handle));
            flag.* = true;
        }
    };

    var ctx = RequestContext{
        .id = 2,
        .arena = arena,
        .rx_buffer = rx_storage[0..],
        .tx_buffer = tx_storage[0..],
    };
    defer ctx.deinit();

    const req = "GET /detached HTTP/1.1\r\nHost: example\r\n\r\n";
    ctx.setRxZeroCopy(req, @ptrCast(&released), Hooks.release);
    ctx.method = req[0..3];
    ctx.path = req[4..13];

    try ctx.detachZeroCopyMetadata();
    try std.testing.expect(released);
    try std.testing.expect(!ctx.hasZeroCopyRx());
    try std.testing.expectEqualStrings("GET", ctx.method);
    try std.testing.expectEqualStrings("/detached", ctx.path);
}

test "context: h2 stream map survives long-lived stream id churn" {
    const testing = std.testing;
    var ctx: RequestContext = undefined;
    ctx.h2_streams = [1]H2StreamState{.{}} ** h2_max_streams;
    ctx.h2StreamMapClear();

    var next_i: u32 = 0;
    for (0..1200) |step| {
        const slot: usize = step % h2_max_streams;
        if (ctx.h2_streams[slot].active) {
            const old_id = ctx.h2_streams[slot].stream_id;
            ctx.h2StreamMapRemove(old_id);
            ctx.h2_streams[slot].active = false;
            ctx.h2_streams[slot].stream_id = 0;
            try testing.expect(ctx.h2StreamMapFind(old_id) == null);
        }
        const stream_id: u32 = if (step % 11 == 0)
            0x100000 + next_i * 2 + 1
        else
            next_i * 2 + 1;
        next_i +%= 1;
        ctx.h2_streams[slot].active = true;
        ctx.h2_streams[slot].stream_id = stream_id;
        ctx.h2StreamMapInsert(stream_id, slot);

        try testing.expectEqual(@as(?usize, slot), ctx.h2StreamMapFind(stream_id));
        for (0..h2_max_streams) |i| {
            const s = &ctx.h2_streams[i];
            if (!s.active) continue;
            try testing.expectEqual(@as(?usize, i), ctx.h2StreamMapFind(s.stream_id));
        }
    }
    ctx.h2StreamMapClear();
    for (0..h2_max_streams) |i| {
        if (ctx.h2_streams[i].active) {
            try testing.expect(ctx.h2StreamMapFind(ctx.h2_streams[i].stream_id) == null);
        }
    }
}
