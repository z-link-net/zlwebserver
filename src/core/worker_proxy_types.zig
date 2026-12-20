//! 代理槽 DTO 与容量常量。
// ============================================================================
// P2 异步建桥：代理槽 DTO 与容量常量 (Proxy Slot Types & Capacity Constants)
//
// Phase 1 拆分（2026-10-29）自 core/worker.zig 外提，定义与注释逐行保留。
// 这些类型/常量由 worker 的建桥状态机使用，本身不含行为，独立成模块以便
// worker_send / worker_proxy 等后续拆分复用同一份契约。
// ============================================================================

const ConnectRequest = @import("decouple_queues.zig").ConnectRequest;
const ctx_mod = @import("../pipeline/context.zig");

/// P2 异步建桥：单 worker 在途外联槽上限（扩至 1024 支持高并发瞬时建桥，满 → fail-closed 502）。
pub const proxy_slot_capacity: usize = 1024;

/// 外联请求槽：内存由 worker 独占常驻，done 写回前绝不复用 → 无 UAF。
pub const ProxySlot = struct {
    req: ConnectRequest = .{ .host = "", .port = 0 },
    used: bool = false,
    conn_id: u64 = 0, // 发起方下游 conn（诊断/孤儿回收复核用）
};

/// 外联意图：H1 下游字节桥，或 H2 下游按流回源。
/// h2_stream 优先复用单 worker 内的 H2 回源会话池（多流共享一条上游连接），
/// 池内无可用容量时才新建连接（复用池见 H2SessionEntry）。
pub const ProxyKind = enum { h1_bridge, h2_stream, h3_stream, h1_h2_stream };

/// 未绑定 H2 回源会话的槽位哨兵值（RequestContext.h2_sess_slot / Link.sess_slot）。
pub const h2_session_none: u8 = 0xff;

/// 回源会话承载的下游代理类型：决定会话流 user 指针的解释与收尾动作。
pub const SessionKind = enum { h2, h3, h1 };

/// 单 worker 的 H2 回源复用连接上限。
/// 与「一条下游连接的最大并发流数」对齐：下游满并发突发时每流可能各自发起一次
/// 建连（同步回合内还没有可复用会话），池容量必须能容纳该突发，否则会 fail-closed。
pub const h2_session_capacity: usize = ctx_mod.h2_max_streams;

/// H2 回源会话池条目：一条可承载多流的上游连接。
/// 仅 worker 线程访问（无锁）；Link 以 槽位 + 世代 反查，避免槽位复用后误指。
pub const H2SessionEntry = struct {
    in_use: bool = false,
    /// 本会话链路的空闲上限（取绑定流中最大的 location bridge_idle_ns；0=用全局默认）。
    idle_limit_ns: i128 = 0,
    /// 所属下游代理类型（同一会话只承载同类型 Link）。
    kind: SessionKind = .h2,
    /// 分配代数：每次复用槽位 +1，Link 记录该代数做有效性校验。
    epoch: u32 = 0,
    /// 命中的上游节点（*UpstreamNode，进程内地址稳定）。
    node: ?*anyopaque = null,
    /// 承载会话的上游连接 id；0 表示建连尚未完成。
    up_id: u64 = 0,
    /// 会话（*client_session.Session）；in_use 时必须非空。
    sess: ?*anyopaque = null,
    /// 仍绑定在本会话上的 Link 数。
    links: u32 = 0,
    /// 会话空闲起始时刻（links == 0 时有效）。
    idle_since: i128 = 0,
    /// 正在失败收敛（防冲刷路径递归进入收敛逻辑）。
    failing: bool = false,
    /// 创建该会话时的运行时表代际；热加载换代后旧会话不再复用并按空闲回收。
    generation: u64 = 0,
};

/// pending 清单条目：conn ↔ slot 绑定与超时截止。
pub const ProxyPendingEntry = struct {
    conn_id: u64,
    slot: usize,
    node_idx: u16,
    deadline_ns: i128,
    kind: ProxyKind = .h1_bridge,
    /// kind=h2_stream 时的下游流槽位下标（用于回查 Link）。
    stream_idx: u16 = 0,
    /// kind=h2_stream 同节点建连合并：发起者占用的待定池槽与世代。
    pending_slot: u8 = h2_session_none,
    pending_epoch: u32 = 0,
    /// kind=h3_stream 对应的 H3 代理 Link（*h3_proxy.Link）。
    h3_link: ?*anyopaque = null,
    /// kind=h1_h2_stream 对应的 H1→H2 Link（*h1_h2_proxy.Link）。
    h1_link: ?*anyopaque = null,
};
