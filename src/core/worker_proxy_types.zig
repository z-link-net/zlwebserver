//! 代理槽 DTO 与容量常量。
// ============================================================================
// P2 异步建桥：代理槽 DTO 与容量常量 (Proxy Slot Types & Capacity Constants)
//
// Phase 1 拆分（2026-10-29）自 core/worker.zig 外提，定义与注释逐行保留。
// 这些类型/常量由 worker 的建桥状态机使用，本身不含行为，独立成模块以便
// worker_send / worker_proxy 等后续拆分复用同一份契约。
// ============================================================================

const std = @import("std");
const ConnectRequest = @import("decouple_queues.zig").ConnectRequest;

/// P2 异步建桥：单 worker 在途外联槽上限（扩至 1024 支持高并发瞬时建桥，满 → fail-closed 502）。
pub const proxy_slot_capacity: usize = 1024;
/// connect 完成上限（zlstack 内部半开/退避自行收敛）；超时视为失败并换下一节点。
/// P3 接入 [proxy] connect_timeout_ms 配置化。
pub const proxy_connect_timeout_ns: i128 = 3 * std.time.ns_per_s;
/// 请求字节缓存上限（rx 池缓冲通常 ≤64KB；此为防御性上限 → 超限 502）。
pub const proxy_max_buffered_request: usize = 128 * 1024;

/// 外联请求槽：内存由 worker 独占常驻，done 写回前绝不复用 → 无 UAF。
pub const ProxySlot = struct {
    req: ConnectRequest = .{ .host = "", .port = 0 },
    used: bool = false,
    conn_id: u64 = 0, // 发起方下游 conn（诊断/孤儿回收复核用）
};

/// pending 清单条目：conn ↔ slot 绑定与超时截止。
pub const ProxyPendingEntry = struct {
    conn_id: u64,
    slot: usize,
    node_idx: u16,
    deadline_ns: i128,
};
