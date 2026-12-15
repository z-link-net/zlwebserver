//! 桥接正确性加固纯函数。
// ============================================================================
// P1 桥正确性加固纯函数 (Bridge Correctness Helpers, docs/08 §3.3/§3.4)
//
// Phase 1 拆分（2026-10-29）自 core/worker.zig 外提，实现与注释逐行保留。
// 以下纯函数不依赖 Worker 实例与 zlstackd 守护进程，可在单测门禁内确定性验证。
// ============================================================================

const std = @import("std");
const ctx_mod = @import("../pipeline/context.zig");
const upstream_tls = @import("upstream_tls.zig");
const shared = @import("shared_state.zig");
const proxy_mod = @import("../handler/proxy.zig");
const proxy_types = @import("../handler/proxy_types.zig");

/// 已建桥（peer_id 绑定）下游长连接的空闲上限；由 [proxy].bridge_idle_timeout_ms 覆盖。
pub const bridge_idle_ns_default: i128 = proxy_types.default_bridge_idle_ns;

/// 有效 idle 上限：upstream 外联端默认永不超时（返回 null，生命周期跟随下游桥），
/// 但若为无连接数据报（UDP / Unix Dgram，无 FIN/EOF），则应用 bridge_idle_ns 回收句柄；
/// 已建桥的下游连接取 max(idle, bridge_idle)，避免长连接被常规窗口误杀。
pub fn effectiveIdleNs(idle_timeout_ns: i128, c: *const ctx_mod.RequestContext) ?i128 {
    if (c.role == .upstream) {
        if (c.is_dgram) return proxy_mod.paramsFor(c.server_ctx).bridge_idle_ns;
        return null;
    }
    if (c.peer_id != null) return @max(idle_timeout_ns, proxy_mod.paramsFor(c.server_ctx).bridge_idle_ns);
    return idle_timeout_ns;
}

/// 级联关闭判定：对端尚未绑定、或仍指回正在关闭的 closing_id 时才级联关闭；
/// 对端已换绑其他连接则不关（防误伤；配合调用侧「先摘除再递归」保证防环终止）。
pub fn shouldCascadePeer(peer_ctx: *const ctx_mod.RequestContext, closing_id: u64) bool {
    return peer_ctx.peer_id == null or peer_ctx.peer_id.? == closing_id;
}

/// 桥接转发核心。zlstack 后端 send 遵循 POSIX 部分写契约（单条 ≤ SHM buffer，
/// 返回实际写入量），必须续发直至写尽；先冲刷 dest 已暂存字节以保持字节序，
/// WouldBlock 时把剩余字节追加暂存进 dest.tx_buffer[0..tx_len)（桥接连接不走
/// HTTP 输出管线，tx_buffer 借用为暂存区，tx_off 恒为 0）。暂存放不下 →
/// error.BridgeOverflow，fail-closed，绝不静默丢字节。
/// 冲刷 TLS 回源客户端待发密文（握手 Finished / 加密后的请求或响应）。
pub fn flushTlsOutput(comptime Net: type, dest_ctx: *ctx_mod.RequestContext, to_id: u64) !void {
    const out = upstream_tls.output(dest_ctx);
    if (out.len == 0) return;
    try bridgeForward(Net, dest_ctx, to_id, out);
    upstream_tls.consumeOutput(dest_ctx, out.len);
}

pub fn bridgeForward(comptime Net: type, dest_ctx: *ctx_mod.RequestContext, to_id: u64, data: []const u8) !void {
    var staged = dest_ctx.tx_len; // 暂存区 = tx_buffer[0..staged)
    while (staged > 0) {
        const w = Net.send(to_id, dest_ctx.tx_buffer[0..staged]) catch |err| switch (err) {
            error.WouldBlock => break,
            else => return err,
        };
        if (w == 0) return error.BridgeSendStalled;
        _ = shared.global_state.tx_bytes.fetchAdd(w, .monotonic);
        if (w >= staged) {
            staged = 0;
            dest_ctx.tx_len = 0;
        } else {
            std.mem.copyForwards(u8, dest_ctx.tx_buffer[0 .. staged - w], dest_ctx.tx_buffer[w..staged]);
            staged -= w;
            dest_ctx.tx_len = staged;
        }
    }
    var off: usize = 0;
    while (staged == 0 and off < data.len) {
        const w = Net.send(to_id, data[off..]) catch |err| switch (err) {
            error.WouldBlock => break,
            else => return err,
        };
        if (w == 0) return error.BridgeSendStalled;
        _ = shared.global_state.tx_bytes.fetchAdd(w, .monotonic);
        off += w;
    }
    const rem = data.len - off;
    if (rem == 0) return;
    if (staged + rem > dest_ctx.tx_buffer.len) return error.BridgeOverflow;
    @memcpy(dest_ctx.tx_buffer[staged .. staged + rem], data[off..]);
    dest_ctx.tx_len = staged + rem;
}
