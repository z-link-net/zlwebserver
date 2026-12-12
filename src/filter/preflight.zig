//! 统一请求预检。
// ============================================================================
// 统一请求预检（L3/L4 防火墙 → 令牌桶限流）
//
// H1/H2/H3 共用同一判定顺序与条件，避免三处各写一遍导致漂移；
// 各协议只保留自己的拒绝响应格式（H1 明文 403/429、H2/H3 帧内状态码）。
// ============================================================================

const std = @import("std");
const ctx_mod = @import("../pipeline/context.zig");
const firewall = @import("firewall.zig");
const server_context = @import("../core/server_context.zig");
const guard = @import("guard.zig");

pub const Decision = enum {
    allow,
    firewall_reject,
    guard_reject,
};

/// H1/H2：从 RequestContext 取对端身份（accept 阶段已填充）。
pub inline fn decideCtx(ctx: *ctx_mod.RequestContext) Decision {
    const fw = firewall.forContext(ctx.server_ctx);
    const g = guard.forContext(ctx.server_ctx);
    if (!fw.allowCtx(ctx)) return .firewall_reject;
    if (!g.allowRequest(ctx)) return .guard_reject;
    return .allow;
}

/// H3：直接使用 QUIC Request 的 peer 字段，避免为 UDP 路径伪造 RequestContext。
pub inline fn decidePeerFor(server_ctx: *server_context.ServerContext, peer_ip4: u32, peer_known: bool) Decision {
    const fw = firewall.forContext(server_ctx);
    const g = guard.forContext(server_ctx);
    if (!fw.allowPeer(peer_ip4, peer_known)) return .firewall_reject;
    if (!g.allowGlobal()) return .guard_reject;
    if (!g.allowPerIp(peer_ip4)) return .guard_reject;
    return .allow;
}

pub inline fn decidePeer(peer_ip4: u32, peer_known: bool) Decision {
    return decidePeerFor(&server_context.global, peer_ip4, peer_known);
}

test "preflight: defaults allow and firewall reject short-circuits" {
    firewall.global.reset();
    guard.global.configure(false, 0, 0);
    guard.global.configurePerIp(0, 0);
    defer {
        firewall.global.reset();
        guard.global.configure(false, 0, 0);
        guard.global.configurePerIp(0, 0);
    }

    var ctx: ctx_mod.RequestContext = undefined;
    ctx.server_ctx = &server_context.global;
    ctx.peer_ip4 = 0;
    ctx.peer_known = true;
    try std.testing.expectEqual(Decision.allow, decideCtx(&ctx));
    try std.testing.expectEqual(Decision.allow, decidePeer(0, true));

    const ip = firewall.parseIp4("10.1.2.3").?;
    firewall.global.configure(true, "10.1.2.3", .allow);
    try std.testing.expectEqual(Decision.firewall_reject, decidePeer(ip, true));
    ctx.peer_ip4 = ip;
    try std.testing.expectEqual(Decision.firewall_reject, decideCtx(&ctx));
}
