//! H3 上游会话桥接（serviceH3SessionLink / finishH3SessionBridge）。
// 从 worker_ops_proxy_h2.zig 拆出以守行数上限（2026-12-20）。
// 单向依赖 worker_ops_proxy_h2（无回指）：旧文件不调用本模块任何函数。
const std = @import("std");
const worker_proxy_types = @import("worker_proxy_types.zig");
const ctx_mod = @import("../pipeline/context.zig");
const proxy_types = @import("../handler/proxy_types.zig");
const proxy_mod = @import("../handler/proxy.zig");
const proxy_sticky = @import("../handler/proxy_sticky.zig");
const swallowed = @import("swallowed.zig");
const h3_proxy = @import("h3_proxy.zig");
const h2_proxy = @import("h2_proxy.zig");
const client_session = @import("../protocol/http2/client_session.zig");
const time_util = @import("../utils/time.zig");
const worker_base = @import("worker_base.zig");
const upstream_tls = @import("upstream_tls.zig");
const h2_ops = @import("worker_ops_proxy_h2.zig");
const worker_bridge = @import("worker_bridge.zig");

const sessionOf = h2_ops.sessionOf;
const entryForOwner = h2_ops.entryForOwner;
const acquireH2SessionSlot = h2_ops.acquireH2SessionSlot;
const clearAnyPending = h2_ops.clearAnyPending;
const pendingEntryAt = h2_ops.pendingEntryAt;
const failPendingBySlot = h2_ops.failPendingBySlot;
const bindPendingWaiters = h2_ops.bindPendingWaiters;
const bindLinkToSessionImpl = h2_ops.bindLinkToSessionImpl;
const flushH2SessionOutput = h2_ops.flushH2SessionOutput;
const drainH3SessionLink = h2_ops.drainH3SessionLink;
const releaseLinkSessionImpl = h2_ops.releaseLinkSessionImpl;
const h2SessionTeardown = h2_ops.h2SessionTeardown;
const failAdoptedPending = h2_ops.failAdoptedPending;

/// H3 会话流推进：WS 上行泵送到会话流 + 会话响应按流搬运。
pub fn serviceH3SessionLink(comptime Net: type, self: anytype, link: *h3_proxy.Link) void {
    const slot = link.sess_slot;
    if (slot == worker_proxy_types.h2_session_none) return;
    if (link.closed or link.failed) {
        releaseLinkSessionImpl(Net, self, link);
        return;
    }
    const entry = entryForOwner(Net, self, link) orelse {
        if (!link.failed and !link.ended) h3_proxy.fail(link, 502);
        link.sess_slot = worker_proxy_types.h2_session_none;
        link.sess_epoch = 0;
        link.sess_sid = 0;
        return;
    };
    if (entry.sess == null) return;
    const sid = link.sess_sid;
    const sess = sessionOf(entry);
    if (link.ws and !link.ws_fallback) {
        var flushed = false;
        const pending = h3_proxy.wsUpstreamPending(link);
        if (pending.len > 0) {
            const sent = sess.sendWsData(sid, pending) catch 0;
            if (sent > 0) {
                h3_proxy.consumeWsUpstream(link, sent);
                flushed = true;
            }
        }
        if (link.ws_down_end and !link.sess_ws_end_sent and h3_proxy.wsUpstreamPending(link).len == 0) {
            if (sess.endWsStream(sid)) |_| {
                link.sess_ws_end_sent = true;
                flushed = true;
            } else |_| {}
        }
        if (flushed) {
            if (self.conn_map.get(entry.up_id)) |uctx| flushH2SessionOutput(Net, self, slot, entry, uctx);
        }
    }
    if (entry.sess != null and (sess.responseLen(sid) > 0 or sess.ended(sid) or sess.failed(sid))) {
        drainH3SessionLink(Net, self, slot, entry, sid);
    }
}

/// H3 下游 → H2/H2C/TLS H2 上游的会话接管：建会话 + 传输层（可选 TLS）+ 首条流。
pub fn finishH3SessionBridge(
    comptime Net: type,
    self: anytype,
    up_id: u64,
    uctx: *ctx_mod.RequestContext,
    link: *h3_proxy.Link,
    node: *proxy_types.UpstreamNode,
) !void {
    // 同节点建连合并的发起者：优先接管它事先占用的待定条目（保留等待者计数）。
    var slot: usize = undefined;
    var adopted = false;
    if (link.pending_leader and link.pending_slot != worker_proxy_types.h2_session_none) {
        if (pendingEntryAt(Net, self, link.pending_slot, link.pending_epoch)) |e| {
            if (e.kind == .h3) {
                slot = link.pending_slot;
                adopted = true;
            }
        }
    }
    if (!adopted) {
        slot = acquireH2SessionSlot(Net, self) orelse {
            clearAnyPending(link);
            if (uctx.close_reason == null) uctx.close_reason = .bridge_error;
            self.closeConnection(up_id);
            return error.H2SessionSlotsExhausted;
        };
    }
    const entry = &self.h2_sessions[slot];
    const sess = client_session.Session.init(self.allocator, if (node.tls) "https" else "http", node.host) catch |err| {
        if (adopted) failPendingBySlot(Net, self, @intCast(slot), entry.epoch, h2_proxy.status_bad_gateway);
        clearAnyPending(link);
        if (uctx.close_reason == null) uctx.close_reason = .bridge_error;
        self.closeConnection(up_id);
        return err;
    };
    if (!adopted) {
        entry.in_use = true;
        entry.kind = .h3;
        entry.failing = false;
        entry.node = @ptrCast(node);
        entry.up_id = 0;
        entry.sess = null;
        entry.links = 0;
        entry.idle_since = 0;
        self.h2_session_count += 1;
    }
    entry.in_use = true;
    entry.kind = .h3;
    entry.failing = false;
    entry.node = @ptrCast(node);
    entry.up_id = up_id;
    entry.sess = sess;
    entry.idle_since = 0;
    entry.generation = self.server_ctx.tablesGeneration();
    clearAnyPending(link);
    uctx.h2_sess = sess;
    uctx.h2_sess_slot = @intCast(slot);
    if (node.tls) {
        const cfg_proxy = uctx.server_ctx.proxy;
        const initial = sess.pendingOutput();
        upstream_tls.attachSession(
            self.allocator,
            uctx,
            node.host,
            initial,
            cfg_proxy.upstream_verify_tls,
            cfg_proxy.caFile(),
            upstream_tls.trustFrom(cfg_proxy.upstream_trust),
            upstream_tls.clientAuthFrom(cfg_proxy.upstream_client_creds),
        ) catch |err| {
            failAdoptedPending(Net, self, slot, entry);
            h2SessionTeardown(Net, self, entry);
            return err;
        };
        sess.consumeOutput(initial.len);
        worker_bridge.flushTlsOutput(Net, uctx, up_id) catch {
            failAdoptedPending(Net, self, slot, entry);
            h2SessionTeardown(Net, self, entry);
            return error.BridgeSendFailed;
        };
    }
    if (!bindLinkToSessionImpl(.h3, Net, self, link, slot, entry, uctx)) {
        failAdoptedPending(Net, self, slot, entry);
        h2SessionTeardown(Net, self, entry);
        return error.H2SessionOpenFailed;
    }
    // 同节点并发突发中合并进来的等待者：在同一会话上各自开流。
    bindPendingWaiters(Net, self, slot, entry, uctx);
    std.log.info("[PROXY_BRIDGE] H3 session established id={} up_id={} node={s}", .{
        link.id, up_id, node.host,
    });
    if (comptime @hasDecl(Net, "rearm")) {
        Net.rearm(up_id);
    }
}
