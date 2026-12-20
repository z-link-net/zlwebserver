//! Worker 侧 HTTP/3 下游流级代理操作群。
// ============================================================================
// 流程：adapter 命中代理前缀 → 线程本地钩子 enqueueIntent 建 Link 并入队 →
// serviceH3Proxy 发起异步建连（复用 proxy_slots / serviceProxyConnects）→
// 上游响应经 response_parse 增量编码进 Link.out → 引擎 http3Respond 分片
// 写回（末片 FIN），上游读取按 Link.out 上限背压；支持超过 1 MiB 流式响应与
// trailing HEADERS（响应 trailers）。
// 上游支持 H1 / TLS H1 / H2C / TLS H2（经 upstream_tls 单流编解码）。
// ============================================================================
const std = @import("std");
const zlcore = @import("zlcore");
const build_options = @import("build_options");
const ctx_mod = @import("../pipeline/context.zig");
const h3_proxy = @import("h3_proxy.zig");
const h3_proxy_hook = @import("h3_proxy_hook.zig");
const proxy_mod = @import("../handler/proxy.zig");
const proxy_sticky = @import("../handler/proxy_sticky.zig");
const proxy_types = @import("../handler/proxy_types.zig");
const proxy_request = @import("../handler/proxy_request.zig");
const header_ops = @import("../handler/header_ops.zig");
const upstream_tls = @import("upstream_tls.zig");
const worker_bridge = @import("worker_bridge.zig");
const worker_proxy_types = @import("worker_proxy_types.zig");
const ops_proxy_h2 = @import("worker_ops_proxy_h2.zig");
const ops_session_h3 = @import("worker_ops_session_h3.zig");
const ops_udp = @import("worker_ops_udp.zig");
const shared = @import("shared_state.zig");
const swallowed = @import("swallowed.zig");
const time_util = @import("../utils/time.zig");
const socket_traits = zlcore.traits.socket;
const ConnectionId = zlcore.quic.zlquic.engine.trait.ConnectionId;

/// adapter/router 命中代理前缀后的同步入口：构建 H1 请求并登记 Link。
/// 返回 false 表示拒绝（调用方同步回 502）。
pub fn enqueueIntent(comptime Net: type, self: anytype, intent: h3_proxy_hook.ProxyIntent) bool {
    if (comptime !@hasDecl(Net, "connectAsync")) return false;
    if (intent.conn_cid_len == 0 or intent.conn_cid_len > 20) return false;
    if (self.h3_link_count >= self.h3_links.len) return false;
    const ip_acl = @import("../core/ip_acl.zig");
    var peer_fmt_buf: [64]u8 = undefined;
    const peer_fmt_addr: ?ip_acl.IpAddr = if (!intent.peer_known) null else if (intent.peer_is_v6) .{ .v6 = intent.peer_ip6 } else .{ .v4 = intent.peer_ip4 };
    const peer_fmt_text: []const u8 = if (peer_fmt_addr) |a| ip_acl.formatAddr(&peer_fmt_buf, a) else "";
    const tf_opt = proxy_request.transformForGen(
        self.server_ctx,
        intent.table_gen,
        intent.location_idx,
        intent.authority,
        intent.scheme,
        peer_fmt_text,
        intent.peer_known,
    );
    const req = if (intent.ws)
        (if (tf_opt) |tf|
            proxy_request.buildWsUpgradeRequestWithTransform(
                self.allocator,
                intent.path,
                intent.authority,
                intent.headers,
                tf,
            ) catch return false
        else
            proxy_request.buildWsUpgradeRequest(
                self.allocator,
                intent.path,
                intent.authority,
                intent.headers,
            ) catch return false)
    else
        (if (tf_opt) |tf|
            proxy_request.buildH1RequestWithTransform(
                self.allocator,
                intent.method,
                intent.path,
                intent.authority,
                intent.headers,
                intent.body,
                intent.trailers,
                tf,
            ) catch return false
        else
            proxy_request.buildH1Request(
                self.allocator,
                intent.method,
                intent.path,
                intent.authority,
                intent.headers,
                intent.body,
                intent.trailers,
            ) catch return false);
    if (req.len > proxy_mod.paramsForLocationGen(self.server_ctx, intent.table_gen, intent.location_idx).max_buffered_request) {
        self.allocator.free(req);
        return false;
    }
    const link = h3_proxy.create(
        self.allocator,
        self.next_h3_link_id,
        intent.conn_cid[0..intent.conn_cid_len],
        intent.stream_id,
        req,
        !intent.ws and std.mem.eql(u8, intent.method, "HEAD"),
        intent.ws,
        self.server_ctx.h2_header_block_limit,
    ) catch {
        self.allocator.free(req);
        return false;
    };
    // 代理响应压缩上下文（客户端 Accept-Encoding 在意图头中；WS 隧道不压缩）。
    var accept_enc: []const u8 = "";
    for (intent.headers) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "accept-encoding")) {
            accept_enc = h.value;
            break;
        }
    }
    h3_proxy.setCompressionContext(link, @ptrCast(self.server_ctx), accept_enc);
    h3_proxy.setTransformContext(link, @ptrCast(self.server_ctx), intent.location_idx, intent.table_gen, intent.authority, intent.scheme, peer_fmt_text);
    link.location_idx = intent.location_idx;
    link.table_gen = intent.table_gen;
    var cookie_hdr: ?[]const u8 = null;
    for (intent.headers) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "cookie")) {
            cookie_hdr = h.value;
            break;
        }
    }
    // 缓存 location（无响应头改写）的 GET 流：挂载响应捕获器，随上游字节写入缓存。
    if (!intent.ws and std.mem.eql(u8, intent.method, "GET")) {
        var has_range = false;
        var has_auth = false;
        var has_cookie = false;
        for (intent.headers) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, "range")) has_range = true;
            if (std.ascii.eqlIgnoreCase(h.name, "authorization")) has_auth = true;
            if (std.ascii.eqlIgnoreCase(h.name, "cookie")) has_cookie = true;
        }
        const cache_mod = @import("../handler/proxy_cache.zig");
        if (!has_range and !has_auth and !has_cookie) {
            if (cache_mod.threadCache()) |cache| {
                const gen = intent.table_gen;
                const ttl = cache_mod.locationTtl(self.server_ctx, gen, intent.location_idx);
                if (ttl > 0) {
                    const loc = &self.server_ctx.tablesForGen(gen).locations.entries[intent.location_idx];
                    if (loc.resp_op_count == 0) {
                        if (cache_mod.Capture.createForRequest(
                            self.allocator,
                            cache,
                            gen,
                            intent.location_idx,
                            intent.method,
                            intent.authority,
                            intent.path,
                            accept_enc,
                            ttl,
                        )) |cap| {
                            link.cache_fill = cap;
                        }
                    }
                }
            }
        }
    }
    const lb_start = proxy_mod.selectStartForLocationReqGen(self.server_ctx, intent.table_gen, intent.location_idx, intent.peer_ip4, intent.peer_known, link.req);
    const sticky_start = proxy_sticky.startIndexForLocationGen(self.server_ctx, intent.table_gen, intent.location_idx, cookie_hdr);
    link.start_idx = @intCast(sticky_start orelse lb_start);
    h3_proxy.enableRetry(link, proxy_mod.paramsForLocationGen(self.server_ctx, intent.table_gen, intent.location_idx).retry);
    self.next_h3_link_id +%= 1;
    self.h3_links[self.h3_link_count] = link;
    self.h3_link_count += 1;
    return true;
}

fn removeH3LinkAt(self: anytype, i: usize) void {
    self.h3_link_count -= 1;
    if (i != self.h3_link_count) self.h3_links[i] = self.h3_links[self.h3_link_count];
    self.h3_links[self.h3_link_count] = null;
}

fn failH3Link(link: *h3_proxy.Link, status: u16) void {
    if (link.closed) return;
    h3_proxy.fail(link, status);
}

/// 发起一次 H3 流级外联（节点选择 + 槽位 + 异步 connect + pending 登记）。
fn startH3ProxyConnect(comptime Net: type, self: anytype, link: *h3_proxy.Link) void {
    if (link.closed or link.failed) return;
    const gen = link.table_gen;
    const idx = proxy_mod.selectNodeForLocationGen(self.server_ctx, gen, link.location_idx, link.tries, link.start_idx) orelse {
        failH3Link(link, 502);
        return;
    };
    const node = proxy_mod.upstreamAtGenFor(self.server_ctx, gen, idx) orelse {
        failH3Link(link, 502);
        return;
    };
    var sticky_buf: [proxy_sticky.set_cookie_max_len]u8 = undefined;
    h3_proxy.setStickyHeader(link, proxy_sticky.setCookieForLocationNodeGen(self.server_ctx, gen, link.location_idx, node, &sticky_buf));
    if (node.proto == .h3) {
        link.node = @ptrCast(node);
        if (@import("worker_ops_upstream_h3.zig").start(Net, self, .h3_link, @ptrCast(link), 0, link.req, node, link.location_idx, gen)) {
            link.h3_up_pending = true;
            return;
        }
        link.tries +%= 1;
        if (proxy_mod.selectNodeForLocationGen(self.server_ctx, gen, link.location_idx, link.tries, link.start_idx) != null) {
            startH3ProxyConnect(Net, self, link);
        } else {
            failH3Link(link, 502);
        }
        return;
    }
    // H2/H2C/TLS H2 上游：优先复用既有回源会话（多流共用一条连接），
    // 并参与同节点建连合并（并发突发只打一条上游连接）。
    if (node.h2) {
        if (ops_proxy_h2.tryReuseH2SessionForH3(Net, self, link, node)) return;
        if (ops_proxy_h2.tryJoinPendingH2ForH3(Net, self, link, node)) {
            std.log.info("[PROXY_BRIDGE] H3 connect coalesced id={} stream={} node={s}", .{ link.id, link.stream_id, node.host });
            return;
        }
        _ = ops_proxy_h2.createPendingH2ForH3(Net, self, link, node);
    }
    const slot_idx = self.acquireProxySlot() orelse {
        std.log.warn("Proxy(H3): connect 槽池已满，fail-closed", .{});
        if (node.h2) ops_proxy_h2.abandonPendingLeaderH3(Net, self, link);
        failH3Link(link, 502);
        return;
    };
    const slot = &self.proxy_slots[slot_idx];
    slot.* = .{
        .req = .{
            .host = node.host,
            .port = node.port,
            .proto = @intFromEnum(node.proto),
            .resolved_ip = node.resolved_ip.load(.acquire),
        },
        .used = true,
        .conn_id = link.id,
    };
    link.node = @ptrCast(node);
    Net.connectAsync(&slot.req) catch {
        slot.used = false;
        proxy_mod.markUpstreamUnhealthyGenFor(self.server_ctx, gen, idx);
        link.tries +%= 1;
        if (proxy_mod.selectNodeForLocationGen(self.server_ctx, gen, link.location_idx, link.tries, link.start_idx) != null) {
            if (node.h2) ops_proxy_h2.respawnPendingLeaderH3(Net, self, link, link.tries);
            startH3ProxyConnect(Net, self, link);
        } else {
            if (node.h2) ops_proxy_h2.abandonPendingLeaderH3(Net, self, link);
            failH3Link(link, 502);
        }
        return;
    };
    if (!self.addProxyPending(.{
        .conn_id = link.id,
        .slot = slot_idx,
        .node_idx = @intCast(idx),
        .deadline_ns = @as(i128, @intCast(time_util.nanoTimestamp())) + proxy_mod.paramsForLocationGen(self.server_ctx, link.table_gen, link.location_idx).connect_timeout_ns,
        .kind = .h3_stream,
        .h3_link = @ptrCast(link),
        .pending_slot = link.pending_slot,
        .pending_epoch = link.pending_epoch,
    })) {
        slot.req.cancelled.store(true, .release);
        if (node.h2) ops_proxy_h2.abandonPendingLeaderH3(Net, self, link);
        failH3Link(link, 502);
    }
}

/// 外联完成/失败/超时推进。返回 true 表示 pending 条目已移除。
pub fn serviceH3Connect(comptime Net: type, self: anytype, i: usize, e: worker_proxy_types.ProxyPendingEntry) bool {
    const slot = &self.proxy_slots[e.slot];
    const link_opt: ?*h3_proxy.Link = if (e.h3_link) |raw| @ptrCast(@alignCast(raw)) else null;
    var link: ?*h3_proxy.Link = null;
    if (link_opt) |l| {
        if (!l.closed and !l.failed and l.up_id == 0 and l.connect_started) link = l;
    }
    if (link == null) {
        if (!slot.req.cancelled.load(.acquire)) slot.req.cancelled.store(true, .release);
        if (slot.req.done.load(.acquire)) {
            if (slot.req.result_id) |orphan| swallowed.closeQuiet(Net, orphan);
            ops_proxy_h2.failPendingBySlotForH3(Net, self, e.pending_slot, e.pending_epoch, 502);
            self.releaseProxySlot(e.slot);
            self.removeProxyPending(i);
            return true;
        }
        return false;
    }
    const l = link.?;
    if (!slot.req.done.load(.acquire)) {
        if (@as(i128, @intCast(time_util.nanoTimestamp())) > e.deadline_ns and !slot.req.cancelled.load(.acquire)) {
            std.log.warn("Proxy(H3): 连接节点 idx={d} 超时，宣告放弃", .{e.node_idx});
            slot.req.cancelled.store(true, .release);
        }
        return false;
    }
    const cancelled = slot.req.cancelled.load(.acquire);
    const up_opt = slot.req.result_id;
    const err_opt = slot.req.result_err;
    self.releaseProxySlot(e.slot);
    self.removeProxyPending(i);
    if (cancelled) {
        if (up_opt) |orphan| swallowed.closeQuiet(Net, orphan);
        if (l.pending_slot != worker_proxy_types.h2_session_none) ops_proxy_h2.abandonPendingLeaderH3(Net, self, l);
        ops_proxy_h2.failPendingBySlotForH3(Net, self, e.pending_slot, e.pending_epoch, 502);
        failH3Link(l, 502);
        return true;
    }
    if (err_opt == null and up_opt != null) {
        if (finishH3ProxyBridge(Net, self, up_opt.?, l)) |_| {
            proxy_mod.markUpstreamSuccessGenFor(self.server_ctx, l.table_gen, e.node_idx);
        } else |err| {
            std.log.warn("Proxy(H3): 建桥失败 id={}: {}", .{ l.id, err });
            if (proxy_mod.upstreamAtGenFor(self.server_ctx, l.table_gen, e.node_idx)) |_| {
                proxy_mod.markUpstreamUnhealthyGenFor(self.server_ctx, l.table_gen, e.node_idx);
            }
            if (l.pending_slot != worker_proxy_types.h2_session_none) ops_proxy_h2.abandonPendingLeaderH3(Net, self, l);
            ops_proxy_h2.failPendingBySlotForH3(Net, self, e.pending_slot, e.pending_epoch, 502);
            failH3Link(l, 502);
        }
        return true;
    }
    if (proxy_mod.upstreamAtGenFor(self.server_ctx, l.table_gen, e.node_idx)) |_| {
        proxy_mod.markUpstreamUnhealthyGenFor(self.server_ctx, l.table_gen, e.node_idx);
    }
    l.tries +%= 1;
    if (proxy_mod.selectNodeForLocationGen(self.server_ctx, l.table_gen, l.location_idx, l.tries, l.start_idx) != null) {
        if (l.pending_slot != worker_proxy_types.h2_session_none) ops_proxy_h2.respawnPendingLeaderH3(Net, self, l, l.tries);
        startH3ProxyConnect(Net, self, l);
    } else {
        if (l.pending_slot != worker_proxy_types.h2_session_none) ops_proxy_h2.abandonPendingLeaderH3(Net, self, l);
        ops_proxy_h2.failPendingBySlotForH3(Net, self, e.pending_slot, e.pending_epoch, 502);
        failH3Link(l, 502);
    }
    return true;
}

fn sendH3Request(comptime Net: type, link: *h3_proxy.Link) !bool {
    while (!h3_proxy.requestSent(link)) {
        const w = Net.send(link.up_id, link.req[link.req_off..]) catch |err| switch (err) {
            error.WouldBlock => return false,
            else => return err,
        };
        if (w == 0) return error.BridgeSendStalled;
        _ = shared.global_state.tx_bytes.fetchAdd(w, .monotonic);
        link.req_off += w;
    }
    return true;
}

fn finishH3ProxyBridge(comptime Net: type, self: anytype, up_id: u64, link: *h3_proxy.Link) !void {
    if (comptime @hasDecl(Net, "adoptOutgoingConn")) {
        Net.adoptOutgoingConn(up_id, @intCast(self.cpu_id));
    }
    try self.acceptNewConnection(up_id);
    const uctx = self.conn_map.get(up_id) orelse {
        swallowed.closeQuiet(Net, up_id);
        return error.BridgePeerGone;
    };
    uctx.backend = .posix;
    uctx.role = .upstream;
    uctx.proxy_node = link.node;
    const node: ?*proxy_types.UpstreamNode = if (link.node) |np| @ptrCast(@alignCast(np)) else null;
    // H2 上游：一条连接承载多流，连接归会话池所有（link 只持流标识）。
    if (node) |n| {
        if (n.proto == .udp or n.proto == .unix_dgram) return error.UnsupportedUpstreamProto;
        _ = n.active_conns.fetchAdd(1, .monotonic);
        if (n.h2) {
            return ops_session_h3.finishH3SessionBridge(Net, self, up_id, uctx, link, n);
        }
    }
    uctx.h3_link = @ptrCast(link);
    link.up_id = up_id;
    const needs_codec = if (node) |n| (n.tls or n.h2) else false;
    if (needs_codec) {
        const n = node.?;
        const cfg_proxy = uctx.server_ctx.proxy;
        try upstream_tls.attach(
            self.allocator,
            uctx,
            n.host,
            link.req,
            cfg_proxy.upstream_verify_tls,
            cfg_proxy.caFile(),
            upstream_tls.trustFrom(cfg_proxy.upstream_trust),
            upstream_tls.clientAuthFrom(cfg_proxy.upstream_client_creds),
            n.tls,
            n.h2,
        );
        if (link.req.len > 0) link.allocator.free(link.req);
        link.req = &.{};
        link.req_off = 0;
        worker_bridge.flushTlsOutput(Net, uctx, up_id) catch {
            return error.BridgeSendFailed;
        };
    } else {
        _ = sendH3Request(Net, link) catch {
            return error.BridgeSendFailed;
        };
    }
    if (comptime @hasDecl(Net, "rearm")) Net.rearm(up_id);
}

/// 解绑并关闭上游连接（Link 仍由 h3_links 持有，稍后由 serviceH3Proxy 回收）。
fn detachH3Upstream(comptime Net: type, self: anytype, link: *h3_proxy.Link, up_id: u64) void {
    if (up_id == 0) return;
    if (link.up_id == up_id) link.up_id = 0;
    if (self.conn_map.get(up_id)) |uctx| {
        if (uctx.h3_link) |raw| {
            if (raw == @as(*anyopaque, @ptrCast(link))) uctx.h3_link = null;
        }
        if (uctx.close_reason == null) uctx.close_reason = .pipeline_close;
        self.closeConnection(up_id);
    } else {
        swallowed.closeQuiet(Net, up_id);
    }
}

fn flushH3Upstream(comptime Net: type, self: anytype, link: *h3_proxy.Link, uctx: *ctx_mod.RequestContext) !void {
    _ = self;
    if (link.ws) {
        try flushWsUpstream(Net, link, uctx);
        return;
    }
    if (uctx.upstream_tls != null) {
        try worker_bridge.flushTlsOutput(Net, uctx, link.up_id);
        return;
    }
    _ = try sendH3Request(Net, link);
}

/// WS 隧道上行：先保证握手请求发完，再把下游 DATA 字节泵到上游 socket。
fn flushWsUpstream(comptime Net: type, link: *h3_proxy.Link, uctx: *ctx_mod.RequestContext) !void {
    if (link.ws_fallback) return;
    if (!h3_proxy.requestSent(link)) {
        if (uctx.upstream_tls != null) return;
        _ = try sendH3Request(Net, link);
        if (!h3_proxy.requestSent(link)) return;
    }
    if (link.up_id == 0) return;
    const pending = h3_proxy.wsUpstreamPending(link);
    if (pending.len == 0) return;
    if (uctx.upstream_tls != null) {
        try upstream_tls.queue(uctx, pending);
        h3_proxy.consumeWsUpstream(link, pending.len);
        try worker_bridge.flushTlsOutput(Net, uctx, link.up_id);
        return;
    }
    const w = Net.send(link.up_id, pending) catch |err| switch (err) {
        error.WouldBlock => return,
        else => return err,
    };
    if (w == 0) return;
    _ = shared.global_state.tx_bytes.fetchAdd(w, .monotonic);
    h3_proxy.consumeWsUpstream(link, w);
}

fn findH3Link(self: anytype, conn_cid: []const u8, stream_id: i64) ?*h3_proxy.Link {
    var i: usize = 0;
    while (i < self.h3_link_count) : (i += 1) {
        const link = self.h3_links[i] orelse continue;
        if (link.stream_id != stream_id or link.conn_cid_len != conn_cid.len) continue;
        if (!std.mem.eql(u8, link.conn_cid[0..link.conn_cid_len], conn_cid)) continue;
        return link;
    }
    return null;
}

/// 下游隧道流 DATA 载荷：入队上游待发缓冲（超上限按失败收敛）。
pub fn onTunnelData(comptime Net: type, self: anytype, conn_cid: []const u8, stream_id: i64, data: []const u8) void {
    _ = Net;
    const link = findH3Link(self, conn_cid, stream_id) orelse return;
    if (link.closed or link.failed or link.ws_down_end) return;
    if (!link.ws) return;
    if (!h3_proxy.queueWsPayload(link, data)) {
        failH3Link(link, 502);
    }
}

/// 下游隧道流 END_STREAM：标记半关闭，待发字节冲完后由 service 关闭上游并收尾。
pub fn onTunnelEnd(comptime Net: type, self: anytype, conn_cid: []const u8, stream_id: i64) void {
    _ = Net;
    const link = findH3Link(self, conn_cid, stream_id) orelse return;
    if (link.closed or link.failed or !link.ws) return;
    h3_proxy.markWsDownEnd(link);
}

/// 下游隧道流 RESET_STREAM：直接结束 Link（service 回收并关闭上游）。
pub fn onTunnelReset(comptime Net: type, self: anytype, conn_cid: []const u8, stream_id: i64) void {
    _ = Net;
    const link = findH3Link(self, conn_cid, stream_id) orelse return;
    if (link.ws) link.closed = true;
}

/// H3 下游流命中响应级重试：拆掉当前上游绑定并重放请求到下一节点。
pub fn retryH3LinkOnStatus(comptime Net: type, self: anytype, link: *h3_proxy.Link) bool {
    if (comptime @hasDecl(Net, "connectAsync")) {
        return retryH3LinkOnStatusImpl(Net, self, link);
    } else {
        return false;
    }
}

fn retryH3LinkOnStatusImpl(comptime Net: type, self: anytype, link: *h3_proxy.Link) bool {
    if (!link.retry_requested) return false;
    const next_tries: u8 = link.tries +% 1;
    if (link.h3_up_pending) {
        @import("worker_ops_upstream_h3.zig").cancelForOwner(self, @ptrCast(link));
        link.h3_up_pending = false;
    }
    if (link.sess_slot != worker_proxy_types.h2_session_none or link.pending_slot != worker_proxy_types.h2_session_none) {
        ops_proxy_h2.releaseH3LinkSession(Net, self, link);
    }
    if (link.up_id != 0) detachH3Upstream(Net, self, link, link.up_id);
    link.tries = next_tries;
    if (!h3_proxy.resetForRetry(link)) {
        failH3Link(link, 502);
        return true;
    }
    link.connect_started = true;
    startH3ProxyConnect(Net, self, link);
    return true;
}

fn feedTranslated(comptime Net: type, self: anytype, link: *h3_proxy.Link, uctx: *ctx_mod.RequestContext) bool {
    while (true) {
        const pt = upstream_tls.plaintext(uctx);
        if (pt.len == 0) return true;
        if (!h3_proxy.acceptingInput(link)) return true;
        h3_proxy.feed(link, pt);
        upstream_tls.consumePlaintext(uctx, pt.len);
        if (link.retry_requested) {
            _ = retryH3LinkOnStatus(Net, self, link);
            return false;
        }
        if (link.failed) return false;
    }
}

fn h3ProxyOnRecv(comptime Net: type, self: anytype, up_id: u64, uctx: *ctx_mod.RequestContext, link: *h3_proxy.Link) void {
    var buf: [worker_bridge_buffer_size]u8 = undefined;
    var rounds: usize = 0;
    while (rounds < 64) : (rounds += 1) {
        if (link.failed or link.ended) break;
        if (!h3_proxy.acceptingInput(link)) {
            link.upstream_paused = true;
            break;
        }
        if (uctx.upstream_tls != null) {
            if (!feedTranslated(Net, self, link, uctx)) break;
            if (link.failed or link.ended) break;
            if (!h3_proxy.acceptingInput(link)) {
                link.upstream_paused = true;
                break;
            }
            const n = Net.recv(up_id, &buf) catch |err| switch (err) {
                error.WouldBlock => break,
                else => {
                    failH3Link(link, 502);
                    break;
                },
            };
            if (n == 0) {
                h3ProxyOnEof(Net, self, up_id, link);
                return;
            }
            upstream_tls.feed(uctx, buf[0..n]) catch {
                failH3Link(link, 502);
                break;
            };
            worker_bridge.flushTlsOutput(Net, uctx, up_id) catch {
                failH3Link(link, 502);
                break;
            };
            continue;
        }
        const n = Net.recv(up_id, &buf) catch |err| switch (err) {
            error.WouldBlock => break,
            else => {
                failH3Link(link, 502);
                break;
            },
        };
        if (n == 0) {
            h3ProxyOnEof(Net, self, up_id, link);
            return;
        }
        h3_proxy.feed(link, buf[0..n]);
        if (link.retry_requested) {
            _ = retryH3LinkOnStatus(Net, self, link);
            return;
        }
    }
    if (!link.upstream_paused and comptime @hasDecl(Net, "rearm")) Net.rearm(up_id);
}

const worker_bridge_buffer_size: usize = 8192; // allow-hardcoded: 上游读缓冲

fn h3ProxyOnEof(comptime Net: type, self: anytype, up_id: u64, link: *h3_proxy.Link) void {
    if (self.conn_map.get(up_id)) |uctx| {
        if (uctx.upstream_tls != null) {
            _ = feedTranslated(Net, self, link, uctx);
        }
    }
    detachH3Upstream(Net, self, link, up_id);
    // 背压期间 stage 可能仍有未解析余量，待排空后再做 EOF 收尾。
    if (h3_proxy.stageEmpty(link)) {
        h3_proxy.finishEof(link);
    } else {
        link.eof_pending = true;
    }
}

pub fn h3ProxyOnEvent(
    comptime Net: type,
    self: anytype,
    up_id: u64,
    uctx: *ctx_mod.RequestContext,
    ev: socket_traits.SocketEvent,
) void {
    const raw = uctx.h3_link orelse return;
    const link: *h3_proxy.Link = @ptrCast(@alignCast(raw));
    switch (ev.typ) {
        .recv_ready, .udp_recv_ready => h3ProxyOnRecv(Net, self, up_id, uctx, link),
        .send_ready => {
            flushH3Upstream(Net, self, link, uctx) catch {
                failH3Link(link, 502);
            };
        },
        .closed, .reset, .err => h3ProxyOnEof(Net, self, up_id, link),
        else => {},
    }
}

/// 上游连接销毁前解绑；上游关闭按响应 EOF 收尾。
pub fn detachH3LinkOnClose(comptime Net: type, self: anytype, closing_id: u64, ctx: *ctx_mod.RequestContext) void {
    _ = Net;
    _ = self;
    _ = closing_id;
    if (ctx.h3_link) |raw| {
        ctx.h3_link = null;
        const link: *h3_proxy.Link = @ptrCast(@alignCast(raw));
        link.up_id = 0;
        if (h3_proxy.stageEmpty(link)) {
            h3_proxy.finishEof(link);
        } else {
            link.eof_pending = true;
        }
    }
}

fn flushQuicTx(comptime Net: type, self: anytype) void {
    if (comptime !build_options.http3) return;
    const engine = self.quic_engine orelse return;
    if (self.udp_transport) |*transport| {
        const mono = time_util.monotonicNowNs();
        _ = ops_udp.drainQuicTx(Net, self, engine, transport, mono);
    }
}

const H3SendResult = enum { ok, backpressure, gone };

fn sendH3Chunk(comptime Net: type, self: anytype, link: *h3_proxy.Link, bytes: []const u8, fin: bool) H3SendResult {
    const engine = self.quic_engine orelse return .gone;
    const cid = ConnectionId.init(link.conn_cid[0..link.conn_cid_len]);
    engine.http3Respond(cid, link.stream_id, bytes, fin) catch |err| {
        if (err == error.ResponseTooLarge) return .backpressure;
        std.log.warn("Proxy(H3): http3Respond 失败 id={} stream={} err={s}", .{ link.id, link.stream_id, @errorName(err) });
        return .gone;
    };
    link.response_started = true;
    flushQuicTx(Net, self);
    return .ok;
}

const h3_send_chunk_max: usize = 1 << 15;

/// 把 Link.out 分片交给引擎；final=true 时末片带 FIN（out 为空则补空 FIN）。
/// 返回 true 表示流已终结（FIN 已交引擎或连接不可用），false 表示背压待下轮重试。
fn pumpH3Out(comptime Net: type, self: anytype, link: *h3_proxy.Link, final: bool) bool {
    while (true) {
        const pending = h3_proxy.pendingOut(link);
        if (pending.len == 0) {
            if (!final) return false;
            switch (sendH3Chunk(Net, self, link, &.{}, true)) {
                .ok, .gone => {
                    link.fin_sent = true;
                    return true;
                },
                .backpressure => return false,
            }
        }
        const n = @min(pending.len, h3_send_chunk_max);
        const is_last = final and n == pending.len;
        switch (sendH3Chunk(Net, self, link, pending[0..n], is_last)) {
            .ok => {
                h3_proxy.consumeOut(link, n);
                if (is_last) {
                    link.fin_sent = true;
                    return true;
                }
            },
            .backpressure => return false,
            .gone => {
                link.fin_sent = true;
                return true;
            },
        }
    }
}

fn cleanupH3Link(comptime Net: type, self: anytype, i: usize, link: *h3_proxy.Link) void {
    if (link.h3_up_pending) {
        @import("worker_ops_upstream_h3.zig").cancelForOwner(self, @ptrCast(link));
        link.h3_up_pending = false;
    }
    if (link.sess_slot != worker_proxy_types.h2_session_none or
        link.pending_slot != worker_proxy_types.h2_session_none)
    {
        ops_proxy_h2.releaseH3LinkSession(Net, self, link);
    }
    if (link.up_id != 0) detachH3Upstream(Net, self, link, link.up_id);
    removeH3LinkAt(self, i);
    h3_proxy.destroy(link);
}

/// 每轮推进：启动建连、续发请求、超时收敛、流式响应写回与 Link 回收。
pub fn serviceH3Proxy(comptime Net: type, self: anytype, now: i128) void {
    var i: usize = 0;
    while (i < self.h3_link_count) {
        const link = self.h3_links[i] orelse {
            removeH3LinkAt(self, i);
            continue;
        };
        if (link.closed) {
            cleanupH3Link(Net, self, i, link);
            continue;
        }
        if (!link.connect_started and !link.failed) {
            link.connect_started = true;
            startH3ProxyConnect(Net, self, link);
        }
        if (link.retry_connect and !link.failed and !link.closed) {
            link.retry_connect = false;
            startH3ProxyConnect(Net, self, link);
        }
        // 同节点建连合并的等待者/发起者：连接结果由 serviceH3Connect 或绑定路径推进。
        if (link.pending_slot != worker_proxy_types.h2_session_none) {
            i += 1;
            continue;
        }
        // 会话池承载的流：WS 上行泵送到会话流，响应由会话按流搬运。
        if (link.sess_slot != worker_proxy_types.h2_session_none) {
            ops_session_h3.serviceH3SessionLink(Net, self, link);
        }
        // WS 隧道 → h3:// 上游任务：下行 DATA 队列泵到上游流，半关闭时补 FIN。
        if (link.ws and link.h3_up_pending and !link.failed) {
            const pending = h3_proxy.wsUpstreamPending(link);
            if (pending.len > 0) {
                const sent = @import("worker_ops_upstream_h3.zig").queueTunnelDataForOwner(self, @ptrCast(link), pending);
                if (sent > 0) h3_proxy.consumeWsUpstream(link, sent);
            }
            if (link.ws_down_end and h3_proxy.wsUpstreamPending(link).len == 0) {
                @import("worker_ops_upstream_h3.zig").queueTunnelEndForOwner(self, @ptrCast(link));
            }
        }
        if (link.up_id != 0) {
            if (self.conn_map.get(link.up_id)) |uctx| {
                flushH3Upstream(Net, self, link, uctx) catch {
                    failH3Link(link, 502);
                };
                // 背压恢复：待发缓冲可继续接收时重新 arm 上游读事件。
                if (link.upstream_paused and h3_proxy.acceptingInput(link)) {
                    if (comptime @hasDecl(Net, "rearm")) Net.rearm(link.up_id);
                    link.upstream_paused = false;
                }
                // WS 隧道：下游已 END_STREAM 且待发字节冲完 → 关闭上游（半关闭语义）。
                if (link.ws and !link.ws_fallback and !link.failed and link.ws_open and link.ws_down_end and
                    h3_proxy.wsUpstreamPending(link).len == 0)
                {
                    detachH3Upstream(Net, self, link, link.up_id);
                    link.up_eof = true;
                }
                if (link.up_id != 0) {
                    const idle_limit = proxy_mod.paramsForLocationGen(self.server_ctx, link.table_gen, link.location_idx).bridge_idle_ns;
                    if (!link.failed and now - uctx.last_active >= idle_limit) {
                        failH3Link(link, 504);
                    }
                }
            } else {
                link.up_id = 0;
                link.upstream_paused = false;
                if (!link.ended and !link.failed) {
                    if (h3_proxy.stageEmpty(link)) {
                        h3_proxy.finishEof(link);
                    } else {
                        link.eof_pending = true;
                    }
                }
            }
        } else if (link.sess_slot == worker_proxy_types.h2_session_none and
            link.pending_slot == worker_proxy_types.h2_session_none and
            !link.failed and !link.ended and !link.h3_up_pending)
        {
            const limit = proxy_mod.paramsForLocationGen(self.server_ctx, link.table_gen, link.location_idx).connect_timeout_ns;
            if (now - link.created_ns > limit * 2) failH3Link(link, 502);
        }
        // 排空背压 stage 后继续推进解析器；EOF 挂起在 stage 排空后收尾。
        if (!link.failed and !link.ended) {
            h3_proxy.feed(link, &.{});
            if (link.retry_requested) {
                if (retryH3LinkOnStatus(Net, self, link)) {
                    i += 1;
                    continue;
                }
            }
            if (link.eof_pending and !link.ended and !link.failed and h3_proxy.stageEmpty(link)) {
                h3_proxy.finishEof(link);
                link.eof_pending = false;
            }
            // WS 隧道：上游已关闭/半关闭且 stage 已排空 → 允许以 FIN 收尾下游流。
            if (link.ws and !link.ws_fallback and link.up_eof and !link.failed and !link.ended and h3_proxy.stageEmpty(link)) {
                link.ended = true;
            }
        }
        // 流式响应写回。
        if (!link.fin_sent) {
            if (link.failed) {
                if (link.response_started) {
                    // 已写出部分响应：丢弃未发数据，以空 FIN 结束流（截断）。
                    h3_proxy.clearOut(link);
                    switch (sendH3Chunk(Net, self, link, &.{}, true)) {
                        .ok, .gone => link.fin_sent = true,
                        .backpressure => {},
                    }
                } else {
                    h3_proxy.prepareError(link, if (link.err_status != 0) link.err_status else 502);
                    _ = pumpH3Out(Net, self, link, true);
                }
            } else if (link.ended) {
                _ = pumpH3Out(Net, self, link, true);
            } else {
                _ = pumpH3Out(Net, self, link, false);
            }
        }
        if (link.fin_sent) {
            link.closed = true;
            cleanupH3Link(Net, self, i, link);
            continue;
        }
        i += 1;
    }
}
