//! Worker 反向代理与异步建桥操作群。
// ============================================================================
// Worker 反向代理/异步建桥操作群 (Proxy Bridge Ops, docs/08 §3.1/§3.2)
//
// Phase 2 拆分（2026-10-29）：自 core/worker.zig 的 Worker(Net) 结构体内
// 外提「P2 异步建桥 + 桥接透传 + 代理诊断」职责，函数体逐行原样搬运，仅做
// 机械改写：`self: *Self` → `self: anytype`（类型由调用方推导）；每个函数增加
// `comptime Net: type` 首参（原 Worker() 捕获）。worker.zig 文件级符号
// bridgeForward / ProxyPendingEntry 改为直接引用其叶子模块。
// worker.zig 内保留同名 pub 薄转发，调用图不变。
//
// 依赖方向：worker.zig → 本模块单向依赖，避免 worker ⇄ 操作群的循环 import。
// ============================================================================

const std = @import("std");
const proxy_h2 = @import("worker_ops_proxy_h2.zig");
const worker_bridge = @import("worker_bridge.zig");
const upstream_tls = @import("upstream_tls.zig");
const worker_proxy_types = @import("worker_proxy_types.zig");
const ctx_mod = @import("../pipeline/context.zig");
const proxy_mod = @import("../handler/proxy.zig");
const proxy_sticky = @import("../handler/proxy_sticky.zig");
const proxy_h1_compress = @import("../handler/proxy_h1_compress.zig");
const proxy_types = @import("../handler/proxy_types.zig");
const shared = @import("shared_state.zig");
const time_util = @import("../utils/time.zig");
const swallowed = @import("swallowed.zig");
const h2_proxy = @import("h2_proxy.zig");
const h3_proxy = @import("h3_proxy.zig");
const client_session = @import("../protocol/http2/client_session.zig");
const tls_engine_mod = @import("../protocol/tls/tls_engine.zig");
const hot = @import("hot_counters.zig");
const worker_base = @import("worker_base.zig");
const socket_traits = @import("zlcore").traits.socket;
const proxy_cache_mod = @import("../handler/proxy_cache.zig");

pub fn dumpProxyDiag(comptime Net: type, self: anytype, now: i128) void {
    _ = Net;
    var n_bridged: usize = 0;
    var n_connecting: usize = 0;
    var staged_conns: usize = 0;
    var staged_bytes: usize = 0;
    var lines: usize = 0;
    var iter = self.conn_map.iterator();
    while (iter.next()) |entry| {
        const cid = entry.key_ptr.*;
        const c = entry.value_ptr.*;
        if (c.peer_id == null and c.state != .ProxyConnecting and c.tx_len == 0) continue;
        if (c.state == .Bridged) n_bridged += 1;
        if (c.state == .ProxyConnecting) n_connecting += 1;
        if (c.tx_len > 0) {
            staged_conns += 1;
            staged_bytes += c.tx_len;
        }
        if (lines < 12) {
            lines += 1;
            std.log.warn("[PROXY_DIAG] w={d} conn={d} state={s} peer={any} tx_len={d} rx_len={d} idle_ms={d}", .{
                self.cpu_id,                                        cid, @tagName(c.state), c.peer_id, c.tx_len, c.rx_len,
                @divTrunc(now - c.last_active, std.time.ns_per_ms),
            });
        }
    }
    std.log.warn("[PROXY_DIAG] w={d} conns={d} pending={d} bridged={d} connecting={d} staged_conns={d} staged_bytes={d}", .{
        self.cpu_id,  self.conn_map.count(), self.proxy_pending_count,
        n_bridged,    n_connecting,          staged_conns,
        staged_bytes,
    });
    for (self.proxy_pending[0..self.proxy_pending_count]) |e| {
        std.log.warn("[PROXY_DIAG]   pending conn={d} slot={d} node={d}", .{ e.conn_id, e.slot, e.node_idx });
    }
}

/// 下游 H1 代理响应：若启用了响应压缩过滤器，先喂给过滤器；否则直接转发。
/// 过滤器返回空表示仍在缓冲完整响应，返回非空切片时按字节序转发。
fn forwardProxyPayload(comptime Net: type, to_ctx: *ctx_mod.RequestContext, to_id: u64, data: []const u8) !void {
    if (to_ctx.proxy_h1_filter) |ptr| {
        const st: *proxy_h1_compress.State = @ptrCast(@alignCast(ptr));
        const out = try st.feed(data);
        if (out.len > 0) {
            proxy_cache_mod.feedCtx(to_ctx, out);
            try worker_bridge.bridgeForward(Net, to_ctx, to_id, out);
        }
        return;
    }
    proxy_cache_mod.feedCtx(to_ctx, data);
    try worker_bridge.bridgeForward(Net, to_ctx, to_id, data);
}

/// 桥接模式：在两个连接之间透传数据（用于反向代理场景）。
/// P1 加固（docs/08 §3.3）：排空循环（单事件预算 64×8KB）+ POSIX 部分写
/// 续发 + WouldBlock 暂存，杜绝旧版「单条 send 只写前缀即丢弃剩余」的
/// 静默丢数据。BadFd/Closed 等错误上抛，由调用方级联关桥。
pub fn bridgeData(comptime Net: type, self: anytype, from_id: u64, to_id: u64) !void {
    const to_ctx = self.conn_map.get(to_id) orelse return error.BridgePeerGone;
    var buf: [8192]u8 = undefined;
    var rounds: usize = 0;
    while (rounds < 64) : (rounds += 1) {
        const n = Net.recv(from_id, &buf) catch |err| {
            if (self.proxy_diag_enabled) {
                std.log.warn("[BRIDGE_RECV] from={d} err={s}", .{ from_id, @errorName(err) });
            }
            if (err == error.WouldBlock) return; // 本轮排空
            return err;
        };
        if (self.proxy_diag_enabled) {
            std.log.warn("[BRIDGE_RECV] from={d} n={d}", .{ from_id, n });
        }
        if (n == 0) return;
        // 桥接流量不进 HTTP 管线：在此补记入向字节，否则监控恒为 0，
        // 且 no-progress 看门狗会把正常桥接吞吐误判为停滞。
        _ = shared.global_state.rx_bytes.fetchAdd(n, .monotonic);
        const from_ctx = self.conn_map.get(from_id);
        if (from_ctx != null and from_ctx.?.upstream_tls != null) {
            // 上游 TLS：先喂密文并冲刷握手/应用输出，再把明文交给下游。
            try upstream_tls.feed(from_ctx.?, buf[0..n]);
            try worker_bridge.flushTlsOutput(Net, from_ctx.?, from_id);
            const pt = upstream_tls.plaintext(from_ctx.?);
            if (pt.len > 0) {
                try forwardProxyPayload(Net, to_ctx, to_id, pt);
                upstream_tls.consumePlaintext(from_ctx.?, pt.len);
                if (tryRetryBridgeH1(Net, self, from_id, to_id, to_ctx)) return;
            }
            continue;
        }
        if (to_ctx.upstream_tls != null) {
            try upstream_tls.queue(to_ctx, buf[0..n]);
            try worker_bridge.flushTlsOutput(Net, to_ctx, to_id);
            continue;
        }
        try forwardProxyPayload(Net, to_ctx, to_id, buf[0..n]);
        if (tryRetryBridgeH1(Net, self, from_id, to_id, to_ctx)) return;
    }
    // 轮次预算耗尽：socket 可能仍可读，而 ET 不会二次上报 → 主动重新武装。
    if (comptime @hasDecl(Net, "rearm")) Net.rearm(from_id);
}

/// 检查上游响应是否命中响应级重试（next_upstream_status）：
/// - 命中且组内仍有下一节点：解绑上下游、关闭当前上游并重新发起连接；
/// - 无下一节点：放行被过滤器扣住的原始响应（按正常路径转发给下游）。
/// 返回 true 表示已接管当前响应流，调用方应结束本轮桥接。
fn tryRetryBridgeH1(comptime Net: type, self: anytype, up_id: u64, down_id: u64, dctx: *ctx_mod.RequestContext) bool {
    const filter_ptr = dctx.proxy_h1_filter orelse return false;
    const st: *proxy_h1_compress.State = @ptrCast(@alignCast(filter_ptr));
    if (!st.retryRequested()) return false;
    const next_tries: u8 = dctx.proxy_tries +% 1;
    const can_retry = proxy_mod.selectNodeForLocationGen(dctx.server_ctx, dctx.table_gen, dctx.location_idx, next_tries, dctx.proxy_start_idx) != null;
    if (!can_retry) {
        const out = st.declineRetry();
        if (out.len > 0) {
            proxy_cache_mod.feedCtx(dctx, out);
            worker_bridge.bridgeForward(Net, dctx, down_id, out) catch {
                dctx.close_reason = .bridge_error;
                self.closeConnection(down_id);
            };
        }
        return true;
    }
    // 先解除对端关系，避免关闭上游时级联关闭下游。
    if (self.conn_map.get(up_id)) |uctx| uctx.peer_id = null;
    if (dctx.peer_id) |p| {
        if (p == up_id) dctx.peer_id = null;
    }
    dctx.proxy_h1_filter = null;
    dctx.proxy_tries = next_tries;
    dctx.state = .ProxyConnecting;
    dctx.close_reason = null;
    self.closeConnection(up_id);
    if (self.conn_map.get(down_id) != null) self.startProxyConnect(down_id, dctx);
    return true;
}

/// 终局路径：所有节点失败 / 槽池满 / 后端不支持 → 502（缓冲极小则直接 Close）。
pub fn proxyFail502(comptime Net: type, self: anytype, id: u64, dctx: *ctx_mod.RequestContext) void {
    _ = Net;
    if (proxy_mod.write502(dctx) == 0) {
        dctx.state = .Close;
        return;
    }
    dctx.state = .WriteTxBuffer;
    self.enqueueSend(id);
}

/// 发起一次异步外联尝试；所有失败路径在内部收敛为 proxyFail502（终态保证）。
pub fn startProxyConnect(comptime Net: type, self: anytype, down_id: u64, dctx: *ctx_mod.RequestContext) void {
    dctx.proxy_node = null;
    if (comptime !@hasDecl(Net, "connectAsync")) {
        std.log.err("Proxy: 后端缺少 connectAsync，拒绝阻塞事件循环的代理路径", .{});
        self.proxyFail502(down_id, dctx);
        return;
    }
    const idx = proxy_mod.selectNodeForLocationGen(dctx.server_ctx, dctx.table_gen, dctx.location_idx, dctx.proxy_tries, dctx.proxy_start_idx) orelse {
        self.proxyFail502(down_id, dctx);
        return;
    };
    const node = proxy_mod.upstreamAtGenFor(dctx.server_ctx, dctx.table_gen, idx) orelse {
        self.proxyFail502(down_id, dctx);
        return;
    };
    if (node.h2 and !@import("h1_proxy.zig").isWebSocketRequest(dctx.proxy_buf)) {
        if (@import("worker_ops_proxy_h2.zig").startH1H2(Net, self, down_id, dctx, node, @intCast(idx))) return;
    }
    if (node.proto == .h3) {
        // H1 下游回源 H3/QUIC 上游：响应头操作/压缩过滤器与普通桥一致。
        if (dctx.proxy_h1_filter == null) {
            const sticky_hdr = proxy_sticky.allocSetCookieForLocationNodeGen(
                dctx.arena.allocator(),
                dctx.server_ctx,
                dctx.table_gen,
                dctx.location_idx,
                node,
            );
            dctx.proxy_h1_filter = if (proxy_mod.createH1ResponseFilterFor(
                dctx,
                dctx.accept_encoding,
                dctx.range.len > 0,
                dctx.isHead(),
                sticky_hdr,
                true,
            )) |f| @ptrCast(f) else null;
        }
        // 由非阻塞任务流式合成响应并经 bridgeForward 写出。
        if (@import("worker_ops_upstream_h3.zig").start(Net, self, .h1_ctx, @ptrCast(dctx), dctx.id, dctx.proxy_buf, node, dctx.location_idx, dctx.table_gen)) {
            dctx.synthetic_upstream = true;
            dctx.synthetic_tunnel = @import("worker_ops_upstream_h3.zig").ownerIsTunnel(self, @ptrCast(dctx));
            return;
        }
        dctx.proxy_tries +%= 1;
        if (proxy_mod.selectNodeForLocationGen(dctx.server_ctx, dctx.table_gen, dctx.location_idx, dctx.proxy_tries, dctx.proxy_start_idx) != null) {
            self.startProxyConnect(down_id, dctx);
        } else {
            self.proxyFail502(down_id, dctx);
        }
        return;
    }
    const slot_idx = self.acquireProxySlot() orelse {
        std.log.warn("Proxy: connect 槽池已满({d})，fail-closed", .{self.proxy_pending.len});
        self.proxyFail502(down_id, dctx);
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
        .conn_id = down_id,
    };
    Net.connectAsync(&slot.req) catch {
        slot.used = false;
        // 同步失败（如 ECONNREFUSED 立即返回）：与异步失败同口径，标记节点并轮换
        // 下一节点；直接 502 会让多上游容灾在"同步拒绝"路径上失效。
        if (proxy_mod.upstreamAtGenFor(dctx.server_ctx, dctx.table_gen, idx)) |_| proxy_mod.markUpstreamUnhealthyGenFor(dctx.server_ctx, dctx.table_gen, idx);
        dctx.proxy_tries +%= 1;
        if (proxy_mod.selectNodeForLocationGen(dctx.server_ctx, dctx.table_gen, dctx.location_idx, dctx.proxy_tries, dctx.proxy_start_idx) != null) {
            self.startProxyConnect(down_id, dctx);
        } else {
            self.proxyFail502(down_id, dctx);
        }
        return;
    };
    if (!self.addProxyPending(.{
        .conn_id = down_id,
        .slot = slot_idx,
        .node_idx = @intCast(idx),
        .deadline_ns = @as(i128, @intCast(time_util.nanoTimestamp())) + proxy_mod.paramsForCtx(dctx).connect_timeout_ns,
    })) {
        // 理论不可达（槽与 pending 同容量）；兜底宣告放弃，等 done 回收。
        slot.req.cancelled.store(true, .release);
    }
}

/// A 层 beginProxy 后 worker 首次接管：缓存请求字节 + 发起异步外联。
pub fn onProxyIntent(comptime Net: type, self: anytype, id: u64, dctx: *ctx_mod.RequestContext) void {
    _ = Net;
    dctx.proxy_started = true; // 无论成败均置位，防事件重复触发本路径
    // 负载必须由 pipeline 于零拷贝分离前捕获（docs/08 §3.4）。缺失即
    // fail-closed——绝不回退 detach 后的 rx_buffer（那里只剩管线化尾包，
    // 转发即污染上游语义）。
    if (dctx.proxy_buf.len == 0 or dctx.proxy_buf.len > proxy_mod.paramsForCtx(dctx).max_buffered_request) {
        std.log.warn("Proxy: 请求负载缺失或超限 (len={d})", .{dctx.proxy_buf.len});
        self.proxyFail502(id, dctx);
        return;
    }
    // 命中缓存 location 且未命中缓存：启动响应捕获器，凑齐 200 固定长度响应后写入缓存。
    if (dctx.cache_ttl_secs > 0 and dctx.proxy_cache != null and dctx.cache_fill == null) {
        const cache: *proxy_cache_mod.WorkerCache = @ptrCast(@alignCast(dctx.proxy_cache.?));
        if (proxy_cache_mod.Capture.createFromCtx(dctx.arena.allocator(), cache, dctx)) |cap| {
            dctx.cache_fill = @ptrCast(cap);
        }
    }
    self.startProxyConnect(id, dctx);
}

/// 外联成功后建桥：收编 owner、注册上游 ctx、双向 peer、转发缓存请求。
pub fn finishProxyBridge(comptime Net: type, self: anytype, down_id: u64, dctx: *ctx_mod.RequestContext, up_id: u64) !void {
    if (comptime @hasDecl(Net, "adoptOutgoingConn")) {
        Net.adoptOutgoingConn(up_id, @intCast(self.cpu_id));
    }
    try self.acceptNewConnection(up_id); // 失败路径内部已 Net.close(up_id)
    const uctx = self.conn_map.get(up_id) orelse {
        swallowed.closeQuiet(Net, up_id);
        return error.BridgePeerGone;
    };
    uctx.backend = .posix;
    uctx.role = .upstream;
    // least_conn 计数：命中节点随上游 ctx 持有；bridge 关闭时统一 -1。
    uctx.proxy_node = dctx.proxy_node;
    dctx.proxy_node = null;
    if (uctx.proxy_node) |np| {
        const node: *proxy_types.UpstreamNode = @ptrCast(@alignCast(np));
        _ = node.active_conns.fetchAdd(1, .monotonic);
    }
    uctx.generation +%= 1;
    dctx.generation +%= 1;
    uctx.peer_generation = dctx.generation;
    dctx.peer_generation = uctx.generation;
    uctx.peer_id = down_id;
    uctx.state = .Bridged;
    dctx.peer_id = up_id;
    dctx.state = .Bridged;
    // 保留 dctx.proxy_buf：响应级重试需要重放同一请求字节（arena 随连接释放）。
    const buf = dctx.proxy_buf;
    const upstream_node: ?*proxy_types.UpstreamNode = if (uctx.proxy_node) |np| @ptrCast(@alignCast(np)) else null;
    const tls_upstream = if (upstream_node) |node| node.tls else false;
    const h2_upstream = if (upstream_node) |node| node.h2 else false;
    // H1 透明桥响应过滤：响应头操作或压缩候选（非 H2 上游）。
    if (!h2_upstream) {
        const sticky_hdr = if (upstream_node) |n|
            proxy_sticky.allocSetCookieForLocationNodeGen(dctx.arena.allocator(), dctx.server_ctx, dctx.table_gen, dctx.location_idx, n)
        else
            null;
        dctx.proxy_h1_filter = if (proxy_mod.createH1ResponseFilterFor(
            dctx,
            dctx.accept_encoding,
            dctx.range.len > 0,
            dctx.isHead(),
            sticky_hdr,
            true,
        )) |f| @ptrCast(f) else null;
    }
    if (tls_upstream or h2_upstream) {
        const cfg_proxy = uctx.server_ctx.proxy;
        try upstream_tls.attach(
            self.allocator,
            uctx,
            upstream_node.?.host,
            buf,
            cfg_proxy.upstream_verify_tls,
            cfg_proxy.caFile(),
            upstream_tls.trustFrom(cfg_proxy.upstream_trust),
            upstream_tls.clientAuthFrom(cfg_proxy.upstream_client_creds),
            tls_upstream,
            h2_upstream,
        );
        try worker_bridge.flushTlsOutput(Net, uctx, up_id);
    } else {
        try worker_bridge.bridgeForward(Net, uctx, up_id, buf);
    }
    std.log.info("[PROXY_BRIDGE] Successfully bridged down_id={} with up_id={} forwarded {} bytes", .{ down_id, up_id, buf.len });
    // ProxyConnecting 窗口内到达的数据（如客户端抢发的下一请求、上游抢发响应）
    // 会让 pipeline 消费事件却不读 socket，ET 边沿丢失。建桥完成后重新武装
    // 两侧，保证这些字节必定再触发一次事件。
    if (comptime @hasDecl(Net, "rearm")) {
        Net.rearm(up_id);
        Net.rearm(down_id);
    }
}

/// 驱动异步外联的完成/超时判定。主循环每轮调用（pending 常态为空，O(1) 短路）。
/// 放弃协议（cancelled）保证：槽内存活至 done 写回，UAF 与串扰均不可能。
pub fn serviceProxyConnects(comptime Net: type, self: anytype, now: i128) void {
    var i: usize = 0;
    while (i < self.proxy_pending_count) {
        const e = self.proxy_pending[i];
        if (e.kind == .h2_stream) {
            if (!proxy_h2.serviceH2Connect(Net, self, i, e)) i += 1;
            continue;
        }
        if (e.kind == .h3_stream) {
            if (!@import("worker_ops_proxy_h3.zig").serviceH3Connect(Net, self, i, e)) i += 1;
            continue;
        }
        if (e.kind == .h1_h2_stream) {
            if (!proxy_h2.serviceH1Connect(Net, self, i, e)) i += 1;
            continue;
        }
        const slot = &self.proxy_slots[e.slot];
        const dctx_opt = self.conn_map.get(e.conn_id);
        // 下游已断开或外部改变状态：宣告放弃，done 写回后回收槽并清理孤儿连接。
        if (dctx_opt == null or dctx_opt.?.state != .ProxyConnecting) {
            if (!slot.req.cancelled.load(.acquire)) slot.req.cancelled.store(true, .release);
            if (slot.req.done.load(.acquire)) {
                if (slot.req.result_id) |orphan| swallowed.closeQuiet(Net, orphan);
                self.releaseProxySlot(e.slot);
                self.removeProxyPending(i);
                continue;
            }
            i += 1;
            continue;
        }
        const dctx = dctx_opt.?;
        if (!slot.req.done.load(.acquire)) {
            if (now > e.deadline_ns and !slot.req.cancelled.load(.acquire)) {
                std.log.warn("Proxy: 连接节点 idx={d} 超时，宣告放弃", .{e.node_idx});
                slot.req.cancelled.store(true, .release);
            }
            i += 1;
            continue;
        }
        const cancelled = slot.req.cancelled.load(.acquire);
        const up_opt = slot.req.result_id;
        const err_opt = slot.req.result_err;
        self.releaseProxySlot(e.slot);
        self.removeProxyPending(i);
        if (cancelled) {
            // 超时与成功出队竞态：放弃的连接回收，不算节点失败（新尝试已在进行）。
            if (up_opt) |orphan| swallowed.closeQuiet(Net, orphan);
            continue;
        }
        if (err_opt == null and up_opt != null) {
            // 记录命中节点供建桥后增量 active_conns（least_conn）。
            dctx.proxy_node = if (proxy_mod.upstreamAtGenFor(dctx.server_ctx, dctx.table_gen, e.node_idx)) |n| @ptrCast(n) else null;
            if (self.finishProxyBridge(e.conn_id, dctx, up_opt.?)) |_| {
                proxy_mod.markUpstreamSuccessGenFor(dctx.server_ctx, dctx.table_gen, e.node_idx);
            } else |err| {
                std.log.warn("Proxy: 建桥失败 conn={}: {}", .{ e.conn_id, err });
                if (proxy_mod.upstreamAtGenFor(dctx.server_ctx, dctx.table_gen, e.node_idx)) |_| proxy_mod.markUpstreamUnhealthyGenFor(dctx.server_ctx, dctx.table_gen, e.node_idx);
                dctx.close_reason = .bridge_error;
                self.closeConnection(e.conn_id); // P1 级联会一并关闭已注册的上游端
            }
            if (self.conn_map.get(up_opt.?)) |uctx| {
                if (proxy_mod.upstreamAtGenFor(dctx.server_ctx, dctx.table_gen, e.node_idx)) |node| {
                    if (node.proto == .udp or node.proto == .unix_dgram) {
                        uctx.is_dgram = true;
                    }
                }
            }
            continue;
        }
        // 真实失败：标记节点并轮换下一尝试（全灭 → startProxyConnect 内部 502 收敛）。
        if (proxy_mod.upstreamAtGenFor(dctx.server_ctx, dctx.table_gen, e.node_idx)) |_| proxy_mod.markUpstreamUnhealthyGenFor(dctx.server_ctx, dctx.table_gen, e.node_idx);
        dctx.proxy_tries +%= 1;
        self.startProxyConnect(e.conn_id, dctx);
    }
}

/// 解析 stage 并成帧；返回 true 表示 stage 仍有积压（下游暂不可写）。
fn pumpH2Stage(comptime Net: type, self: anytype, link: *h2_proxy.Link, dctx: *ctx_mod.RequestContext, s: *ctx_mod.H2StreamState) bool {
    var progressed = false;
    while (link.stage_len > 0) {
        const step = (if (link.ws)
            h2_proxy.driveWs(link, dctx, s)
        else
            h2_proxy.driveResponse(link, dctx, s)) catch {
            h2_proxy.failStream(link, dctx, s, h2_proxy.status_bad_gateway);
            break;
        };
        if (link.retry_requested) {
            if (proxy_h2.retryH2LinkOnStatus(Net, self, link, dctx)) return false;
        }
        h2_proxy.consumeStage(link, step.consumed);
        if (step.consumed > 0) progressed = true;
        if (step.blocked or step.consumed == 0) break;
    }
    if (link.err_status != null or (link.ended and !link.stream_closed) or progressed) {
        _ = h2_proxy.emitErrorProgress(link, dctx);
        if (link.err_status == null and link.ended and !link.stream_closed) {
            _ = h2_proxy.finishStream(link, dctx);
        }
        proxy_h2.flushH2Downstream(Net, self, dctx);
    }
    return link.stage_len > 0;
}

/// 上游待发：协议翻译层（TLS/H2）刷密文/帧；明文 H1 直接续发请求字节。
/// WebSocket 隧道走独立分支：把下游 DATA 排队的字节泵到上游 socket。
fn flushH2Upstream(comptime Net: type, self: anytype, link: *h2_proxy.Link, uctx: *ctx_mod.RequestContext) !void {
    _ = self;
    if (link.ws) {
        try flushWsUpstream(Net, link, uctx);
        return;
    }
    if (uctx.upstream_tls != null) {
        try worker_bridge.flushTlsOutput(Net, uctx, link.up_id);
        return;
    }
    _ = try proxy_h2.sendH2Request(Net, link);
}

/// WS 隧道上行：下游 DATA 字节 → 上游 socket（TLS 上游走编解码队列）。
fn flushWsUpstream(comptime Net: type, link: *h2_proxy.Link, uctx: *ctx_mod.RequestContext) !void {
    const pending = h2_proxy.wsUpstreamPending(link);
    if (pending.len == 0) return;
    if (uctx.upstream_tls != null) {
        try upstream_tls.queue(uctx, pending);
        h2_proxy.consumeWsUpstream(link, pending.len);
        try worker_bridge.flushTlsOutput(Net, uctx, link.up_id);
        return;
    }
    const w = Net.send(link.up_id, pending) catch |err| switch (err) {
        error.WouldBlock => return,
        else => return err,
    };
    if (w == 0) return;
    _ = shared.global_state.tx_bytes.fetchAdd(w, .monotonic);
    h2_proxy.consumeWsUpstream(link, w);
}

/// 把翻译层产出的 H1 明文搬进 stage 并成帧。
/// 返回 false 表示下游卡住、本流已收尾或下游已关闭，调用方应结束本轮。
fn drainTranslated(
    comptime Net: type,
    self: anytype,
    link: *h2_proxy.Link,
    dctx: *ctx_mod.RequestContext,
    s: *ctx_mod.H2StreamState,
    uctx: *ctx_mod.RequestContext,
) bool {
    while (true) {
        const space = link.stage.len - link.stage_len;
        if (space == 0) return false;
        const pt = upstream_tls.plaintext(uctx);
        if (pt.len == 0) return true;
        const n = @min(pt.len, space);
        @memcpy(link.stage[link.stage_len..][0..n], pt[0..n]);
        link.stage_len += n;
        upstream_tls.consumePlaintext(uctx, n);
        const blocked = pumpH2Stage(Net, self, link, dctx, s);
        if (blocked) return false;
        // pump 可能已收尾本流（END_STREAM/trailers）或关闭下游，停止继续搬运。
        if (h2_proxy.streamAlive(dctx, link) == null) return false;
        if (self.conn_map.get(link.down_id) == null) return false;
    }
}

/// 上游可读：读取 → 解析 → 成帧。
pub fn h2ProxyOnRecv(comptime Net: type, self: anytype, up_id: u64, uctx: *ctx_mod.RequestContext) void {
    const raw = uctx.h2_link orelse return;
    const link: *h2_proxy.Link = @ptrCast(@alignCast(raw));
    if (uctx.upstream_tls != null) {
        h2ProxyOnRecvCodec(Net, self, up_id, uctx, link);
        return;
    }
    var rounds: usize = 0;
    while (rounds < 64) : (rounds += 1) {
        const dctx = self.conn_map.get(link.down_id) orelse {
            h2ProxyDetachUpstream(Net, self, link, up_id);
            return;
        };
        const s = h2_proxy.streamAlive(dctx, link) orelse {
            h2ProxyDetachUpstream(Net, self, link, up_id);
            return;
        };
        if (!h2_proxy.stageFull(link)) {
            const space = link.stage.len - link.stage_len;
            const n = Net.recv(up_id, link.stage[link.stage_len..][0..space]) catch |err| switch (err) {
                error.WouldBlock => break,
                else => {
                    h2_proxy.failStream(link, dctx, s, h2_proxy.status_bad_gateway);
                    _ = h2_proxy.emitErrorProgress(link, dctx);
                    proxy_h2.flushH2Downstream(Net, self, dctx);
                    break;
                },
            };
            if (n == 0) {
                h2ProxyOnEof(Net, self, up_id, link);
                return;
            }
            link.stage_len += n;
        }
        const blocked = pumpH2Stage(Net, self, link, dctx, s);
        if (blocked or h2_proxy.stageFull(link)) break;
    }
    // 本轮预算耗尽或下游暂不可写：socket 可能仍可读，主动重新武装。
    if (comptime @hasDecl(Net, "rearm")) Net.rearm(up_id);
}

/// 翻译层上游（h2/h2c/tls）：socket 字节先喂编解码层，再取 H1 明文成帧。
fn h2ProxyOnRecvCodec(
    comptime Net: type,
    self: anytype,
    up_id: u64,
    uctx: *ctx_mod.RequestContext,
    link: *h2_proxy.Link,
) void {
    var rounds: usize = 0;
    while (rounds < 64) : (rounds += 1) {
        const dctx = self.conn_map.get(link.down_id) orelse {
            h2ProxyDetachUpstream(Net, self, link, up_id);
            return;
        };
        const s = h2_proxy.streamAlive(dctx, link) orelse {
            h2ProxyDetachUpstream(Net, self, link, up_id);
            return;
        };
        if (!drainTranslated(Net, self, link, dctx, s, uctx)) {
            if (comptime @hasDecl(Net, "rearm")) Net.rearm(up_id);
            return;
        }
        if (h2_proxy.stageFull(link)) {
            if (comptime @hasDecl(Net, "rearm")) Net.rearm(up_id);
            return;
        }
        var buf: [worker_base.WORKER_IO_BUFFER_SIZE]u8 = undefined;
        const n = Net.recv(up_id, &buf) catch |err| switch (err) {
            error.WouldBlock => break,
            else => {
                h2_proxy.failStream(link, dctx, s, h2_proxy.status_bad_gateway);
                _ = h2_proxy.emitErrorProgress(link, dctx);
                proxy_h2.flushH2Downstream(Net, self, dctx);
                return;
            },
        };
        if (n == 0) {
            h2ProxyOnEof(Net, self, up_id, link);
            return;
        }
        upstream_tls.feed(uctx, buf[0..n]) catch {
            h2_proxy.failStream(link, dctx, s, h2_proxy.status_bad_gateway);
            _ = h2_proxy.emitErrorProgress(link, dctx);
            proxy_h2.flushH2Downstream(Net, self, dctx);
            return;
        };
        worker_bridge.flushTlsOutput(Net, uctx, up_id) catch {
            h2_proxy.failStream(link, dctx, s, h2_proxy.status_bad_gateway);
            _ = h2_proxy.emitErrorProgress(link, dctx);
            proxy_h2.flushH2Downstream(Net, self, dctx);
            return;
        };
    }
    if (comptime @hasDecl(Net, "rearm")) Net.rearm(up_id);
}

/// 上游 EOF / 关闭：收尾解析器并结束流。
pub fn h2ProxyOnEof(comptime Net: type, self: anytype, up_id: u64, link: *h2_proxy.Link) void {
    const dctx = self.conn_map.get(link.down_id) orelse {
        h2ProxyDetachUpstream(Net, self, link, up_id);
        return;
    };
    const s = h2_proxy.streamAlive(dctx, link) orelse {
        h2ProxyDetachUpstream(Net, self, link, up_id);
        return;
    };
    // WebSocket 隧道：先把 stage 余量冲成 DATA 帧，再给下游补 END_STREAM。
    // 冲不完（下游窗口/发送缓冲满）时只置 up_eof，由 serviceH2Proxy 下轮收尾。
    if (link.ws and !link.ws_fallback) {
        const blocked = pumpH2Stage(Net, self, link, dctx, s);
        link.up_eof = true;
        if (!blocked and !link.stream_closed) {
            if (h2_proxy.finishWsEof(link, dctx, s)) proxy_h2.flushH2Downstream(Net, self, dctx);
        }
        h2ProxyDetachUpstream(Net, self, link, up_id);
        return;
    }
    // 翻译层可能仍持有已解出的 H1 明文：先搬完再判截断。
    if (self.conn_map.get(up_id)) |uctx| {
        if (uctx.upstream_tls != null and !drainTranslated(Net, self, link, dctx, s, uctx)) {
            if (self.conn_map.get(link.down_id) == null) {
                h2ProxyDetachUpstream(Net, self, link, up_id);
                return;
            }
        }
    }
    const dctx_p = self.conn_map.get(link.down_id) orelse {
        h2ProxyDetachUpstream(Net, self, link, up_id);
        return;
    };
    const s_p = h2_proxy.streamAlive(dctx_p, link) orelse {
        h2ProxyDetachUpstream(Net, self, link, up_id);
        return;
    };
    _ = pumpH2Stage(Net, self, link, dctx_p, s_p);
    const dctx2 = self.conn_map.get(link.down_id) orelse {
        h2ProxyDetachUpstream(Net, self, link, up_id);
        return;
    };
    const s2 = h2_proxy.streamAlive(dctx2, link) orelse {
        h2ProxyDetachUpstream(Net, self, link, up_id);
        return;
    };
    h2_proxy.finishEof(link, dctx2, s2) catch {
        h2_proxy.failStream(link, dctx2, s2, h2_proxy.status_bad_gateway);
    };
    _ = h2_proxy.emitErrorProgress(link, dctx2);
    if (link.err_status == null and link.ended and !link.stream_closed) {
        _ = h2_proxy.finishStream(link, dctx2);
    }
    proxy_h2.flushH2Downstream(Net, self, dctx2);
    // 上游数据已全部落在本端缓冲/帧里，关闭上游不再需要。
    h2ProxyDetachUpstream(Net, self, link, up_id);
}

/// 解绑并关闭上游连接（Link 仍由下游侧持有，稍后由 serviceH2Proxy 回收）。
fn h2ProxyDetachUpstream(comptime Net: type, self: anytype, link: *h2_proxy.Link, up_id: u64) void {
    link.up_id = 0;
    if (self.conn_map.get(up_id)) |uctx| {
        uctx.h2_link = null;
        // 正常收尾不应计入 close_error；失败分类已由流级 502/504/RST 统计。
        if (uctx.close_reason == null) uctx.close_reason = .pipeline_close;
        self.closeConnection(up_id);
    } else {
        swallowed.closeQuiet(Net, up_id);
    }
}

/// 上游事件入口（recv / send_ready / closed）。
pub fn h2ProxyOnEvent(
    comptime Net: type,
    self: anytype,
    up_id: u64,
    uctx: *ctx_mod.RequestContext,
    ev: socket_traits.SocketEvent,
) void {
    const raw = uctx.h2_link orelse return;
    const link: *h2_proxy.Link = @ptrCast(@alignCast(raw));
    switch (ev.typ) {
        .recv_ready, .udp_recv_ready => h2ProxyOnRecv(Net, self, up_id, uctx),
        .send_ready => {
            flushH2Upstream(Net, self, link, uctx) catch {
                if (self.conn_map.get(link.down_id)) |dctx| {
                    if (h2_proxy.streamAlive(dctx, link)) |s| h2_proxy.failStream(link, dctx, s, h2_proxy.status_bad_gateway);
                }
            };
        },
        .closed, .reset, .err => h2ProxyOnEof(Net, self, up_id, link),
        else => {},
    }
}

/// 回收一条 Link：清掉下游流槽的弱指针（槽位可能已被新流复用，按 stream_id 核对），
/// 从 worker 链表摘除并释放。
fn recycleH2Link(comptime Net: type, self: anytype, i: usize, link: *h2_proxy.Link) void {
    if (link.h3_pending) {
        @import("worker_ops_upstream_h3.zig").cancelForOwner(self, @ptrCast(link));
        link.h3_pending = false;
    }
    if (self.conn_map.get(link.down_id)) |dctx| {
        if (link.stream_idx < dctx.h2_links.len) {
            if (dctx.h2_links[link.stream_idx] == @as(?*anyopaque, @ptrCast(link))) {
                dctx.h2_links[link.stream_idx] = null;
            }
        }
    }
    proxy_h2.removeH2LinkAt(Net, self, i);
    h2_proxy.destroy(link);
}

/// 每轮驱动：建连后未发完的请求、窗口恢复后的续发、空闲超时与回收。
pub fn serviceH2Proxy(comptime Net: type, self: anytype, now: i128) void {
    var i: usize = 0;
    while (i < self.h2_link_count) {
        const link = self.h2_links[i] orelse {
            proxy_h2.removeH2LinkAt(Net, self, i);
            continue;
        };
        if (link.down_gone) {
            proxy_h2.releaseLinkSession(Net, self, link);
            recycleH2Link(Net, self, i, link);
            continue;
        }
        const dctx = self.conn_map.get(link.down_id) orelse {
            link.down_gone = true;
            proxy_h2.releaseLinkSession(Net, self, link);
            recycleH2Link(Net, self, i, link);
            continue;
        };
        const s = h2_proxy.streamAlive(dctx, link) orelse {
            h2ProxyAbortLink(Net, self, link);
            recycleH2Link(Net, self, i, link);
            continue;
        };
        // 同节点建连合并中的发起者/等待者：连接结果由 serviceH2Connect 统一推进，
        // 此处跳过常规建连超时与空闲超时，避免等待者被误判 502。
        if (link.pending_slot != worker_proxy_types.h2_session_none) {
            i += 1;
            continue;
        }
        // 复用连接的流：响应字节由会话按流提供，不走 stage 与单连接编解码。
        if (link.sess_slot != worker_proxy_types.h2_session_none) {
            if (proxy_h2.entryForLink(Net, self, link)) |entry| {
                // 无待处理数据时不进 drain：serviceH2Proxy 每轮都会经过这里，
                // 空转解析会让常驻连接白白占用 CPU。
                const sess = proxy_h2.sessionOf(entry);
                const sid = link.sess_sid;
                // WS 隧道上行：link.ws_up 队列 → 上游会话流 DATA（受窗口/帧上限）。
                if (link.ws) {
                    var flushed = false;
                    const pending = h2_proxy.wsUpstreamPending(link);
                    if (pending.len > 0) {
                        const sent = sess.sendWsData(sid, pending) catch 0;
                        if (sent > 0) {
                            h2_proxy.consumeWsUpstream(link, sent);
                            flushed = true;
                        }
                    }
                    if (link.ws_down_end and !link.up_eof and h2_proxy.wsUpstreamPending(link).len == 0) {
                        if (sess.endWsStream(sid)) |_| {
                            link.up_eof = true;
                            flushed = true;
                        } else |_| {}
                    }
                    if (flushed) {
                        if (self.conn_map.get(entry.up_id)) |uctx| {
                            proxy_h2.flushH2SessionOutput(Net, self, link.sess_slot, entry, uctx);
                        }
                    }
                }
                if (sess.responseLen(sid) > 0 or sess.ended(sid) or sess.failed(sid)) {
                    proxy_h2.drainSessionLink(Net, self, link.sess_slot, entry, sid);
                }
            } else {
                // 会话已回收：本流不会再有上游数据，按 502 收敛。
                h2_proxy.failStream(link, dctx, s, h2_proxy.status_bad_gateway);
                _ = h2_proxy.emitErrorProgress(link, dctx);
                proxy_h2.flushH2Downstream(Net, self, dctx);
                link.sess_slot = worker_proxy_types.h2_session_none;
                link.sess_sid = 0;
                link.up_id = 0;
            }
            if (link.stream_closed and link.stage_len == 0) {
                proxy_h2.releaseLinkSession(Net, self, link);
                if (self.conn_map.get(link.down_id)) |dctx_s| {
                    if (!link.counted) {
                        link.counted = true;
                        dctx_s.request_count += 1;
                        hot.responseComplete();
                    }
                }
                recycleH2Link(Net, self, i, link);
                continue;
            }
            i += 1;
            continue;
        }
        // WS 隧道 → h3:// 上游任务：下行 DATA 队列泵到上游流，半关闭时补 FIN。
        if (link.ws and link.h3_pending and !link.stream_closed and !link.down_gone) {
            const pending = h2_proxy.wsUpstreamPending(link);
            if (pending.len > 0) {
                const sent = @import("worker_ops_upstream_h3.zig").queueTunnelDataForOwner(self, @ptrCast(link), pending);
                if (sent > 0) h2_proxy.consumeWsUpstream(link, sent);
            }
            if (link.ws_down_end and h2_proxy.wsUpstreamPending(link).len == 0) {
                @import("worker_ops_upstream_h3.zig").queueTunnelEndForOwner(self, @ptrCast(link));
            }
        }
        // 上游待发（TLS 握手/帧 或 明文请求字节）+ 翻译层残留明文搬运。
        if (link.up_id != 0) {
            if (self.conn_map.get(link.up_id)) |uctx| {
                flushH2Upstream(Net, self, link, uctx) catch {
                    h2_proxy.failStream(link, dctx, s, h2_proxy.status_bad_gateway);
                };
                if (uctx.upstream_tls != null and !link.stream_closed) {
                    _ = drainTranslated(Net, self, link, dctx, s, uctx);
                }
            }
        }
        // WS 隧道：下游已 END_STREAM 且待发字节冲完 → 关闭上游（半关闭语义）。
        // 本端主动关闭不会产生上游 EOF 事件，因此这里直接置 up_eof 收尾下游；
        // 上游自然 EOF 由 h2ProxyOnEof 置位，两条路径共用同一收尾分支。
        if (link.ws and !link.ws_fallback and !link.stream_closed) {
            // 握手未完成时不能关上游：否则 200 还没发出去隧道就被拆了。
            if (link.up_id != 0 and link.ws_down_end and (link.ws_open or link.ws_fallback) and
                h2_proxy.wsUpstreamPending(link).len == 0)
            {
                h2ProxyDetachUpstream(Net, self, link, link.up_id);
                link.up_eof = true;
            }
            if (link.up_eof and link.stage_len == 0) {
                if (h2_proxy.finishWsEof(link, dctx, s)) proxy_h2.flushH2Downstream(Net, self, dctx);
            }
        }
        // 兜底建连超时：pending 若失联（done 未写回），Link 不能无限滞留。
        if (link.up_id == 0 and !link.stream_closed and !link.h3_pending) {
            const connect_ns = proxy_mod.paramsForCtx(dctx).connect_timeout_ns;
            if (now - link.created_ns > connect_ns * 2) {
                h2_proxy.failStream(link, dctx, s, h2_proxy.status_bad_gateway);
            }
        }
        // H3 上游合成响应：受固定 stage 容量约束，空闲时逐块搬入。
        if (link.h3_resp_off < link.h3_resp.items.len and link.stage_len < link.stage.len) {
            const room = link.stage.len - link.stage_len;
            const remain = link.h3_resp.items.len - link.h3_resp_off;
            const n = @min(room, remain);
            @memcpy(link.stage[link.stage_len..][0..n], link.h3_resp.items[link.h3_resp_off..][0..n]);
            link.stage_len += n;
            link.h3_resp_off += n;
            if (link.h3_resp_off >= link.h3_resp.items.len) {
                link.h3_resp.clearRetainingCapacity();
                link.h3_resp_off = 0;
            }
        }
        if (link.stage_len > 0) {
            _ = pumpH2Stage(Net, self, link, dctx, s);
        }
        // pump 可能已收尾本流或关闭下游：后续一律重新取上下文与流槽位。
        const dctx2 = self.conn_map.get(link.down_id) orelse {
            i += 1;
            continue;
        };
        const s2 = h2_proxy.streamAlive(dctx2, link) orelse {
            i += 1;
            continue;
        };
        const idle_limit = proxy_mod.paramsFor(dctx2.server_ctx).bridge_idle_ns;
        if (link.err_status != null) {
            if (h2_proxy.emitErrorProgress(link, dctx2)) {
                proxy_h2.flushH2Downstream(Net, self, dctx2);
            }
        } else if (link.ended and !link.stream_closed) {
            if (h2_proxy.finishStream(link, dctx2)) proxy_h2.flushH2Downstream(Net, self, dctx2);
        }
        // flush 可能因 TLS 发送失败关闭下游：后续统计/超时一律用重新取回的上下文。
        const dctx3 = self.conn_map.get(link.down_id) orelse {
            i += 1;
            continue;
        };
        // 上游空闲超时：复用 [proxy].bridge_idle_timeout_ms（不新增配置键）。
        if (link.up_id != 0) {
            if (self.conn_map.get(link.up_id)) |uctx| {
                if (now - uctx.last_active >= idle_limit) {
                    h2_proxy.failStream(link, dctx3, s2, h2_proxy.status_gateway_timeout);
                    h2ProxyDetachUpstream(Net, self, link, link.up_id);
                }
            }
        }
        if (link.stream_closed and link.stage_len == 0) {
            if (link.up_id != 0) h2ProxyDetachUpstream(Net, self, link, link.up_id);
            // 请求完成统计与 session_frames 非代理路径同口径（每流一次）。
            if (!link.counted) {
                link.counted = true;
                dctx3.request_count += 1;
                hot.responseComplete();
            }
            recycleH2Link(Net, self, i, link);
            continue;
        }
        i += 1;
    }
}

fn h2ProxyAbortLink(comptime Net: type, self: anytype, link: *h2_proxy.Link) void {
    if (link.pending_slot != worker_proxy_types.h2_session_none) {
        proxy_h2.releasePendingLink(Net, self, link);
        return;
    }
    if (link.sess_slot != worker_proxy_types.h2_session_none) {
        // 复用连接：只回收本流（未结束则上行 RST_STREAM），连接留给其他流。
        proxy_h2.releaseLinkSession(Net, self, link);
        return;
    }
    if (link.up_id != 0) h2ProxyDetachUpstream(Net, self, link, link.up_id);
}

/// 连接关闭挂接：上游侧解绑；下游侧标记 down_gone 并关闭其上游（Link 延迟回收，
/// 避免在事件处理栈内释放正在使用的 Link）。
pub fn detachH2LinksOnClose(comptime Net: type, self: anytype, closing_id: u64, ctx: *ctx_mod.RequestContext) void {
    if (ctx.h2_link) |raw| {
        const link: *h2_proxy.Link = @ptrCast(@alignCast(raw));
        link.up_id = 0;
        ctx.h2_link = null;
    }
    for (&ctx.h2_links) |*slot| {
        const raw = slot.* orelse continue;
        slot.* = null;
        const link: *h2_proxy.Link = @ptrCast(@alignCast(raw));
        link.down_gone = true;
        if (link.sess_slot != worker_proxy_types.h2_session_none) {
            // 复用连接：下游断开只回收本流（含上行 RST_STREAM），连接保留给其他流。
            proxy_h2.releaseLinkSession(Net, self, link);
            continue;
        }
        const up = link.up_id;
        link.up_id = 0;
        if (up != 0 and up != closing_id) {
            if (self.conn_map.get(up)) |uctx| {
                uctx.h2_link = null;
                uctx.close_reason = .bridge_error;
                self.closeConnection(up);
            }
        }
    }
}
