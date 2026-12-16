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
const worker_bridge = @import("worker_bridge.zig");
const upstream_tls = @import("upstream_tls.zig");
const worker_proxy_types = @import("worker_proxy_types.zig");
const ctx_mod = @import("../pipeline/context.zig");
const proxy_mod = @import("../handler/proxy.zig");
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
                try worker_bridge.bridgeForward(Net, to_ctx, to_id, pt);
                upstream_tls.consumePlaintext(from_ctx.?, pt.len);
            }
            continue;
        }
        if (to_ctx.upstream_tls != null) {
            try upstream_tls.queue(to_ctx, buf[0..n]);
            try worker_bridge.flushTlsOutput(Net, to_ctx, to_id);
            continue;
        }
        try worker_bridge.bridgeForward(Net, to_ctx, to_id, buf[0..n]);
    }
    // 轮次预算耗尽：socket 可能仍可读，而 ET 不会二次上报 → 主动重新武装。
    if (comptime @hasDecl(Net, "rearm")) Net.rearm(from_id);
}

/// 领取一个空闲外联槽（req 复位为初始值）。池满返回 null → 调用方 fail-closed。
pub fn acquireProxySlot(comptime Net: type, self: anytype) ?usize {
    _ = Net;
    for (&self.proxy_slots, 0..) |*s, i| {
        if (!s.used) {
            s.* = .{};
            s.used = true;
            return i;
        }
    }
    return null;
}

/// 释放槽。前提：req.done 已写回（出站队列可能仍持有其指针，done 前禁止复用）。
pub fn releaseProxySlot(comptime Net: type, self: anytype, idx: usize) void {
    _ = Net;
    self.proxy_slots[idx].used = false;
}

pub fn addProxyPending(comptime Net: type, self: anytype, entry: worker_proxy_types.ProxyPendingEntry) bool {
    _ = Net;
    if (self.proxy_pending_count >= self.proxy_pending.len) return false;
    self.proxy_pending[self.proxy_pending_count] = entry;
    self.proxy_pending_count += 1;
    return true;
}

pub fn removeProxyPending(comptime Net: type, self: anytype, i: usize) void {
    _ = Net;
    self.proxy_pending_count -= 1;
    if (i != self.proxy_pending_count) self.proxy_pending[i] = self.proxy_pending[self.proxy_pending_count];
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
    const idx = proxy_mod.selectNodeFor(dctx.server_ctx, dctx.proxy_tries, dctx.proxy_start_idx) orelse {
        self.proxyFail502(down_id, dctx);
        return;
    };
    const node = proxy_mod.upstreamAtFor(dctx.server_ctx, idx) orelse {
        self.proxyFail502(down_id, dctx);
        return;
    };
    if (node.proto == .h3) {
        // H1 下游回源 H3/QUIC 上游：由非阻塞任务流式合成响应并经 bridgeForward 写出。
        if (@import("worker_ops_h3_upstream.zig").start(Net, self, .h1_ctx, @ptrCast(dctx), dctx.id, dctx.proxy_buf, node)) {
            dctx.synthetic_upstream = true;
            dctx.synthetic_tunnel = @import("worker_ops_h3_upstream.zig").ownerIsTunnel(self, @ptrCast(dctx));
            return;
        }
        dctx.proxy_tries +%= 1;
        if (dctx.proxy_tries < proxy_mod.upstreamCountFor(dctx.server_ctx) and
            proxy_mod.selectNodeFor(dctx.server_ctx, dctx.proxy_tries, dctx.proxy_start_idx) != null)
        {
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
        if (proxy_mod.upstreamAtFor(dctx.server_ctx, idx)) |n| n.markUnhealthy(proxy_mod.paramsFor(dctx.server_ctx).unhealthy_after);
        dctx.proxy_tries +%= 1;
        if (dctx.proxy_tries < proxy_mod.upstreamCountFor(dctx.server_ctx) and
            proxy_mod.selectNodeFor(dctx.server_ctx, dctx.proxy_tries, dctx.proxy_start_idx) != null)
        {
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
        .deadline_ns = @as(i128, @intCast(time_util.nanoTimestamp())) + proxy_mod.paramsFor(dctx.server_ctx).connect_timeout_ns,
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
    if (dctx.proxy_buf.len == 0 or dctx.proxy_buf.len > proxy_mod.paramsFor(dctx.server_ctx).max_buffered_request) {
        std.log.warn("Proxy: 请求负载缺失或超限 (len={d})", .{dctx.proxy_buf.len});
        self.proxyFail502(id, dctx);
        return;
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
    const buf = dctx.proxy_buf;
    dctx.proxy_buf = "";
    const upstream_node: ?*proxy_types.UpstreamNode = if (uctx.proxy_node) |np| @ptrCast(@alignCast(np)) else null;
    const tls_upstream = if (upstream_node) |node| node.tls else false;
    const h2_upstream = if (upstream_node) |node| node.h2 else false;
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
            if (!serviceH2Connect(Net, self, i, e)) i += 1;
            continue;
        }
        if (e.kind == .h3_stream) {
            if (!@import("worker_ops_h3_proxy.zig").serviceH3Connect(Net, self, i, e)) i += 1;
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
            dctx.proxy_node = if (proxy_mod.upstreamAtFor(dctx.server_ctx, e.node_idx)) |n| @ptrCast(n) else null;
            self.finishProxyBridge(e.conn_id, dctx, up_opt.?) catch |err| {
                std.log.warn("Proxy: 建桥失败 conn={}: {}", .{ e.conn_id, err });
                if (proxy_mod.upstreamAtFor(dctx.server_ctx, e.node_idx)) |node| node.markUnhealthy(proxy_mod.paramsFor(dctx.server_ctx).unhealthy_after);
                dctx.close_reason = .bridge_error;
                self.closeConnection(e.conn_id); // P1 级联会一并关闭已注册的上游端
            };
            if (self.conn_map.get(up_opt.?)) |uctx| {
                if (proxy_mod.upstreamAtFor(dctx.server_ctx, e.node_idx)) |node| {
                    if (node.proto == .udp or node.proto == .unix_dgram) {
                        uctx.is_dgram = true;
                    }
                }
            }
            continue;
        }
        // 真实失败：标记节点并轮换下一尝试（全灭 → startProxyConnect 内部 502 收敛）。
        if (proxy_mod.upstreamAtFor(dctx.server_ctx, e.node_idx)) |node| node.markUnhealthy(proxy_mod.paramsFor(dctx.server_ctx).unhealthy_after);
        dctx.proxy_tries +%= 1;
        self.startProxyConnect(e.conn_id, dctx);
    }
}

// ============================================================================
// H2 下游 → H1 上游：流级代理（每流一条上游连接）
// ============================================================================

fn linkInDctx(dctx: *ctx_mod.RequestContext, stream_idx: usize) ?*h2_proxy.Link {
    if (stream_idx >= dctx.h2_links.len) return null;
    const raw = dctx.h2_links[stream_idx] orelse return null;
    return @ptrCast(@alignCast(raw));
}

pub fn addH2Link(comptime Net: type, self: anytype, link: *h2_proxy.Link) bool {
    _ = Net;
    if (self.h2_link_count >= self.h2_links.len) return false;
    self.h2_links[self.h2_link_count] = link;
    self.h2_link_count += 1;
    return true;
}

pub fn removeH2LinkAt(comptime Net: type, self: anytype, i: usize) void {
    _ = Net;
    self.h2_link_count -= 1;
    if (i != self.h2_link_count) self.h2_links[i] = self.h2_links[self.h2_link_count];
    self.h2_links[self.h2_link_count] = null;
}

/// processHttp2 派发阶段标记的代理流：构造 Link 并发起异步建连。
/// 由 worker 在处理完一轮 H2 帧后调用（每轮最多 h2_max_streams 个新流）。
pub fn startPendingH2Proxies(comptime Net: type, self: anytype, down_id: u64, dctx: *ctx_mod.RequestContext) void {
    for (&dctx.h2_streams, 0..) |*s, idx| {
        if (!s.proxy_intent) continue;
        s.proxy_intent = false;
        if (dctx.h2_links[idx] != null) {
            h2_proxy.failStreamDirect(dctx, s, s.stream_id, h2_proxy.status_bad_gateway);
            continue;
        }
        const link = h2_proxy.create(
            self.allocator,
            down_id,
            idx,
            s.stream_id,
            s.proxy_req,
            s.method == .HEAD,
            s.proxy_ws,
            dctx.server_ctx.h2_header_block_limit,
        ) catch {
            h2_proxy.failStreamDirect(dctx, s, s.stream_id, h2_proxy.status_bad_gateway);
            continue;
        };
        // 代理响应压缩上下文（从下游 H1 请求头提取 accept-encoding；WS 不压缩）。
        h2_proxy.setCompressionContextFromH1(link, @ptrCast(dctx.server_ctx), link.req);
        s.proxy_req = &.{}; // 所有权已转移给 Link
        // 客户端在 HEADERS 上已半关闭：握手完成后关闭上游。
        link.ws_down_end = s.proxy_ws_down_end;
        s.proxy_ws_down_end = false;
        dctx.h2_links[idx] = @ptrCast(link);
        if (!addH2Link(Net, self, link)) {
            dctx.h2_links[idx] = null;
            h2_proxy.failStreamDirect(dctx, s, s.stream_id, h2_proxy.status_bad_gateway);
            h2_proxy.destroy(link);
            continue;
        }
        startH2ProxyConnect(Net, self, down_id, dctx, link);
    }
}

/// 发起一次 H2 流级外联；失败路径在内部收敛为流级 502。
pub fn startH2ProxyConnect(comptime Net: type, self: anytype, down_id: u64, dctx: *ctx_mod.RequestContext, link: *h2_proxy.Link) void {
    if (comptime !@hasDecl(Net, "connectAsync")) {
        std.log.err("Proxy: 后端缺少 connectAsync，H2 下游代理不可用", .{});
        const s = h2_proxy.streamAlive(dctx, link) orelse return;
        h2_proxy.failStreamDirect(dctx, s, link.stream_id, h2_proxy.status_bad_gateway);
        return;
    }
    const idx = proxy_mod.selectNodeFor(dctx.server_ctx, link.tries, link.start_idx) orelse {
        h2ProxyFailLink(Net, self, dctx, link, h2_proxy.status_bad_gateway);
        return;
    };
    const node = proxy_mod.upstreamAtFor(dctx.server_ctx, idx) orelse {
        h2ProxyFailLink(Net, self, dctx, link, h2_proxy.status_bad_gateway);
        return;
    };
    if (node.proto == .h3) {
        link.node = @ptrCast(node);
        if (@import("worker_ops_h3_upstream.zig").start(Net, self, .h2_link, @ptrCast(link), 0, link.req, node)) {
            link.h3_pending = true;
            return;
        }
        link.tries +%= 1;
        if (link.tries < proxy_mod.upstreamCountFor(dctx.server_ctx) and
            proxy_mod.selectNodeFor(dctx.server_ctx, link.tries, link.start_idx) != null)
        {
            startH2ProxyConnect(Net, self, down_id, dctx, link);
        } else {
            h2ProxyFailLink(Net, self, dctx, link, h2_proxy.status_bad_gateway);
        }
        return;
    }
    // H2 上游优先复用既有回源会话：命中即在该连接上开新流，省掉 TCP/TLS 握手。
    if (tryReuseH2Session(Net, self, link, node)) return;
    // 同节点已有在途建连：合并为等待者，避免并发突发各打一条上游连接。
    // 仅 H2/H2C 上游支持多流复用；H1/TLS H1 上游一条连接只承载一条流。
    if (node.h2) {
        if (tryJoinPendingH2(Net, self, link, node)) {
            std.log.info("[PROXY_BRIDGE] H2 connect coalesced down_id={} stream={} node={s}", .{ link.down_id, link.stream_id, node.host });
            return;
        }
        _ = createPendingH2(Net, self, link, node);
    }
    const slot_idx = self.acquireProxySlot() orelse {
        std.log.warn("Proxy: connect 槽池已满({d})，H2 流 fail-closed", .{self.proxy_pending.len});
        abandonPendingLeader(Net, self, link);
        h2ProxyFailLink(Net, self, dctx, link, h2_proxy.status_bad_gateway);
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
    link.node = @ptrCast(node);
    Net.connectAsync(&slot.req) catch {
        slot.used = false;
        node.markUnhealthy(proxy_mod.paramsFor(dctx.server_ctx).unhealthy_after);
        link.tries +%= 1;
        if (link.tries < proxy_mod.upstreamCountFor(dctx.server_ctx) and
            proxy_mod.selectNodeFor(dctx.server_ctx, link.tries, link.start_idx) != null)
        {
            respawnPendingLeader(Net, self, link, link.tries);
            startH2ProxyConnect(Net, self, down_id, dctx, link);
        } else {
            abandonPendingLeader(Net, self, link);
            h2ProxyFailLink(Net, self, dctx, link, h2_proxy.status_bad_gateway);
        }
        return;
    };
    if (!self.addProxyPending(.{
        .conn_id = down_id,
        .slot = slot_idx,
        .node_idx = @intCast(idx),
        .deadline_ns = @as(i128, @intCast(time_util.nanoTimestamp())) + proxy_mod.paramsFor(dctx.server_ctx).connect_timeout_ns,
        .kind = .h2_stream,
        .stream_idx = @intCast(link.stream_idx),
        .pending_slot = link.pending_slot,
        .pending_epoch = link.pending_epoch,
    })) {
        slot.req.cancelled.store(true, .release);
        abandonPendingLeader(Net, self, link);
    }
}

fn h2ProxyFailLink(comptime Net: type, self: anytype, dctx: *ctx_mod.RequestContext, link: *h2_proxy.Link, status: u16) void {
    _ = Net;
    _ = self;
    const s = h2_proxy.streamAlive(dctx, link) orelse {
        link.stream_closed = true;
        return;
    };
    h2_proxy.failStream(link, dctx, s, status);
}

/// 处理一条 H2 建连完成/失败/超时。返回 true 表示 pending 条目已移除。
fn serviceH2Connect(comptime Net: type, self: anytype, i: usize, e: worker_proxy_types.ProxyPendingEntry) bool {
    const slot = &self.proxy_slots[e.slot];
    const dctx_opt = self.conn_map.get(e.conn_id);
    var link: ?*h2_proxy.Link = null;
    if (dctx_opt) |dctx| {
        if (linkInDctx(dctx, e.stream_idx)) |candidate| {
            if (candidate.up_id == 0 and !candidate.down_gone and !candidate.stream_closed and
                candidate.err_status == null and h2_proxy.streamAlive(dctx, candidate) != null)
            {
                link = candidate;
            }
        }
    }
    if (dctx_opt == null or link == null) {
        if (!slot.req.cancelled.load(.acquire)) slot.req.cancelled.store(true, .release);
        if (slot.req.done.load(.acquire)) {
            if (slot.req.result_id) |orphan| swallowed.closeQuiet(Net, orphan);
            failPendingBySlot(Net, self, e.pending_slot, e.pending_epoch, h2_proxy.status_bad_gateway);
            self.releaseProxySlot(e.slot);
            self.removeProxyPending(i);
            return true;
        }
        return false;
    }
    const l = link.?;
    if (!slot.req.done.load(.acquire)) {
        if (@as(i128, @intCast(time_util.nanoTimestamp())) > e.deadline_ns and !slot.req.cancelled.load(.acquire)) {
            std.log.warn("Proxy(H2): 连接节点 idx={d} 超时，宣告放弃", .{e.node_idx});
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
        failPendingBySlot(Net, self, e.pending_slot, e.pending_epoch, h2_proxy.status_bad_gateway);
        if (dctx_opt) |dctx| {
            clearLinkPending(l);
            h2ProxyFailLink(Net, self, dctx, l, h2_proxy.status_bad_gateway);
        }
        return true;
    }
    const dctx = dctx_opt.?;
    if (err_opt == null and up_opt != null) {
        finishH2ProxyBridge(Net, self, up_opt.?, dctx, l) catch |err| {
            std.log.warn("Proxy(H2): 建桥失败 conn={}: {}", .{ e.conn_id, err });
            if (proxy_mod.upstreamAtFor(dctx.server_ctx, e.node_idx)) |node| node.markUnhealthy(proxy_mod.paramsFor(dctx.server_ctx).unhealthy_after);
            abandonPendingLeader(Net, self, l);
            failPendingBySlot(Net, self, e.pending_slot, e.pending_epoch, h2_proxy.status_bad_gateway);
            h2ProxyFailLink(Net, self, dctx, l, h2_proxy.status_bad_gateway);
        };
        return true;
    }
    if (proxy_mod.upstreamAtFor(dctx.server_ctx, e.node_idx)) |node| node.markUnhealthy(proxy_mod.paramsFor(dctx.server_ctx).unhealthy_after);
    l.tries +%= 1;
    if (l.tries < proxy_mod.upstreamCountFor(dctx.server_ctx)) {
        respawnPendingLeader(Net, self, l, l.tries);
        startH2ProxyConnect(Net, self, e.conn_id, dctx, l);
    } else {
        abandonPendingLeader(Net, self, l);
        h2ProxyFailLink(Net, self, dctx, l, h2_proxy.status_bad_gateway);
    }
    return true;
}

/// 外联成功后接管上游连接并发送已构造好的 H1 请求。
pub fn finishH2ProxyBridge(comptime Net: type, self: anytype, up_id: u64, dctx: *ctx_mod.RequestContext, link: *h2_proxy.Link) !void {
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
    if (link.node) |np| {
        const node: *proxy_types.UpstreamNode = @ptrCast(@alignCast(np));
        _ = node.active_conns.fetchAdd(1, .monotonic);
    }
    link.up_id = up_id;
    // 上游编解码：h2/h2c/TLS 上游复用 upstream_tls（H1 请求→H2 帧 / 加解密），
    // 明文 H1 上游仍直接写原始请求字节。attach 会复制（或翻译）请求，
    // 因此可立即释放 link.req 的整段副本，避免 body 双份常驻。
    const node: ?*proxy_types.UpstreamNode = if (link.node) |np| @ptrCast(@alignCast(np)) else null;
    if (node) |n| {
        if (n.proto == .udp or n.proto == .unix_dgram) return error.UnsupportedUpstreamProto;
        // H2 上游：一条连接承载多流，连接归会话池所有（link 只持流 ID）。
        if (n.h2) return finishH2SessionBridge(Net, self, up_id, uctx, link, n);
    }
    uctx.h2_link = @ptrCast(link);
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
        link.allocator.free(link.req);
        link.req = &.{};
        link.req_off = 0;
        worker_bridge.flushTlsOutput(Net, uctx, up_id) catch {
            return error.BridgeSendFailed;
        };
    } else {
        _ = sendH2Request(Net, link) catch {
            return error.BridgeSendFailed;
        };
    }
    std.log.info("[PROXY_BRIDGE] H2 stream bridged down_id={} stream={} up_id={} codec={s}", .{
        dctx.id, link.stream_id, up_id, if (needs_codec) "h2/tls" else "h1",
    });
    if (comptime @hasDecl(Net, "rearm")) {
        Net.rearm(up_id);
        Net.rearm(dctx.id);
    }
}

/// 发送 H1 请求字节；WouldBlock 时保留进度，send_ready 续发。
pub fn sendH2Request(comptime Net: type, link: *h2_proxy.Link) !bool {
    while (!h2_proxy.requestSent(link)) {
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

// ============================================================================
// H2 回源复用连接（会话池）
// ============================================================================
// 一条上游 H2 连接由 client_session.Session 承载多条下游流：
// - 建连（TCP/TLS + ALPN + 前导帧）只付一次，后续请求直接在该连接开新流；
// - 接收事件按连接分发一次，会话内部再按流把 H1 字节交给各自的 Link 解析；
// - 上游连接归池条目所有，Link 只持 (槽位, 世代, 流 ID)，因此单条流结束
//   不影响连接，也不会有「谁负责关连接」的歧义。

fn sessionOf(entry: *worker_proxy_types.H2SessionEntry) *client_session.Session {
    return @ptrCast(@alignCast(entry.sess.?));
}

/// 池条目原始访问（含正在收敛的条目，供释放/RST 路径使用）。
fn rawEntryAt(comptime Net: type, self: anytype, slot: u8) ?*worker_proxy_types.H2SessionEntry {
    _ = Net;
    if (slot == worker_proxy_types.h2_session_none or slot >= self.h2_sessions.len) return null;
    const entry = &self.h2_sessions[slot];
    if (!entry.in_use or entry.sess == null) return null;
    return entry;
}

/// 按 Link 记录的槽位 + 世代反查池条目；槽位已回收/复用则返回 null。
fn entryForOwner(comptime Net: type, self: anytype, link: anytype) ?*worker_proxy_types.H2SessionEntry {
    const entry = rawEntryAt(Net, self, link.sess_slot) orelse return null;
    if (entry.epoch != link.sess_epoch or entry.failing) return null;
    return entry;
}

fn entryForLink(comptime Net: type, self: anytype, link: *h2_proxy.Link) ?*worker_proxy_types.H2SessionEntry {
    return entryForOwner(Net, self, link);
}

pub fn entryForH3Link(comptime Net: type, self: anytype, link: *h3_proxy.Link) ?*worker_proxy_types.H2SessionEntry {
    return entryForOwner(Net, self, link);
}

fn acquireH2SessionSlot(comptime Net: type, self: anytype) ?usize {
    _ = Net;
    var i: usize = 0;
    while (i < self.h2_sessions.len) : (i += 1) {
        if (!self.h2_sessions[i].in_use) return i;
    }
    return null;
}

// ============================================================================
// 同节点建连合并（Connect Coalescing）
// ============================================================================
// 并发突发时同一上游节点可能同时涌入多条下游流：若每条流各自建连，会瞬间
// 打出 N 条连接。这里把首个流的池槽以「待定条目」（in_use、up_id=0、sess=null）
// 占位，后到的同节点流登记为等待者（pending_slot/epoch，不计入 links 以外的状态）；
// 连接与会话建立后，全部等待者在同一会话上开流。发起者失败时等待者随之上报/重试。

/// 会话流等待者（H2 或 H3 下游 Link）。
const PendingLink = union(enum) {
    h2: *h2_proxy.Link,
    h3: *h3_proxy.Link,
};

/// 一批待绑定的等待者（容量与单会话流上限一致）。
const PendingWaiters = struct {
    items: [client_session.max_streams]PendingLink = undefined,
    len: usize = 0,
};

fn clearAnyPending(link: anytype) void {
    link.pending_slot = worker_proxy_types.h2_session_none;
    link.pending_epoch = 0;
    link.pending_leader = false;
}

/// 按池槽 + 世代取仍在建连中的待定条目（尚未绑定上游连接）。
fn pendingEntryAt(comptime Net: type, self: anytype, slot: u8, epoch: u32) ?*worker_proxy_types.H2SessionEntry {
    _ = Net;
    if (slot == worker_proxy_types.h2_session_none or slot >= self.h2_sessions.len) return null;
    const entry = &self.h2_sessions[slot];
    if (!entry.in_use or entry.up_id != 0 or entry.sess != null or entry.failing) return null;
    if (entry.epoch != epoch) return null;
    return entry;
}

/// 新流命中同节点待定条目：登记为等待者（不建连）。
fn tryJoinPendingSession(comptime kind: worker_proxy_types.SessionKind, comptime Net: type, self: anytype, link: anytype, node: *proxy_types.UpstreamNode) bool {
    _ = Net;
    if (!node.h2) return false;
    const node_ptr: ?*anyopaque = @ptrCast(node);
    var i: usize = 0;
    while (i < self.h2_sessions.len) : (i += 1) {
        const entry = &self.h2_sessions[i];
        if (!entry.in_use or entry.up_id != 0 or entry.sess != null or entry.failing) continue;
        if (entry.kind != kind) continue;
        if (entry.node != node_ptr) continue;
        if (entry.links + 1 >= client_session.max_streams) continue;
        entry.links += 1;
        link.node = node_ptr;
        link.pending_slot = @intCast(i);
        link.pending_epoch = entry.epoch;
        link.pending_leader = false;
        return true;
    }
    return false;
}

fn tryJoinPendingH2(comptime Net: type, self: anytype, link: *h2_proxy.Link, node: *proxy_types.UpstreamNode) bool {
    return tryJoinPendingSession(.h2, Net, self, link, node);
}

pub fn tryJoinPendingH2ForH3(comptime Net: type, self: anytype, link: *h3_proxy.Link, node: *proxy_types.UpstreamNode) bool {
    return tryJoinPendingSession(.h3, Net, self, link, node);
}

/// 发起者占用一个待定条目；池满时返回 false（调用方退化为原路径）。
fn createPendingSession(comptime kind: worker_proxy_types.SessionKind, comptime Net: type, self: anytype, link: anytype, node: *proxy_types.UpstreamNode) bool {
    const slot = acquireH2SessionSlot(Net, self) orelse return false;
    const entry = &self.h2_sessions[slot];
    entry.in_use = true;
    entry.kind = kind;
    entry.failing = false;
    entry.node = @ptrCast(node);
    entry.up_id = 0;
    entry.sess = null;
    entry.links = 0;
    entry.idle_since = 0;
    self.h2_session_count += 1;
    link.node = @ptrCast(node);
    link.pending_slot = @intCast(slot);
    link.pending_epoch = entry.epoch;
    link.pending_leader = true;
    return true;
}

fn createPendingH2(comptime Net: type, self: anytype, link: *h2_proxy.Link, node: *proxy_types.UpstreamNode) bool {
    return createPendingSession(.h2, Net, self, link, node);
}

pub fn createPendingH2ForH3(comptime Net: type, self: anytype, link: *h3_proxy.Link, node: *proxy_types.UpstreamNode) bool {
    return createPendingSession(.h3, Net, self, link, node);
}

/// 摘除某待定条目上的所有等待者（清 pending 标记，不回收 Link）。
fn detachPendingWaiters(self: anytype, slot: u8, epoch: u32) PendingWaiters {
    var out: PendingWaiters = .{};
    if (slot == worker_proxy_types.h2_session_none or slot >= self.h2_sessions.len) return out;
    const entry = &self.h2_sessions[slot];
    if (!entry.in_use or entry.epoch != epoch) return out;
    if (entry.kind == .h3) {
        for (self.h3_links[0..self.h3_link_count]) |maybe| {
            const link = maybe orelse continue;
            if (link.pending_slot != slot or link.pending_epoch != epoch or link.pending_leader) continue;
            clearAnyPending(link);
            if (out.len < out.items.len) {
                out.items[out.len] = .{ .h3 = link };
                out.len += 1;
            }
        }
        return out;
    }
    for (self.h2_links[0..self.h2_link_count]) |maybe| {
        const link = maybe orelse continue;
        if (link.pending_slot != slot or link.pending_epoch != epoch or link.pending_leader) continue;
        clearAnyPending(link);
        if (out.len < out.items.len) {
            out.items[out.len] = .{ .h2 = link };
            out.len += 1;
        }
    }
    return out;
}

/// 等待者统一按状态码收敛（用于失败路径）。
fn failPendingWaiters(comptime Net: type, self: anytype, waiters: PendingWaiters, status: u16) void {
    _ = Net;
    for (waiters.items[0..waiters.len]) |owner| {
        switch (owner) {
            .h2 => |link| {
                if (link.down_gone or link.stream_closed) continue;
                const dctx = self.conn_map.get(link.down_id) orelse continue;
                if (h2_proxy.streamAlive(dctx, link)) |s| {
                    h2_proxy.failStream(link, dctx, s, status);
                }
            },
            .h3 => |link| {
                if (link.closed) continue;
                h3_proxy.fail(link, status);
            },
        }
    }
}

/// 等待者随失败节点轮换：以发起者的新 tries 重新走 startH2ProxyConnect
/// （若仍有可用节点，会再次合并到新发起者的待定条目上）。
fn retryPendingWaiters(comptime Net: type, self: anytype, waiters: PendingWaiters, tries: u8) void {
    for (waiters.items[0..waiters.len]) |owner| {
        switch (owner) {
            .h2 => |link| {
                if (link.down_gone or link.stream_closed) continue;
                const dctx = self.conn_map.get(link.down_id) orelse continue;
                if (h2_proxy.streamAlive(dctx, link) == null) continue;
                link.tries = tries;
                startH2ProxyConnect(Net, self, link.down_id, dctx, link);
            },
            .h3 => |link| {
                if (link.closed or link.failed) continue;
                link.tries = tries;
                link.retry_connect = true;
            },
        }
    }
}

/// 取出某待定条目的等待者并回收该条目（仅处理确实处于 pending 态的条目）。
fn takePendingWaiters(comptime Net: type, self: anytype, slot: u8, epoch: u32) PendingWaiters {
    const entry = pendingEntryAt(Net, self, slot, epoch) orelse return .{};
    const out = detachPendingWaiters(self, slot, epoch);
    entry.links = 0;
    h2SessionTeardown(Net, self, entry);
    return out;
}

/// 清理 Link 上的待定建连标记。
fn clearLinkPending(link: *h2_proxy.Link) void {
    clearAnyPending(link);
}

/// 按池槽让待定条目的等待者以状态码收敛并回收条目。
fn failPendingBySlot(comptime Net: type, self: anytype, slot: u8, epoch: u32, status: u16) void {
    const waiters = takePendingWaiters(Net, self, slot, epoch);
    failPendingWaiters(Net, self, waiters, status);
}

/// 发起者放弃待定条目：等待者按 502 收敛，条目回收。
fn abandonPendingLeaderImpl(comptime Net: type, self: anytype, link: anytype) void {
    if (!link.pending_leader) {
        clearAnyPending(link);
        return;
    }
    const slot = link.pending_slot;
    const epoch = link.pending_epoch;
    clearAnyPending(link);
    failPendingBySlot(Net, self, slot, epoch, h2_proxy.status_bad_gateway);
}

fn abandonPendingLeader(comptime Net: type, self: anytype, link: *h2_proxy.Link) void {
    abandonPendingLeaderImpl(Net, self, link);
}

pub fn abandonPendingLeaderH3(comptime Net: type, self: anytype, link: *h3_proxy.Link) void {
    abandonPendingLeaderImpl(Net, self, link);
}

/// 发起者失败但仍有其他上游节点可试：放弃当前条目，让等待者跟随新的 tries 一起重试。
fn respawnPendingLeaderImpl(comptime Net: type, self: anytype, link: anytype, tries: u8) void {
    if (!link.pending_leader) {
        clearAnyPending(link);
        return;
    }
    const slot = link.pending_slot;
    const epoch = link.pending_epoch;
    clearAnyPending(link);
    const waiters = takePendingWaiters(Net, self, slot, epoch);
    retryPendingWaiters(Net, self, waiters, tries);
}

fn respawnPendingLeader(comptime Net: type, self: anytype, link: *h2_proxy.Link, tries: u8) void {
    respawnPendingLeaderImpl(Net, self, link, tries);
}

pub fn respawnPendingLeaderH3(comptime Net: type, self: anytype, link: *h3_proxy.Link, tries: u8) void {
    respawnPendingLeaderImpl(Net, self, link, tries);
}

/// H3 建连失败/超时路径按池槽收敛等待者。
pub fn failPendingBySlotForH3(comptime Net: type, self: anytype, slot: u8, epoch: u32, status: u16) void {
    failPendingBySlot(Net, self, slot, epoch, status);
}

/// 复用连接建立后，把等待者绑定为同一会话上的新流。
fn bindPendingWaiters(
    comptime Net: type,
    self: anytype,
    slot: usize,
    entry: *worker_proxy_types.H2SessionEntry,
    uctx: *ctx_mod.RequestContext,
) void {
    const slot_u8: u8 = @intCast(slot);
    const epoch = entry.epoch;
    var waiters: PendingWaiters = .{};
    if (entry.kind == .h3) {
        for (self.h3_links[0..self.h3_link_count]) |maybe| {
            const link = maybe orelse continue;
            if (link.pending_slot != slot_u8 or link.pending_epoch != epoch or link.pending_leader) continue;
            if (waiters.len < waiters.items.len) {
                waiters.items[waiters.len] = .{ .h3 = link };
                waiters.len += 1;
            }
        }
    } else {
        for (self.h2_links[0..self.h2_link_count]) |maybe| {
            const link = maybe orelse continue;
            if (link.pending_slot != slot_u8 or link.pending_epoch != epoch or link.pending_leader) continue;
            if (waiters.len < waiters.items.len) {
                waiters.items[waiters.len] = .{ .h2 = link };
                waiters.len += 1;
            }
        }
    }
    for (waiters.items[0..waiters.len]) |owner| {
        switch (owner) {
            .h2 => |link| {
                clearAnyPending(link);
                if (link.down_gone or link.stream_closed) {
                    if (entry.links > 0) entry.links -= 1;
                    continue;
                }
                const dctx = self.conn_map.get(link.down_id) orelse {
                    if (entry.links > 0) entry.links -= 1;
                    continue;
                };
                const s = h2_proxy.streamAlive(dctx, link) orelse {
                    if (entry.links > 0) entry.links -= 1;
                    continue;
                };
                const sess = sessionOf(entry);
                const opened = if (link.ws)
                    sess.openWsStream(link.req, @ptrCast(link))
                else
                    sess.openStream(link.req, @ptrCast(link));
                const sid = opened catch {
                    if (entry.links > 0) entry.links -= 1;
                    h2_proxy.failStream(link, dctx, s, h2_proxy.status_bad_gateway);
                    continue;
                };
                link.req = &.{};
                link.req_off = 0;
                link.up_id = entry.up_id;
                link.node = entry.node;
                link.sess_slot = slot_u8;
                link.sess_epoch = entry.epoch;
                link.sess_sid = sid;
                // entry.links 在加入等待时已计数，此处不重复累加。
                std.log.info("[PROXY_BRIDGE] H2 stream coalesced down_id={} stream={} up_id={} sid={} links={}", .{
                    link.down_id, link.stream_id, entry.up_id, sid, entry.links,
                });
            },
            .h3 => |link| {
                clearAnyPending(link);
                if (link.closed or link.failed) {
                    if (entry.links > 0) entry.links -= 1;
                    continue;
                }
                const sess = sessionOf(entry);
                const opened = if (link.ws)
                    sess.openWsStream(link.req, @ptrCast(link))
                else
                    sess.openStream(link.req, @ptrCast(link));
                const sid = opened catch {
                    if (entry.links > 0) entry.links -= 1;
                    h3_proxy.fail(link, h2_proxy.status_bad_gateway);
                    continue;
                };
                link.req = &.{};
                link.req_off = 0;
                link.node = entry.node;
                link.sess_slot = slot_u8;
                link.sess_epoch = entry.epoch;
                link.sess_sid = sid;
                std.log.info("[PROXY_BRIDGE] H3 stream coalesced id={} stream={} up_id={} sid={} links={}", .{
                    link.id, link.stream_id, entry.up_id, sid, entry.links,
                });
            },
        }
    }
    if (entry.sess != null) flushH2SessionOutput(Net, self, slot, entry, uctx);
}

/// 把 Link 绑定到既有会话的空闲流上：只发帧，不建连。
/// 成功返回 true（link.req 所有权转移给会话）；失败则调用方保留 req 继续建连。
fn bindLinkToSessionImpl(
    comptime kind: worker_proxy_types.SessionKind,
    comptime Net: type,
    self: anytype,
    link: anytype,
    slot: usize,
    entry: *worker_proxy_types.H2SessionEntry,
    uctx: *ctx_mod.RequestContext,
) bool {
    const sess = sessionOf(entry);
    const opened = if (link.ws)
        sess.openWsStream(link.req, @ptrCast(link))
    else
        sess.openStream(link.req, @ptrCast(link));
    const sid = opened catch |err| {
        if (comptime kind == .h2) {
            std.log.warn("[PROXY_BRIDGE] H2 开流失败 down_id={} req_len={d} err={s}", .{ link.down_id, link.req.len, @errorName(err) });
        } else {
            std.log.warn("[PROXY_BRIDGE] H3 开流失败 id={} req_len={d} err={s}", .{ link.id, link.req.len, @errorName(err) });
        }
        return false;
    };
    link.req = &.{};
    link.req_off = 0;
    if (comptime kind == .h2) link.up_id = entry.up_id;
    link.node = entry.node;
    link.sess_slot = @intCast(slot);
    link.sess_epoch = entry.epoch;
    link.sess_sid = sid;
    entry.links += 1;
    entry.idle_since = 0;
    flushH2SessionOutput(Net, self, slot, entry, uctx);
    if (comptime kind == .h2) {
        std.log.info("[PROXY_BRIDGE] H2 stream reused down_id={} stream={} up_id={} sid={} links={}", .{
            link.down_id, link.stream_id, entry.up_id, sid, entry.links,
        });
    } else {
        std.log.info("[PROXY_BRIDGE] H3 stream reused id={} stream={} up_id={} sid={} links={}", .{
            link.id, link.stream_id, entry.up_id, sid, entry.links,
        });
    }
    return true;
}

fn bindLinkToSession(
    comptime Net: type,
    self: anytype,
    link: *h2_proxy.Link,
    slot: usize,
    entry: *worker_proxy_types.H2SessionEntry,
    uctx: *ctx_mod.RequestContext,
) bool {
    return bindLinkToSessionImpl(.h2, Net, self, link, slot, entry, uctx);
}

/// 复用命中：同节点、仍有并发余量的会话直接开流。
fn tryReuseSession(comptime kind: worker_proxy_types.SessionKind, comptime Net: type, self: anytype, link: anytype, node: *proxy_types.UpstreamNode) bool {
    if (!node.h2) return false;
    const node_ptr: ?*anyopaque = @ptrCast(node);
    var i: usize = 0;
    while (i < self.h2_sessions.len) : (i += 1) {
        const entry = &self.h2_sessions[i];
        if (!entry.in_use or entry.up_id == 0 or entry.sess == null or entry.failing) continue;
        if (entry.kind != kind) continue;
        if (entry.node != node_ptr) continue;
        if (!sessionOf(entry).canOpenStream()) continue;
        const uctx = self.conn_map.get(entry.up_id) orelse continue;
        if (bindLinkToSessionImpl(kind, Net, self, link, i, entry, uctx)) return true;
    }
    return false;
}

fn tryReuseH2Session(comptime Net: type, self: anytype, link: *h2_proxy.Link, node: *proxy_types.UpstreamNode) bool {
    return tryReuseSession(.h2, Net, self, link, node);
}

pub fn tryReuseH2SessionForH3(comptime Net: type, self: anytype, link: *h3_proxy.Link, node: *proxy_types.UpstreamNode) bool {
    return tryReuseSession(.h3, Net, self, link, node);
}

/// 会话输出冲刷：明文直接 send，TLS 走 upstream_tls 加密通道。
pub fn flushH2SessionOutput(
    comptime Net: type,
    self: anytype,
    slot: usize,
    entry: *worker_proxy_types.H2SessionEntry,
    uctx: *ctx_mod.RequestContext,
) void {
    if (entry.sess == null or entry.up_id == 0) return;
    const sess = sessionOf(entry);
    if (sess.isBroken()) return;
    var rounds: usize = 0;
    while (entry.sess != null and sess.pendingOutput().len > 0 and rounds < 32) : (rounds += 1) {
        const chunk = sess.pendingOutput();
        if (uctx.upstream_tls != null) {
            upstream_tls.queue(uctx, chunk) catch {
                h2SessionFail(Net, self, slot, entry, "queue");
                return;
            };
            sess.consumeOutput(chunk.len);
            worker_bridge.flushTlsOutput(Net, uctx, entry.up_id) catch {
                h2SessionFail(Net, self, slot, entry, "tls-flush");
                return;
            };
            continue;
        }
        const w = Net.send(entry.up_id, chunk) catch |err| switch (err) {
            error.WouldBlock => return,
            else => {
                h2SessionFail(Net, self, slot, entry, "send");
                return;
            },
        };
        if (w == 0) return;
        _ = shared.global_state.tx_bytes.fetchAdd(w, .monotonic);
        sess.consumeOutput(w);
    }
}

/// 依次把会话内各流已解出的 H1 字节交给对应 Link 成帧下发。
fn h2SessionDrainAll(
    comptime Net: type,
    self: anytype,
    slot: usize,
    entry: *worker_proxy_types.H2SessionEntry,
) void {
    var i: usize = 0;
    while (i < client_session.max_streams) : (i += 1) {
        if (entry.sess == null) return;
        const sess = sessionOf(entry);
        const sid = sess.streamAt(i) orelse continue;
        if (sess.responseLen(sid) == 0 and !sess.ended(sid) and !sess.failed(sid)) continue;
        drainSessionLink(Net, self, slot, entry, sid);
    }
}

/// H3 下游流搬运：会话缓冲 → H1 响应解析 → H3 帧（有界待发缓冲背压）。
pub fn drainH3SessionLink(
    comptime Net: type,
    self: anytype,
    slot: usize,
    entry: *worker_proxy_types.H2SessionEntry,
    sid: u32,
) void {
    const raw = blk: {
        if (entry.sess == null) return;
        break :blk sessionOf(entry).userOf(sid) orelse return;
    };
    const link: *h3_proxy.Link = @ptrCast(@alignCast(raw));
    if (link.closed or link.failed) {
        releaseLinkSessionImpl(Net, self, link);
        return;
    }
    while (entry.sess != null and !link.closed and !link.failed and !link.ended) {
        const sess = sessionOf(entry);
        const avail = sess.responseLen(sid);
        if (avail > 0) {
            if (!h3_proxy.acceptingInput(link)) break;
            const chunk = sess.response(sid);
            const n = @min(chunk.len, worker_base.WORKER_IO_BUFFER_SIZE);
            h3_proxy.feed(link, chunk[0..n]);
            sess.consumeResponse(sid, n);
            if (link.failed or link.ended) break;
            continue;
        }
        if (!sess.ended(sid) and !sess.failed(sid)) break;
        if (h3_proxy.stageEmpty(link)) {
            h3_proxy.finishEof(link);
        } else {
            link.eof_pending = true;
        }
        releaseLinkSessionImpl(Net, self, link);
        break;
    }
    if (entry.sess != null) {
        if (self.conn_map.get(entry.up_id)) |uctx| flushH2SessionOutput(Net, self, slot, entry, uctx);
    }
}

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

/// 单流搬运：会话缓冲 → H1 解析 → 下游 H2 帧；消费即归还上游流窗口。
fn drainSessionLink(
    comptime Net: type,
    self: anytype,
    slot: usize,
    entry: *worker_proxy_types.H2SessionEntry,
    sid: u32,
) void {
    if (entry.kind == .h3) {
        drainH3SessionLink(Net, self, slot, entry, sid);
        return;
    }
    const raw = blk: {
        if (entry.sess == null) return;
        break :blk sessionOf(entry).userOf(sid) orelse return;
    };
    const link: *h2_proxy.Link = @ptrCast(@alignCast(raw));
    var progressed = false;
    while (entry.sess != null) {
        const sess = sessionOf(entry);
        const dctx = self.conn_map.get(link.down_id) orelse return;
        const s = h2_proxy.streamAlive(dctx, link) orelse return;
        const avail = sess.responseLen(sid);
        if (avail > 0) {
            const chunk = sess.response(sid);
            const step = (if (link.ws)
                h2_proxy.driveWsSlice(link, dctx, s, chunk)
            else
                h2_proxy.driveResponseSlice(link, dctx, s, chunk)) catch {
                sess.consumeResponse(sid, chunk.len);
                h2_proxy.failStream(link, dctx, s, h2_proxy.status_bad_gateway);
                progressed = true;
                break;
            };
            sess.consumeResponse(sid, step.consumed);
            if (step.consumed > 0) progressed = true;
            if (step.blocked or step.consumed == 0) break;
            if (link.stream_closed) break;
            continue;
        }
        // 缓冲已空：会话流结束/中止后按 EOF 语义收尾（完整响应回收，截断转 RST）。
        if (!sess.ended(sid) and !sess.failed(sid)) break;
        if (link.ws and !link.ws_fallback) {
            _ = h2_proxy.finishWsEof(link, dctx, s);
        } else {
            h2_proxy.finishEof(link, dctx, s) catch {
                h2_proxy.failStream(link, dctx, s, h2_proxy.status_bad_gateway);
            };
            if (link.err_status == null and link.ended and !link.stream_closed) {
                _ = h2_proxy.finishStream(link, dctx);
            }
        }
        progressed = true;
        break;
    }
    // 窗口归还帧/RST 需要在消费后立刻上行；这里统一冲刷一次。
    if (entry.sess != null) {
        if (self.conn_map.get(entry.up_id)) |uctx| flushH2SessionOutput(Net, self, slot, entry, uctx);
    }
    if (self.conn_map.get(link.down_id)) |dctx2| {
        if (link.err_status != null) _ = h2_proxy.emitErrorProgress(link, dctx2);
        // 不能按 streamAlive 判定：正常收尾时下游流槽已回收，但刚写进 tx 的帧仍须发出。
        if (link.err_status != null or progressed) flushH2Downstream(Net, self, dctx2);
    }
}

/// 解绑待定建连中的 Link：发起者放弃会连等待者一起收敛；等待者只归还计数。
fn releasePendingLinkImpl(comptime Net: type, self: anytype, link: anytype) void {
    const slot = link.pending_slot;
    const epoch = link.pending_epoch;
    const leader = link.pending_leader;
    clearAnyPending(link);
    if (leader) {
        failPendingBySlot(Net, self, slot, epoch, h2_proxy.status_bad_gateway);
        return;
    }
    if (slot == worker_proxy_types.h2_session_none or slot >= self.h2_sessions.len) return;
    const entry = &self.h2_sessions[slot];
    if (!entry.in_use or entry.epoch != epoch or entry.up_id != 0 or entry.sess != null) return;
    if (entry.links > 0) entry.links -= 1;
}

fn releasePendingLink(comptime Net: type, self: anytype, link: *h2_proxy.Link) void {
    releasePendingLinkImpl(Net, self, link);
}

/// 解绑单条 Link：未结束的上游流发 RST_STREAM(CANCEL)，并归还池计数。
fn releaseLinkSessionImpl(comptime Net: type, self: anytype, link: anytype) void {
    if (link.pending_slot != worker_proxy_types.h2_session_none) releasePendingLinkImpl(Net, self, link);
    const slot = link.sess_slot;
    const sid = link.sess_sid;
    link.sess_slot = worker_proxy_types.h2_session_none;
    link.sess_epoch = 0;
    link.sess_sid = 0;
    link.up_id = 0;
    if (slot == worker_proxy_types.h2_session_none) return;
    const entry = rawEntryAt(Net, self, slot) orelse return;
    if (sid != 0) sessionOf(entry).closeStream(sid); // 内含 RST_STREAM(CANCEL)
    if (entry.links > 0) entry.links -= 1;
    if (entry.links == 0) entry.idle_since = @as(i128, @intCast(time_util.nanoTimestamp()));
    if (self.conn_map.get(entry.up_id)) |uctx| flushH2SessionOutput(Net, self, slot, entry, uctx);
}

fn releaseLinkSession(comptime Net: type, self: anytype, link: *h2_proxy.Link) void {
    releaseLinkSessionImpl(Net, self, link);
}

pub fn releaseH3LinkSession(comptime Net: type, self: anytype, link: *h3_proxy.Link) void {
    releaseLinkSessionImpl(Net, self, link);
}

/// 会话不可用：把绑定其上的 Link 全部按状态码收尾并解绑。
fn h2SessionFailLinks(
    comptime Net: type,
    self: anytype,
    slot: usize,
    entry: *worker_proxy_types.H2SessionEntry,
    status: u16,
) void {
    _ = Net;
    const slot_u8: u8 = @intCast(slot);
    if (entry.kind == .h3) {
        for (self.h3_links[0..self.h3_link_count]) |maybe| {
            const link = maybe orelse continue;
            if (link.sess_slot != slot_u8 or link.sess_epoch != entry.epoch) continue;
            if (!link.closed) h3_proxy.fail(link, status);
            link.sess_slot = worker_proxy_types.h2_session_none;
            link.sess_epoch = 0;
            link.sess_sid = 0;
        }
        entry.links = 0;
        return;
    }
    for (self.h2_links[0..self.h2_link_count]) |maybe| {
        const link = maybe orelse continue;
        if (link.sess_slot != slot_u8 or link.sess_epoch != entry.epoch) continue;
        if (self.conn_map.get(link.down_id)) |dctx| {
            if (h2_proxy.streamAlive(dctx, link)) |s| {
                if (!link.stream_closed) h2_proxy.failStream(link, dctx, s, status);
            }
        }
        link.up_id = 0;
        link.sess_slot = worker_proxy_types.h2_session_none;
        link.sess_epoch = 0;
        link.sess_sid = 0;
    }
    entry.links = 0;
}

/// 回收池条目：释放会话、关闭上游连接、槽位交还（世代 +1 防旧 Link 误指）。
fn h2SessionTeardown(comptime Net: type, self: anytype, entry: *worker_proxy_types.H2SessionEntry) void {
    const up_id = entry.up_id;
    if (entry.sess) |raw| {
        const sess: *client_session.Session = @ptrCast(@alignCast(raw));
        entry.sess = null;
        sess.deinit();
    }
    entry.in_use = false;
    entry.kind = .h2;
    entry.failing = false;
    entry.node = null;
    entry.up_id = 0;
    entry.links = 0;
    entry.idle_since = 0;
    entry.epoch +%= 1;
    if (self.h2_session_count > 0) self.h2_session_count -= 1;
    if (up_id == 0) return;
    if (self.conn_map.get(up_id)) |uctx| {
        uctx.h2_sess = null;
        uctx.h2_sess_slot = worker_proxy_types.h2_session_none;
        if (uctx.close_reason == null) uctx.close_reason = .bridge_error;
        self.closeConnection(up_id);
    } else {
        swallowed.closeQuiet(Net, up_id);
    }
}

/// 会话失败收敛：中止在途流 → 尽量把已生成的 502/截断下发 → 解绑 → 回收。
fn h2SessionFail(comptime Net: type, self: anytype, slot: usize, entry: *worker_proxy_types.H2SessionEntry, reason: []const u8) void {
    if (entry.sess == null or entry.failing) return;
    std.log.warn("[PROXY_H2SESS] fail slot={d} up={} links={d} reason={s}", .{ slot, entry.up_id, entry.links, reason });
    entry.failing = true;
    sessionOf(entry).abort();
    h2SessionDrainAll(Net, self, slot, entry);
    h2SessionFailLinks(Net, self, slot, entry, h2_proxy.status_bad_gateway);
    entry.failing = false;
    h2SessionTeardown(Net, self, entry);
}

/// 会话上游可读：socket →（TLS 解密）→ 会话解帧 → 各流下发。
fn h2SessionOnRecv(
    comptime Net: type,
    self: anytype,
    slot: usize,
    entry: *worker_proxy_types.H2SessionEntry,
    up_id: u64,
    uctx: *ctx_mod.RequestContext,
) void {
    var rounds: usize = 0;
    while (rounds < 64) : (rounds += 1) {
        if (entry.sess == null) return;
        var buf: [worker_base.WORKER_IO_BUFFER_SIZE]u8 = undefined;
        if (uctx.upstream_tls != null) {
            // TLS：先把已解出的明文喂给会话，再读下一段密文。
            const pt = upstream_tls.plaintext(uctx);
            if (pt.len > 0) {
                const sess = sessionOf(entry);
                sess.feed(pt) catch {
                    h2SessionFail(Net, self, slot, entry, "feed");
                    return;
                };
                upstream_tls.consumePlaintext(uctx, pt.len);
                h2SessionDrainAll(Net, self, slot, entry);
                if (entry.sess == null) return;
                if (sessionOf(entry).isBroken()) {
                    h2SessionFail(Net, self, slot, entry, "tls-flush");
                    return;
                }
                continue;
            }
        }
        const n = Net.recv(up_id, &buf) catch |err| switch (err) {
            error.WouldBlock => break,
            else => {
                h2SessionFail(Net, self, slot, entry, "recv");
                return;
            },
        };
        if (n == 0) {
            h2SessionFail(Net, self, slot, entry, "eof");
            return;
        }
        _ = shared.global_state.rx_bytes.fetchAdd(n, .monotonic);
        if (uctx.upstream_tls != null) {
            upstream_tls.feed(uctx, buf[0..n]) catch {
                h2SessionFail(Net, self, slot, entry, "feed");
                return;
            };
            worker_bridge.flushTlsOutput(Net, uctx, up_id) catch {
                h2SessionFail(Net, self, slot, entry, "tls-flush");
                return;
            };
            continue;
        }
        const sess = sessionOf(entry);
        sess.feed(buf[0..n]) catch {
            h2SessionFail(Net, self, slot, entry, "recv");
            return;
        };
        h2SessionDrainAll(Net, self, slot, entry);
        if (entry.sess == null) return;
        if (sessionOf(entry).isBroken()) {
            h2SessionFail(Net, self, slot, entry, "broken");
            return;
        }
    }
    if (comptime @hasDecl(Net, "rearm")) Net.rearm(up_id);
}

/// 会话上游事件入口（recv / send_ready / closed）。
pub fn h2SessionOnEvent(
    comptime Net: type,
    self: anytype,
    up_id: u64,
    uctx: *ctx_mod.RequestContext,
    ev: socket_traits.SocketEvent,
) void {
    const slot = uctx.h2_sess_slot;
    const entry = rawEntryAt(Net, self, slot) orelse return;
    if (entry.up_id != up_id) return;
    switch (ev.typ) {
        .recv_ready, .udp_recv_ready => h2SessionOnRecv(Net, self, slot, entry, up_id, uctx),
        .send_ready => {
            if (uctx.upstream_tls != null) {
                worker_bridge.flushTlsOutput(Net, uctx, up_id) catch {
                    h2SessionFail(Net, self, slot, entry, "tls-send-ready");
                    return;
                };
                // TLS 发送阻塞时密文暂存在 ctx.tx_buffer，需凭 send_ready 续发。
                if (uctx.tx_len > 0) {
                    worker_bridge.bridgeForward(Net, uctx, up_id, &[_]u8{}) catch {
                        h2SessionFail(Net, self, slot, entry, "stage-send");
                        return;
                    };
                }
            }
            flushH2SessionOutput(Net, self, slot, entry, uctx);
        },
        .closed, .reset, .err => h2SessionFail(Net, self, slot, entry, "closed"),
        else => {},
    }
}

/// 每轮推进：空闲回收、卡死超时、坏会话收敛。
pub fn serviceH2Sessions(comptime Net: type, self: anytype, now: i128) void {
    var i: usize = 0;
    while (i < self.h2_sessions.len) : (i += 1) {
        const entry = &self.h2_sessions[i];
        if (!entry.in_use or entry.sess == null) continue;
        if (entry.failing) continue;
        if (sessionOf(entry).isBroken()) {
            h2SessionFail(Net, self, i, entry, "broken");
            continue;
        }
        if (entry.up_id == 0) continue;
        const uctx = self.conn_map.get(entry.up_id) orelse {
            h2SessionFail(Net, self, i, entry, "conn-gone");
            continue;
        };
        const idle_limit = proxy_mod.paramsFor(uctx.server_ctx).bridge_idle_ns;
        if (entry.links == 0) {
            if (entry.idle_since == 0) entry.idle_since = now;
            if (now - entry.idle_since >= idle_limit) h2SessionTeardown(Net, self, entry);
            continue;
        }
        // 有在途流但整条连接长时间无事件：与单流路径的 504 同口径收敛。
        if (now - uctx.last_active >= idle_limit) {
            h2SessionFailLinks(Net, self, i, entry, h2_proxy.status_gateway_timeout);
            h2SessionTeardown(Net, self, entry);
        }
    }
}

/// 会话接管失败：等待者先按 502 收敛，再交由调用方回收池槽。
fn failAdoptedPending(comptime Net: type, self: anytype, slot: usize, entry: *worker_proxy_types.H2SessionEntry) void {
    const waiters = detachPendingWaiters(self, @intCast(slot), entry.epoch);
    failPendingWaiters(Net, self, waiters, h2_proxy.status_bad_gateway);
    entry.links = 0;
}

/// 外联成功后的会话接管：建会话 + 传输层（可选 TLS）+ 首条流。
fn finishH2SessionBridge(
    comptime Net: type,
    self: anytype,
    up_id: u64,
    uctx: *ctx_mod.RequestContext,
    link: *h2_proxy.Link,
    node: *proxy_types.UpstreamNode,
) !void {
    // 同节点建连合并的发起者：优先接管它事先占用的待定条目（保留等待者计数）。
    var slot: usize = undefined;
    var adopted = false;
    if (link.pending_leader and link.pending_slot != worker_proxy_types.h2_session_none) {
        if (pendingEntryAt(Net, self, link.pending_slot, link.pending_epoch) != null) {
            slot = link.pending_slot;
            adopted = true;
        }
    }
    if (!adopted) {
        slot = acquireH2SessionSlot(Net, self) orelse {
            clearLinkPending(link);
            if (uctx.close_reason == null) uctx.close_reason = .bridge_error;
            link.up_id = 0;
            self.closeConnection(up_id);
            return error.H2SessionSlotsExhausted;
        };
    }
    const entry = &self.h2_sessions[slot];
    const sess = client_session.Session.init(self.allocator, if (node.tls) "https" else "http", node.host) catch |err| {
        if (adopted) failPendingBySlot(Net, self, @intCast(slot), entry.epoch, h2_proxy.status_bad_gateway);
        clearLinkPending(link);
        link.up_id = 0;
        if (uctx.close_reason == null) uctx.close_reason = .bridge_error;
        self.closeConnection(up_id);
        return err;
    };
    if (!adopted) {
        entry.in_use = true;
        entry.kind = .h2;
        entry.failing = false;
        entry.node = @ptrCast(node);
        entry.up_id = 0;
        entry.sess = null;
        entry.links = 0;
        entry.idle_since = 0;
        self.h2_session_count += 1;
    }
    entry.in_use = true;
    entry.kind = .h2;
    entry.failing = false;
    entry.node = @ptrCast(node);
    entry.up_id = up_id;
    entry.sess = sess;
    entry.idle_since = 0;
    clearLinkPending(link);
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
            link.up_id = 0;
            h2SessionTeardown(Net, self, entry);
            return err;
        };
        sess.consumeOutput(initial.len);
        worker_bridge.flushTlsOutput(Net, uctx, up_id) catch {
            failAdoptedPending(Net, self, slot, entry);
            link.up_id = 0;
            h2SessionTeardown(Net, self, entry);
            return error.BridgeSendFailed;
        };
    }
    if (!bindLinkToSession(Net, self, link, slot, entry, uctx)) {
        failAdoptedPending(Net, self, slot, entry);
        link.up_id = 0;
        h2SessionTeardown(Net, self, entry);
        return error.H2SessionOpenFailed;
    }
    // 同节点并发突发中合并进来的等待者：在同一会话上各自开流。
    bindPendingWaiters(Net, self, slot, entry, uctx);
    std.log.info("[PROXY_BRIDGE] H2 session established down_id={} up_id={} node={s}", .{
        link.down_id, up_id, node.host,
    });
    if (comptime @hasDecl(Net, "rearm")) {
        Net.rearm(up_id);
        Net.rearm(link.down_id);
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

fn isTlsDownstream(dctx: *ctx_mod.RequestContext) bool {
    if (dctx.is_tls) return true;
    if (tls_engine_mod.engineFor(dctx.server_ctx)) |engine| return engine.isTls(dctx.id);
    return false;
}

/// 把下游 tx 缓冲中的 H2 帧发出去（明文走 send_queue，TLS 直接加密发送）。
fn flushH2Downstream(comptime Net: type, self: anytype, dctx: *ctx_mod.RequestContext) void {
    if (dctx.tx_len == 0) return;
    if (isTlsDownstream(dctx)) {
        const engine = tls_engine_mod.engineFor(dctx.server_ctx) orelse return;
        const chunk = dctx.tx_buffer[dctx.tx_off..dctx.tx_len];
        engine.encryptAndSend(dctx.id, chunk, Net) catch |err| {
            std.log.err("TLS H2 代理响应发送失败 conn={}: {any}", .{ dctx.id, err });
            dctx.close_reason = .bridge_error;
            self.closeConnection(dctx.id);
            return;
        };
        dctx.tx_len = 0;
        dctx.tx_off = 0;
        dctx.state = .ReadRxBuffer;
        if (comptime @hasDecl(Net, "flushPendingTxNotify")) Net.flushPendingTxNotify();
        return;
    }
    dctx.state = .WriteTxBuffer;
    self.enqueueSend(dctx.id);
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
        h2_proxy.consumeStage(link, step.consumed);
        if (step.consumed > 0) progressed = true;
        if (step.blocked or step.consumed == 0) break;
    }
    if (link.err_status != null or (link.ended and !link.stream_closed) or progressed) {
        _ = h2_proxy.emitErrorProgress(link, dctx);
        if (link.err_status == null and link.ended and !link.stream_closed) {
            _ = h2_proxy.finishStream(link, dctx);
        }
        flushH2Downstream(Net, self, dctx);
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
    _ = try sendH2Request(Net, link);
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
                    flushH2Downstream(Net, self, dctx);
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
                flushH2Downstream(Net, self, dctx);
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
            flushH2Downstream(Net, self, dctx);
            return;
        };
        worker_bridge.flushTlsOutput(Net, uctx, up_id) catch {
            h2_proxy.failStream(link, dctx, s, h2_proxy.status_bad_gateway);
            _ = h2_proxy.emitErrorProgress(link, dctx);
            flushH2Downstream(Net, self, dctx);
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
            if (h2_proxy.finishWsEof(link, dctx, s)) flushH2Downstream(Net, self, dctx);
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
    flushH2Downstream(Net, self, dctx2);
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
        @import("worker_ops_h3_upstream.zig").cancelForOwner(self, @ptrCast(link));
        link.h3_pending = false;
    }
    if (self.conn_map.get(link.down_id)) |dctx| {
        if (link.stream_idx < dctx.h2_links.len) {
            if (dctx.h2_links[link.stream_idx] == @as(?*anyopaque, @ptrCast(link))) {
                dctx.h2_links[link.stream_idx] = null;
            }
        }
    }
    removeH2LinkAt(Net, self, i);
    h2_proxy.destroy(link);
}

/// 每轮驱动：建连后未发完的请求、窗口恢复后的续发、空闲超时与回收。
pub fn serviceH2Proxy(comptime Net: type, self: anytype, now: i128) void {
    var i: usize = 0;
    while (i < self.h2_link_count) {
        const link = self.h2_links[i] orelse {
            removeH2LinkAt(Net, self, i);
            continue;
        };
        if (link.down_gone) {
            releaseLinkSession(Net, self, link);
            recycleH2Link(Net, self, i, link);
            continue;
        }
        const dctx = self.conn_map.get(link.down_id) orelse {
            link.down_gone = true;
            releaseLinkSession(Net, self, link);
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
            if (entryForLink(Net, self, link)) |entry| {
                // 无待处理数据时不进 drain：serviceH2Proxy 每轮都会经过这里，
                // 空转解析会让常驻连接白白占用 CPU。
                const sess = sessionOf(entry);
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
                            flushH2SessionOutput(Net, self, link.sess_slot, entry, uctx);
                        }
                    }
                }
                if (sess.responseLen(sid) > 0 or sess.ended(sid) or sess.failed(sid)) {
                    drainSessionLink(Net, self, link.sess_slot, entry, sid);
                }
            } else {
                // 会话已回收：本流不会再有上游数据，按 502 收敛。
                h2_proxy.failStream(link, dctx, s, h2_proxy.status_bad_gateway);
                _ = h2_proxy.emitErrorProgress(link, dctx);
                flushH2Downstream(Net, self, dctx);
                link.sess_slot = worker_proxy_types.h2_session_none;
                link.sess_sid = 0;
                link.up_id = 0;
            }
            if (link.stream_closed and link.stage_len == 0) {
                releaseLinkSession(Net, self, link);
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
                const sent = @import("worker_ops_h3_upstream.zig").queueTunnelDataForOwner(self, @ptrCast(link), pending);
                if (sent > 0) h2_proxy.consumeWsUpstream(link, sent);
            }
            if (link.ws_down_end and h2_proxy.wsUpstreamPending(link).len == 0) {
                @import("worker_ops_h3_upstream.zig").queueTunnelEndForOwner(self, @ptrCast(link));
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
                if (h2_proxy.finishWsEof(link, dctx, s)) flushH2Downstream(Net, self, dctx);
            }
        }
        // 兜底建连超时：pending 若失联（done 未写回），Link 不能无限滞留。
        if (link.up_id == 0 and !link.stream_closed and !link.h3_pending) {
            const connect_ns = proxy_mod.paramsFor(dctx.server_ctx).connect_timeout_ns;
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
                flushH2Downstream(Net, self, dctx2);
            }
        } else if (link.ended and !link.stream_closed) {
            if (h2_proxy.finishStream(link, dctx2)) flushH2Downstream(Net, self, dctx2);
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
        releasePendingLink(Net, self, link);
        return;
    }
    if (link.sess_slot != worker_proxy_types.h2_session_none) {
        // 复用连接：只回收本流（未结束则上行 RST_STREAM），连接留给其他流。
        releaseLinkSession(Net, self, link);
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
            releaseLinkSession(Net, self, link);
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
