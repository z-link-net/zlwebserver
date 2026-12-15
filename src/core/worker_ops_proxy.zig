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
