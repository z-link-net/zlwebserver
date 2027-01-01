//! Worker Socket 事件分发。
// ============================================================================
// Worker Socket 事件分发（Worker Dispatch Events）
//
// 自 worker_dispatch.zig 拆分（2026-12-05）：accept/UDP/TCP 事件路由、
// 桥接态事件、晚接受补偿与 conn_map miss 处置。函数体逐行原样搬运。
// ============================================================================
const std = @import("std");
const socket_traits = @import("zlcore").traits.socket;
const ctx_mod = @import("../pipeline/context.zig");
const build_options = @import("build_options");
const tls_engine_mod = @import("../protocol/tls/tls_engine.zig");
const worker_bridge = @import("worker_bridge.zig");
const upstream_tls = @import("upstream_tls.zig");
const swallowed = @import("swallowed.zig");
const worker_stats = @import("worker_stats.zig");
const tasks = @import("worker_dispatch_tasks.zig");

/// 阶段 2 事件分发（原 for(ev_batch) 整体搬入，P2 巨型函数拆分 2026-10-27）：
/// for 循环保留于本方法内，体内 continue 仍指向该 for、内层 while(udp_budget) 的
/// break 仍指向该 while —— 控制流零改写；仅切片来源由 ev_batch/n_events 改为 events。
pub fn handleEventBatch(comptime Net: type, self: anytype, events: []socket_traits.SocketEvent, now: i128, loop_iter: usize) void {
    for (events) |ev| {
        recordEventCounters(self, ev);
        // accept_ready: 接受新连接，支持跨 Worker 分配
        if (ev.typ == .accept_ready) {
            self.handleAcceptReadyEvent(ev);
            continue;
        }

        const id = ev.conn_id orelse continue;

        // ============================================================================
        // HTTP/3: 检测 UDP Socket 事件
        // ============================================================================
        if (handleUdpEvent(Net, self, id, ev, loop_iter)) continue;

        // ============================================================================
        // TCP 事件处理（HTTP/1 或 HTTP/2）
        // ============================================================================
        if (comptime build_options.http1 or build_options.http2) {
            handleTcpEvent(Net, self, id, ev, now);
        }
    }
}

/// 事件计数（每事件一次，含 accept_ready）。
fn recordEventCounters(self: anytype, ev: socket_traits.SocketEvent) void {
    self.path_diag.events_consumed.raw += 1;
    switch (ev.typ) {
        .accept_ready => self.path_diag.accept_ready_consumed.raw += 1,
        .connected => self.path_diag.connected_consumed.raw += 1,
        .recv_ready => self.path_diag.recv_ready_consumed.raw += 1,
        .send_ready => self.path_diag.send_ready_consumed.raw += 1,
        .closed => self.path_diag.closed_consumed.raw += 1,
        .reset, .err => self.path_diag.error_consumed.raw += 1,
        else => {},
    }
}

/// HTTP/3 UDP 事件：命中 udp_handle 时驱动收包并结束本事件。
fn handleUdpEvent(comptime Net: type, self: anytype, id: u64, ev: socket_traits.SocketEvent, loop_iter: usize) bool {
    if (comptime build_options.http3) {
        if (self.udp_transport) |*transport| {
            // posix 事件 id 是带 HandleKind tag 的编码 fd，而 UdpTransport 直接持有
            // 裸 fd（sendto/recvfrom 用），两者数值不同，必须解码后再比较。
            const matches = id == transport.udp_handle or blk: {
                if (comptime @hasDecl(Net, "getThreadEpoll")) {
                    if (transport.provider == null) {
                        const fd = socket_traits.HandleCodec.decodePosixFd(id) orelse break :blk false;
                        break :blk fd > 0 and transport.udp_handle == @as(u64, @intCast(fd));
                    }
                }
                break :blk false;
            };
            if (matches) {
                if (ev.typ == .recv_ready or ev.typ == .udp_recv_ready) {
                    self.hot.udp_pending.store(true, .release);
                    _ = self.drainUdpEvent(loop_iter);
                }
                return true;
            }
        }
    }
    return false;
}

/// 单个 TCP 事件处理；原 for 体内的 continue 在此等价为 return。
fn handleTcpEvent(comptime Net: type, self: anytype, id: u64, ev: socket_traits.SocketEvent, now: i128) void {
    // connected: 连接建立完成
    if (ev.typ == .connected) {
        self.handleConnectedCompletion(id, ev.listener_id, now) catch |err| {
            std.log.warn("[Worker {}] handleConnectedCompletion failed conn={} err={}", .{
                self.cpu_id,
                id,
                err,
            });
            return;
        };
        if (!self.conn_map.contains(id)) return;
    }

    var ctx_opt = self.conn_map.get(id);
    if (ctx_opt == null) {
        _ = tasks.drainTaskQueue(Net, self, now);
        ctx_opt = self.conn_map.get(id);
    }
    if (ctx_opt == null and forwardToOwner(Net, self, id, ev)) return;
    if (ctx_opt == null and (ev.typ == .recv_ready or ev.typ == .connected)) {
        handleLateAccept(Net, self, id, ev, now);
        return;
    }

    if (ctx_opt) |ctx| {
        dispatchConnEvent(Net, self, id, ctx, ev, now);
    } else {
        handleConnMapMiss(Net, self, id, ev);
    }
}

/// 事件归属其它 Worker 时转发；返回 true 表示本事件已移交。
fn forwardToOwner(comptime Net: type, self: anytype, id: u64, ev: socket_traits.SocketEvent) bool {
    if (comptime @hasDecl(Net, "getConnWorker")) {
        if (Net.getConnWorker(id)) |owner_w| {
            if (owner_w != self.cpu_id) {
                if (comptime @hasDecl(Net, "pushIncomingEvent")) {
                    Net.pushIncomingEvent(@intCast(owner_w), ev);
                }
                return true;
            }
        }
    }
    return false;
}

/// 晚接受路径：事件先于 task_queue 到达时补建连接上下文。
fn handleLateAccept(comptime Net: type, self: anytype, id: u64, ev: socket_traits.SocketEvent, now: i128) void {
    self.path_diag.late_accept_attempts.raw += 1;
    var skip = false;
    if (comptime @hasDecl(Net, "getStateById")) {
        if (Net.getStateById(id) == .closed) {
            skip = true;
        }
    }
    if (skip) {
        swallowed.closeQuiet(Net, id);
        std.log.debug("[Worker {}] late accept skipped for already closed conn={}", .{ self.cpu_id, id });
        return;
    }
    self.acceptNewConnection(id) catch |err| {
        self.path_diag.late_accept_failures.raw += 1;
        std.log.warn("[Worker {}] late accept failed conn={} err={}", .{
            self.cpu_id,
            id,
            err,
        });
        swallowed.closeQuiet(Net, id);
        return;
    };
    if (ev.typ == .connected) {
        self.local_stats.completion_connected += 1;
        _ = self.active_count.fetchAdd(1, .monotonic);
        return;
    }
    // P0-PERF 2026-10-10: 晚接受路径的 recv_ready 竞态修复。
    // acceptNewConnection 的初始 pipeline step 可能在 SHM
    // descriptor 尚未 drain 进 conn.rx_descs 时执行（event 与
    // 数据分属两条线程路径），此时读到 0 字节返回 ReadRxBuffer，
    // 而 recv_ready 事件已被消费 → 请求永久滞留 → 并发新连接
    // 偶发 0 字节超时。若初始 step 后仍处 ReadRxBuffer，再驱动
    // 一次 step 消费已就绪数据。
    if (self.conn_map.get(id)) |ctx| {
        if (ctx.state == .ReadRxBuffer) {
            driveLateAcceptedRecv(Net, self, id, ctx, now);
        }
    }
}

/// 晚接受到的数据先行驱动一轮 Pipeline（含 TLS 二次读写）。
fn driveLateAcceptedRecv(comptime Net: type, self: anytype, id: u64, ctx: *ctx_mod.RequestContext, now: i128) void {
    if (ctx.req_t0_ns == 0) ctx.req_t0_ns = @intCast(now);
    if (!self.stepPipeline(id, ctx, "late-accept-recv")) return;
    if (ctx.is_http2 and ctx.state != .Close) self.startPendingH2Proxies(id, ctx);
    if (ctx.state == .WriteTxBuffer) {
        if (isTlsConn(ctx, id)) {
            if (!self.stepPipelineTls(id, ctx, "late-accept-write")) return;
            if (comptime @hasDecl(Net, "flushPendingTxNotify")) {
                Net.flushPendingTxNotify();
            }
            if (ctx.state == .Close) {
                self.path_diag.pipeline_closes.raw += 1;
                self.closeConnection(id);
                return;
            }
            if (ctx.state == .ReadRxBuffer) {
                if (!self.stepPipeline(id, ctx, "late-accept-reread")) return;
                if (ctx.state == .WriteTxBuffer) {
                    if (!self.stepPipeline(id, ctx, "late-accept-rewrite")) return;
                    if (comptime @hasDecl(Net, "flushPendingTxNotify")) {
                        Net.flushPendingTxNotify();
                    }
                }
            }
            if (ctx.state == .Close) {
                self.path_diag.pipeline_closes.raw += 1;
                self.closeConnection(id);
            }
            return;
        }
        self.local_stats.stage_enqueue_tx += 1;
        self.enqueueSend(id);
        if (self.send_queue.count() >= 32) {
            self.flushSendQueue();
        }
    }
}

/// 已定位上下文的事件分发（H2 流级代理 > 桥接态 > 标准）。
fn dispatchConnEvent(comptime Net: type, self: anytype, id: u64, ctx: *ctx_mod.RequestContext, ev: socket_traits.SocketEvent, now: i128) void {
    ctx.last_active = now; // 更新活跃时间
    // H2 回源复用连接：一条上游连接承载多条下游流，事件先交给会话分发。
    if (ctx.h2_sess != null) {
        self.h2SessionOnEvent(id, ctx, ev);
        return;
    }
    // H2 下游代理的上游连接：不设 peer_id（否则会走字节透传），单独分流。
    if (ctx.h2_link != null) {
        self.h2ProxyOnEvent(id, ctx, ev);
        return;
    }
    // H3 下游代理的上游连接。
    if (ctx.h3_link != null) {
        self.h3ProxyOnEvent(id, ctx, ev);
        return;
    }
    if (ctx.peer_id) |peer_id| {
        handleBridgedEvent(Net, self, id, ctx, peer_id, ev);
    } else {
        handleStandardEvent(Net, self, id, ctx, ev, now);
    }
}

/// 桥接态：对端绑定连接的事件透传/续发。
fn handleBridgedEvent(comptime Net: type, self: anytype, id: u64, ctx: *ctx_mod.RequestContext, peer_id: u64, ev: socket_traits.SocketEvent) void {
    if (self.proxy_diag_enabled) {
        std.log.warn("[BRIDGE_EV] w={d} conn={d} peer={d} typ={s} rx_len={d} tx_len={d}", .{
            self.cpu_id, id, peer_id, @tagName(ev.typ), ctx.rx_len, ctx.tx_len,
        });
    }
    if (ev.typ == .closed or ev.typ == .reset or ev.typ == .err) {
        if (self.conn_map.get(id)) |owned_ctx| owned_ctx.close_reason = .completion_closed;
        self.closeConnection(id);
        self.closeConnection(peer_id);
        return;
    }
    // 桥接态续发：bridgeForward 遇 WouldBlock 会把剩余
    // 字节暂存进本 ctx 的 tx_buffer，必须凭 send_ready 冲刷
    // （桥接连接在分发上优先走本分支，handleSendReadyEvent
    // 对已被 peer 绑定的连接不可达）。
    if (ev.typ == .send_ready and ctx.upstream_tls != null) {
        worker_bridge.flushTlsOutput(Net, ctx, id) catch |err| {
            std.log.err("TLS 回源续发失败 conn={}: {s}", .{ id, @errorName(err) });
            if (self.conn_map.get(id)) |owned_ctx| owned_ctx.close_reason = .bridge_error;
            self.closeConnection(id);
            return;
        };
    }
    if (ctx.tx_len > 0 and ev.typ == .send_ready) {
        worker_bridge.bridgeForward(Net, ctx, id, &[_]u8{}) catch |err| {
            std.log.err("桥接续发失败 conn={}: {s}", .{ id, @errorName(err) });
            if (self.conn_map.get(id)) |owned_ctx| owned_ctx.close_reason = .bridge_error;
            self.closeConnection(id);
            return;
        };
    }
    // 桥接模式：透传两个连接之间的数据
    self.bridgeData(id, peer_id) catch |err| {
        std.log.err("桥接错误: {}", .{err});
        if (self.conn_map.get(id)) |owned_ctx| owned_ctx.close_reason = .bridge_error;
        self.closeConnection(id);
        self.closeConnection(peer_id);
        return;
    };
    // H2/H2C 上游 WS 隧道结束：同步关闭桥接两侧，让 H1 下游观察到连接关闭。
    if (upstream_tls.wsTunnelEnded(ctx)) {
        self.closeConnection(id);
        self.closeConnection(peer_id);
        return;
    }
    if (self.conn_map.get(peer_id)) |peer_ctx| {
        if (upstream_tls.wsTunnelEnded(peer_ctx)) {
            self.closeConnection(id);
            self.closeConnection(peer_id);
            return;
        }
    }
}

/// 标准连接事件分发。
fn handleStandardEvent(comptime Net: type, self: anytype, id: u64, ctx: *ctx_mod.RequestContext, ev: socket_traits.SocketEvent, now: i128) void {
    switch (ev.typ) {
        .recv_ready => handleRecvReadyEvent(Net, self, id, ctx, now),
        .connected => {
            self.local_stats.completion_connected += 1;
            _ = self.active_count.fetchAdd(1, .monotonic);
        },
        .send_ready => {
            self.handleSendReadyEvent(id, ctx);
        },
        .closed => {
            self.local_stats.completion_closed += 1;
            ctx.close_reason = .completion_closed;
            self.closeConnection(id);
        },
        .reset => {
            self.local_stats.completion_err += 1;
            ctx.close_reason = .completion_reset;
            self.closeConnection(id);
        },
        .err => {
            self.local_stats.completion_err += 1;
            ctx.close_reason = .completion_err;
            self.closeConnection(id);
        },
        else => {},
    }
}

/// recv_ready：驱动 Pipeline、TLS 响应发送与发送队列。
/// H1 下游 + `h3://` 合成上游：主动读取并丢弃客户端响应写出期间的额外数据，
/// 以便 recv 返回 0/错误时立即感知对端关闭并取消上游任务（无需等到超时或写事件）。
fn handleSyntheticDownstreamRecv(comptime Net: type, self: anytype, id: u64, ctx: *ctx_mod.RequestContext) void {
    var buf: [4096]u8 = undefined; // allow-hardcoded: 下行隧道读缓冲
    var peer_closed = false;
    while (true) {
        const n = Net.recv(id, &buf) catch |err| switch (err) {
            error.WouldBlock => break,
            else => {
                peer_closed = true;
                break;
            },
        };
        if (n == 0) {
            peer_closed = true;
            break;
        }
        if (ctx.synthetic_tunnel) {
            if (@import("worker_ops_upstream_h3.zig").queueTunnelDataForOwner(self, @ptrCast(ctx), buf[0..n]) != n) {
                ctx.close_reason = .bridge_error;
                self.closeConnection(id);
                return;
            }
        }
    }
    if (peer_closed) {
        if (ctx.synthetic_tunnel) {
            @import("worker_ops_upstream_h3.zig").queueTunnelEndForOwner(self, @ptrCast(ctx));
        }
        ctx.close_reason = .completion_closed;
        self.closeConnection(id);
        return;
    }
    if (ctx.tx_len > 0) {
        worker_bridge.bridgeForward(Net, ctx, id, &[_]u8{}) catch |err| {
            std.log.warn("Proxy(H3-up/H1): 下游续发失败 conn={}: {s}", .{ id, @errorName(err) });
            ctx.close_reason = .bridge_error;
            self.closeConnection(id);
            return;
        };
    }
    if (comptime @hasDecl(Net, "rearm")) Net.rearm(id);
}

/// H1 半包后再驱动一次已缓冲的多描述符数据。
/// AF_XDP/SHM 零拷贝一次 recvZcTcp 只返回一个描述符；请求跨越多个 TCP
/// 段时，首个 recv_ready 事件消费首段后 pipeline 进入 ReadRxBuffer 等待
/// 下一事件。若其余描述符已进入 socket 队列但不再产生新事件，连接会
/// 永久等待。这里在有挂起字节时做有界再驱动，直到解析推进或 WouldBlock。
fn redriveBufferedRx(self: anytype, id: u64, ctx: *ctx_mod.RequestContext) bool {
    if (ctx.is_http2 or ctx.state != .ReadRxBuffer or ctx.rxPendingLen() == 0) return true;
    var attempts: usize = 0;
    while (attempts < 8 and ctx.state == .ReadRxBuffer) : (attempts += 1) {
        const before_len = ctx.rxPendingLen();
        if (!self.stepPipeline(id, ctx, "recv_ready-redrive")) return false;
        if (ctx.state != .ReadRxBuffer) break;
        if (ctx.rxPendingLen() == before_len) break;
    }
    return true;
}

fn handleRecvReadyEvent(comptime Net: type, self: anytype, id: u64, ctx: *ctx_mod.RequestContext, now: i128) void {
    if (ctx.synthetic_upstream and ctx.peer_id == null and
        (ctx.state == .Bridged or ctx.state == .ProxyConnecting))
    {
        handleSyntheticDownstreamRecv(Net, self, id, ctx);
        return;
    }
    self.local_stats.completion_recv_ready += 1;
    self.local_stats.stage_rx_from_shm += 1;
    // Phase 8 / Task 12.5 埋点：req_t0 = 事件感知时刻
    // （请求 SHM 投递首事件；完成点在 flushSendQueue）。
    if (ctx.req_t0_ns == 0) ctx.req_t0_ns = @intCast(now);
    @import("../filter/access_log.zig").AccessLogFilter.logIngress(ctx);
    // 驱动 HTTP Pipeline 处理请求
    self.path_diag.pipeline_calls.raw += 1;
    if (!self.stepPipeline(id, ctx, "recv_ready")) return;
    if (!redriveBufferedRx(self, id, ctx)) return;
    if (ctx.is_http2 and ctx.state != .Close) self.startPendingH2Proxies(id, ctx);
    if (ctx.state == .ProxyConnecting and !ctx.proxy_started) {
        // P2: A 层 beginProxy 标记待建桥 → 缓存请求并发起异步外联
        self.onProxyIntent(id, ctx);
        return;
    }
    if (ctx.state == .WriteTxBuffer) {
        if (isTlsConn(ctx, id)) {
            if (!self.stepPipelineTls(id, ctx, "write")) return;
            if (comptime @hasDecl(Net, "flushPendingTxNotify")) {
                Net.flushPendingTxNotify();
            }
            if (ctx.state == .Close) {
                self.path_diag.pipeline_closes.raw += 1;
                self.closeConnection(id);
                return;
            }
            if (ctx.state == .ReadRxBuffer) {
                // 立即尝试抽干接收缓冲（针对客户端随 TLS 握手捎带发来的 Preface/请求）
                if (!self.stepPipeline(id, ctx, "tls-postwrite-read")) return;
                if (ctx.state == .WriteTxBuffer) {
                    if (!self.stepPipeline(id, ctx, "tls-secondary-write")) return;
                    if (comptime @hasDecl(Net, "flushPendingTxNotify")) {
                        Net.flushPendingTxNotify();
                    }
                    if (ctx.state == .Close) {
                        self.path_diag.pipeline_closes.raw += 1;
                        self.closeConnection(id);
                        return;
                    }
                }
            }
            return;
        }
        self.local_stats.stage_enqueue_tx += 1;
        self.enqueueSend(id);
        if (self.send_queue.count() >= 32) {
            self.flushSendQueue();
        }
    }
    // Pipeline 可能已决定关闭连接（如短连接 Connection: close）
    // 由 Worker 统一执行关闭，避免双重释放
    if (ctx.state == .Close) {
        self.path_diag.pipeline_closes.raw += 1;
        self.closeConnection(id);
    }
}

/// 未找到连接上下文且非晚接受场景：记录并关闭。
fn handleConnMapMiss(comptime Net: type, self: anytype, id: u64, ev: socket_traits.SocketEvent) void {
    if (ev.typ != .send_ready) {
        self.path_diag.conn_map_miss.raw += 1;
        swallowed.closeQuiet(Net, id);
        std.log.warn("[Worker {}] conn_map miss conn={} typ={any}", .{ self.cpu_id, id, ev.typ });
    }
}

/// TLS 连接判定（上下文标记或 TLS 引擎登记，首次探测后缓存结果）。
fn isTlsConn(ctx: *ctx_mod.RequestContext, id: u64) bool {
    if (ctx.is_tls) return true;
    if (ctx.tls_probed) return false;
    ctx.tls_probed = true;
    if (tls_engine_mod.engineFor(ctx.server_ctx)) |engine| {
        if (engine.isTls(id)) {
            ctx.is_tls = true;
            return true;
        }
    }
    return false;
}

const testing = std.testing;
const WorkerPathDiag = worker_stats.WorkerPathDiag;

const CounterSelf = struct {
    path_diag: WorkerPathDiag = .{},
};

test "worker_dispatch: event counters classify every socket event" {
    var self = CounterSelf{};
    recordEventCounters(&self, .{ .typ = .accept_ready });
    recordEventCounters(&self, .{ .typ = .connected });
    recordEventCounters(&self, .{ .typ = .recv_ready });
    recordEventCounters(&self, .{ .typ = .send_ready });
    recordEventCounters(&self, .{ .typ = .closed });
    recordEventCounters(&self, .{ .typ = .reset });
    recordEventCounters(&self, .{ .typ = .err });

    try testing.expectEqual(@as(u64, 7), self.path_diag.events_consumed.raw);
    try testing.expectEqual(@as(u64, 1), self.path_diag.accept_ready_consumed.raw);
    try testing.expectEqual(@as(u64, 1), self.path_diag.connected_consumed.raw);
    try testing.expectEqual(@as(u64, 1), self.path_diag.recv_ready_consumed.raw);
    try testing.expectEqual(@as(u64, 1), self.path_diag.send_ready_consumed.raw);
    try testing.expectEqual(@as(u64, 1), self.path_diag.closed_consumed.raw);
    try testing.expectEqual(@as(u64, 2), self.path_diag.error_consumed.raw);
}

const MockNet = struct {
    var closes: usize = 0;

    pub fn close(_: u64) anyerror!void {
        closes += 1;
    }
};

const MissSelf = struct {
    cpu_id: usize = 0,
    path_diag: WorkerPathDiag = .{},
};

test "worker_dispatch: conn_map miss closes only non-send_ready events" {
    MockNet.closes = 0;
    var self = MissSelf{};
    handleConnMapMiss(MockNet, &self, 7, .{ .typ = .send_ready, .conn_id = 7 });
    try testing.expectEqual(@as(usize, 0), MockNet.closes);
    try testing.expectEqual(@as(u64, 0), self.path_diag.conn_map_miss.raw);

    handleConnMapMiss(MockNet, &self, 8, .{ .typ = .recv_ready, .conn_id = 8 });
    try testing.expectEqual(@as(usize, 1), MockNet.closes);
    try testing.expectEqual(@as(u64, 1), self.path_diag.conn_map_miss.raw);
}


test "worker_dispatch: buffered redrive completes fragmented H1 header after first step" {
    const pipeline = @import("../pipeline/pipeline.zig");
    const MockNet2 = struct {
        var incoming: []const u8 = "";
        var pos: usize = 0;
        var sent: [256]u8 = undefined;
        var sent_len: usize = 0;
        pub fn reset() void {
            incoming = "";
            pos = 0;
            sent_len = 0;
        }
        pub fn feed(bytes: []const u8) void {
            incoming = bytes;
            pos = 0;
        }
        pub fn recvZc(_: u64) anyerror!@import("../core/test_mock_net.zig").MockNet.ZcBuffer {
            return error.NotSupported;
        }
        pub fn recv(_: u64, out: []u8) anyerror!usize {
            if (pos >= incoming.len) return error.WouldBlock;
            const n = @min(out.len, incoming.len - pos);
            @memcpy(out[0..n], incoming[pos..][0..n]);
            pos += n;
            return n;
        }
        pub fn releaseZcBuffer(_: *anyopaque) void {}
        pub fn send(_: u64, data: []const u8) anyerror!usize {
            const n = @min(data.len, sent.len - sent_len);
            @memcpy(sent[sent_len..][0..n], data[0..n]);
            sent_len += n;
            return n;
        }
        pub fn close(_: u64) anyerror!void {}
    };
    const MiniSelf = struct {
        fn stepPipeline(_: *@This(), id: u64, ctx: *ctx_mod.RequestContext, tag: []const u8) bool {
            _ = id;
            _ = tag;
            pipeline.step(MockNet2, ctx) catch return false;
            return true;
        }
    };
    MockNet2.reset();
    const full = "GET / HTTP/1.1\r\nHost: x\r\nX-Big: " ++ ("A" ** 200) ++ "\r\n\r\n";
    const split = 120;
    var rx: [512]u8 = undefined;
    var tx: [512]u8 = undefined;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var ctx = ctx_mod.RequestContext{
        .id = 77,
        .arena = arena,
        .rx_buffer = &rx,
        .tx_buffer = &tx,
    };
    defer ctx.deinit();
    @memcpy(rx[0..split], full[0..split]);
    ctx.rx_len = split;
    ctx.state = .ReadRxBuffer;
    MockNet2.feed(full[split..]);
    var self = MiniSelf{};
    try testing.expect(redriveBufferedRx(&self, 77, &ctx));
    try testing.expectEqual(ctx_mod.ConnectionState.WriteTxBuffer, ctx.state);
    try testing.expectEqualStrings("/", ctx.path);
    try testing.expect(ctx.tx_len > 0);
}
