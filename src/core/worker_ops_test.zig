//! Worker 操作群集成测试。
// ============================================================================
// Worker 操作群集成测试 (worker_ops_test)
//
// 这些用例需要实例化真实的 Worker(comptime Net)。生产模块 worker_ops_*.zig
// 已改为仅依赖 anytype + 叶子模块；把依赖 Worker 具体类型的测试集中到本文件，
// 可保持生产 import 图无环（本文件仅被 main.zig 的测试聚合块引用）。
// ============================================================================

const std = @import("std");
const worker_mod = @import("worker.zig");
const worker_base = @import("worker_base.zig");
const send_ops = @import("worker_ops_send.zig");
const accept_ops = @import("worker_ops_accept.zig");
const udp_ops = @import("worker_ops_udp.zig");
const ctx_mod = @import("../pipeline/context.zig");
const tls_engine_mod = @import("../protocol/tls/tls_engine.zig");
const server_context = @import("server_context.zig");
const shared = @import("shared_state.zig");
const socket_traits = @import("zlcore").traits.socket;
const zlcore = @import("zlcore");
const mpsc_queue = @import("../utils/mpsc_queue.zig");
const ring_buffer = @import("../utils/ring_buffer.zig");

/// 以 mock Net 实例化真实 Worker，覆盖泛型字段访问。
fn TestWorker(comptime Net: type) type {
    return worker_mod.Worker(Net);
}

// ============================================================================
// worker_ops_send 单元测试：发送批量构造、部分发送、WouldBlock 重入队。
// 使用轻量 Worker 夹具（仅初始化 send 路径访问的字段）与可编程 Net 桩。
// ============================================================================

const SendOpsTestNet = struct {
    var accept_calls: usize = 0;
    var close_calls: usize = 0;
    var send_result: usize = 1;
    var payload_cap: usize = 4;
    var would_block: bool = false;

    pub fn registerWorker(_: socket_traits.WorkerConfig) !u32 {
        return 0;
    }

    pub fn unregisterWorker(_: u32) void {}

    pub fn listen(_: u16) anyerror!u64 {
        return 0;
    }

    pub fn accept(_: u64) anyerror!u64 {
        accept_calls += 1;
        return error.WouldBlock;
    }

    pub fn connect(_: []const u8, _: u16) anyerror!u64 {
        return error.NotImplemented;
    }

    pub fn send(_: u64, _: []const u8) anyerror!usize {
        return 0;
    }

    pub fn recv(_: u64, _: []u8) anyerror!usize {
        return error.WouldBlock;
    }

    pub fn close(_: u64) !void {
        close_calls += 1;
    }

    pub fn waitOn(_: u16, _: i32) !usize {
        return 0;
    }

    pub fn driveOnce() !usize {
        return 0;
    }

    pub fn driveAndPublish() !usize {
        return 0;
    }

    pub fn driveAndPublishOn(_: u16) !usize {
        return 0;
    }

    pub fn reapOn(_: u16) ?socket_traits.SocketEvent {
        return null;
    }

    pub fn reapOnBatch(_: u16, _: []socket_traits.SocketEvent) usize {
        return 0;
    }

    pub fn sendBatchMulti(_: []const socket_traits.SendRequest) anyerror!usize {
        if (would_block) return error.WouldBlock;
        return send_result;
    }

    pub fn maxSendPayload() usize {
        return payload_cap;
    }

    pub fn releaseZcBuffer(_: *anyopaque) void {}
};

const SendOpsTestRing = ring_buffer.SpscRing(u64, worker_base.WORKER_BUFFER_POOL_SIZE);

const SendOpsFixture = struct {
    alloc: std.mem.Allocator,
    worker: *TestWorker(SendOpsTestNet),
    ring: *SendOpsTestRing,
    old_tls: ?*tls_engine_mod.TlsEngine,

    fn init() !SendOpsFixture {
        const alloc = std.testing.allocator;
        const w = try alloc.create(TestWorker(SendOpsTestNet));
        w.conn_map = std.AutoHashMap(u64, *ctx_mod.RequestContext).init(alloc);
        w.send_queue = try alloc.create(SendOpsTestRing);
        w.send_queue.* = SendOpsTestRing.init();
        w.local_stats = .{};
        w.path_diag = .{};
        const old_tls = tls_engine_mod.currentEngine();
        tls_engine_mod.setEngine(null);
        return .{ .alloc = alloc, .worker = w, .ring = w.send_queue, .old_tls = old_tls };
    }

    fn deinit(self: *SendOpsFixture) void {
        var it = self.worker.conn_map.iterator();
        while (it.next()) |kv| self.alloc.destroy(kv.value_ptr.*);
        self.worker.conn_map.deinit();
        self.alloc.destroy(self.worker.send_queue);
        self.alloc.destroy(self.worker);
        tls_engine_mod.setEngine(self.old_tls);
    }

    fn addCtx(self: *SendOpsFixture, id: u64, tx: []u8) !*ctx_mod.RequestContext {
        const ctx = try self.alloc.create(ctx_mod.RequestContext);
        ctx.* = undefined;
        ctx.server_ctx = &server_context.global;
        ctx.id = id;
        ctx.state = .WriteTxBuffer;
        ctx.is_tls = false;
        ctx.tx_queued = false;
        ctx.tx_buffer = tx;
        ctx.tx_len = tx.len;
        ctx.tx_off = 0;
        ctx.tx_file_data = &.{};
        ctx.tx_file_off = 0;
        try self.worker.conn_map.put(id, ctx);
        return ctx;
    }
};

test "send: payload cap clamps backend zero to one byte" {
    SendOpsTestNet.payload_cap = 0;
    try std.testing.expectEqual(@as(usize, 1), send_ops.sendPayloadCap(SendOpsTestNet));
    SendOpsTestNet.payload_cap = 32;
    try std.testing.expectEqual(@as(usize, 32), send_ops.sendPayloadCap(SendOpsTestNet));

    const NoCapNet = struct {};
    try std.testing.expectEqual(std.math.maxInt(usize), send_ops.sendPayloadCap(NoCapNet));
}

test "send: enqueueSend dedupes and ignores unknown ids" {
    var fx = try SendOpsFixture.init();
    defer fx.deinit();

    var tx = [_]u8{0} ** 4;
    const ctx = try fx.addCtx(7, &tx);

    send_ops.enqueueSend(SendOpsTestNet, fx.worker, 99);
    try std.testing.expectEqual(@as(usize, 0), fx.ring.count());

    send_ops.enqueueSend(SendOpsTestNet, fx.worker, 7);
    try std.testing.expectEqual(@as(usize, 1), fx.ring.count());
    try std.testing.expect(ctx.tx_queued);

    send_ops.enqueueSend(SendOpsTestNet, fx.worker, 7);
    try std.testing.expectEqual(@as(usize, 1), fx.ring.count());
}

test "send: buildFlushRequests slices tx buffer by backend cap" {
    var fx = try SendOpsFixture.init();
    defer fx.deinit();
    SendOpsTestNet.payload_cap = 4;

    var tx = [_]u8{ 1, 2, 3, 4, 5, 6 };
    const ctx = try fx.addCtx(1, &tx);
    ctx.tx_off = 2;
    try std.testing.expect(fx.ring.push(1));

    try std.testing.expectEqual(@as(usize, 1), send_ops.buildFlushRequests(SendOpsTestNet, fx.worker));
    try std.testing.expectEqual(@as(u64, 1), fx.worker.flush_reqs[0].conn_id);
    try std.testing.expectEqualSlices(u8, tx[2..6], fx.worker.flush_reqs[0].buf);
    try std.testing.expect(fx.worker.flush_ctxs[0] == ctx);
    try std.testing.expect(!ctx.tx_queued);
}

test "send: buildFlushRequests streams file tail and skips ineligible contexts" {
    var fx = try SendOpsFixture.init();
    defer fx.deinit();
    SendOpsTestNet.payload_cap = 4;

    // 文件尾：tx_buffer 已发完，改从 tx_file_data 取下一段
    var empty: [0]u8 = undefined;
    const file_ctx = try fx.addCtx(2, &empty);
    var file = [_]u8{0xaa} ** 6;
    file_ctx.tx_file_data = &file;
    file_ctx.tx_file_off = 1;
    try std.testing.expect(fx.ring.push(2));

    try std.testing.expectEqual(@as(usize, 1), send_ops.buildFlushRequests(SendOpsTestNet, fx.worker));
    try std.testing.expectEqual(@as(u64, 2), fx.worker.flush_reqs[0].conn_id);
    try std.testing.expectEqualSlices(u8, file[1..5], fx.worker.flush_reqs[0].buf);

    // 状态不符 / TLS / 不存在的 conn 均不产生请求
    var tx_a = [_]u8{ 1, 2, 3, 4 };
    const wrong_state = try fx.addCtx(3, &tx_a);
    wrong_state.state = .ReadRxBuffer;
    try std.testing.expect(fx.ring.push(3));

    var tx_b = [_]u8{ 1, 2, 3, 4 };
    const tls_ctx = try fx.addCtx(4, &tx_b);
    tls_ctx.is_tls = true;
    try std.testing.expect(fx.ring.push(4));

    try std.testing.expect(fx.ring.push(999));
    try std.testing.expectEqual(@as(usize, 0), send_ops.buildFlushRequests(SendOpsTestNet, fx.worker));
}

test "send: flushSendQueue advances offset and re-enqueues remainder" {
    var fx = try SendOpsFixture.init();
    defer fx.deinit();
    SendOpsTestNet.payload_cap = 4;
    SendOpsTestNet.send_result = 1;
    SendOpsTestNet.would_block = false;

    var tx = [_]u8{ 1, 2, 3, 4, 5, 6 };
    const ctx = try fx.addCtx(1, &tx);
    try std.testing.expect(fx.ring.push(1));

    send_ops.flushSendQueue(SendOpsTestNet, fx.worker);

    try std.testing.expectEqual(@as(usize, 4), ctx.tx_off);
    try std.testing.expectEqual(@as(usize, 1), fx.worker.local_stats.response_partial_send);
    try std.testing.expectEqual(@as(usize, 1), fx.ring.count());
    try std.testing.expect(ctx.tx_queued);
}

test "send: would block re-enqueues without progress" {
    var fx = try SendOpsFixture.init();
    defer fx.deinit();
    SendOpsTestNet.payload_cap = 4;
    SendOpsTestNet.would_block = true;

    var tx = [_]u8{ 1, 2, 3, 4 };
    const ctx = try fx.addCtx(1, &tx);
    try std.testing.expect(fx.ring.push(1));

    send_ops.flushSendQueue(SendOpsTestNet, fx.worker);

    try std.testing.expectEqual(@as(usize, 0), ctx.tx_off);
    try std.testing.expectEqual(@as(usize, 1), fx.ring.count());
    try std.testing.expect(ctx.tx_queued);
    try std.testing.expectEqual(@as(u64, 1), fx.worker.path_diag.send_wouldblock.load(.monotonic));
}

// ============================================================================
// worker_ops_accept 单元测试：背压拒绝、重复 accept、connected 更新、
// draining 门控与 TLS 判定。使用轻量 Worker 夹具与 Net 桩，不依赖守护进程。
// ============================================================================

const AcceptOpsTestNet = struct {
    var accept_calls: usize = 0;
    var close_calls: usize = 0;

    pub fn registerWorker(_: socket_traits.WorkerConfig) !u32 {
        return 0;
    }

    pub fn unregisterWorker(_: u32) void {}

    pub fn listen(_: u16) anyerror!u64 {
        return 0;
    }

    pub fn accept(_: u64) anyerror!u64 {
        accept_calls += 1;
        return error.WouldBlock;
    }

    pub fn connect(_: []const u8, _: u16) anyerror!u64 {
        return error.NotImplemented;
    }

    pub fn send(_: u64, _: []const u8) anyerror!usize {
        return 0;
    }

    pub fn recv(_: u64, _: []u8) anyerror!usize {
        return error.WouldBlock;
    }

    pub fn close(_: u64) !void {
        close_calls += 1;
    }

    pub fn waitOn(_: u16, _: i32) !usize {
        return 0;
    }

    pub fn driveOnce() !usize {
        return 0;
    }

    pub fn driveAndPublish() !usize {
        return 0;
    }

    pub fn driveAndPublishOn(_: u16) !usize {
        return 0;
    }

    pub fn reapOn(_: u16) ?socket_traits.SocketEvent {
        return null;
    }

    pub fn reapOnBatch(_: u16, _: []socket_traits.SocketEvent) usize {
        return 0;
    }

    pub fn sendBatchMulti(_: []const socket_traits.SendRequest) anyerror!usize {
        return 0;
    }

    pub fn releaseZcBuffer(_: *anyopaque) void {}
};

test "accept: backpressure closes connection before pool allocation" {
    const alloc = std.testing.allocator;
    const w = try alloc.create(TestWorker(AcceptOpsTestNet));
    defer alloc.destroy(w);

    w.cpu_id = 0;
    w.hot = .{};
    w.hot.active_tcp_conns = 1;
    w.max_conns_per_worker = 1;

    AcceptOpsTestNet.close_calls = 0;
    try std.testing.expectError(error.ConnectionReset, accept_ops.registerConnContext(AcceptOpsTestNet, w, 42));
    try std.testing.expectEqual(@as(usize, 1), AcceptOpsTestNet.close_calls);
}

test "accept: duplicate connection id returns before allocating context" {
    const alloc = std.testing.allocator;
    const w = try alloc.create(TestWorker(AcceptOpsTestNet));
    defer alloc.destroy(w);

    w.cpu_id = 0;
    w.conn_map = std.AutoHashMap(u64, *ctx_mod.RequestContext).init(alloc);
    defer w.conn_map.deinit();

    var rx = [_]u8{0} ** 8;
    var tx = [_]u8{0} ** 8;
    const ctx = try alloc.create(ctx_mod.RequestContext);
    ctx.* = .{
        .id = 7,
        .arena = std.heap.ArenaAllocator.init(alloc),
        .rx_buffer = &rx,
        .tx_buffer = &tx,
    };
    defer {
        ctx.arena.deinit();
        alloc.destroy(ctx);
    }
    try w.conn_map.put(7, ctx);

    AcceptOpsTestNet.close_calls = 0;
    try accept_ops.acceptNewConnection(AcceptOpsTestNet, w, 7);
    try std.testing.expectEqual(@as(usize, 1), w.conn_map.count());
    try std.testing.expectEqual(@as(usize, 0), AcceptOpsTestNet.close_calls);
}

test "accept: connected completion updates existing context in place" {
    const alloc = std.testing.allocator;
    const w = try alloc.create(TestWorker(AcceptOpsTestNet));
    defer alloc.destroy(w);

    w.cpu_id = 0;
    w.conn_map = std.AutoHashMap(u64, *ctx_mod.RequestContext).init(alloc);
    defer w.conn_map.deinit();

    var rx = [_]u8{0} ** 8;
    var tx = [_]u8{0} ** 8;
    const ctx = try alloc.create(ctx_mod.RequestContext);
    ctx.* = .{
        .id = 8,
        .arena = std.heap.ArenaAllocator.init(alloc),
        .rx_buffer = &rx,
        .tx_buffer = &tx,
        .last_active = 0,
    };
    defer {
        ctx.arena.deinit();
        alloc.destroy(ctx);
    }
    try w.conn_map.put(8, ctx);

    try accept_ops.handleConnectedCompletion(AcceptOpsTestNet, w, 8, null, 999);
    try std.testing.expectEqual(@as(i128, 999), ctx.last_active);
}

test "accept: draining rejects accept_ready before touching listener" {
    const alloc = std.testing.allocator;
    const w = try alloc.create(TestWorker(AcceptOpsTestNet));
    defer alloc.destroy(w);
    w.cpu_id = 0;

    const old_draining = shared.global_state.draining.swap(true, .acq_rel);
    defer _ = shared.global_state.draining.swap(old_draining, .acq_rel);

    AcceptOpsTestNet.accept_calls = 0;
    accept_ops.handleAcceptReadyEvent(AcceptOpsTestNet, w, .{
        .typ = .accept_ready,
        .conn_id = null,
        .listener_id = 7,
    });
    try std.testing.expectEqual(@as(usize, 0), AcceptOpsTestNet.accept_calls);
}

test "accept: tls predicate honors context flag and empty engine registry" {
    const old_tls = tls_engine_mod.currentEngine();
    defer tls_engine_mod.setEngine(old_tls);
    tls_engine_mod.setEngine(null);

    var ctx: ctx_mod.RequestContext = undefined;
    ctx.server_ctx = &server_context.global;
    ctx.is_tls = true;
    try std.testing.expect(accept_ops.isTlsConn(&ctx, 1));
    ctx.is_tls = false;
    try std.testing.expect(!accept_ops.isTlsConn(&ctx, 1));
}

// ============================================================================
// routeUdpBatch 集成测试：视图所有权、push 失败回退、缺失 ring、唤醒合并。
// 只初始化 routeUdpBatch 实际访问的 Worker 字段，避免真实资源分配。
// ============================================================================

const UdpRouteTestNet = struct {
    var wake_count: usize = 0;

    pub fn wakeWorker(_: u16) void {
        wake_count += 1;
    }
};

const UdpReleaseCounter = struct {
    count: usize = 0,

    fn callback(handle: ?*anyopaque) void {
        const h = handle orelse return;
        const self: *UdpReleaseCounter = @ptrCast(@alignCast(h));
        self.count += 1;
    }
};

const UdpRouteTestView = zlcore.quic.transport.UdpDatagramView;
const UdpRouteTestRing = mpsc_queue.MpscQueue(UdpRouteTestView);

fn publishUdpRouteTestWorkers(workers: []*anyopaque) []const *anyopaque {
    const old = shared.global_state.workers;
    shared.global_state.workers = workers;
    return old;
}

test "route: forwarded views move to target ring with coalesced wake" {
    const alloc = std.testing.allocator;
    var ring = try UdpRouteTestRing.init(alloc, 4);
    defer ring.deinit(alloc);

    const self_worker = try alloc.create(TestWorker(UdpRouteTestNet));
    defer alloc.destroy(self_worker);
    const target_worker = try alloc.create(TestWorker(UdpRouteTestNet));
    defer alloc.destroy(target_worker);

    self_worker.cpu_id = 0;
    self_worker.path_diag = .{};
    target_worker.hot = .{};
    target_worker.udp_peer_ring = &ring;

    var workers = [_]*anyopaque{ self_worker, target_worker };
    const old_workers = publishUdpRouteTestWorkers(workers[0..]);
    defer shared.global_state.workers = old_workers;

    UdpRouteTestNet.wake_count = 0;
    var released = UdpReleaseCounter{};
    var pkt_a = [_]u8{ 0x40, 1, 0, 0, 0, 0, 0, 0, 0 };
    var pkt_b = [_]u8{ 0x40, 1, 0, 0, 0, 0, 0, 0, 0 };
    self_worker.udp_recv_views[0] = .{ .data = &pkt_a, .release_fn = UdpReleaseCounter.callback, .lease_handle = &released };
    self_worker.udp_recv_views[1] = .{ .data = &pkt_b, .release_fn = UdpReleaseCounter.callback, .lease_handle = &released };

    const local_n = udp_ops.routeUdpBatch(UdpRouteTestNet, self_worker, 2);
    try std.testing.expectEqual(@as(usize, 0), local_n);
    try std.testing.expectEqual(@as(u64, 2), self_worker.path_diag.peer_forwarded.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 2), ring.count());
    // 所有权已移交：本地不得释放；同一批同一目标只唤醒一次
    try std.testing.expectEqual(@as(usize, 0), released.count);
    try std.testing.expectEqual(@as(usize, 1), UdpRouteTestNet.wake_count);
    try std.testing.expect(target_worker.hot.udp_pending.load(.monotonic));

    // 模拟目标 worker 消费：释放恰好一次
    while (ring.pop()) |view_value| {
        var view = view_value;
        view.release();
    }
    try std.testing.expectEqual(@as(usize, 2), released.count);
}

test "route: push failure keeps packet local and counts peer_push_failed" {
    const alloc = std.testing.allocator;
    var ring = try UdpRouteTestRing.init(alloc, 1);
    defer ring.deinit(alloc);
    try std.testing.expect(ring.push(.{ .data = &.{} })); // 预填满：下一次 push 必然失败

    const self_worker = try alloc.create(TestWorker(UdpRouteTestNet));
    defer alloc.destroy(self_worker);
    const target_worker = try alloc.create(TestWorker(UdpRouteTestNet));
    defer alloc.destroy(target_worker);

    self_worker.cpu_id = 0;
    self_worker.path_diag = .{};
    target_worker.hot = .{};
    target_worker.udp_peer_ring = &ring;

    var workers = [_]*anyopaque{ self_worker, target_worker };
    const old_workers = publishUdpRouteTestWorkers(workers[0..]);
    defer shared.global_state.workers = old_workers;

    UdpRouteTestNet.wake_count = 0;
    var released = UdpReleaseCounter{};
    var pkt = [_]u8{ 0x40, 1, 0, 0, 0, 0, 0, 0, 0 };
    self_worker.udp_recv_views[0] = .{ .data = &pkt, .release_fn = UdpReleaseCounter.callback, .lease_handle = &released };

    const local_n = udp_ops.routeUdpBatch(UdpRouteTestNet, self_worker, 1);
    try std.testing.expectEqual(@as(usize, 1), local_n);
    try std.testing.expectEqual(@as(u64, 1), self_worker.path_diag.peer_push_failed.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 1), ring.count());
    try std.testing.expectEqual(@as(usize, 0), released.count);
    try std.testing.expectEqual(@as(usize, 0), UdpRouteTestNet.wake_count);

    // push 失败后回退本地：由调用方释放本地前缀
    self_worker.udp_recv_views[0].release();
    try std.testing.expectEqual(@as(usize, 1), released.count);
}

test "route: missing target ring keeps packet local and counts peer_ring_unavailable" {
    const alloc = std.testing.allocator;

    const self_worker = try alloc.create(TestWorker(UdpRouteTestNet));
    defer alloc.destroy(self_worker);
    const target_worker = try alloc.create(TestWorker(UdpRouteTestNet));
    defer alloc.destroy(target_worker);

    self_worker.cpu_id = 0;
    self_worker.path_diag = .{};
    target_worker.hot = .{};
    target_worker.udp_peer_ring = null; // 目标 worker HTTP/3 初始化失败

    var workers = [_]*anyopaque{ self_worker, target_worker };
    const old_workers = publishUdpRouteTestWorkers(workers[0..]);
    defer shared.global_state.workers = old_workers;

    UdpRouteTestNet.wake_count = 0;
    var released = UdpReleaseCounter{};
    var pkt = [_]u8{ 0x40, 1, 0, 0, 0, 0, 0, 0, 0 };
    self_worker.udp_recv_views[0] = .{ .data = &pkt, .release_fn = UdpReleaseCounter.callback, .lease_handle = &released };

    const local_n = udp_ops.routeUdpBatch(UdpRouteTestNet, self_worker, 1);
    try std.testing.expectEqual(@as(usize, 1), local_n);
    try std.testing.expectEqual(@as(u64, 1), self_worker.path_diag.peer_ring_unavailable.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 0), released.count);
    try std.testing.expectEqual(@as(usize, 0), UdpRouteTestNet.wake_count);

    self_worker.udp_recv_views[0].release();
    try std.testing.expectEqual(@as(usize, 1), released.count);
}

test "route: empty packet released immediately and malformed stays local" {
    const alloc = std.testing.allocator;

    const self_worker = try alloc.create(TestWorker(UdpRouteTestNet));
    defer alloc.destroy(self_worker);
    const target_worker = try alloc.create(TestWorker(UdpRouteTestNet));
    defer alloc.destroy(target_worker);

    self_worker.cpu_id = 0;
    self_worker.path_diag = .{};
    target_worker.hot = .{};
    target_worker.udp_peer_ring = null;

    var workers = [_]*anyopaque{ self_worker, target_worker };
    const old_workers = publishUdpRouteTestWorkers(workers[0..]);
    defer shared.global_state.workers = old_workers;

    UdpRouteTestNet.wake_count = 0;
    var released = UdpReleaseCounter{};
    var short_bad = [_]u8{ 0x40, 1 }; // 不足完整 DCID：P2-1 后不得跨核转发
    self_worker.udp_recv_views[0] = .{ .data = &.{}, .release_fn = UdpReleaseCounter.callback, .lease_handle = &released };
    self_worker.udp_recv_views[1] = .{ .data = &short_bad, .release_fn = UdpReleaseCounter.callback, .lease_handle = &released };

    const local_n = udp_ops.routeUdpBatch(UdpRouteTestNet, self_worker, 2);
    try std.testing.expectEqual(@as(usize, 1), local_n);
    // 空包由路由内部释放；短头不完整包留在本地前缀
    try std.testing.expectEqual(@as(usize, 1), released.count);
    try std.testing.expectEqual(@as(u64, 0), self_worker.path_diag.peer_ring_unavailable.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 0), self_worker.path_diag.peer_forwarded.load(.monotonic));

    self_worker.udp_recv_views[0].release();
    try std.testing.expectEqual(@as(usize, 2), released.count);
}
