//! Worker 单元测试与测试桩。
// ============================================================================
// Worker 单元测试与测试桩 (Worker Unit Tests & Mock Sockets)
// ============================================================================
const std = @import("std");
const worker_mod = @import("worker.zig");
const Worker = worker_mod.Worker;
const advanceEventLoopIfHot = worker_mod.advanceEventLoopIfHot;
const LocalStats = worker_mod.LocalStats;
const config = @import("config.zig");
const server_context = @import("server_context.zig");
const shared = @import("shared_state.zig");
const socket_traits = @import("zlcore").traits.socket;
const build_options = @import("build_options");
const el = @import("event_loop.zig");
const ctx_mod = @import("../pipeline/context.zig");
const STATE = @import("../pipeline/state.zig").ConnectionState;
const ConnectRequest = @import("decouple_queues.zig").ConnectRequest;
const proxy_mod = @import("../handler/proxy.zig");

/// 环境依赖探测：Worker 集成类用例经 DecoupledSocketAdapter 全局 provider 真实
/// 连接 zlstackd（与 Net 泛型无关）。守护进程未运行（UDS 不存在）时由调用方
/// skip，避免单元测试门禁与主机环境状态耦合。路径与 zlcore ipc_client 的
/// ZLSTACK_IPC_PATH 约定保持一致。
fn zlstackdAvailable() bool {
    var buf: [4096:0]u8 = undefined;
    const path = if (std.c.getenv("ZLSTACK_IPC_PATH")) |ptr| blk: {
        const span = std.mem.span(ptr);
        break :blk if (span.len != 0) span else "/var/run/zlstack.sock";
    } else "/var/run/zlstack.sock";
    const z = std.fmt.bufPrintZ(&buf, "{s}", .{path}) catch return false;
    // 对 UDS 文件 open 永不成功（ENXIO），errno 非 NOENT 即视为「套接字文件存在」
    const rc = std.os.linux.open(z.ptr, .{ .ACCMODE = .RDONLY }, 0);
    const e = std.os.linux.errno(rc);
    if (e == .SUCCESS) _ = std.os.linux.close(@intCast(rc));
    return e != .NOENT;
}

// ============================================================================
// P1 桥正确性加固回归 (docs/08 §3.3/§3.4)
// ============================================================================
// 纯函数用例：不构造 Worker、不触碰 zlstackd，门禁内确定性执行。

// Mock Net 与 pipeline_test 共用 test_mock_net.zig：send 受预算与单条容量限制
// （模拟 zlstack POSIX 部分写 + SHM ring 背压），落笔记录于 sent 便于字节序断言。
const MockNet = @import("test_mock_net.zig").MockNet;

var g_bridge_rx_dummy: [16]u8 = undefined;

fn makeBridgeDest(tx: []u8) ctx_mod.RequestContext {
    return .{
        .id = 9,
        .arena = std.heap.ArenaAllocator.init(std.testing.allocator),
        .rx_buffer = g_bridge_rx_dummy[0..0],
        .tx_buffer = tx,
    };
}

test "worker: P1 bridgeForward 按 POSIX 部分写契约续发直至写尽（静默丢数据回归）" {
    MockNet.reset();
    MockNet.send_budget = 20_000;
    MockNet.send_cap = 2048; // 单条上限 < 数据量：旧实现会丢 ~3/4
    var payload: [5000]u8 = undefined;
    for (&payload, 0..) |*b, k| b.* = @intCast(k % 251);
    var tx: [1024]u8 = undefined;
    var dest = makeBridgeDest(tx[0..]);
    defer dest.arena.deinit();

    try worker_mod.bridgeForward(MockNet, &dest, 1, payload[0..]);
    try std.testing.expectEqual(@as(usize, 5000), MockNet.sent_len);
    try std.testing.expectEqual(@as(usize, 0), dest.tx_len);
    try std.testing.expectEqualSlices(u8, &payload, MockNet.sent[0..5000]);
}

test "worker: P1 bridgeForward WouldBlock 剩余暂存 dest.tx_buffer，后续事件冲刷保序" {
    MockNet.reset();
    MockNet.send_budget = 1000;
    MockNet.send_cap = 4096;
    var payload: [3000]u8 = undefined;
    for (&payload, 0..) |*b, k| b.* = @intCast(k % 197);
    var tx: [4096]u8 = undefined;
    var dest = makeBridgeDest(tx[0..]);
    defer dest.arena.deinit();

    try worker_mod.bridgeForward(MockNet, &dest, 1, payload[0..]);
    try std.testing.expectEqual(@as(usize, 1000), MockNet.sent_len);
    try std.testing.expectEqual(@as(usize, 2000), dest.tx_len); // 暂存剩余
    try std.testing.expectEqualSlices(u8, payload[1000..], dest.tx_buffer[0..2000]);

    // 下一事件：预算恢复，空数据调用即冲刷暂存（bridgeData 每轮都先走此路径）
    MockNet.send_budget = 2000;
    try worker_mod.bridgeForward(MockNet, &dest, 1, "");
    try std.testing.expectEqual(@as(usize, 0), dest.tx_len);
    try std.testing.expectEqual(@as(usize, 3000), MockNet.sent_len);
    try std.testing.expectEqualSlices(u8, &payload, MockNet.sent[0..3000]);
}

test "worker: P1 bridgeForward 暂存放不下 → BridgeOverflow fail-closed 不静默丢" {
    MockNet.reset();
    MockNet.send_budget = 0; // 立即 WouldBlock
    var payload: [3000]u8 = undefined;
    for (&payload, 0..) |*b, k| b.* = @intCast(k % 131);
    var tx: [1024]u8 = undefined;
    var dest = makeBridgeDest(tx[0..]);
    defer dest.arena.deinit();

    try std.testing.expectError(error.BridgeOverflow, worker_mod.bridgeForward(MockNet, &dest, 1, payload[0..]));
    try std.testing.expectEqual(@as(usize, 0), MockNet.sent_len); // 无半口字确
}

test "worker: P1 bridgeForward 先冲刷已暂存字节保持字节序" {
    MockNet.reset();
    MockNet.send_budget = 100;
    MockNet.send_cap = 100;
    var tx: [64]u8 = undefined;
    var dest = makeBridgeDest(tx[0..]);
    defer dest.arena.deinit();
    @memcpy(dest.tx_buffer[0..3], "OLD");
    dest.tx_len = 3;

    try worker_mod.bridgeForward(MockNet, &dest, 1, "NEW");
    try std.testing.expectEqual(@as(usize, 0), dest.tx_len);
    try std.testing.expectEqualSlices(u8, "OLDNEW", MockNet.sent[0..6]);
}

test "worker: P1 shouldCascadePeer 防环与换绑误伤" {
    var rx: [16]u8 = undefined;
    var tx: [16]u8 = undefined;
    var peer = ctx_mod.RequestContext{
        .id = 2,
        .arena = std.heap.ArenaAllocator.init(std.testing.allocator),
        .rx_buffer = rx[0..],
        .tx_buffer = tx[0..],
    };
    defer peer.arena.deinit();

    peer.peer_id = null; // 未绑定 → 可关
    try std.testing.expect(worker_mod.shouldCascadePeer(&peer, 7));
    peer.peer_id = 7; // 仍指回被关闭连接 → 可关
    try std.testing.expect(worker_mod.shouldCascadePeer(&peer, 7));
    peer.peer_id = 8; // 已换绑其他连接 → 不可误伤
    try std.testing.expect(!worker_mod.shouldCascadePeer(&peer, 7));
}

test "worker: P1 effectiveIdleNs 外联端豁免、桥接下游加宽窗口" {
    const idle: i128 = 10 * std.time.ns_per_s;
    var rx: [16]u8 = undefined;
    var tx: [16]u8 = undefined;
    var c = ctx_mod.RequestContext{
        .id = 3,
        .arena = std.heap.ArenaAllocator.init(std.testing.allocator),
        .rx_buffer = rx[0..],
        .tx_buffer = tx[0..],
    };
    defer c.arena.deinit();

    try std.testing.expectEqual(@as(?i128, idle), worker_mod.effectiveIdleNs(idle, &c)); // 普通下游
    c.peer_id = 5; // 已建桥下游 → max(idle, 300s)
    try std.testing.expectEqual(@as(?i128, worker_mod.bridge_idle_ns_default), worker_mod.effectiveIdleNs(idle, &c));
    c.role = .upstream; // 外联端 → 永不超时
    try std.testing.expectEqual(@as(?i128, null), worker_mod.effectiveIdleNs(idle, &c));
}

// ============================================================================
// P2 异步建桥回归 (docs/08 §3.1/§3.2)
// ============================================================================
// 纯函数用例：默认值契约 + cancelled/done 跨线程写回协议，不构造 Worker。

test "worker: P2 状态机新值与 context 桥字段默认" {
    try std.testing.expectEqual(@as(STATE, .ProxyConnecting), STATE.ProxyConnecting);
    try std.testing.expectEqual(@as(STATE, .Bridged), STATE.Bridged);
    var rx1: [16]u8 = undefined;
    var tx1: [16]u8 = undefined;
    var c = ctx_mod.RequestContext{
        .id = 1,
        .arena = std.heap.ArenaAllocator.init(std.testing.allocator),
        .rx_buffer = rx1[0..],
        .tx_buffer = tx1[0..],
    };
    defer c.arena.deinit();
    try std.testing.expectEqualStrings("", c.proxy_buf); // 空串 = 尚未发起外联
    try std.testing.expectEqual(@as(u8, 0), c.proxy_tries);
    try std.testing.expectEqual(@as(u16, 0), c.proxy_start_idx);
    try std.testing.expect(c.state != .Bridged); // 新建连接默认未桥接
}

test "worker: P2 ConnectRequest cancelled/done 写回协议（drain 方模拟）" {
    var req = ConnectRequest{ .host = "10.0.0.1", .port = 8080 };
    const reqp = &req; // 模拟写回协议中跨线程传递的 *ConnectRequest
    try std.testing.expect(!req.cancelled.load(.acquire)); // 默认未放弃
    try std.testing.expect(!req.done.load(.acquire)); // push 后未写回
    // 发起方宣告放弃 → drain 方检查 cancelled 跳过外联、仅完成协议写回
    reqp.cancelled.store(true, .release);
    if (reqp.cancelled.load(.acquire)) {
        reqp.result_err = error.BridgePeerGone; // drain 方视角：跳过 connect 仅完成协议
    }
    reqp.done.store(true, .release);
    try std.testing.expect(reqp.done.load(.acquire));
    try std.testing.expect(reqp.result_err != null);
    if (reqp.result_err) |e| try std.testing.expect(e == error.BridgePeerGone);
}

test "worker: P2 ProxySlot 默认复位 + beginProxy 置态组合" {
    const slot = worker_mod.ProxySlot{};
    try std.testing.expect(!slot.used);
    try std.testing.expectEqual(@as(u64, 0), slot.conn_id);
    try std.testing.expectEqualStrings("", slot.req.host); // acquireProxySlot 的 s.* = .{} 依据
    proxy_mod.resetUpstreamsForTest();
    defer proxy_mod.resetUpstreamsForTest();
    try std.testing.expect(proxy_mod.addUpstream("127.0.0.1", 9999));
    var rx2: [16]u8 = undefined;
    var tx2: [16]u8 = undefined;
    var d = ctx_mod.RequestContext{
        .id = 2,
        .arena = std.heap.ArenaAllocator.init(std.testing.allocator),
        .rx_buffer = rx2[0..],
        .tx_buffer = tx2[0..],
    };
    defer d.arena.deinit();
    proxy_mod.beginProxy(&d);
    try std.testing.expectEqual(STATE.ProxyConnecting, d.state); // pipeline 守卫与 recv intent 的判定依据
    try std.testing.expectEqual(@as(usize, 1), proxy_mod.upstreamCount());
}

test "worker: connected completion for existing conn does not allocate duplicate context" {
    if (!zlstackdAvailable()) return error.SkipZigTest; // env: 需 zlstackd 守护进程在跑
    const TrapNet = struct {
        pub fn setConnWorker(_: u64, _: u16) void {}
        pub fn close(_: u64) anyerror!void {}
        pub fn recv(_: u64, _: []u8) anyerror!usize {
            return error.WouldBlock;
        }
        pub fn send(_: u64, _: []const u8) anyerror!usize {
            return error.WouldBlock;
        }
        pub fn sendBatchMulti(_: []const socket_traits.SendRequest) anyerror!usize {
            return 0;
        }
        pub fn releaseZcBuffer(_: *anyopaque) void {}
    };
    const TestWorker = Worker(TrapNet);
    var test_cfg = config.Config.init(std.testing.allocator);
    test_cfg.max_conns_per_worker = 3;
    var worker = try TestWorker.init(std.testing.allocator, 0, 8, 8080, 0, 100, &test_cfg, &server_context.global);
    defer {
        worker.deinit();
        test_cfg.deinit();
    }

    if (std.c.getenv("ZLWEBSERVER_MAX_CONNS_PER_WORKER") == null) {
        try std.testing.expectEqual(@as(usize, 3), worker.max_conns_per_worker);
    }

    try worker.acceptNewConnection(42);
    const before_count = worker.conn_map.count();
    const before_active = shared.global_state.active_conns.load(.monotonic);

    try worker.handleConnectedCompletion(42, null, 123);

    const ctx_opt = worker.conn_map.get(42);
    try std.testing.expect(ctx_opt != null);
    try std.testing.expectEqual(@as(i128, 123), ctx_opt.?.last_active);
    try std.testing.expectEqual(before_count, worker.conn_map.count());
    try std.testing.expectEqual(before_active, shared.global_state.active_conns.load(.monotonic));
}

test "worker: accept_ready with conn_id does not fall back to raw accept" {
    if (!zlstackdAvailable()) return error.SkipZigTest; // env: 需 zlstackd 守护进程在跑
    if (!comptime (build_options.http1 or build_options.http2)) return;

    const TrapNet = struct {
        pub var accept_calls: usize = 0;

        pub fn registerWorker(_: @import("zlcore").traits.socket.WorkerConfig) !u32 {
            return 0;
        }

        pub fn unregisterWorker(_: u32) void {}

        pub fn listen(_: u16) anyerror!u64 {
            return 0;
        }

        pub fn accept(_: u64) anyerror!u64 {
            @This().accept_calls += 1;
            @panic("unexpected raw accept path");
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

        pub fn close(_: u64) !void {}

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

        pub fn sendBatchMulti(_: []const socket_traits.SendRequest) !usize {
            return 0;
        }
    };

    const TestWorker = Worker(TrapNet);
    var test_cfg = config.Config.init(std.testing.allocator);
    var worker = try TestWorker.init(std.testing.allocator, 0, 8, 8080, 0, 100, &test_cfg, &server_context.global);
    defer {
        worker.deinit();
        test_cfg.deinit();
    }

    const ev: socket_traits.SocketEvent = .{
        .typ = .accept_ready,
        .conn_id = 42,
        .listener_id = 7,
    };

    worker.handleAcceptReadyEvent(ev);
    try std.testing.expectEqual(@as(usize, 0), TrapNet.accept_calls);
    try std.testing.expect(worker.conn_map.contains(42));
}

test "worker: advanceEventLoopIfHot drives only on hot cycles" {
    const HotNet = struct {
        pub var drive_and_publish_calls: usize = 0;
        pub var wait_calls: usize = 0;

        pub fn registerWorker(_: @import("zlcore").traits.socket.WorkerConfig) !u32 {
            return 0;
        }
        pub fn unregisterWorker(_: u32) void {}
        pub fn listen(_: u16) !u64 {
            return 0;
        }
        pub fn accept(_: u64) !u64 {
            return error.NotImplemented;
        }
        pub fn connect(_: []const u8, _: u16) !u64 {
            return error.NotImplemented;
        }
        pub fn send(_: u64, _: []const u8) !usize {
            return 0;
        }
        pub fn recv(_: u64, _: []u8) !usize {
            return 0;
        }
        pub fn close(_: u64) !void {}
        pub fn waitOn(_: u16, _: i32) !usize {
            @This().wait_calls += 1;
            return 0;
        }
        pub fn driveOnce() !usize {
            return 0;
        }
        pub fn driveAndPublish() !usize {
            @This().drive_and_publish_calls += 1;
            return 0;
        }
        pub fn driveAndPublishOn(_: u16) !usize {
            @This().drive_and_publish_calls += 1;
            return 0;
        }
        pub fn reapOn(_: u16) ?socket_traits.SocketEvent {
            return null;
        }
        pub fn reapOnBatch(_: u16, _: []socket_traits.SocketEvent) usize {
            return 0;
        }
        pub fn sendBatchMulti(_: []const socket_traits.SendRequest) !usize {
            return 0;
        }
    };

    const Loop = el.EventLoop(HotNet);
    var loop = Loop{ .cpu_id = 0 };
    var idle_count: usize = 7;

    advanceEventLoopIfHot(HotNet, &loop, true, &idle_count);
    try std.testing.expectEqual(@as(usize, 0), idle_count);
    try std.testing.expectEqual(@as(usize, 1), HotNet.drive_and_publish_calls);
    try std.testing.expectEqual(@as(usize, 0), HotNet.wait_calls);

    advanceEventLoopIfHot(HotNet, &loop, false, &idle_count);
    try std.testing.expectEqual(@as(usize, 0), idle_count);
    try std.testing.expectEqual(@as(usize, 1), HotNet.drive_and_publish_calls);
    try std.testing.expectEqual(@as(usize, 0), HotNet.wait_calls);
}

test "worker: send_ready enqueues pending tx buffer once" {
    if (!zlstackdAvailable()) return error.SkipZigTest; // env: 需 zlstackd 守护进程在跑
    const TestWorker = Worker(@import("zlcore").impl.posix_socket);
    var test_cfg = config.Config.init(std.testing.allocator);
    var worker = try TestWorker.init(std.testing.allocator, 0, 8, 8080, 0, 100, &test_cfg, &server_context.global);
    defer {
        worker.deinit();
        test_cfg.deinit();
    }

    const rx_buf = worker.rx_pool.acquire() orelse return error.OutOfMemory;
    const tx_buf = worker.tx_pool.acquire() orelse return error.OutOfMemory;

    const ctx = try worker.allocator.create(ctx_mod.RequestContext);
    ctx.* = .{
        .id = 77,
        .arena = std.heap.ArenaAllocator.init(worker.allocator),
        .rx_buffer = rx_buf,
        .tx_buffer = tx_buf,
        .state = .WriteTxBuffer,
        .tx_len = 16,
        .tx_off = 0,
    };
    try worker.conn_map.put(ctx.id, ctx);
    worker.hot.active_tcp_conns += 1;

    const ev: socket_traits.SocketEvent = .{
        .typ = .send_ready,
        .conn_id = ctx.id,
    };

    worker.handleSendReadyEvent(ctx.id, ctx);

    try std.testing.expectEqual(@as(usize, 1), worker.local_stats.completion_send_ready);
    try std.testing.expectEqual(@as(usize, 1), worker.send_queue.count());
    try std.testing.expect(ctx.tx_queued);
    try std.testing.expectEqual(ev.conn_id.?, ctx.id);
}

test "worker: worker deinit flushes local response completion stats" {
    if (!zlstackdAvailable()) return error.SkipZigTest; // env: 需 zlstackd 守护进程在跑
    const TestWorker = Worker(@import("zlcore").impl.posix_socket);
    var test_cfg = config.Config.init(std.testing.allocator);
    var worker = try TestWorker.init(std.testing.allocator, 0, 8, 8080, 0, 100, &test_cfg, &server_context.global);

    const before = shared.global_state.response_complete.load(.monotonic);
    worker.local_stats.response_complete = 3;
    worker.deinit();
    test_cfg.deinit();

    try std.testing.expectEqual(before + 3, shared.global_state.response_complete.load(.monotonic));
}

test "worker: local stats flushes on response completion" {
    var stats = LocalStats{};
    try std.testing.expect(!stats.needsFlush());

    stats.response_complete = 1;
    try std.testing.expect(stats.needsFlush());

    const before = shared.global_state.response_complete.load(.monotonic);
    stats.flush();
    try std.testing.expectEqual(before + 1, shared.global_state.response_complete.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 0), stats.response_complete);
}

test "worker: keepalive response enqueues follow-up request" {
    if (!zlstackdAvailable()) return error.SkipZigTest; // env: 需 zlstackd 守护进程在跑
    const KeepAliveNet = struct {
        pub const ZcBuffer = struct {
            data: []const u8,
            handle: *anyopaque,
        };

        pub var recv_calls: usize = 0;
        pub var send_batch_calls: usize = 0;

        const follow_up_request = "GET /api/status HTTP/1.1\r\nHost: example\r\n\r\n";

        pub fn registerWorker(_: @import("zlcore").traits.socket.WorkerConfig) !u32 {
            return 0;
        }
        pub fn unregisterWorker(_: u32) void {}
        pub fn listen(_: u16) !u64 {
            return 0;
        }
        pub fn accept(_: u64) !u64 {
            return error.NotImplemented;
        }
        pub fn connect(_: []const u8, _: u16) !u64 {
            return error.NotImplemented;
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

        pub fn recvZc(_: u64) anyerror!ZcBuffer {
            return error.NotSupported;
        }

        pub fn recv(_: u64, out: []u8) anyerror!usize {
            recv_calls += 1;
            if (recv_calls > 1) return 0;
            @memcpy(out[0..follow_up_request.len], follow_up_request);
            return follow_up_request.len;
        }

        pub fn releaseZcBuffer(_: *anyopaque) void {}

        pub fn sendBatchMulti(reqs: []const socket_traits.SendRequest) anyerror!usize {
            send_batch_calls += 1;
            return reqs.len;
        }

        pub fn send(_: u64, _: []const u8) anyerror!usize {
            return 0;
        }

        pub fn close(_: u64) anyerror!void {}
    };

    const TestWorker = Worker(KeepAliveNet);
    var test_cfg = config.Config.init(std.testing.allocator);
    var worker = try TestWorker.init(std.testing.allocator, 0, 8, 8080, 0, 100, &test_cfg, &server_context.global);
    defer {
        worker.deinit();
        test_cfg.deinit();
    }

    const rx_buf = worker.rx_pool.acquire() orelse return error.OutOfMemory;
    const tx_buf = worker.tx_pool.acquire() orelse return error.OutOfMemory;

    const ctx = try worker.allocator.create(ctx_mod.RequestContext);
    const response = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    ctx.* = .{
        .id = 99,
        .arena = std.heap.ArenaAllocator.init(worker.allocator),
        .rx_buffer = rx_buf,
        .tx_buffer = tx_buf,
        .state = .WriteTxBuffer,
        .tx_len = response.len,
        .tx_off = 0,
        .keep_alive = true,
        .max_keepalive_requests = 2,
    };
    @memcpy(ctx.tx_buffer[0..response.len], response);
    try worker.conn_map.put(ctx.id, ctx);
    worker.hot.active_tcp_conns += 1;

    worker.enqueueSend(ctx.id);
    worker.flushSendQueue();

    try std.testing.expectEqual(@as(usize, 1), KeepAliveNet.send_batch_calls);
    try std.testing.expectEqual(@as(usize, 1), KeepAliveNet.recv_calls);
    try std.testing.expectEqual(ctx_mod.ConnectionState.WriteTxBuffer, ctx.state);
    try std.testing.expectEqual(@as(usize, 1), worker.send_queue.count());
    try std.testing.expect(ctx.tx_queued);
    try std.testing.expectEqualStrings("/api/status", ctx.path);
    try std.testing.expect(ctx.tx_len > 0);
}

test "worker: QUIC engine driver lifecycle via zlcore facade" {
    if (comptime !@import("build_options").http3) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const zlcore = @import("zlcore");
    const tls = zlcore.quic.zlquic.tls_provider;

    // dummy TLS 提供者：createEngine / engine.init 仅保存不调用，vtable 返错即可。
    const DT = struct {
        var s: u8 = 0;
        fn pch(_: *anyopaque, _: std.mem.Allocator, _: []const u8, _: []const u8) anyerror!tls.ServerFlight {
            return error.NotSupported;
        }
        fn pcf(_: *anyopaque, _: std.mem.Allocator, _: *anyopaque, _: []const u8) anyerror!tls.AppSecrets {
            return error.NotSupported;
        }
        fn ff(_: *anyopaque, _: std.mem.Allocator, _: *tls.ServerFlight) void {}
        fn fs(_: *anyopaque, _: std.mem.Allocator, _: *tls.AppSecrets) void {}
    };
    const hs = tls.TlsHandshakeProvider{
        .ptr = &DT.s,
        .vtable = &.{
            .processClientHello = DT.pch,
            .processClientFinished = DT.pcf,
            .freeFlight = DT.ff,
            .freeSecrets = DT.fs,
        },
    };
    const Disp = struct {
        fn dispatch(
            ctx: ?*anyopaque,
            req: *const zlcore.quic.http3.server.Request,
            resp: *zlcore.quic.http3.server.Response,
            al: std.mem.Allocator,
        ) anyerror!void {
            _ = ctx;
            _ = req;
            _ = resp;
            _ = al;
        }
    };

    const drv = try zlcore.quic.createEngine(
        allocator,
        .{
            .max_streams_bidi = 100,
            .max_streams_uni = 100,
            .idle_timeout_ms = 5000,
            .local_port = 9443,
            .worker_id = 0,
        },
        .native,
        hs,
        .{ .ctx = null, .dispatch_fn = Disp.dispatch },
    );
    defer drv.deinit();

    // V2 契约：空批入站 → 0（新引擎 tx_offered_count==0，不触发提交护栏）。
    const now: u64 = 1000;
    try std.testing.expectEqual(@as(u32, 0), try drv.ingestBatch(&.{}, now));

    // 无待发报文：poll 返回 0；commit(0) 不改变状态。
    var buf: [1536]u8 = undefined;
    var out = [_]zlcore.quic.engine.TransmitDatagram{.{ .data = &buf, .dst_addr = .{} }};
    try std.testing.expectEqual(@as(u32, 0), drv.pollTransmit(&out, now));
    drv.onTxCommitted(0);

    // 空闲引擎无到期定时器。
    try std.testing.expectEqual(@as(?u64, null), drv.nextDeadline());
    drv.onTimeout(now);

    // 优雅停机
    drv.beginDrain();
}
