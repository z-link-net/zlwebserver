//! decouple 模块纯逻辑单元测试。
// decouple 模块纯逻辑的直接单元覆盖：环形缓冲、
// 交接消息类型、路由/owner 表与监听器记录。
// 仅在启用 zlstack 后端时编译。

const std = @import("std");
const decouple_queues = @import("decouple_queues.zig");
const decouple_state = @import("decouple_state.zig");
const decouple_route = @import("decouple_route.zig");
const decouple_events = @import("decouple_events.zig");
const decouple_adapter = @import("decouple_adapter.zig");
const zabi = @import("zlcore").zabi;

const HandoffEvent = decouple_queues.HandoffEvent;
const ConnectRequest = decouple_queues.ConnectRequest;
const LockFreeRingBuffer = decouple_queues.LockFreeRingBuffer;
const MutexRingBuffer = decouple_queues.MutexRingBuffer;
const ConnRoute = decouple_queues.ConnRoute;
const OutgoingBuffer = decouple_queues.OutgoingBuffer;
const DecoupledSocketAdapter = decouple_adapter.DecoupledSocketAdapter;

test "decouple_queues: HandoffEvent defaults leave routing fields unset" {
    const ev = HandoffEvent{ .typ = .recv_ready };
    try std.testing.expect(ev.conn_id == null);
    try std.testing.expect(ev.listener_id == null);
    try std.testing.expectEqual(@as(u16, 0), ev.retries);
}

test "decouple_queues: ConnectRequest starts pending and not cancelled" {
    var req = ConnectRequest{ .host = "127.0.0.1", .port = 80 };
    try std.testing.expectEqual(@as(u16, 80), req.port);
    try std.testing.expect(!req.done.load(.monotonic));
    try std.testing.expect(!req.cancelled.load(.monotonic));
    req.cancelled.store(true, .monotonic);
    try std.testing.expect(req.cancelled.load(.monotonic));
    try std.testing.expect(!req.done.load(.monotonic));
}

test "decouple_queues: LockFreeRingBuffer FIFO, full and empty boundaries" {
    var q = LockFreeRingBuffer(u32, 4){};
    q.initInPlace();

    try std.testing.expectEqual(@as(usize, 0), q.len());
    try std.testing.expect(q.pop() == null);

    for (0..4) |i| {
        try std.testing.expect(q.push(@intCast(i)));
    }
    try std.testing.expectEqual(@as(usize, 4), q.len());
    try std.testing.expect(!q.push(99));

    for (0..4) |i| {
        try std.testing.expectEqual(@as(u32, @intCast(i)), q.pop().?);
    }
    try std.testing.expectEqual(@as(usize, 0), q.len());
    try std.testing.expect(q.pop() == null);

    // 容量释放后可继续复用
    try std.testing.expect(q.push(7));
    try std.testing.expectEqual(@as(u32, 7), q.pop().?);
}

test "decouple_queues: MutexRingBuffer FIFO, full and empty boundaries" {
    var q = MutexRingBuffer(u16, 3).init();

    try std.testing.expectEqual(@as(usize, 0), q.len());
    try std.testing.expect(q.pop() == null);

    try std.testing.expect(q.push(1));
    try std.testing.expect(q.push(2));
    try std.testing.expect(q.push(3));
    try std.testing.expectEqual(@as(usize, 3), q.len());
    try std.testing.expect(!q.push(4));

    try std.testing.expectEqual(@as(u16, 1), q.pop().?);
    try std.testing.expectEqual(@as(usize, 2), q.len());
    try std.testing.expect(q.push(4));

    try std.testing.expectEqual(@as(u16, 2), q.pop().?);
    try std.testing.expectEqual(@as(u16, 3), q.pop().?);
    try std.testing.expectEqual(@as(u16, 4), q.pop().?);
    try std.testing.expectEqual(@as(usize, 0), q.len());
    try std.testing.expect(q.pop() == null);
}

test "decouple_queues: ConnRoute defaults are idle and open" {
    const route = ConnRoute{};
    try std.testing.expectEqual(@as(u16, 0), route.owner_worker);
    try std.testing.expect(route.leftover == null);
    try std.testing.expect(route.leftover_send == null);
    try std.testing.expect(!route.closed);
    try std.testing.expectEqual(@as(usize, 0), route.incoming_queue.len());
    try std.testing.expectEqual(@as(usize, 0), route.outgoing_queue.len());
}

test "decouple_state: app runtime handles use the reserved high-bit prefix" {
    try std.testing.expect(decouple_state.isAppRuntimeHandle(0xFFFF_0000_0000_0000));
    try std.testing.expect(decouple_state.isAppRuntimeHandle(0xFFFF_1234_5678_9ABC));
    try std.testing.expect(!decouple_state.isAppRuntimeHandle(0));
    try std.testing.expect(!decouple_state.isAppRuntimeHandle(0x0000_0000_0000_0001));
    try std.testing.expect(!decouple_state.isAppRuntimeHandle(0x0001_0000_0000_0001));
}

test "decouple_state: route and listener workers stay inside their tables" {
    const old_shards = decouple_state.zlstack_shards_count;
    const old_workers = decouple_state.zlwebserver_workers_count;
    defer {
        decouple_state.zlstack_shards_count = old_shards;
        decouple_state.zlwebserver_workers_count = old_workers;
    }

    decouple_state.zlstack_shards_count = 4;
    decouple_state.zlwebserver_workers_count = 3;

    // 物理句柄：高 16 位即 shard id
    try std.testing.expectEqual(@as(usize, 2), decouple_state.routeQueueIndex((@as(u64, 2) << 48) | 1));
    try std.testing.expectEqual(@as(u16, 0), decouple_state.listenerWorker(1));

    // AppRuntime 句柄：按哈希落桶，必须落在表内
    const app_handle: u64 = 0xFFFF_0000_0000_0007;
    try std.testing.expect(decouple_state.routeQueueIndex(app_handle) < 4);
    try std.testing.expect(decouple_state.hashedRouteBucket(app_handle) < 4);
    try std.testing.expect(decouple_state.listenerWorker(app_handle) < 3);
}

test "decouple_state: zero shard count degrades to bucket 0 without crash" {
    const old_shards = decouple_state.zlstack_shards_count;
    const old_workers = decouple_state.zlwebserver_workers_count;
    defer {
        decouple_state.zlstack_shards_count = old_shards;
        decouple_state.zlwebserver_workers_count = old_workers;
    }

    decouple_state.zlstack_shards_count = 0;
    decouple_state.zlwebserver_workers_count = 0;

    try std.testing.expectEqual(@as(usize, 0), decouple_state.hashedRouteBucket(0xFFFF_0000_0000_0007));
    try std.testing.expectEqual(@as(u16, 0), decouple_state.listenerWorker(0xFFFF_0000_0000_0007));
}

test "decouple_state: recordKnownListener dedupes and caps at table size" {
    const old_listeners = decouple_state.known_listeners;
    const old_count = decouple_state.known_listener_count.load(.monotonic);
    defer {
        decouple_state.known_listeners = old_listeners;
        decouple_state.known_listener_count.store(old_count, .monotonic);
    }

    decouple_state.known_listeners = [_]u64{0} ** 16;
    decouple_state.known_listener_count.store(0, .monotonic);

    decouple_state.recordKnownListener(0); // 0 是无效监听句柄，忽略
    try std.testing.expectEqual(@as(usize, 0), decouple_state.known_listener_count.load(.acquire));

    decouple_state.recordKnownListener(42);
    decouple_state.recordKnownListener(42); // 去重
    try std.testing.expectEqual(@as(usize, 1), decouple_state.known_listener_count.load(.acquire));
    try std.testing.expectEqual(@as(u64, 42), decouple_state.known_listeners[0]);

    for (1..decouple_state.known_listeners.len) |i| {
        decouple_state.recordKnownListener(@intCast(100 + i));
    }
    try std.testing.expectEqual(@as(usize, decouple_state.known_listeners.len), decouple_state.known_listener_count.load(.acquire));

    decouple_state.recordKnownListener(999); // 表满后忽略
    try std.testing.expectEqual(@as(usize, decouple_state.known_listeners.len), decouple_state.known_listener_count.load(.acquire));
}

test "decouple_state: updateMaxDepth only grows" {
    var depth = std.atomic.Value(usize).init(3);
    decouple_state.updateMaxDepth(&depth, 2);
    try std.testing.expectEqual(@as(usize, 3), depth.load(.monotonic));
    decouple_state.updateMaxDepth(&depth, 7);
    try std.testing.expectEqual(@as(usize, 7), depth.load(.monotonic));
    decouple_state.updateMaxDepth(&depth, 5);
    try std.testing.expectEqual(@as(usize, 7), depth.load(.monotonic));
}

test "decouple_route: shard owner table set/get/clear and sentinels" {
    const alloc = std.testing.allocator;
    const old_shards = decouple_state.zlstack_shards_count;
    const old_owners = decouple_state.conn_owners;
    const old_routes = decouple_state.conn_routes;
    const old_alloc = decouple_state.g_allocator;
    defer {
        decouple_state.zlstack_shards_count = old_shards;
        decouple_state.conn_owners = old_owners;
        decouple_state.conn_routes = old_routes;
        decouple_state.g_allocator = old_alloc;
    }

    const owners = try alloc.alloc([decouple_state.MAX_CONNS_PER_SHARD]std.atomic.Value(u16), 1);
    defer alloc.free(owners);
    const routes = try alloc.alloc([decouple_state.MAX_CONNS_PER_SHARD]std.atomic.Value(?*ConnRoute), 1);
    defer alloc.free(routes);
    for (owners) |*shard| @memset(std.mem.sliceAsBytes(shard[0..]), 0xFF);
    for (routes) |*shard| @memset(std.mem.sliceAsBytes(shard[0..]), 0);

    decouple_state.zlstack_shards_count = 1;
    decouple_state.conn_owners = owners;
    decouple_state.conn_routes = routes;
    decouple_state.g_allocator = alloc;

    const conn_id: u64 = 3; // shard 0, local_id 2
    defer decouple_route.clearRoute(conn_id);

    try std.testing.expect(decouple_route.getOwner(conn_id) == null);
    try std.testing.expect(decouple_route.peekRoute(conn_id) == null);

    const route = decouple_route.getRoute(conn_id).?;
    try std.testing.expect(decouple_route.peekRoute(conn_id) == route);

    decouple_route.setOwner(conn_id, 7);
    try std.testing.expectEqual(@as(u16, 7), decouple_route.getOwner(conn_id).?);
    try std.testing.expectEqual(@as(u16, 0), route.owner_worker); // 物理句柄只写 owner 表

    // 9999 与 NO_OWNER 均视为未分配
    decouple_route.setOwner(conn_id, 9999);
    try std.testing.expect(decouple_route.getOwner(conn_id) == null);
    decouple_route.setOwner(conn_id, decouple_state.NO_OWNER);
    try std.testing.expect(decouple_route.getOwner(conn_id) == null);

    // 越界 id 不应触碰表
    try std.testing.expect(decouple_route.getOwner((@as(u64, 1) << 48) | 1) == null);
    try std.testing.expect(decouple_route.getRoute((@as(u64, 1) << 48) | 1) == null);

    decouple_route.clearRoute(conn_id);
    try std.testing.expect(decouple_route.getOwner(conn_id) == null);
    try std.testing.expect(decouple_route.peekRoute(conn_id) == null);
}

test "decouple_route: app runtime handles use flat tables" {
    const alloc = std.testing.allocator;
    const old_owners = decouple_state.app_conn_owners_flat;
    const old_routes = decouple_state.app_conn_routes_flat;
    const old_alloc = decouple_state.g_allocator;
    defer {
        decouple_state.app_conn_owners_flat = old_owners;
        decouple_state.app_conn_routes_flat = old_routes;
        decouple_state.g_allocator = old_alloc;
    }

    const owners = try alloc.alloc(std.atomic.Value(u16), decouple_state.MAX_CONNS_PER_SHARD);
    defer alloc.free(owners);
    const routes = try alloc.alloc(std.atomic.Value(?*ConnRoute), decouple_state.MAX_CONNS_PER_SHARD);
    defer alloc.free(routes);
    @memset(std.mem.sliceAsBytes(owners), 0xFF);
    @memset(std.mem.sliceAsBytes(routes), 0);

    decouple_state.app_conn_owners_flat = owners;
    decouple_state.app_conn_routes_flat = routes;
    decouple_state.g_allocator = alloc;

    const handle: u64 = 0xFFFF_0000_0000_0005;
    defer decouple_route.clearRoute(handle);

    try std.testing.expect(decouple_route.getOwner(handle) == null);
    try std.testing.expect(decouple_route.peekRoute(handle) == null);

    const route = decouple_route.getRoute(handle).?;
    decouple_route.setOwner(handle, 11);
    try std.testing.expectEqual(@as(u16, 11), decouple_route.getOwner(handle).?);
    try std.testing.expectEqual(@as(u16, 11), route.owner_worker);
    try std.testing.expect(decouple_route.peekRoute(handle) == route);

    decouple_route.clearRoute(handle);
    try std.testing.expect(decouple_route.getOwner(handle) == null);
    try std.testing.expect(decouple_route.peekRoute(handle) == null);
}

test "decouple_route: setLeftoverSend tracks blocked write budget" {
    const old_blocked = decouple_state.blocked_writes_count.load(.monotonic);
    decouple_state.blocked_writes_count.store(0, .monotonic);
    defer decouple_state.blocked_writes_count.store(old_blocked, .monotonic);

    var route = ConnRoute{};
    var buf = [_]u8{1};

    decouple_route.setLeftoverSend(&route, .{ .data = buf[0..] });
    try std.testing.expectEqual(@as(usize, 1), decouple_state.blocked_writes_count.load(.monotonic));
    try std.testing.expect(route.leftover_send != null);

    // 非空替换非空不应重复计数
    decouple_route.setLeftoverSend(&route, .{ .data = buf[0..] });
    try std.testing.expectEqual(@as(usize, 1), decouple_state.blocked_writes_count.load(.monotonic));

    decouple_route.setLeftoverSend(&route, null);
    try std.testing.expectEqual(@as(usize, 0), decouple_state.blocked_writes_count.load(.monotonic));
    try std.testing.expect(route.leftover_send == null);
}

test "decouple_adapter: advanceOutgoing tracks partial and complete sends" {
    var buf = [_]u8{ 1, 2, 3, 4 };
    const full = OutgoingBuffer{ .data = buf[0..] };

    const partial = DecoupledSocketAdapter.advanceOutgoing(full, 1);
    try std.testing.expect(!partial.complete);
    try std.testing.expectEqual(@as(usize, 1), partial.item.off);
    try std.testing.expectEqual(full.data.len, partial.item.data.len);

    const done = DecoupledSocketAdapter.advanceOutgoing(partial.item, 3);
    try std.testing.expect(done.complete);

    // 零字节发送保持原偏移，不应视为完成
    const stalled = DecoupledSocketAdapter.advanceOutgoing(full, 0);
    try std.testing.expect(!stalled.complete);
    try std.testing.expectEqual(@as(usize, 0), stalled.item.off);

    // 空缓冲直接视为完成
    try std.testing.expect(DecoupledSocketAdapter.advanceOutgoing(.{ .data = buf[0..0] }, 0).complete);
}

test "decouple_adapter: consumeBudget saturates at zero" {
    var budget: usize = 5;
    DecoupledSocketAdapter.consumeBudget(&budget, 2);
    try std.testing.expectEqual(@as(usize, 3), budget);
    DecoupledSocketAdapter.consumeBudget(&budget, 3);
    try std.testing.expectEqual(@as(usize, 0), budget);
    DecoupledSocketAdapter.consumeBudget(&budget, 9);
    try std.testing.expectEqual(@as(usize, 0), budget);
}

test "decouple_adapter: known-listener probe gating" {
    // 每 256 轮兜底
    try std.testing.expect(DecoupledSocketAdapter.shouldProbeKnownListeners(0, 0, false));
    try std.testing.expect(DecoupledSocketAdapter.shouldProbeKnownListeners(0, 256, false));
    try std.testing.expect(!DecoupledSocketAdapter.shouldProbeKnownListeners(0, 257, false));
    // accept 突发期
    try std.testing.expect(DecoupledSocketAdapter.shouldProbeKnownListeners(1, 1, false));
    // SHM 就绪时立即探测
    try std.testing.expect(DecoupledSocketAdapter.shouldProbeKnownListeners(0, 42, true));
}

test "decouple_adapter: reapBatchCap respects configured and buffer bounds" {
    try std.testing.expectEqual(@as(usize, 1), DecoupledSocketAdapter.reapBatchCap(0, 512));
    try std.testing.expectEqual(@as(usize, 256), DecoupledSocketAdapter.reapBatchCap(256, 512));
    try std.testing.expectEqual(@as(usize, 512), DecoupledSocketAdapter.reapBatchCap(4096, 512));
    try std.testing.expectEqual(@as(usize, 10), DecoupledSocketAdapter.reapBatchCap(256, 10));
}

test "decouple_adapter: outgoing owner round-robin skips worker 0" {
    try std.testing.expectEqual(@as(u16, 0), DecoupledSocketAdapter.chooseOutgoingOwner(0, 1));
    try std.testing.expectEqual(@as(u16, 0), DecoupledSocketAdapter.chooseOutgoingOwner(123, 0));
    try std.testing.expectEqual(@as(u16, 1), DecoupledSocketAdapter.chooseOutgoingOwner(0, 3));
    try std.testing.expectEqual(@as(u16, 2), DecoupledSocketAdapter.chooseOutgoingOwner(1, 3));
    try std.testing.expectEqual(@as(u16, 1), DecoupledSocketAdapter.chooseOutgoingOwner(2, 3));
    try std.testing.expectEqual(@as(u16, 7), DecoupledSocketAdapter.chooseOutgoingOwner(6, 8));
}

test "decouple_adapter: orphan events are the terminal connection events" {
    try std.testing.expect(DecoupledSocketAdapter.isOrphanSocketEvent(zabi.EventType.send_ready));
    try std.testing.expect(DecoupledSocketAdapter.isOrphanSocketEvent(zabi.EventType.closed));
    try std.testing.expect(DecoupledSocketAdapter.isOrphanSocketEvent(zabi.EventType.reset));
    try std.testing.expect(DecoupledSocketAdapter.isOrphanSocketEvent(zabi.EventType.err));
    try std.testing.expect(!DecoupledSocketAdapter.isOrphanSocketEvent(zabi.EventType.recv_ready));
    try std.testing.expect(!DecoupledSocketAdapter.isOrphanSocketEvent(zabi.EventType.connected));
    try std.testing.expect(!DecoupledSocketAdapter.isOrphanSocketEvent(zabi.EventType.accept_ready));
    try std.testing.expect(!DecoupledSocketAdapter.isOrphanSocketEvent(zabi.EventType.udp_recv_ready));
}

test "decouple_adapter: shard mask bit ignores out-of-range shards" {
    try std.testing.expectEqual(@as(u64, 1), DecoupledSocketAdapter.shardMaskBit(0));
    try std.testing.expectEqual(@as(u64, 1) << 63, DecoupledSocketAdapter.shardMaskBit(63));
    try std.testing.expectEqual(@as(u64, 0), DecoupledSocketAdapter.shardMaskBit(64));
    try std.testing.expectEqual(@as(u64, 0), DecoupledSocketAdapter.shardMaskBit(1000));
}

test "decouple_events: awake target does not issue an eventfd wake" {
    const alloc = std.testing.allocator;
    const old_queues = decouple_state.incoming_event_queues;
    const old_diags = decouple_state.worker_event_diag;
    const old_counts = decouple_state.worker_event_counts;
    const old_sleeping = decouple_state.worker_is_sleeping;
    defer {
        decouple_state.incoming_event_queues = old_queues;
        decouple_state.worker_event_diag = old_diags;
        decouple_state.worker_event_counts = old_counts;
        decouple_state.worker_is_sleeping = old_sleeping;
    }

    const queues = try alloc.alloc(LockFreeRingBuffer(HandoffEvent, 65536), 1);
    defer alloc.free(queues);
    queues[0].initInPlace();
    const diags = try alloc.alloc(decouple_state.WorkerEventDiag, 1);
    defer alloc.free(diags);
    diags[0] = .{};
    const counts = try alloc.alloc(std.atomic.Value(u32), 1);
    defer alloc.free(counts);
    counts[0] = std.atomic.Value(u32).init(0);
    const sleeping = try alloc.alloc(std.atomic.Value(bool), 1);
    defer alloc.free(sleeping);
    sleeping[0] = std.atomic.Value(bool).init(false);

    decouple_state.incoming_event_queues = queues;
    decouple_state.worker_event_diag = diags;
    decouple_state.worker_event_counts = counts;
    decouple_state.worker_is_sleeping = sleeping;

    decouple_events.pushIncomingEvent(0, .{ .typ = .recv_ready, .conn_id = 7 });

    try std.testing.expectEqual(@as(usize, 1), queues[0].len());
    try std.testing.expectEqual(@as(u32, 1), counts[0].load(.acquire));
    try std.testing.expectEqual(@as(u64, 1), diags[0].incoming_pushes.load(.monotonic));
    // 醒着时只入队，不写 eventfd（唤醒合并）
    try std.testing.expectEqual(@as(u64, 0), diags[0].futex_wake_calls.load(.monotonic));
    try std.testing.expect(!sleeping[0].load(.monotonic));
}

test "decouple_adapter: orphan events and shard mask boundaries" {
    try std.testing.expect(DecoupledSocketAdapter.isOrphanSocketEvent(.send_ready));
    try std.testing.expect(DecoupledSocketAdapter.isOrphanSocketEvent(.closed));
    try std.testing.expect(DecoupledSocketAdapter.isOrphanSocketEvent(.reset));
    try std.testing.expect(DecoupledSocketAdapter.isOrphanSocketEvent(.err));
    try std.testing.expect(!DecoupledSocketAdapter.isOrphanSocketEvent(.recv_ready));
    try std.testing.expect(!DecoupledSocketAdapter.isOrphanSocketEvent(.accept_ready));

    try std.testing.expectEqual(@as(u64, 1), DecoupledSocketAdapter.shardMaskBit(0));
    try std.testing.expectEqual(@as(u64, 1) << 63, DecoupledSocketAdapter.shardMaskBit(63));
    try std.testing.expectEqual(@as(u64, 0), DecoupledSocketAdapter.shardMaskBit(64));
}
