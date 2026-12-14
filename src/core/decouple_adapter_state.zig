//! DecoupledSocketAdapter 全局状态初始化。
// ============================================================================
// DecoupledSocketAdapter 全局状态初始化（Adapter State）
//
// 自 decouple_adapter.zig 拆分（2026-12-05）：globalInit/globalDeinit 对
// decouple_state 的堆表进行分配、批量初始化与释放；函数体逐行原样搬运，
// decouple_adapter.zig 保留门面转发，调用方零改动。
// ============================================================================
const std = @import("std");
const zlcore = @import("zlcore");
const SocketApiAdapter = zlcore.impl.socket;
const decouple_queues = @import("decouple_queues.zig");
const decouple_state = @import("decouple_state.zig");

const HandoffEvent = decouple_queues.HandoffEvent;
const WriteRequest = decouple_queues.WriteRequest;
const ConnRoute = decouple_queues.ConnRoute;
const MutexRingBuffer = decouple_queues.MutexRingBuffer;
const LockFreeRingBuffer = decouple_queues.LockFreeRingBuffer;

fn zcTxEnabled() bool {
    return decouple_state.zero_copy_tx;
}

pub fn globalInit(allocator: std.mem.Allocator, webserver_workers: usize) anyerror!void {
    if (decouple_state.is_initialized) return;
    decouple_state.g_allocator = allocator;

    // 读取队列数配置前先确保底层运行时已初始化
    SocketApiAdapter.initRuntime() catch |err| {
        std.log.warn("SocketApiAdapter.initRuntime failed in globalInit: {}", .{err});
    };

    // 从 socket 适配器读取配置以获得 worker 数量
    decouple_state.zlstack_shards_count = SocketApiAdapter.getWorkersCount(allocator);
    decouple_state.zlstack_queue_count = SocketApiAdapter.getQueueCount(allocator);
    decouple_state.zlwebserver_workers_count = webserver_workers;

    std.log.info("DecoupledSocketAdapter.globalInit: queue_count={} shards={} workers={}", .{ decouple_state.zlstack_queue_count, decouple_state.zlstack_shards_count, decouple_state.zlwebserver_workers_count });

    // 按实际分片数在堆上分配动态结构
    const owners_ptr = try allocator.alloc([decouple_state.MAX_CONNS_PER_SHARD]std.atomic.Value(u16), decouple_state.zlstack_shards_count);
    const routes_ptr = try allocator.alloc([decouple_state.MAX_CONNS_PER_SHARD]std.atomic.Value(?*ConnRoute), decouple_state.zlstack_shards_count);
    const listener_queues_ptr = try allocator.alloc([decouple_state.MAX_CONNS_PER_SHARD]std.atomic.Value(?*MutexRingBuffer(u64, decouple_state.LISTENER_QUEUE_CAPACITY)), decouple_state.zlstack_shards_count);

    // P3-MEM 2026-10-06: 用 @memset 批量初始化替代逐条目原子写。
    // 原实现遍历 shards × MAX_CONNS_PER_SHARD 条目（8 × 131072 = 1M 次）。
    // routes/listener_queues 初始化为 null（全零模式 @memset 0）。
    // owners 初始化为 NO_OWNER (0xFFFF)，通过 @memset 0xFF 极速向量化填充，无需逐项循环写。
    for (0..decouple_state.zlstack_shards_count) |s| {
        @memset(std.mem.sliceAsBytes(routes_ptr[s][0..]), 0);
        @memset(std.mem.sliceAsBytes(listener_queues_ptr[s][0..]), 0);
        @memset(std.mem.sliceAsBytes(owners_ptr[s][0..]), 0xFF);
    }

    decouple_state.conn_owners = owners_ptr;
    decouple_state.conn_routes = routes_ptr;
    decouple_state.listener_accepted_queues = listener_queues_ptr;

    // 为 AppRuntime 句柄分配无锁扁平表（O(1) 零自旋锁查找）
    const app_owners_ptr = try allocator.alloc(std.atomic.Value(u16), decouple_state.MAX_CONNS_PER_SHARD);
    const app_routes_ptr = try allocator.alloc(std.atomic.Value(?*ConnRoute), decouple_state.MAX_CONNS_PER_SHARD);
    const app_listener_queues_ptr = try allocator.alloc(std.atomic.Value(?*MutexRingBuffer(u64, decouple_state.LISTENER_QUEUE_CAPACITY)), decouple_state.MAX_CONNS_PER_SHARD);
    // 批量初始化应用扁平表
    @memset(std.mem.sliceAsBytes(app_routes_ptr), 0);
    @memset(std.mem.sliceAsBytes(app_listener_queues_ptr), 0);
    @memset(std.mem.sliceAsBytes(app_owners_ptr), 0xFF);
    decouple_state.app_conn_owners_flat = app_owners_ptr;
    decouple_state.app_conn_routes_flat = app_routes_ptr;
    decouple_state.app_listener_queues_flat = app_listener_queues_ptr;

    const incoming_ptr = try allocator.alloc(LockFreeRingBuffer(HandoffEvent, decouple_state.EVENT_QUEUE_CAPACITY), webserver_workers);
    const pending_ptr = try allocator.alloc(MutexRingBuffer(HandoffEvent, decouple_state.EVENT_QUEUE_CAPACITY), decouple_state.zlstack_shards_count);
    const counts_ptr = try allocator.alloc(std.atomic.Value(u32), webserver_workers);
    const sleep_ptr = try allocator.alloc(std.atomic.Value(bool), webserver_workers);
    for (0..webserver_workers) |i| {
        incoming_ptr[i].initInPlace();
        counts_ptr[i] = std.atomic.Value(u32).init(0);
        sleep_ptr[i] = std.atomic.Value(bool).init(false);
    }
    for (0..decouple_state.zlstack_shards_count) |i| {
        pending_ptr[i] = MutexRingBuffer(HandoffEvent, decouple_state.EVENT_QUEUE_CAPACITY).init();
    }
    decouple_state.incoming_event_queues = incoming_ptr;
    decouple_state.pending_incoming_event_queues = pending_ptr;
    decouple_state.worker_event_counts = counts_ptr;
    decouple_state.worker_is_sleeping = sleep_ptr;

    const worker_diag_ptr = try allocator.alloc(decouple_state.WorkerEventDiag, webserver_workers);
    for (worker_diag_ptr) |*diag| diag.* = decouple_state.WorkerEventDiag{};
    decouple_state.worker_event_diag = worker_diag_ptr;

    const outgoing_ptr = try allocator.alloc(MutexRingBuffer(WriteRequest, decouple_state.EVENT_QUEUE_CAPACITY), decouple_state.zlstack_shards_count);
    for (0..decouple_state.zlstack_shards_count) |i| {
        outgoing_ptr[i] = MutexRingBuffer(WriteRequest, decouple_state.EVENT_QUEUE_CAPACITY).init();
    }
    decouple_state.outgoing_write_queues = outgoing_ptr;

    if (comptime @hasDecl(SocketApiAdapter, "setZeroCopyTx")) {
        SocketApiAdapter.setZeroCopyTx(zcTxEnabled());
    }

    decouple_state.is_initialized = true;
    std.log.info("DecoupledSocketAdapter: globalInit success. shards={} workers={} zc_tx={}", .{ decouple_state.zlstack_shards_count, decouple_state.zlwebserver_workers_count, zcTxEnabled() });
}

pub fn globalDeinit(allocator: std.mem.Allocator) void {
    if (!decouple_state.is_initialized) return;

    if (decouple_state.conn_owners.len > 0) {
        allocator.free(decouple_state.conn_owners);
        decouple_state.conn_owners = &.{};
    }
    if (decouple_state.conn_routes.len > 0) {
        allocator.free(decouple_state.conn_routes);
        decouple_state.conn_routes = &.{};
    }
    if (decouple_state.listener_accepted_queues.len > 0) {
        allocator.free(decouple_state.listener_accepted_queues);
        decouple_state.listener_accepted_queues = &.{};
    }

    if (decouple_state.app_conn_owners_flat.len > 0) {
        allocator.free(decouple_state.app_conn_owners_flat);
        decouple_state.app_conn_owners_flat = &.{};
    }
    if (decouple_state.app_conn_routes_flat.len > 0) {
        allocator.free(decouple_state.app_conn_routes_flat);
        decouple_state.app_conn_routes_flat = &.{};
    }
    if (decouple_state.app_listener_queues_flat.len > 0) {
        allocator.free(decouple_state.app_listener_queues_flat);
        decouple_state.app_listener_queues_flat = &.{};
    }

    if (decouple_state.incoming_event_queues.len > 0) {
        allocator.free(decouple_state.incoming_event_queues);
        decouple_state.incoming_event_queues = &.{};
    }
    if (decouple_state.pending_incoming_event_queues.len > 0) {
        allocator.free(decouple_state.pending_incoming_event_queues);
        decouple_state.pending_incoming_event_queues = &.{};
    }
    if (decouple_state.worker_event_counts.len > 0) {
        allocator.free(decouple_state.worker_event_counts);
        decouple_state.worker_event_counts = &.{};
    }
    if (decouple_state.worker_is_sleeping.len > 0) {
        allocator.free(decouple_state.worker_is_sleeping);
        decouple_state.worker_is_sleeping = &.{};
    }
    if (decouple_state.worker_event_diag.len > 0) {
        allocator.free(decouple_state.worker_event_diag);
        decouple_state.worker_event_diag = &.{};
    }
    if (decouple_state.outgoing_write_queues.len > 0) {
        allocator.free(decouple_state.outgoing_write_queues);
        decouple_state.outgoing_write_queues = &.{};
    }

    decouple_state.is_initialized = false;
    std.log.info("DecoupledSocketAdapter: globalDeinit completed", .{});
}
