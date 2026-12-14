//! decouple 模块共享的全局表与诊断状态。
// decouple 模块共享的全局表与诊断状态。

const std = @import("std");
const build_options = @import("build_options");
const decouple_queues = @import("decouple_queues.zig");
const TuningConfig = @import("config.zig").TuningConfig;

/// 未应用 [tuning] 时的兜底值：直接取配置结构体默认值，避免两处漂移。
const tuning_defaults = TuningConfig{};

const HandoffEvent = decouple_queues.HandoffEvent;
const ConnectRequest = decouple_queues.ConnectRequest;
const WriteRequest = decouple_queues.WriteRequest;
const ConnRoute = decouple_queues.ConnRoute;
const LockFreeRingBuffer = decouple_queues.LockFreeRingBuffer;
const MutexRingBuffer = decouple_queues.MutexRingBuffer;

pub const MAX_WORKERS = 128;
pub const MAX_SHARDS = 64;
/// 从 131072 降至 65536（P3-MEM 2026-10-06）。
/// 原值 131072 在 8 shard × 3 数组下预分配 18MB 虚拟空间，
/// 初始化循环逐条目原子写触发全量 page-in，1 小时内 RSS 从 0 增至 26GB+。
/// 65536 仍支持 50K+ 并发连接（每 shard 8192 连接容量足够）。
pub const MAX_CONNS_PER_SHARD = 65536;
/// 已知监听器表容量。
pub const KNOWN_LISTENER_CAPACITY: usize = 16; // allow-hardcoded: 监听器数量上限

// AppRuntime 句柄占用私有不透明命名空间。其 token 位仅作为
// 注册表键，不包含物理分片或队列 owner。
const APP_RUNTIME_HANDLE_PREFIX: u64 = 0xFFFF_0000_0000_0000;

pub fn isAppRuntimeHandle(handle: u64) bool {
    return (handle & 0xFFFF_0000_0000_0000) == APP_RUNTIME_HANDLE_PREFIX;
}

pub fn hashedRouteBucket(handle: u64) usize {
    if (zlstack_shards_count == 0) return 0;
    var mixed = handle ^ (handle >> 29) ^ (handle >> 47);
    mixed ^= mixed >> 17;
    return @intCast(mixed % zlstack_shards_count);
}

pub fn routeQueueIndex(handle: u64) usize {
    if (isAppRuntimeHandle(handle)) return hashedRouteBucket(handle);
    return @as(usize, @intCast((handle >> 48) % @as(u64, @intCast(@max(zlstack_shards_count, 1)))));
}

pub fn listenerWorker(listener_id: u64) u16 {
    if (zlwebserver_workers_count == 0) return 0;
    const bucket = if (isAppRuntimeHandle(listener_id))
        hashedRouteBucket(listener_id)
    else
        @as(usize, @intCast((listener_id >> 48) % @as(u64, @intCast(@max(zlstack_shards_count, 1)))));
    return @intCast(bucket % zlwebserver_workers_count);
}

pub const NO_OWNER: u16 = 0xFFFF;

pub var app_conn_owners_flat: []std.atomic.Value(u16) = &.{};
pub var app_conn_routes_flat: []std.atomic.Value(?*ConnRoute) = &.{};
pub const LISTENER_QUEUE_CAPACITY: usize = build_options.decouple_listener_queue;
/// 跨 worker / shard 事件队列容量（-Ddecouple-event-queue）。
pub const EVENT_QUEUE_CAPACITY: usize = build_options.decouple_event_queue;
pub var app_listener_queues_flat: []std.atomic.Value(?*MutexRingBuffer(u64, LISTENER_QUEUE_CAPACITY)) = &.{};

// 全局变量
pub var g_allocator: std.mem.Allocator = undefined;
pub var zlstack_shards_count: usize = 1;
pub var zlstack_queue_count: usize = 1;
pub var zlwebserver_workers_count: usize = 1;
pub var conn_owners: [][MAX_CONNS_PER_SHARD]std.atomic.Value(u16) = &.{};
pub var conn_routes: [][MAX_CONNS_PER_SHARD]std.atomic.Value(?*ConnRoute) = &.{};

pub var incoming_event_queues: []LockFreeRingBuffer(HandoffEvent, EVENT_QUEUE_CAPACITY) = &.{};
pub var pending_incoming_event_queues: []MutexRingBuffer(HandoffEvent, EVENT_QUEUE_CAPACITY) = &.{};

// P0-fix：限制每次事件的 IPC accept 数，避免 worker 0 饿死 SHM RX 环。
// 有待处理 accept 的监听器在此排队，以便分块处理。
pub var pending_accept_listeners: MutexRingBuffer(u64, EVENT_QUEUE_CAPACITY) = .{};
pub var accept_batch_in_progress: std.atomic.Value(bool) = std.atomic.Value(bool).init(false);

pub var known_listeners: [KNOWN_LISTENER_CAPACITY]u64 = [_]u64{0} ** KNOWN_LISTENER_CAPACITY;
pub var known_listener_count: std.atomic.Value(usize) = std.atomic.Value(usize).init(0);
pub var listener_probe_counter: std.atomic.Value(u64) = std.atomic.Value(u64).init(0);
pub var burst_reap_rounds: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);

/// accept 突发期允许的紧凑收割轮数；超过后回到低频探测。
pub const burst_reap_rounds_target: u32 = 64;
/// 无 accept 突发时的 known_listeners 兜底探测间隔（轮）。
pub const listener_probe_interval_rounds: usize = 256;

pub fn recordKnownListener(listener_id: u64) void {
    if (listener_id == 0) return;
    const count = known_listener_count.load(.acquire);
    for (0..count) |i| {
        if (known_listeners[i] == listener_id) return;
    }
    if (count < known_listeners.len) {
        known_listeners[count] = listener_id;
        known_listener_count.store(count + 1, .release);
    }
}
// 让控制 worker 在物理完成、accept 与 TX 工作之间保持公平；
// 剩余队列项有意留到下一轮处理。
// 为高 QPS 与多核协作执行放大预算。
pub var control_reap_budget: usize = tuning_defaults.control_reap_budget;
pub var control_accept_budget: usize = tuning_defaults.control_accept_budget;
pub var control_outgoing_budget: usize = tuning_defaults.control_outgoing_budget;
pub var control_busy_poll_interval: usize = tuning_defaults.control_busy_poll_interval;
pub var zero_copy_tx: bool = tuning_defaults.zero_copy_tx;
pub var reap_batch_size: usize = tuning_defaults.reap_batch_size;
pub var adaptive_spin_count: usize = tuning_defaults.adaptive_spin_count;
pub var shm_magazine_capacity: usize = tuning_defaults.shm_magazine_capacity;
pub var shm_magazine_batch_refill: usize = tuning_defaults.shm_magazine_batch_refill;

pub fn applyTuning(tuning: TuningConfig) void {
    control_reap_budget = tuning.control_reap_budget;
    control_accept_budget = tuning.control_accept_budget;
    control_outgoing_budget = tuning.control_outgoing_budget;
    control_busy_poll_interval = tuning.control_busy_poll_interval;
    zero_copy_tx = tuning.zero_copy_tx;
    reap_batch_size = tuning.reap_batch_size;
    adaptive_spin_count = tuning.adaptive_spin_count;
    shm_magazine_capacity = tuning.shm_magazine_capacity;
    shm_magazine_batch_refill = tuning.shm_magazine_batch_refill;
}
pub var outgoing_write_queues: []MutexRingBuffer(WriteRequest, EVENT_QUEUE_CAPACITY) = &.{};
pub var worker_event_counts: []std.atomic.Value(u32) = &.{};
pub var worker_is_sleeping: []std.atomic.Value(bool) = &.{};
pub var listener_accepted_queues: [][MAX_CONNS_PER_SHARD]std.atomic.Value(?*MutexRingBuffer(u64, LISTENER_QUEUE_CAPACITY)) = &.{};

pub const WorkerEventDiag = struct {
    incoming_pushes: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    incoming_pops: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    recv_events: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    send_events: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    futex_wake_calls: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    futex_wait_calls: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    max_depth: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
};

pub var worker_event_diag: []WorkerEventDiag = &.{};

pub const EventPathDiag = struct {
    physical_events: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    accept_ready_events: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    accept_ready_queue_drops: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    accept_calls: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    accept_successes: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    accept_wouldblock: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    accept_errors: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    accept_requeues: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    owner_misses: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    pending_pushes: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    pending_pops: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    pending_requeues: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    incoming_pushes: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    incoming_drops: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    incoming_pops: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    recv_events: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    send_events: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    rounds: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    control_rounds: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    control_reap_budget_yields: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    control_accept_budget_yields: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    control_outgoing_budget_yields: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
};

pub var event_path_diag = EventPathDiag{};

pub fn updateMaxDepth(target: *std.atomic.Value(usize), depth: usize) void {
    var current = target.load(.monotonic);
    while (depth > current) {
        if (target.cmpxchgWeak(current, depth, .monotonic, .monotonic)) |observed| {
            current = observed;
        } else {
            break;
        }
    }
}

pub var round_robin_worker: std.atomic.Value(usize) = std.atomic.Value(usize).init(0);
pub var next_connect_shard: std.atomic.Value(usize) = std.atomic.Value(usize).init(0);
pub var is_initialized: bool = false;
pub threadlocal var tl_worker_id: ?u16 = null;

pub var blocked_writes_count = std.atomic.Value(usize).init(0);
pub var zombie_deferred_drops = std.atomic.Value(u64).init(0);
