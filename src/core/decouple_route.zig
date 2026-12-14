//! decouple 模块的连接与监听器路由表。
// 连接/监听器路由表：惰性创建 ConnRoute/监听器队列、
// owner 映射与路由销毁。

const std = @import("std");
const zlcore = @import("zlcore");
const SocketApiAdapter = zlcore.impl.socket;
const decouple_queues = @import("decouple_queues.zig");
const decouple_state = @import("decouple_state.zig");

const ConnRoute = decouple_queues.ConnRoute;
const IncomingData = decouple_queues.IncomingData;
const OutgoingBuffer = decouple_queues.OutgoingBuffer;
const MutexRingBuffer = decouple_queues.MutexRingBuffer;
const isAppRuntimeHandle = decouple_state.isAppRuntimeHandle;

pub fn getListenerQueue(listener_id: u64) ?*MutexRingBuffer(u64, decouple_state.LISTENER_QUEUE_CAPACITY) {
    if (isAppRuntimeHandle(listener_id)) {
        if (decouple_state.app_listener_queues_flat.len == 0) return null;
        const local_id = (listener_id & 0x0000_FFFF_FFFF_FFFF) & (decouple_state.MAX_CONNS_PER_SHARD - 1);
        const ptr = decouple_state.app_listener_queues_flat[local_id].load(.acquire);
        if (ptr) |q| return q;

        const new_q = decouple_state.g_allocator.create(MutexRingBuffer(u64, decouple_state.LISTENER_QUEUE_CAPACITY)) catch return null;
        new_q.* = MutexRingBuffer(u64, decouple_state.LISTENER_QUEUE_CAPACITY).init();

        while (true) {
            if (decouple_state.app_listener_queues_flat[local_id].cmpxchgWeak(null, new_q, .seq_cst, .seq_cst)) |existing| {
                if (existing) |ex| {
                    decouple_state.g_allocator.destroy(new_q);
                    return ex;
                }
            } else {
                return new_q;
            }
        }
    }
    const shard_idx = listener_id >> 48;
    const local_id = (listener_id & ((1 << 47) - 1)) - 1;
    if (shard_idx >= decouple_state.zlstack_shards_count or local_id >= decouple_state.MAX_CONNS_PER_SHARD) return null;

    // 检查队列是否已创建
    const ptr = decouple_state.listener_accepted_queues[shard_idx][local_id].load(.acquire);
    if (ptr) |q| return q;

    const new_q = decouple_state.g_allocator.create(MutexRingBuffer(u64, decouple_state.LISTENER_QUEUE_CAPACITY)) catch return null;
    new_q.* = MutexRingBuffer(u64, decouple_state.LISTENER_QUEUE_CAPACITY).init();

    while (true) {
        if (decouple_state.listener_accepted_queues[shard_idx][local_id].cmpxchgWeak(null, new_q, .seq_cst, .seq_cst)) |existing| {
            if (existing) |ex| {
                decouple_state.g_allocator.destroy(new_q);
                return ex;
            }
        } else {
            return new_q;
        }
    }
}

pub fn getRoute(conn_id: u64) ?*ConnRoute {
    if (isAppRuntimeHandle(conn_id)) {
        if (decouple_state.app_conn_routes_flat.len == 0) return null;
        const local_id = (conn_id & 0x0000_FFFF_FFFF_FFFF) & (decouple_state.MAX_CONNS_PER_SHARD - 1);
        const ptr = decouple_state.app_conn_routes_flat[local_id].load(.acquire);
        if (ptr) |r| return r;

        const new_r = decouple_state.g_allocator.create(ConnRoute) catch return null;
        new_r.* = .{
            .incoming_queue = MutexRingBuffer(IncomingData, decouple_queues.CONN_QUEUE_CAPACITY).init(),
            .outgoing_queue = MutexRingBuffer(OutgoingBuffer, decouple_queues.CONN_QUEUE_CAPACITY).init(),
        };

        while (true) {
            if (decouple_state.app_conn_routes_flat[local_id].cmpxchgWeak(null, new_r, .seq_cst, .seq_cst)) |existing| {
                if (existing) |ex| {
                    decouple_state.g_allocator.destroy(new_r);
                    return ex;
                }
            } else {
                return new_r;
            }
        }
    }
    const shard_idx = conn_id >> 48;
    const local_id = (conn_id & ((1 << 47) - 1)) - 1;
    if (shard_idx >= decouple_state.zlstack_shards_count or local_id >= decouple_state.MAX_CONNS_PER_SHARD) return null;

    const ptr = decouple_state.conn_routes[shard_idx][local_id].load(.acquire);
    if (ptr) |r| return r;

    const new_r = decouple_state.g_allocator.create(ConnRoute) catch return null;
    new_r.* = .{
        .incoming_queue = MutexRingBuffer(IncomingData, decouple_queues.CONN_QUEUE_CAPACITY).init(),
        .outgoing_queue = MutexRingBuffer(OutgoingBuffer, decouple_queues.CONN_QUEUE_CAPACITY).init(),
    };

    while (true) {
        if (decouple_state.conn_routes[shard_idx][local_id].cmpxchgWeak(null, new_r, .seq_cst, .seq_cst)) |existing| {
            if (existing) |ex| {
                decouple_state.g_allocator.destroy(new_r);
                return ex;
            }
        } else {
            return new_r;
        }
    }
}

/// 只读查询 route，不创建新的 ConnRoute（P3-MEM 2026-10-06）。
/// 用于 send_ready 等事件路径，避免为不存在的连接惰性创建大对象。
pub fn peekRoute(conn_id: u64) ?*ConnRoute {
    if (isAppRuntimeHandle(conn_id)) {
        if (decouple_state.app_conn_routes_flat.len == 0) return null;
        const local_id = (conn_id & 0x0000_FFFF_FFFF_FFFF) & (decouple_state.MAX_CONNS_PER_SHARD - 1);
        return decouple_state.app_conn_routes_flat[local_id].load(.acquire);
    }
    const shard_idx = conn_id >> 48;
    const local_id = (conn_id & ((1 << 47) - 1)) - 1;
    if (shard_idx >= decouple_state.zlstack_shards_count or local_id >= decouple_state.MAX_CONNS_PER_SHARD) return null;
    return decouple_state.conn_routes[shard_idx][local_id].load(.acquire);
}

pub fn getOwner(conn_id: u64) ?u16 {
    if (isAppRuntimeHandle(conn_id)) {
        if (decouple_state.app_conn_owners_flat.len == 0) return null;
        const local_id = (conn_id & 0x0000_FFFF_FFFF_FFFF) & (decouple_state.MAX_CONNS_PER_SHARD - 1);
        const owner = decouple_state.app_conn_owners_flat[local_id].load(.monotonic);
        if (owner == decouple_state.NO_OWNER) return null;
        return owner;
    }
    const shard_idx = conn_id >> 48;
    const local_id = (conn_id & ((1 << 47) - 1)) - 1;
    if (shard_idx >= decouple_state.zlstack_shards_count or local_id >= decouple_state.MAX_CONNS_PER_SHARD) return null;
    const owner = decouple_state.conn_owners[shard_idx][local_id].load(.monotonic);
    if (owner == decouple_state.NO_OWNER) return null;
    return owner;
}

pub fn setOwner(conn_id: u64, owner: u16) void {
    if (isAppRuntimeHandle(conn_id)) {
        if (decouple_state.app_conn_owners_flat.len == 0) return;
        const local_id = (conn_id & 0x0000_FFFF_FFFF_FFFF) & (decouple_state.MAX_CONNS_PER_SHARD - 1);
        decouple_state.app_conn_owners_flat[local_id].store(owner, .monotonic);
        if (decouple_state.app_conn_routes_flat[local_id].load(.acquire)) |route| route.owner_worker = owner;
        return;
    }
    const shard_idx = conn_id >> 48;
    const local_id = (conn_id & ((1 << 47) - 1)) - 1;
    if (shard_idx < decouple_state.zlstack_shards_count and local_id < decouple_state.MAX_CONNS_PER_SHARD) {
        decouple_state.conn_owners[shard_idx][local_id].store(owner, .monotonic);
    }
}

pub fn setLeftoverSend(route: *ConnRoute, item: ?OutgoingBuffer) void {
    const was_null = (route.leftover_send == null);
    const is_null = (item == null);
    route.leftover_send = item;
    if (was_null and !is_null) {
        _ = decouple_state.blocked_writes_count.fetchAdd(1, .monotonic);
    } else if (!was_null and is_null) {
        _ = decouple_state.blocked_writes_count.fetchSub(1, .monotonic);
    }
}

fn destroyRoute(route: *ConnRoute) void {
    route.closed = true;
    if (route.leftover) |leftover| {
        decouple_state.g_allocator.free(leftover);
        route.leftover = null;
    }
    if (route.leftover_send) |leftover_send| {
        decouple_state.g_allocator.free(leftover_send.data);
        setLeftoverSend(route, null);
    }
    while (route.incoming_queue.pop()) |item| {
        switch (item) {
            .copied => |v| decouple_state.g_allocator.free(v),
            .zero_copy => |v| SocketApiAdapter.releaseZcBuffer(v.handle),
        }
    }
    while (route.outgoing_queue.pop()) |item| {
        decouple_state.g_allocator.free(item.data);
    }
    decouple_state.g_allocator.destroy(route);
}

pub fn clearRoute(conn_id: u64) void {
    if (isAppRuntimeHandle(conn_id)) {
        if (decouple_state.app_conn_owners_flat.len == 0) return;
        const local_id = (conn_id & 0x0000_FFFF_FFFF_FFFF) & (decouple_state.MAX_CONNS_PER_SHARD - 1);
        decouple_state.app_conn_owners_flat[local_id].store(decouple_state.NO_OWNER, .monotonic);

        var route: ?*ConnRoute = null;
        while (true) {
            const current = decouple_state.app_conn_routes_flat[local_id].load(.acquire);
            if (current == null) break;
            if (decouple_state.app_conn_routes_flat[local_id].cmpxchgWeak(current, null, .seq_cst, .seq_cst)) |_| {
                // weak 失败时重试
            } else {
                route = current;
                break;
            }
        }
        if (route) |r| destroyRoute(r);
        return;
    }
    const shard_idx = conn_id >> 48;
    const local_id = (conn_id & ((1 << 47) - 1)) - 1;
    if (shard_idx < decouple_state.zlstack_shards_count and local_id < decouple_state.MAX_CONNS_PER_SHARD) {
        decouple_state.conn_owners[shard_idx][local_id].store(decouple_state.NO_OWNER, .monotonic);

        var route: ?*ConnRoute = null;
        while (true) {
            const current = decouple_state.conn_routes[shard_idx][local_id].load(.acquire);
            if (current == null) break;
            if (decouple_state.conn_routes[shard_idx][local_id].cmpxchgWeak(current, null, .seq_cst, .seq_cst)) |_| {
                // weak 失败时重试
            } else {
                route = current;
                break;
            }
        }
        if (route) |r| destroyRoute(r);
    }
}
