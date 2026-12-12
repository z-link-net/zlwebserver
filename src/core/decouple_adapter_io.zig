//! DecoupledSocketAdapter 数据面 I/O 实现。
// ============================================================================
// DecoupledSocketAdapter 数据面 I/O（Adapter IO）
//
// 自 decouple_adapter.zig 拆分（2026-12-05）：send/recv/recvZc/close/状态与
// 对端地址查询、TX 缓冲与零拷贝释放、批量发送与事件收割；函数体逐行原样搬运。
// decouple_adapter.zig 保留门面转发，调用方零改动。
// ============================================================================
const std = @import("std");
const socket_traits = @import("zlcore").traits.socket;
const zlcore = @import("zlcore");
const SocketApiAdapter = zlcore.impl.socket;
const PosixNet = zlcore.impl.posix_socket;
const decouple_queues = @import("decouple_queues.zig");
const decouple_state = @import("decouple_state.zig");
const decouple_route = @import("decouple_route.zig");
const swallowed = @import("swallowed.zig");

const OutgoingBuffer = decouple_queues.OutgoingBuffer;
pub const ZcBuffer = SocketApiAdapter.ZcBuffer;
pub const ConnState = SocketApiAdapter.ConnState;

fn zcTxEnabled() bool {
    return decouple_state.zero_copy_tx;
}

pub fn send(conn_id: u64, buf: []const u8) anyerror!usize {
    // Plan v2.2: 双模句柄显式分发（上游 POSIX vs 下游 AF_XDP/SHM）
    if (socket_traits.HandleCodec.isExplicitPosixFd(conn_id)) {
        return PosixNet.send(conn_id, buf);
    }
    // 历史任务15: ZLSTACK_ZC_TX=1 时优先使用直接 UMEM 借出零拷贝发送
    //（sendLent 内部懒加载 UMEM 共享映射，失败自动回退拷贝路径）。
    if (zcTxEnabled()) {
        return SocketApiAdapter.sendLent(conn_id, buf) catch |err| {
            if (err != error.WouldBlock) return err;
            return SocketApiAdapter.send(conn_id, buf);
        };
    }
    return try SocketApiAdapter.send(conn_id, buf);
}

pub fn flushPendingTxNotify() void {
    if (comptime @hasDecl(SocketApiAdapter, "flushPendingTxNotify")) {
        SocketApiAdapter.flushPendingTxNotify();
    }
}

pub fn recv(conn_id: u64, out: []u8) anyerror!usize {
    // Plan v2.2: 双模句柄显式分发（上游 POSIX vs 下游 AF_XDP/SHM）
    if (socket_traits.HandleCodec.isExplicitPosixFd(conn_id)) {
        return PosixNet.recv(conn_id, out);
    }
    if (decouple_route.peekRoute(conn_id)) |route| {
        if (route.closed) return error.BadFd;

        var data: []const u8 = undefined;
        var is_copied = true;
        var handle_to_release: ?*anyopaque = null;

        if (route.leftover) |l| {
            data = l;
            route.leftover = null;
        } else {
            if (route.incoming_queue.pop()) |item| {
                switch (item) {
                    .copied => |v| {
                        data = v;
                        is_copied = true;
                    },
                    .zero_copy => |v| {
                        data = v.data;
                        is_copied = false;
                        handle_to_release = v.handle;
                    },
                }
            } else {
                return SocketApiAdapter.recv(conn_id, out) catch |err| {
                    if (err == error.WouldBlock) return error.WouldBlock;
                    return err;
                };
            }
        }

        const copy_len = @min(out.len, data.len);
        @memcpy(out[0..copy_len], data[0..copy_len]);

        if (copy_len < data.len) {
            route.leftover = try decouple_state.g_allocator.dupe(u8, data[copy_len..]);
            if (is_copied) {
                decouple_state.g_allocator.free(data);
            } else {
                if (handle_to_release) |h| {
                    SocketApiAdapter.releaseZcBuffer(h);
                }
            }
        } else {
            if (is_copied) {
                decouple_state.g_allocator.free(data);
            } else {
                if (handle_to_release) |h| {
                    SocketApiAdapter.releaseZcBuffer(h);
                }
            }
        }

        return copy_len;
    }

    // P0-FALLBACK: 若未命中本地路由（如晚接受连接），直接从 SocketApiAdapter 读取
    return SocketApiAdapter.recv(conn_id, out) catch |err| {
        if (err == error.WouldBlock) return error.WouldBlock;
        return err;
    };
}

pub fn recvZc(conn_id: u64) anyerror!ZcBuffer {
    if (socket_traits.HandleCodec.isExplicitPosixFd(conn_id)) {
        return error.NotSupported;
    }
    if (decouple_route.peekRoute(conn_id)) |route| {
        if (route.closed) return error.BadFd;

        if (route.leftover != null) {
            return error.NotSupported;
        }

        if (route.incoming_queue.pop()) |item| {
            switch (item) {
                .copied => |v| {
                    route.leftover = v;
                    return error.NotSupported;
                },
                .zero_copy => |v| {
                    return ZcBuffer{
                        .data = v.data,
                        .handle = v.handle,
                    };
                },
            }
        } else {
            return SocketApiAdapter.recvZcTcp(conn_id);
        }
    }

    // P0-FALLBACK: 若未命中本地路由，直接从 SocketApiAdapter 零拷贝读取
    return SocketApiAdapter.recvZcTcp(conn_id);
}

pub inline fn allocTxBuffer() ?[]u8 {
    if (comptime @hasDecl(SocketApiAdapter, "allocTxBuffer")) {
        return SocketApiAdapter.allocTxBuffer();
    }
    return null;
}

pub inline fn releaseTxBuffer(slice: []u8) void {
    if (comptime @hasDecl(SocketApiAdapter, "releaseTxBuffer")) {
        SocketApiAdapter.releaseTxBuffer(slice);
    }
}

pub inline fn udpAllocTxBuffer() ?[]u8 {
    return allocTxBuffer();
}

pub inline fn udpReleaseTxBuffer(slice: []u8) void {
    releaseTxBuffer(slice);
}

pub fn configureShmMagazine(capacity: usize, refill: usize) void {
    if (comptime @hasDecl(SocketApiAdapter, "configureShmMagazine")) {
        SocketApiAdapter.configureShmMagazine(capacity, refill);
    }
}

pub fn releaseZcBuffer(handle: *anyopaque) void {
    // SHM 缓冲区释放只触及共享原子引用计数/空闲栈
    // 状态，不依赖 AF_XDP 线程局部数据，因此业务
    // worker 必须在解析完请求后立即归还所有权。
    SocketApiAdapter.releaseZcBuffer(handle);
}

pub fn close(conn_id: u64) anyerror!void {
    // Plan v2.2: 双模句柄显式分发（上游 POSIX vs 下游 AF_XDP/SHM）
    if (socket_traits.HandleCodec.isExplicitPosixFd(conn_id)) {
        return PosixNet.close(conn_id);
    }
    const route = decouple_route.getRoute(conn_id);
    if (route) |r| {
        r.closed = true;
    }
    _ = SocketApiAdapter.close(conn_id) catch {
        swallowed.note(.close_adapter);
    };
    decouple_route.clearRoute(conn_id);
}

pub fn getStateById(conn_id: u64) ConnState {
    if (socket_traits.HandleCodec.isExplicitPosixFd(conn_id)) {
        return .connected;
    }
    const route = decouple_route.getRoute(conn_id);
    if (route) |r| {
        if (r.closed) return .closed;
    }
    return SocketApiAdapter.getStateById(conn_id);
}

pub fn peerAddr(conn_id: u64) ?socket_traits.PeerAddr {
    if (socket_traits.HandleCodec.isExplicitPosixFd(conn_id)) {
        return PosixNet.peerAddr(conn_id);
    }
    if (comptime @hasDecl(SocketApiAdapter, "peerAddr")) {
        return SocketApiAdapter.peerAddr(conn_id);
    }
    return null;
}

/// 发送进度：complete=false 时 item 携带更新后的偏移，供剩余部分继续发送。
pub const SendProgress = struct {
    item: OutgoingBuffer,
    complete: bool,
};

pub fn advanceOutgoing(item: OutgoingBuffer, sent: usize) SendProgress {
    const next_off = item.off + sent;
    if (next_off >= item.data.len) return .{ .item = item, .complete = true };
    return .{ .item = .{ .data = item.data, .off = next_off }, .complete = false };
}

pub fn sendBatchMulti(reqs: []const socket_traits.SendRequest) anyerror!usize {
    // 将批量边界一路保留到选定的后端。
    // 后端负责 prefix/WouldBlock 契约，并可摊销
    // SHM 分配、连接加锁与唤醒写入。若在此回退到
    // send()，会把已构建的 worker 批次重新序列化为
    // 每次调用一个描述符，使服务端批量路径变冷。
    return SocketApiAdapter.sendBatchMulti(reqs);
}

pub fn globalStageStats() *SocketApiAdapter.StageStats {
    return SocketApiAdapter.globalStageStats();
}

pub fn driveOnce() anyerror!usize {
    return 0;
}

pub fn driveAndPublish() anyerror!usize {
    return 0;
}

pub fn driveAndPublishOn(worker_id: u16) anyerror!usize {
    _ = worker_id;
    return 0;
}

fn popIncomingEvent(worker_id: u16) ?socket_traits.SocketEvent {
    if (decouple_state.incoming_event_queues[worker_id].pop()) |ev| {
        _ = decouple_state.event_path_diag.incoming_pops.fetchAdd(1, .monotonic);
        if (worker_id < decouple_state.worker_event_diag.len) {
            _ = decouple_state.worker_event_diag[worker_id].incoming_pops.fetchAdd(1, .monotonic);
        }
        return socket_traits.SocketEvent{
            .typ = ev.typ,
            .conn_id = ev.conn_id,
            .listener_id = ev.listener_id,
        };
    }
    return null;
}

pub noinline fn reapOn(worker_id: u16) ?socket_traits.SocketEvent {
    if (popIncomingEvent(worker_id)) |ev| return ev;
    return PosixNet.reapOn(worker_id);
}

pub noinline fn reapOnBatch(worker_id: u16, out: []socket_traits.SocketEvent) usize {
    if (out.len == 0) return 0;
    var count: usize = 0;
    while (count < out.len) {
        out[count] = popIncomingEvent(worker_id) orelse break;
        count += 1;
    }
    if (count < out.len) {
        count += PosixNet.reapOnBatch(worker_id, out[count..]);
    }
    return count;
}
