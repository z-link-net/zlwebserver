//! DecoupledSocketAdapter 控制面实现。
// ============================================================================
// DecoupledSocketAdapter 控制面（Adapter Control）
//
// 自 decouple_adapter.zig 拆分（2026-12-05）：Worker/监听器注册、listen/accept、
// 外联（同步与异步）、事件投递与 owner 管理；函数体逐行原样搬运。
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
const decouple_events = @import("decouple_events.zig");
const swallowed = @import("swallowed.zig");

const HandoffEvent = decouple_queues.HandoffEvent;
const ConnectRequest = decouple_queues.ConnectRequest;
const WriteRequest = decouple_queues.WriteRequest;

pub fn initRuntime() void {
    std.log.debug("DecoupledSocketAdapter.initRuntime ENTRY", .{});
    SocketApiAdapter.initRuntime() catch |err| {
        std.log.warn("SocketApiAdapter.initRuntime failed: {}", .{err});
    };
    std.log.debug("DecoupledSocketAdapter.initRuntime DONE", .{});
}

pub fn registerWorker(config: socket_traits.WorkerConfig) anyerror!u32 {
    std.log.warn("registerWorker: worker_id={} queue_count={} shards_count={}", .{ config.worker_id, decouple_state.zlstack_queue_count, decouple_state.zlstack_shards_count });
    // Plan v2.2: 初始化本 Worker 线程本地的 POSIX epoll 实例并挂载进 ws.epoll_fd
    const posix_epfd = PosixNet.ensureThreadEpoll() catch -1;
    if (posix_epfd >= 0 and comptime @hasDecl(SocketApiAdapter, "mountPosixEpoll")) {
        SocketApiAdapter.mountPosixEpoll(config.worker_id, posix_epfd) catch {
            swallowed.note(.mount_epoll);
        };
    }

    // 解耦模式下只有 worker 0 注册为 IPC worker
    if (config.worker_id >= 1) {
        // 纯业务线程，不绑定硬件队列
        std.log.warn("registerWorker: worker_id={} >= 1, returning 0 (no IPC)", .{config.worker_id});
        return 0;
    }
    std.log.warn("registerWorker: worker_id=0 calling SocketApiAdapter.registerWorker", .{});
    const res = SocketApiAdapter.registerWorker(config) catch |err| {
        std.log.err("registerWorker: SocketApiAdapter.registerWorker FAILED err={any}", .{err});
        return err;
    };
    std.log.warn("registerWorker: worker_id=0 SocketApiAdapter.registerWorker returned queue_id={}", .{res});
    return res;
}

pub fn unregisterWorker(queue_id: u32) void {
    if (queue_id < decouple_state.zlstack_shards_count) {
        SocketApiAdapter.unregisterWorker(queue_id);
    }
}

pub fn listen(port: u16) anyerror!u64 {
    const lid = try SocketApiAdapter.listen(port);
    decouple_state.recordKnownListener(lid);
    return lid;
}

pub fn listenOnAllShards(port: u16) anyerror!u64 {
    const lid = try SocketApiAdapter.listenOnAllShards(port);
    decouple_state.recordKnownListener(lid);
    return lid;
}

pub fn accept(listener_id: u64) anyerror!u64 {
    const q = decouple_route.getListenerQueue(listener_id) orelse return error.BadFd;
    if (q.pop()) |conn_id| {
        return conn_id;
    }
    return error.WouldBlock;
}

pub fn connectWithProto(proto: u8, host: []const u8, port: u16) anyerror!u64 {
    return PosixNet.connectWithProto(proto, host, port);
}

/// 外联连接 owner 选择：无线程绑定时在 1..workers 间轮询，单 worker 时固定 0。
pub fn chooseOutgoingOwner(rr: usize, workers: usize) u16 {
    if (workers > 1) return @intCast(1 + (rr % (workers - 1)));
    return 0;
}

pub fn connect(host: []const u8, port: u16) anyerror!u64 {
    // 连接目标分片按轮询选择
    const shard_idx = decouple_state.next_connect_shard.fetchAdd(1, .monotonic) % decouple_state.zlstack_shards_count;

    var req = ConnectRequest{
        .host = host,
        .port = port,
    };

    const write_req = WriteRequest{
        .conn_id = 0,
        .typ = .connect,
        .connect_req = &req,
    };

    if (!decouple_state.outgoing_write_queues[shard_idx].push(write_req)) {
        return error.NoSpaceLeft;
    }

    while (!req.done.load(.acquire)) {
        _ = std.os.linux.nanosleep(&.{ .sec = 0, .nsec = 1 * 1000 * 1000 }, null);
    }

    if (req.result_err) |err| {
        return err;
    }

    const conn_id = req.result_id orelse return error.Unexpected;

    // 确定该出站连接的 owner worker
    var owner_id: u16 = 0;
    if (decouple_state.tl_worker_id) |w_id| {
        owner_id = w_id;
    } else {
        owner_id = chooseOutgoingOwner(
            decouple_state.round_robin_worker.fetchAdd(1, .monotonic),
            decouple_state.zlwebserver_workers_count,
        );
    }
    decouple_route.setOwner(conn_id, owner_id);
    if (decouple_route.getRoute(conn_id)) |route| {
        route.closed = false;
    }

    return conn_id;
}

/// P2 异步建桥：把外联 conn 的 owner 收编到指定 worker（与同步 connect 完成
/// 后的 setOwner 步骤同效），保证后续事件投递路由正确。
pub fn adoptOutgoingConn(conn_id: u64, owner_worker: u16) void {
    if (socket_traits.HandleCodec.isExplicitPosixFd(conn_id)) {
        PosixNet.adoptOutgoingConn(conn_id, owner_worker);
        return;
    }
    decouple_route.setOwner(conn_id, owner_worker);
    if (decouple_route.getRoute(conn_id)) |route| {
        route.closed = false;
    }
}

/// Plan v2.2 P1.2: 非阻塞外联直接由 Worker 线程发起进入 POSIX 传输层
/// 彻底消除跨线程 IPC 与发夹弯限制，并挂载至本 Worker 的 ws.epoll_fd 统一 Reactor
pub fn connectAsync(req: anytype) !void {
    const posix_epfd = PosixNet.ensureThreadEpoll() catch -1;
    if (posix_epfd >= 0 and comptime @hasDecl(SocketApiAdapter, "mountPosixEpoll")) {
        if (decouple_state.tl_worker_id) |wid| {
            SocketApiAdapter.mountPosixEpoll(wid, posix_epfd) catch {
                swallowed.note(.mount_epoll);
            };
        } else {
            SocketApiAdapter.mountPosixEpoll(0, posix_epfd) catch {
                swallowed.note(.mount_epoll);
            };
        }
    }
    return PosixNet.connectAsync(req);
}

/// Plan v2.2: 驱动本地 POSIX 外联状态机（由 Worker 主循环阶段调用）
pub fn serviceConnects() void {
    PosixNet.serviceConnects();
}

/// Plan v2.2: 重新武装 POSIX 套接字边沿
pub fn rearm(conn_id: u64) void {
    if (socket_traits.HandleCodec.isExplicitPosixFd(conn_id)) {
        PosixNet.rearm(conn_id);
        return;
    }
}

/// Plan v2.2: 半关闭（Half-Close / FIN）
pub fn shutdownWrite(conn_id: u64) anyerror!void {
    if (socket_traits.HandleCodec.isExplicitPosixFd(conn_id)) {
        if (socket_traits.HandleCodec.decodeExplicitPosixFd(conn_id)) |fd| {
            const rc = std.os.linux.shutdown(fd, std.os.linux.SHUT.WR);
            if (std.os.linux.errno(rc) != .SUCCESS) return error.ShutdownFailed;
            return;
        }
        return error.BadFd;
    }
    if (comptime @hasDecl(SocketApiAdapter, "shutdownWrite")) {
        return SocketApiAdapter.shutdownWrite(conn_id);
    }
    return error.NotSupported;
}

pub fn setConnWorker(conn_id: u64, worker_id: u16) void {
    if (socket_traits.HandleCodec.isExplicitPosixFd(conn_id)) return;
    decouple_route.setOwner(conn_id, worker_id);
    if (decouple_route.getRoute(conn_id)) |route| {
        route.closed = false;
        route.owner_worker = worker_id;
    }
    if (comptime @hasDecl(SocketApiAdapter, "setConnWorker")) {
        SocketApiAdapter.setConnWorker(conn_id, worker_id);
    }
}

pub fn getConnWorker(conn_id: u64) ?u16 {
    if (socket_traits.HandleCodec.isExplicitPosixFd(conn_id)) return null;
    if (decouple_route.getOwner(conn_id)) |w| return w;
    if (comptime @hasDecl(SocketApiAdapter, "getConnWorker")) {
        return SocketApiAdapter.getConnWorker(conn_id);
    }
    return null;
}

pub fn pushIncomingEvent(target_worker: usize, ev: socket_traits.SocketEvent) void {
    decouple_events.pushIncomingEvent(target_worker, HandoffEvent{
        .typ = ev.typ,
        .conn_id = ev.conn_id,
        .listener_id = ev.listener_id,
    });
}

pub fn wakeWorker(worker_id: u16) void {
    if (comptime @hasDecl(SocketApiAdapter, "wakeWorker")) {
        SocketApiAdapter.wakeWorker(worker_id);
    }
}

pub fn udpWorkerSubRingHasPending(wid: ?u16) bool {
    if (comptime @hasDecl(SocketApiAdapter, "udpWorkerSubRingHasPending")) {
        return SocketApiAdapter.udpWorkerSubRingHasPending(wid);
    }
    return false;
}

pub fn handoffTakeover(old_pid: i32, port: u16) !u32 {
    if (comptime @hasDecl(SocketApiAdapter, "handoffTakeover")) {
        return SocketApiAdapter.handoffTakeover(old_pid, port);
    }
    return 0;
}
