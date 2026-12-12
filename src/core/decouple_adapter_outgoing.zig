//! DecoupledSocketAdapter 出站队列推进。
// ============================================================================
// DecoupledSocketAdapter 出站队列推进（Adapter Outgoing）
//
// 自 decouple_adapter_dispatch.zig 拆分（2026-12-05）：按 shard 消费
// outgoing_write_queues（send/close/release_zc/connect），以及单路由
// leftover + 队列续发。函数体逐行原样搬运，dispatch 保留门面转发。
// ============================================================================
const std = @import("std");
const zlcore = @import("zlcore");
const SocketApiAdapter = zlcore.impl.socket;
const PosixNet = zlcore.impl.posix_socket;
const decouple_queues = @import("decouple_queues.zig");
const decouple_state = @import("decouple_state.zig");
const decouple_route = @import("decouple_route.zig");
const decouple_events = @import("decouple_events.zig");
const swallowed = @import("swallowed.zig");
const io = @import("decouple_adapter_io.zig");

const OutgoingBuffer = decouple_queues.OutgoingBuffer;
const ConnRoute = decouple_queues.ConnRoute;

/// 3. 处理当前 Shard 的待处理队列与出站队列。
pub fn drainOutgoingQueues(shard_idx: u16) void {
    decouple_events.drainPendingEvents(shard_idx);
    if (shard_idx < decouple_state.outgoing_write_queues.len) {
        var outgoing_budget: usize = decouple_state.control_outgoing_budget;
        while (outgoing_budget > 0) {
            const req = decouple_state.outgoing_write_queues[shard_idx].pop() orelse break;
            outgoing_budget -= 1;
            switch (req.typ) {
                .send => {
                    if (decouple_route.peekRoute(req.conn_id)) |route| {
                        flushRouteOutgoing(req.conn_id, route);
                    }
                },
                .close => {
                    _ = SocketApiAdapter.close(req.conn_id) catch {
                        swallowed.note(.close_adapter);
                    };
                    decouple_route.clearRoute(req.conn_id);
                },
                .release_zc => {
                    if (req.handle) |h| {
                        SocketApiAdapter.releaseZcBuffer(h);
                    }
                },
                .connect => {
                    if (req.connect_req) |creq| {
                        if (creq.cancelled.load(.acquire)) {
                            // P2：发起方已放弃，不再外联，仅完成写回协议。
                            creq.result_err = error.BridgePeerGone;
                        } else {
                            if (comptime @hasDecl(SocketApiAdapter, "connectWithProto")) {
                                if (SocketApiAdapter.connectWithProto(creq.proto, creq.host, creq.port)) |conn_id| {
                                    creq.result_id = conn_id;
                                } else |err| {
                                    creq.result_err = err;
                                }
                            } else if (comptime @hasDecl(SocketApiAdapter, "connect")) {
                                if (SocketApiAdapter.connect(creq.host, creq.port)) |conn_id| {
                                    creq.result_id = conn_id;
                                } else |err| {
                                    creq.result_err = err;
                                }
                            } else {
                                if (PosixNet.connectWithProto(creq.proto, creq.host, creq.port)) |conn_id| {
                                    creq.result_id = conn_id;
                                } else |err| {
                                    creq.result_err = err;
                                }
                            }
                        }
                        creq.done.store(true, .release);
                    }
                },
            }
        }
    }
}

pub fn flushRouteOutgoing(conn_id: u64, route: *ConnRoute) void {
    if (route.closed) return;
    while (true) {
        var item: OutgoingBuffer = undefined;
        if (route.leftover_send) |ls| {
            item = ls;
            decouple_route.setLeftoverSend(route, null);
        } else if (route.outgoing_queue.pop()) |val| {
            item = val;
        } else {
            break;
        }

        const n = SocketApiAdapter.send(conn_id, item.data[item.off..]) catch |err| switch (err) {
            error.WouldBlock => {
                decouple_route.setLeftoverSend(route, item);
                break;
            },
            else => {
                decouple_state.g_allocator.free(item.data);
                _ = SocketApiAdapter.close(conn_id) catch {
                    swallowed.note(.close_adapter);
                };
                decouple_route.clearRoute(conn_id);
                break;
            },
        };
        const progress = io.advanceOutgoing(item, n);
        if (!progress.complete) {
            decouple_route.setLeftoverSend(route, progress.item);
            break;
        }
        decouple_state.g_allocator.free(item.data);
    }
}
