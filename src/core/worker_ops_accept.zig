//! Worker 接入与连接建立操作群。
// ============================================================================
// Worker 接入与连接建立操作群 (Accept / Connection-Establishment Ops)
//
// Phase 2 拆分（2026-10-29）：自 core/worker.zig 的 Worker(Net) 结构体内
// 外提「accept_ready 事件处理 / connected 完成 / 新连接接受与上下文装配」职责，
// 函数体逐行原样搬运，仅做机械改写：`self: *Self` → `self: anytype`（类型由
// 调用方推导）；每个函数增加 `comptime Net: type` 首参。worker.zig 文件级符号
// targetWorkerForAcceptedConnWithNet 改为直接引用 accept_dispatch.zig，
// onConnTimeout 通过 `@TypeOf(self.*)` 取静态方法。
// worker.zig 内保留同名 pub 薄转发，调用图与对外 API 不变。
//
// 依赖方向：worker.zig → 本模块单向依赖，避免 worker ⇄ 操作群的循环 import。
// ============================================================================

const std = @import("std");
const socket_traits = @import("zlcore").traits.socket;
const build_options = @import("build_options");
const shared = @import("shared_state.zig");
const accept_dispatch = @import("accept_dispatch.zig");
const ctx_mod = @import("../pipeline/context.zig");
const server_context = @import("server_context.zig");
const pl = @import("../pipeline/pipeline.zig");
const tls_engine_mod = @import("../protocol/tls/tls_engine.zig");
const time_util = @import("../utils/time.zig");
const swallowed = @import("swallowed.zig");

pub fn handleAcceptReadyEvent(comptime Net: type, self: anytype, ev: socket_traits.SocketEvent) void {
    if (comptime !(build_options.http1 or build_options.http2)) return;
    if (shared.global_state.draining.load(.acquire)) return;

    if (ev.conn_id) |new_conn_id| {
        // decouple 模式下 accept_ready 已经携带了已接受的 conn_id，
        // 这里直接建立本地上下文，避免再次 Net.accept() 抢空 listener 队列。
        std.log.debug("[WORKER_DIAG] Worker {} got accept_ready conn={any}", .{ self.cpu_id, new_conn_id });
        self.acceptNewConnection(new_conn_id) catch |err| {
            swallowed.closeQuiet(Net, new_conn_id);
            std.log.warn("[Worker {}] acceptNewConnection failed: {}", .{ self.cpu_id, err });
            return;
        };
        return;
    }

    const l_id = ev.listener_id orelse 0;

    const latch = &accept_dispatch.g_accept_latch[accept_dispatch.acceptLatchIdx(l_id)];
    if (latch.cmpxchgStrong(false, true, .acquire, .monotonic) != null) {
        return;
    }
    defer latch.store(false, .release);

    var batch_buf: [64]u64 = undefined;
    while (true) {
        if (comptime @hasDecl(Net, "acceptBatch")) {
            const count = Net.acceptBatch(l_id, batch_buf.len, &batch_buf) catch |err| switch (err) {
                error.WouldBlock => break,
                else => {
                    std.log.err("[Worker {}] Net.acceptBatch error: {}", .{ self.cpu_id, err });
                    break;
                },
            };
            if (count == 0) break;
            for (batch_buf[0..count]) |new_conn_id| {
                dispatchAcceptedBatchConn(Net, self, new_conn_id);
            }
        } else {
            const new_conn_id = (if (comptime @hasDecl(Net, "acceptOn"))
                Net.acceptOn(l_id, @intCast(self.cpu_id))
            else
                Net.accept(l_id)) catch |err| switch (err) {
                error.WouldBlock => {
                    break;
                },
                else => {
                    std.log.err("[Worker {}] Net.accept error: {}", .{ self.cpu_id, err });
                    break;
                },
            };
            dispatchAcceptedConn(Net, self, new_conn_id);
        }
    }
}

/// 批量 accept 结果分发：跨 Worker 走 task_queue，本地直接建上下文。
fn dispatchAcceptedBatchConn(comptime Net: type, self: anytype, new_conn_id: u64) void {
    if (shared.global_state.workers.len > 0) {
        const target_worker_idx = accept_dispatch.targetWorkerForAcceptedConnWithNet(Net, new_conn_id, self.cpu_id, shared.global_state.workers.len);
        std.log.debug("[TLS_DBG] Worker {} acceptBatch got conn={} target_idx={}", .{ self.cpu_id, new_conn_id, target_worker_idx });
        const target_worker_opaque = shared.global_state.workers[target_worker_idx];
        const target_worker: @TypeOf(self) = @ptrCast(@alignCast(target_worker_opaque));
        if (target_worker.cpu_id != self.cpu_id) {
            if (comptime @hasDecl(Net, "setConnWorker")) {
                Net.setConnWorker(new_conn_id, @intCast(target_worker.cpu_id));
            }
            if (!target_worker.task_queue.push(new_conn_id)) {
                _ = shared.global_state.task_queue_enqueue_failed.fetchAdd(1, .monotonic);
                swallowed.closeQuiet(Net, new_conn_id);
                std.log.warn("[Worker {}] task_queue push failed, dropping conn={}", .{ self.cpu_id, new_conn_id });
            } else {
                if (comptime @hasDecl(Net, "wakeWorker")) {
                    Net.wakeWorker(@intCast(target_worker.cpu_id));
                }
            }
        } else {
            self.acceptNewConnection(new_conn_id) catch |err| {
                swallowed.closeQuiet(Net, new_conn_id);
                std.log.warn("[Worker {}] acceptNewConnection failed: {}", .{ self.cpu_id, err });
            };
        }
    } else {
        self.acceptNewConnection(new_conn_id) catch |err| {
            swallowed.closeQuiet(Net, new_conn_id);
            std.log.warn("[Worker {}] acceptNewConnection failed: {}", .{ self.cpu_id, err });
        };
    }
}

/// 单次 accept 结果分发：跨 Worker 走 task_queue，本地直接建上下文。
fn dispatchAcceptedConn(comptime Net: type, self: anytype, new_conn_id: u64) void {
    if (shared.global_state.workers.len > 0) {
        const target_worker_idx = accept_dispatch.targetWorkerForAcceptedConnWithNet(Net, new_conn_id, self.cpu_id, shared.global_state.workers.len);
        const target_worker_opaque = shared.global_state.workers[target_worker_idx];
        const target_worker: @TypeOf(self) = @ptrCast(@alignCast(target_worker_opaque));
        if (target_worker.cpu_id != self.cpu_id) {
            if (comptime @hasDecl(Net, "setConnWorker")) {
                Net.setConnWorker(new_conn_id, @intCast(target_worker.cpu_id));
            }
            // 跨 Worker 分配：通过 task_queue 移交
            if (!target_worker.task_queue.push(new_conn_id)) {
                _ = shared.global_state.task_queue_enqueue_failed.fetchAdd(1, .monotonic);
                swallowed.closeQuiet(Net, new_conn_id);
                std.log.warn("[Worker {}] task_queue push failed, dropping conn={}", .{ self.cpu_id, new_conn_id });
            } else {
                if (comptime @hasDecl(Net, "wakeWorker")) {
                    Net.wakeWorker(@intCast(target_worker.cpu_id));
                }
            }
        } else {
            // 本地 Worker：直接接受并分配上下文
            self.acceptNewConnection(new_conn_id) catch |err| {
                std.log.warn("[Worker {}] acceptNewConnection failed: {}", .{ self.cpu_id, err });
            };
        }
    } else {
        self.acceptNewConnection(new_conn_id) catch |err| {
            std.log.warn("[Worker {}] acceptNewConnection failed: {}", .{ self.cpu_id, err });
        };
    }
}

/// 处理 connected 完成事件：更新已有连接的活跃时间，或对新连接执行接受
pub fn handleConnectedCompletion(comptime Net: type, self: anytype, conn_id: u64, listener_id: ?u64, now: i128) !void {
    _ = listener_id;
    // 场景 1: 连接已存在于 conn_map（如晚接受场景），只需更新活跃时间
    if (self.conn_map.get(conn_id)) |ctx| {
        ctx.last_active = now;
        std.log.debug("[LIFECYCLE] conn={} connected existing_ctx=1", .{conn_id});
        return;
    }

    // 场景 2: 新连接，根据分配策略决定由哪个 Worker 接管
    if (shared.global_state.workers.len > 0) {
        const target_worker_idx = accept_dispatch.targetWorkerForAcceptedConnWithNet(Net, conn_id, self.cpu_id, shared.global_state.workers.len);
        const target_worker_opaque = shared.global_state.workers[target_worker_idx];
        const target_worker: @TypeOf(self) = @ptrCast(@alignCast(target_worker_opaque));
        if (target_worker.cpu_id == self.cpu_id) {
            // 目标就是当前 Worker，直接接受
            try self.acceptNewConnection(conn_id);
            if (self.conn_map.get(conn_id)) |ctx| {
                ctx.last_active = now;
            }
            std.log.debug("[LIFECYCLE] conn={} connected existing_ctx=0", .{conn_id});
        } else {
            // 目标为其他 Worker，通过 task_queue 移交
            if (!target_worker.task_queue.push(conn_id)) {
                _ = shared.global_state.task_queue_enqueue_failed.fetchAdd(1, .monotonic);
                swallowed.closeQuiet(Net, conn_id);
                std.log.warn("[Worker {}] task_queue push failed (target={}), dropping conn={}", .{ self.cpu_id, target_worker.cpu_id, conn_id });
            } else {
                if (comptime @hasDecl(Net, "wakeWorker")) {
                    Net.wakeWorker(@intCast(target_worker.cpu_id));
                }
            }
        }
    } else {
        try self.acceptNewConnection(conn_id);
        if (self.conn_map.get(conn_id)) |ctx| {
            ctx.last_active = now;
        }
        std.log.debug("[LIFECYCLE] conn={} connected existing_ctx=0", .{conn_id});
    }
}

/// 接受新连接：从缓冲区池分配 RX/TX 缓冲区，创建 RequestContext
pub fn acceptNewConnection(comptime Net: type, self: anytype, id: u64) !void {
    if (comptime @hasDecl(Net, "setConnWorker")) {
        Net.setConnWorker(id, @intCast(self.cpu_id));
    }
    if (self.conn_map.contains(id)) {
        std.log.debug("[Worker {}] acceptNewConnection: conn={} already exists in conn_map, skipping", .{ self.cpu_id, id });
        return;
    }
    const ctx = try registerConnContext(Net, self, id);
    driveFirstPacket(Net, self, id, ctx);
}

/// 分配 RX/TX 缓冲区、装配并登记连接上下文（conn_map / 定时器 / 全局计数）。
pub fn registerConnContext(comptime Net: type, self: anytype, id: u64) !*ctx_mod.RequestContext {
    if (self.hot.active_tcp_conns >= self.max_conns_per_worker) {
        std.log.debug("[Worker {}] backpressure: conn_map full ({}/{}), dropping accept conn={}", .{ self.cpu_id, self.hot.active_tcp_conns, self.max_conns_per_worker, id });
        swallowed.closeQuiet(Net, id);
        return error.ConnectionReset;
    }

    const rx_buf = self.rx_pool.acquire() orelse {
        swallowed.closeQuiet(Net, id);
        return error.OutOfMemory;
    };
    errdefer self.rx_pool.release(rx_buf);

    const tx_buf = self.tx_pool.acquire() orelse {
        swallowed.closeQuiet(Net, id);
        return error.OutOfMemory;
    };
    errdefer self.tx_pool.release(tx_buf);

    const ctx = self.allocator.create(ctx_mod.RequestContext) catch |err| {
        swallowed.closeQuiet(Net, id);
        return err;
    };
    errdefer self.allocator.destroy(ctx);

    ctx.* = .{
        .id = id,
        .arena = std.heap.ArenaAllocator.init(self.allocator),
        .conn_gpa = self.allocator,
        .rx_buffer = rx_buf,
        .tx_buffer = tx_buf,
        .tx_full = tx_buf,
        .last_active = @as(i128, @intCast(time_util.nanoTimestamp())),
        .max_keepalive_requests = self.keepalive_max_requests,
        .server_ctx = if (@hasField(@TypeOf(self.*), "server_ctx")) self.server_ctx else &server_context.global,
    };
    ctx.state = .ReadRxBuffer;

    // WAF L3/L4：取对端地址（每连接至多一次，非数据面热路径）。peerAddr 为
    // 后端“可选能力方法”（不入 isSocketApi），故 comptime 守卫；zlstack 后端在
    // daemon 协商 peer passthrough v2 后返回 IPv4，旧 daemon/IPv6 仍为 null →
    // peer_known=false → 上层按“身份未知”策略处理。
    if (comptime @hasDecl(Net, "peerAddr")) {
        if (Net.peerAddr(id)) |peer| {
            if (peer.family == 10) {
                ctx.peer_ip6 = peer.ip6;
                ctx.peer_is_v6 = true;
            } else {
                ctx.peer_ip4 = peer.ip4;
                ctx.peer_is_v6 = false;
            }
            ctx.peer_port = peer.port;
            ctx.peer_known = true;
        }
    }
    // 每 Worker 独立的有界内存代理缓存句柄（仅在实例支持时注入）。
    if (@hasField(@TypeOf(self.*), "proxy_cache")) {
        if (self.proxy_cache) |pc| ctx.proxy_cache = @ptrCast(pc);
    }

    self.conn_map.put(id, ctx) catch |err| {
        ctx.arena.deinit();
        swallowed.closeQuiet(Net, id);
        return err;
    };
    self.hot.active_tcp_conns += 1;
    errdefer {
        if (self.conn_map.remove(id)) self.hot.active_tcp_conns -|= 1;
    }

    // 接入分层时间轮（O(1) 增删与级联）
    ctx.worker_ptr = self;
    const deadline_ms = @as(u64, @intCast(@max(0, @divFloor(ctx.last_active + self.idle_timeout_ns, std.time.ns_per_ms))));
    ctx.timer_node = .{
        .expires = deadline_ms,
        .action = @TypeOf(self.*).onConnTimeout,
        .ctx = ctx,
    };
    self.timer_wheel.add(&ctx.timer_node);

    _ = shared.global_state.active_conns.fetchAdd(1, .monotonic);
    _ = shared.global_state.accept_contexts.fetchAdd(1, .monotonic);
    _ = shared.global_state.connections_created.fetchAdd(1, .monotonic);
    std.log.debug("[LIFECYCLE] conn={} context_created keepalive_max={} idle_timeout_ns={}", .{ id, ctx.max_keepalive_requests, self.idle_timeout_ns });
    return ctx;
}

/// P0-PERF / ZERO-LATENCY: 首包可能随 accept 到达并已在 conn.rx_descs 中。
/// 立即驱动一次 pipeline，若已收到请求则立即解析响应并进入发送队列。
/// 注意：若是上游出站代理连接（ExplicitPosixFd），并非客户端入站，跳过首包解析。
fn driveFirstPacket(comptime Net: type, self: anytype, id: u64, ctx: *ctx_mod.RequestContext) void {
    if (socket_traits.HandleCodec.isExplicitPosixFd(id)) return;

    _ = self.path_diag.pipeline_calls.fetchAdd(1, .monotonic);
    pl.step(Net, ctx) catch |err| {
        _ = self.path_diag.pipeline_errors.fetchAdd(1, .monotonic);
        std.log.err("acceptNewConnection pipeline error conn={}: {}", .{ id, err });
        ctx.close_reason = .pipeline_error;
        self.closeConnection(id);
        return;
    };
    std.log.debug("[WORKER_DIAG] Worker {} acceptNewConnection conn={} state={any}", .{ self.cpu_id, id, ctx.state });
    if (ctx.state == .ProxyConnecting and !ctx.proxy_started) {
        // P4: 请求随 accept 首包到达、pipeline 已判为代理 → 立即发起异步建桥。
        // 否则此 accept 快路径漏过 onProxyIntent（原仅在 recv_ready 分支触发），
        // 连接会停在 .ProxyConnecting 悬挂直到超时（无回源、无 502）。
        self.onProxyIntent(id, ctx);
        return;
    }
    if (ctx.state == .WriteTxBuffer) {
        if (isTlsConn(ctx, id)) {
            driveFirstPacketTls(Net, self, id, ctx);
            return;
        }
        self.local_stats.stage_enqueue_tx += 1;
        self.enqueueSend(id);
        if (self.send_queue.count() >= 32) {
            self.flushSendQueue();
        }
    }
    if (ctx.state == .Close) {
        _ = self.path_diag.pipeline_closes.fetchAdd(1, .monotonic);
        self.closeConnection(id);
    }
}

/// 首包已进入 TLS 写路径：完成加密发送，并处理随握手捎带的下一批数据。
fn driveFirstPacketTls(comptime Net: type, self: anytype, id: u64, ctx: *ctx_mod.RequestContext) void {
    pl.step(Net, ctx) catch |err| {
        _ = self.path_diag.pipeline_errors.fetchAdd(1, .monotonic);
        std.log.err("acceptNewConnection TLS Write error conn={}: {any}", .{ id, err });
        ctx.close_reason = .pipeline_error;
        self.closeConnection(id);
        return;
    };
    if (comptime @hasDecl(Net, "flushPendingTxNotify")) {
        Net.flushPendingTxNotify();
    }
    if (ctx.state == .Close) {
        _ = self.path_diag.pipeline_closes.fetchAdd(1, .monotonic);
        self.closeConnection(id);
        return;
    }
    if (ctx.state == .ReadRxBuffer) {
        // 立即尝试抽干接收缓冲（针对客户端随 TLS 握手捎带发来的 Preface/请求）
        pl.step(Net, ctx) catch |err| {
            _ = self.path_diag.pipeline_errors.fetchAdd(1, .monotonic);
            std.log.err("acceptNewConnection TLS post-write Read error conn={}: {any}", .{ id, err });
            ctx.close_reason = .pipeline_error;
            self.closeConnection(id);
            return;
        };
        if (ctx.state == .WriteTxBuffer) {
            pl.step(Net, ctx) catch |err| {
                _ = self.path_diag.pipeline_errors.fetchAdd(1, .monotonic);
                std.log.err("acceptNewConnection TLS secondary Write error conn={}: {any}", .{ id, err });
                ctx.close_reason = .pipeline_error;
                self.closeConnection(id);
                return;
            };
            if (comptime @hasDecl(Net, "flushPendingTxNotify")) {
                Net.flushPendingTxNotify();
            }
        }
    }
    if (ctx.state == .Close) {
        _ = self.path_diag.pipeline_closes.fetchAdd(1, .monotonic);
        self.closeConnection(id);
    }
}

/// TLS 连接判定（上下文标记或 TLS 引擎登记，首次探测后缓存结果）。
pub fn isTlsConn(ctx: *ctx_mod.RequestContext, id: u64) bool {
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
