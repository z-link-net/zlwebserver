//! Worker 发送队列操作群。
// ============================================================================
// Worker 发送队列操作群 (Send Queue Ops)
//
// Phase 2 拆分（2026-10-29）：自 core/worker.zig 的 Worker(Net) 结构体内
// 外提「批量发送」职责，函数体逐行原样搬运，仅做机械改写：
//   - `self: *Self` → `self: anytype`（类型由调用方推导）；
//   - 需要 Net 的方法增加 `comptime Net: type` 首参（原为 Worker() 的捕获参数）；
//   - worker.zig 文件级符号（如 bridgeForward）改为直接引用其叶子模块。
// worker.zig 内保留同名薄转发方法，对外 API 与 worker_test.zig 调用完全不变。
//
// 依赖方向：worker.zig → 本模块单向依赖。self 采用 anytype 由调用方传入，
// 本模块不 import worker.zig，避免 worker ⇄ 操作群的循环 import。
// ============================================================================

const std = @import("std");
const worker_bridge = @import("worker_bridge.zig");
const ctx_mod = @import("../pipeline/context.zig");
const pl = @import("../pipeline/pipeline.zig");
const metrics = @import("../filter/metrics.zig");
const h2_frames = @import("../protocol/http2/session_frames.zig");
const tls_engine_mod = @import("../protocol/tls/tls_engine.zig");
const time_util = @import("../utils/time.zig");
const trace = @import("trace.zig");

/// 将连接加入发送队列（标记 tx_queued 防重复入队）
pub fn enqueueSend(comptime Net: type, self: anytype, id: u64) void {
    _ = Net;
    if (self.conn_map.get(id)) |ctx| {
        if (!ctx.tx_queued) {
            if (self.send_queue.push(id)) {
                ctx.tx_queued = true;
            }
        }
    }
}

/// 后端单次发送容量。sendBatchMulti 只能按"成功条数"返回，无法表达
/// 部分写，因此每条请求都要裁到后端容量以内（zlstack 为 SHM buffer）。
pub inline fn sendPayloadCap(comptime Net: type) usize {
    if (comptime @hasDecl(Net, "maxSendPayload")) {
        return @max(@as(usize, 1), Net.maxSendPayload());
    }
    return std.math.maxInt(usize);
}

/// 批量刷新发送队列：合并多个发送请求，调用 Net.sendBatchMulti 批量发送
pub fn flushSendQueue(comptime Net: type, self: anytype) void {
    if (self.send_queue.count() == 0) return;

    const count = buildFlushRequests(Net, self);
    if (count == 0) return;

    const sent_reqs = sendFlushBatch(Net, self, count) orelse return;
    updateFlushedContexts(Net, self, sent_reqs);
}

/// 出队所有待发送连接并构造批量发送请求，返回请求条数。
pub fn buildFlushRequests(comptime Net: type, self: anytype) usize {
    var count: usize = 0;

    // 出队所有待发送的连接，构造批量发送请求
    while (self.send_queue.pop()) |id| {
        const ctx = self.conn_map.get(id) orelse continue;
        ctx.tx_queued = false;
        if (ctx.state != .WriteTxBuffer) continue;
        if (ctx.is_tls) continue;

        // 情况 1: 还有 tx_buffer 数据未发送完
        if (ctx.tx_off == 0 and ctx.tx_len > 0) {
            appendPipelinedResponses(Net, self, ctx) catch |err| {
                std.log.err("Pipelining 攒批失败 conn={}: {}", .{ ctx.id, err });
                ctx.close_reason = .pipeline_error;
                self.closeConnection(ctx.id);
                continue;
            };
        }
        if (ctx.tx_off < ctx.tx_len) {
            const end = ctx.tx_off + @min(ctx.tx_len - ctx.tx_off, sendPayloadCap(Net));
            self.flush_reqs[count] = .{
                .conn_id = ctx.id,
                .buf = ctx.tx_buffer[ctx.tx_off..end],
            };
            self.flush_ctxs[count] = ctx;
            count += 1;
            if (count == self.flush_reqs.len) break;
            continue;
        }

        // 情况 2: 头部已发完，明文 h1 且已附带 sendfile 源 fd → 零拷贝发文件体
        if (ctx.tx_file_fd >= 0 and comptime @hasDecl(Net, "sendFile")) {
            const remaining = if (ctx.tx_file_off < ctx.tx_file_data.len) ctx.tx_file_data.len - ctx.tx_file_off else 0;
            if (remaining == 0) {
                ctx.closeTxFile();
                finishFlushedResponse(Net, self, ctx);
                continue;
            }
            const sent = Net.sendFile(ctx.id, ctx.tx_file_fd, &ctx.tx_file_off, remaining) catch |err| switch (err) {
                error.WouldBlock => {
                    self.enqueueSend(ctx.id);
                    continue;
                },
                else => {
                    ctx.closeTxFile();
                    ctx.close_reason = .pipeline_error;
                    self.closeConnection(ctx.id);
                    continue;
                },
            };
            if (sent == 0) {
                ctx.closeTxFile();
                ctx.close_reason = .pipeline_error;
                self.closeConnection(ctx.id);
            } else if (ctx.tx_file_off >= ctx.tx_file_data.len) {
                ctx.closeTxFile();
                finishFlushedResponse(Net, self, ctx);
            } else {
                self.local_stats.response_partial_send += 1;
                self.enqueueSend(ctx.id);
            }
            continue;
        }

        // 情况 3: 还有文件数据（sendfile）未发送完
        if (ctx.tx_file_data.len > 0 and ctx.tx_file_off < ctx.tx_file_data.len) {
            const end = ctx.tx_file_off + @min(ctx.tx_file_data.len - ctx.tx_file_off, sendPayloadCap(Net));
            self.flush_reqs[count] = .{
                .conn_id = ctx.id,
                .buf = ctx.tx_file_data[ctx.tx_file_off..end],
            };
            self.flush_ctxs[count] = ctx;
            count += 1;
            if (count == self.flush_reqs.len) break;
            continue;
        }

        // 情况 4: 当前数据已发完，驱动 Pipeline 继续生产数据
        _ = self.path_diag.pipeline_calls.fetchAdd(1, .monotonic);
        pl.step(Net, ctx) catch |err| {
            _ = self.path_diag.pipeline_errors.fetchAdd(1, .monotonic);
            std.log.err("Pipeline 错误 conn={} state={any}: {}", .{ id, ctx.state, err });
            ctx.close_reason = .pipeline_error;
            self.closeConnection(id);
            continue;
        };
        if (ctx.state == .Close) {
            _ = self.path_diag.pipeline_closes.fetchAdd(1, .monotonic);
            self.closeConnection(id);
        } else if (ctx.state == .WriteTxBuffer) {
            self.enqueueSend(id);
        }
    }

    return count;
}

/// 批量发送已构造的请求；返回成功条数，null 表示错误路径已处理完毕。
fn sendFlushBatch(comptime Net: type, self: anytype, count: usize) ?usize {
    // 统计：记录发送尝试次数（本地计数器）
    self.local_stats.app_send_attempts += count;
    _ = self.path_diag.send_attempts.fetchAdd(@intCast(count), .monotonic);
    const has_stats = comptime @hasDecl(Net, "globalStageStats");
    const send_t0: i128 = if (comptime has_stats) time_util.nanoTimestamp() else 0;
    // 批量发送：一次系统调用发送多个连接的响应
    const send_scope = trace.scope(.tx_send, 0);
    const sent_reqs = Net.sendBatchMulti(self.flush_reqs[0..count]) catch |err| switch (err) {
        error.WouldBlock => blk: {
            _ = self.path_diag.send_wouldblock.fetchAdd(@intCast(count), .monotonic);
            send_scope.end();
            trace.emit(.send_wouldblock, 0, @intCast(count));
            break :blk 0; // 部分或全部阻塞，下次继续
        },
        else => {
            _ = self.path_diag.send_errors.fetchAdd(1, .monotonic);
            send_scope.end();
            trace.emit(.send_error, 0, 1);
            // 仅关闭出错的第一个连接，其余连接保留并重新入队
            const failed_ctx = self.flush_ctxs[0];
            failed_ctx.close_reason = .pipeline_error;
            self.closeConnection(failed_ctx.id);
            for (self.flush_ctxs[1..count]) |ctx| {
                self.enqueueSend(ctx.id);
            }
            return null;
        },
    };
    send_scope.end();
    if (sent_reqs > 0) {
        self.local_stats.stage_tx_push_ok += sent_reqs;
    }
    if (comptime has_stats) {
        const send_dt: u64 = @intCast(@max(0, time_util.nanoTimestamp() - send_t0));
        _ = Net.globalStageStats().app_send_calls.fetchAdd(sent_reqs, .monotonic);
        _ = Net.globalStageStats().app_send_ns.fetchAdd(send_dt, .monotonic);
    }
    if (sent_reqs < count) {
        self.local_stats.app_send_wouldblock += (count - sent_reqs);
        // 关键：未能发送的连接必须重新入队，绝不丢失 in-flight 请求
        for (self.flush_ctxs[sent_reqs..count]) |un_sent_ctx| {
            self.enqueueSend(un_sent_ctx.id);
        }
    }
    return sent_reqs;
}

/// 更新已发送连接的偏移量，并在发送完成时进入 Keep-Alive 收尾。
fn updateFlushedContexts(comptime Net: type, self: anytype, sent_reqs: usize) void {
    for (self.flush_ctxs[0..sent_reqs], 0..) |ctx, i| {
        const sent_len = self.flush_reqs[i].buf.len;
        if (ctx.tx_off < ctx.tx_len) {
            ctx.tx_off += sent_len;
            if (ctx.tx_off >= ctx.tx_len and ctx.tx_file_data.len == 0) {
                self.local_stats.response_single_send += 1;
            } else {
                self.local_stats.response_partial_send += 1;
                self.enqueueSend(ctx.id);
            }
        } else if (ctx.tx_file_data.len > 0 and ctx.tx_file_off < ctx.tx_file_data.len) {
            ctx.tx_file_off += sent_len;
            self.local_stats.response_partial_send += 1;
            if (ctx.tx_file_off < ctx.tx_file_data.len) {
                self.enqueueSend(ctx.id);
            }
        }

        // 响应发送完成：处理 Keep-Alive 逻辑
        if (ctx.tx_off >= ctx.tx_len and (ctx.tx_file_data.len == 0 or ctx.tx_file_off >= ctx.tx_file_data.len)) {
            finishFlushedResponse(Net, self, ctx);
        }

        // H2：tx_buffer 排空后继续把窗口允许的滞留 DATA 灌入缓冲，否则大响应会在
        // “等 WINDOW_UPDATE”与“等 tx 排空”之间互相等待（curl/客户端挂起）。
        if (ctx.is_http2 and ctx.state != .Close) {
            h2_frames.flushAllPendingStreams(ctx);
            if (ctx.tx_len > 0 and ctx.tx_off < ctx.tx_len) self.enqueueSend(ctx.id);
        }
    }
}

/// 响应发送完成后的计数、埋点与 Keep-Alive 收尾。
fn completeFlushedRequest(comptime Net: type, self: anytype, ctx: *ctx_mod.RequestContext, tx_bytes: usize) void {
    _ = Net;
    ctx.request_count += 1;
    self.local_stats.response_complete += 1;
    _ = self.path_diag.response_completions.fetchAdd(1, .monotonic);
    // Phase 8 / Task 12.5 埋点：per-worker 请求分布——热路径
    // 完成点（flushSendQueue 异步批量发送后）。req_t0_ns 由
    // pipeline Read 首字节设置；慢阈值 5ms；分布见 logReport。
    if (ctx.req_t0_ns != 0) {
        const now_wall = if (self.current_loop_now != 0) self.current_loop_now else time_util.nanoTimestamp();
        const req_ns: u64 = @intCast(@max(0, now_wall - ctx.req_t0_ns));
        metrics.noteWorkerRequest(req_ns);
        ctx.req_t0_ns = 0;
    }
    self.local_stats.total_requests += 1;
    // mark 自动 emit http_end counter + 更新 timeline.complete + 输出 timeline 日志
    trace.mark(.complete, ctx.id, 1);
    metrics.MetricsFilter.postHandleSized(ctx, ctx.req_len, tx_bytes);
    @import("../filter/access_log.zig").AccessLogFilter.logComplete(ctx);
}

/// 同连接 pipelining：把已完整到达的简单 GET/HEAD 响应追加到当前 tx_buffer，
/// 由一次 send 批量发出。仅处理无代理/无 Upgrade/无 body 的明文 h1，避免改变
/// 复杂状态机（桥接、WebSocket、代理）的请求边界语义。
fn appendPipelinedResponses(comptime Net: type, self: anytype, ctx: *ctx_mod.RequestContext) !void {
    if (ctx.is_http2 or ctx.is_tls) return;
    if (ctx.tx_off != 0 or ctx.tx_len == 0) return;
    if (ctx.tx_file_data.len != 0) return;
    if (ctx.tx_full.len == 0 or ctx.tx_buffer.len != ctx.tx_full.len) return;
    if (ctx.server_ctx.proxy.enabled) return;
    var total = ctx.tx_len;
    var cur_len = ctx.tx_len;
    var batch: u8 = 1;
    var pre: u8 = 0;
    ctx.pipe_last = cur_len;
    while (batch < 8 and ctx.keep_alive and nextRequestAppendable(ctx)) {
        if (ctx.max_keepalive_requests != 0 and ctx.request_count + 1 >= ctx.max_keepalive_requests) break;
        if (ctx.tx_full.len - total < 512) break;
        completeFlushedRequest(Net, self, ctx, cur_len);
        pre += 1;
        ctx.resetForNextRequest();
        ctx.tx_buffer = ctx.tx_full[total..];
        ctx.tx_len = 0;
        ctx.tx_off = 0;
        ctx.state = .ParseComptime;
        try pl.step(Net, ctx);
        if (ctx.state != .WriteTxBuffer or ctx.tx_off != 0 or ctx.tx_len == 0) {
            // 已预计数当前响应；恢复发送并让连接在本次发送后关闭，避免状态机错位。
            ctx.tx_buffer = ctx.tx_full;
            ctx.tx_len = total;
            ctx.tx_off = 0;
            ctx.state = .WriteTxBuffer;
            ctx.keep_alive = false;
            ctx.pipe_batch = batch;
            ctx.pipe_pre = pre;
            ctx.pipe_last = cur_len;
            return;
        }
        cur_len = ctx.tx_len;
        total += cur_len;
        ctx.tx_buffer = ctx.tx_full;
        ctx.tx_len = total;
        ctx.tx_off = 0;
        ctx.pipe_last = cur_len;
        batch += 1;
        if (ctx.tx_file_data.len != 0) break;
    }
    ctx.pipe_batch = batch;
    ctx.pipe_pre = pre;
}

fn nextRequestAppendable(ctx: *const ctx_mod.RequestContext) bool {
    const rest = if (ctx.hasZeroCopyRx()) blk: {
        if (ctx.rx_zc_data.len <= ctx.req_len) return false;
        break :blk ctx.rx_zc_data[ctx.req_len..];
    } else blk: {
        if (ctx.rx_len <= ctx.req_len) return false;
        break :blk ctx.rx_buffer[ctx.req_len..ctx.rx_len];
    };
    if (!(std.mem.startsWith(u8, rest, "GET ") or std.mem.startsWith(u8, rest, "HEAD "))) return false;
    const hdr_end = std.mem.indexOf(u8, rest, "\r\n\r\n") orelse return false;
    const head = rest[0 .. hdr_end + 4];
    if (std.ascii.indexOfIgnoreCase(head, "upgrade") != null) return false;
    if (std.ascii.indexOfIgnoreCase(head, "content-length") != null) return false;
    if (std.ascii.indexOfIgnoreCase(head, "transfer-encoding") != null) return false;
    if (std.ascii.indexOfIgnoreCase(head, "close") != null) return false;
    return true;
}

fn finishFlushedResponse(comptime Net: type, self: anytype, ctx: *ctx_mod.RequestContext) void {
    const all_pre = ctx.pipe_batch > 0 and ctx.pipe_pre >= ctx.pipe_batch;
    if (!all_pre) {
        const tx_bytes = if (ctx.pipe_batch > 0) ctx.pipe_last else ctx.tx_off;
        completeFlushedRequest(Net, self, ctx, tx_bytes);
    }
    ctx.pipe_batch = 0;
    ctx.pipe_pre = 0;
    ctx.pipe_last = 0;
    if (ctx.tx_full.len != 0) ctx.tx_buffer = ctx.tx_full;
    const allow_keep_alive = ctx.keep_alive and (ctx.max_keepalive_requests == 0 or ctx.request_count < ctx.max_keepalive_requests);
    if (allow_keep_alive) {
        // 保持连接：重置状态，等待下一个请求
        ctx.state = .ReadRxBuffer;
        ctx.resetForNextRequest();
        pl.step(Net, ctx) catch |err| {
            std.log.err("Pipeline 错误 conn={} state={any}: {}", .{ ctx.id, ctx.state, err });
            ctx.close_reason = .pipeline_error;
            self.closeConnection(ctx.id);
            return;
        };
        if (ctx.state == .WriteTxBuffer) {
            self.enqueueSend(ctx.id);
        }
    } else {
        // 关闭连接
        ctx.close_reason = .pipeline_close;
        ctx.state = .Close;
        self.closeConnection(ctx.id);
    }
}

pub fn handleSendReadyEvent(comptime Net: type, self: anytype, id: u64, ctx: *ctx_mod.RequestContext) void {
    self.local_stats.completion_send_ready += 1;
    const has_stats = @hasDecl(Net, "globalStageStats");
    if (comptime has_stats) {
        _ = Net.globalStageStats().completion_send_ready_calls.fetchAdd(1, .monotonic);
    }
    // 桥接态续发：bridgeForward 遇 WouldBlock 会把剩余字节暂存进 tx_buffer，
    // 必须凭 send_ready 继续冲刷。缺失此分支会导致并发桥永久停滞——单连接
    // 因套接字缓冲始终可写、从不 WouldBlock 而掩盖此缺陷（端到端并发暴露）。
    if (ctx.state == .Bridged) {
        if (ctx.tx_len > 0) {
            worker_bridge.bridgeForward(Net, ctx, id, &[_]u8{}) catch {
                ctx.close_reason = .bridge_error;
                self.closeConnection(id);
                return;
            };
        }
        @import("worker_ops_proxy_h2.zig").maybeCloseH1(Net, self, id, ctx);
        return;
    }
    if (tls_engine_mod.engineFor(ctx.server_ctx)) |engine| {
        if (engine.isTls(id)) {
            if (ctx.state == .WriteTxBuffer or ctx.state == .WriteContinue) {
                pl.step(Net, ctx) catch |err| {
                    _ = self.path_diag.pipeline_errors.fetchAdd(1, .monotonic);
                    std.log.err("handleSendReadyEvent TLS Write error conn={}: {any}", .{ id, err });
                    ctx.close_reason = .pipeline_error;
                    self.closeConnection(id);
                    return;
                };
                if (comptime @hasDecl(Net, "flushPendingTxNotify")) {
                    Net.flushPendingTxNotify();
                }
                if (ctx.state == .Close) {
                    self.closeConnection(id);
                }
                return;
            }
            // H2 代理等原始 TLS 输出：先排空滞留密文，再续发未消费的明文。
            if (ctx.tls_tx_pending) {
                const pending = engine.flushPendingTx(id, Net) catch |err| {
                    std.log.err("handleSendReadyEvent TLS flush error conn={}: {any}", .{ id, err });
                    ctx.close_reason = .pipeline_error;
                    self.closeConnection(id);
                    return;
                };
                if (pending) return;
                ctx.tls_tx_pending = false;
            }
            if (ctx.tx_len > ctx.tx_off) {
                @import("worker_ops_proxy_h2.zig").flushH2Downstream(Net, self, ctx);
            }
            return;
        }
    }
    if (ctx.state == .WriteTxBuffer) {
        self.enqueueSend(id);
    }
}
