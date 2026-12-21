//! Worker 连接生命周期与调度操作群。
// ============================================================================
// Worker 连接生命周期与调度操作群 (Lifecycle / Timeout / Affinity Ops)
//
// Phase 2 拆分（2026-10-29）：自 core/worker.zig 的 Worker(Net) 结构体内
// 外提「超时清理 / pipeline step 辅助 / 连接关闭与级联回收 / 线程 CPU 亲和性」
// 职责，函数体逐行原样搬运，仅做机械改写：`self: *Self` → `self: anytype`
// （类型由调用方推导）；每个函数增加 `comptime Net: type` 首参（原 Worker() 捕获）。
// worker.zig 文件级符号 effectiveIdleNs / shouldCascadePeer 改为直接引用
// worker_bridge.zig。worker.zig 内保留同名薄转发，调用图与对外 API 不变。
//
// 依赖方向：worker.zig → 本模块单向依赖，避免 worker ⇄ 操作群的循环 import。
// ============================================================================

const std = @import("std");
const worker_bridge = @import("worker_bridge.zig");
const ctx_mod = @import("../pipeline/context.zig");
const pl = @import("../pipeline/pipeline.zig");
const tls_engine_mod = @import("../protocol/tls/tls_engine.zig");
const shared = @import("shared_state.zig");
const server_context = @import("server_context.zig");
const proxy_types = @import("../handler/proxy_types.zig");
const proxy_h1_compress = @import("../handler/proxy_h1_compress.zig");
const time_util = @import("../utils/time.zig");
const build_options = @import("build_options");
const swallowed = @import("swallowed.zig");
const zlcore = @import("zlcore");

/// 基于 4 层分级时间轮的高性能超时清理 (O(1) advance 与级联)
pub fn cleanupTimeouts(comptime Net: type, self: anytype, now: i128) void {
    _ = Net;
    if (!self.hasActiveTcpConns()) return;

    const start_ns = time_util.nanoTimestamp();
    const now_ms = @as(u64, @intCast(@max(0, @divFloor(now, std.time.ns_per_ms))));

    self.expired_conns.clearRetainingCapacity();
    self.timer_wheel.advance(now_ms);

    var closed: u64 = 0;
    const scanned: u64 = self.expired_conns.items.len;

    for (self.expired_conns.items) |conn_id| {
        if (self.conn_map.get(conn_id)) |ctx| {
            if (ctx.role == .upstream) continue; // 外联桥端豁免超时（P1）
            if (worker_bridge.effectiveIdleNs(self.idle_timeout_ns, ctx)) |lim| {
                if (now - ctx.last_active >= lim) {
                    ctx.close_reason = .timeout_cleanup;
                    self.closeConnection(conn_id);
                    closed += 1;
                } else {
                    // 连接仍活跃，根据最新 last_active 重新挂入时间轮
                    const new_deadline_ms = @as(u64, @intCast(@max(0, @divFloor(ctx.last_active + lim, std.time.ns_per_ms))));
                    ctx.timer_node.expires = new_deadline_ms;
                    self.timer_wheel.add(&ctx.timer_node);
                }
            }
        }
    }
    self.expired_conns.clearRetainingCapacity();

    if (closed > 0 or scanned > 0) {
        const elapsed_ns: u64 = @intCast(@max(0, time_util.nanoTimestamp() - start_ns));
        // 统一走 seqlock 写入入口，保证导出快照的 5 个字段成组一致。
        shared.global_state.recordTimeoutScan(scanned, closed, elapsed_ns);
    }
}

/// Pipeline step 辅助函数：执行 pl.step 并统一处理错误
/// 返回 true 表示成功，false 表示失败（连接已关闭）
/// 消除 worker.zig 中 8+ 处重复的 pl.step catch 模式
pub fn stepPipeline(comptime Net: type, self: anytype, id: u64, ctx: *ctx_mod.RequestContext, tag: []const u8) bool {
    _ = self.path_diag.pipeline_calls.fetchAdd(1, .monotonic);
    pl.step(Net, ctx) catch |err| {
        _ = self.path_diag.pipeline_errors.fetchAdd(1, .monotonic);
        std.log.err("Pipeline {s} error conn={} state={any}: {}", .{ tag, id, ctx.state, err });
        ctx.close_reason = .pipeline_error;
        self.closeConnection(id);
        return false;
    };
    return true;
}

/// TLS Pipeline step 辅助函数：执行 pl.step 并统一处理错误
/// 用于 TLS 连接的 WriteTxBuffer 阶段，返回 true=成功，false=失败
pub fn stepPipelineTls(comptime Net: type, self: anytype, id: u64, ctx: *ctx_mod.RequestContext, tag: []const u8) bool {
    pl.step(Net, ctx) catch |err| {
        _ = self.path_diag.pipeline_errors.fetchAdd(1, .monotonic);
        std.log.err("TLS {s} error conn={}: {}", .{ tag, id, err });
        ctx.close_reason = .pipeline_error;
        self.closeConnection(id);
        return false;
    };
    return true;
}

/// 是否存在 H2 下游代理 Link（关闭路径的 O(h2_max_streams) 预检）。
fn hasH2Links(ctx: *const ctx_mod.RequestContext) bool {
    for (ctx.h2_links) |slot| {
        if (slot != null) return true;
    }
    return false;
}

/// 关闭连接：从 conn_map 移除，释放缓冲区，归还到池，更新统计计数器
pub fn closeConnection(comptime Net: type, self: anytype, id: u64) void {
    const server_ctx = if (@hasField(@TypeOf(self.*), "server_ctx")) self.server_ctx else &server_context.global;
    if (tls_engine_mod.engineFor(server_ctx)) |engine| {
        engine.removeConn(id);
    }
    var cascade: ?u64 = null;
    if (self.conn_map.fetchRemove(id)) |kv| {
        self.hot.active_tcp_conns -|= 1;
        _ = self.active_count.fetchSub(1, .monotonic);
        _ = shared.global_state.active_conns.fetchSub(1, .monotonic);
        _ = shared.global_state.close_calls.fetchAdd(1, .monotonic);
        _ = shared.global_state.connections_destroyed.fetchAdd(1, .monotonic);
        const ctx = kv.value;
        const self_peer = ctx.peer_id; // 级联回收需在 ctx 销毁前捕获对端（P1）
        // 上游提前关闭：把 H1 压缩过滤器尚未交出的原始字节冲给下游，避免截断。
        if (ctx.role == .upstream) {
            if (self_peer) |p| {
                if (self.conn_map.get(p)) |pctx| {
                    if (pctx.proxy_h1_filter) |ptr| {
                        const st: *proxy_h1_compress.State = @ptrCast(@alignCast(ptr));
                        const out = st.finish();
                        if (out.len > 0) {
                            worker_bridge.bridgeForward(Net, pctx, p, out) catch |err| {
                                std.log.debug("H1 proxy compress flush on close failed: {}", .{err});
                            };
                        }
                        pctx.proxy_h1_filter = null;
                    }
                }
            }
        }
        // H2 下游代理：上游侧解绑，下游侧标记 Link 并关闭其上游（Link 延迟回收）。
        if (ctx.h2_link != null or hasH2Links(ctx)) {
            @import("worker_ops_proxy.zig").detachH2LinksOnClose(Net, self, id, ctx);
        }
        // H3 下游代理：上游连接关闭时按响应 EOF 收尾 Link。
        if (ctx.h3_link != null) {
            @import("worker_ops_proxy_h3.zig").detachH3LinkOnClose(Net, self, id, ctx);
        }
        // H1 下游 → H2 上游会话流：下游先关时解绑并释放 Link。
        if (ctx.h1_link != null) {
            @import("worker_ops_proxy_h2.zig").releaseH1OnDownstreamClose(Net, self, ctx);
        }
        // H1 下游 H3 上游任务：连接关闭时取消并释放，避免悬垂 owner。
        if (@hasField(@TypeOf(self.*), "h3_up_count") and self.h3_up_count > 0) {
            @import("worker_ops_upstream_h3.zig").cancelForOwner(self, @ptrCast(ctx));
        }
        // least_conn 计数回收：上游桥端关闭时对命中节点 active_conns -1。
        if (ctx.role == .upstream) {
            if (ctx.proxy_node) |np| {
                const node: *proxy_types.UpstreamNode = @ptrCast(@alignCast(np));
                const cur = node.active_conns.load(.monotonic);
                if (cur > 0) _ = node.active_conns.fetchSub(1, .monotonic);
            }
        }
        // 按关闭原因分类统计
        switch (ctx.close_reason orelse .pipeline_error) {
            .completion_closed => _ = shared.global_state.close_completion_closed.fetchAdd(1, .monotonic),
            .pipeline_close => _ = shared.global_state.close_pipeline.fetchAdd(1, .monotonic),
            .timeout_cleanup => _ = shared.global_state.close_timeout.fetchAdd(1, .monotonic),
            .completion_err, .completion_reset, .pipeline_error, .bridge_error => _ = shared.global_state.close_error.fetchAdd(1, .monotonic),
        }
        std.log.debug("[LIFECYCLE] conn={} close reason={any} request_count={} keep_alive={} state={any}", .{ id, ctx.close_reason, ctx.request_count, ctx.keep_alive, ctx.state });
        _ = shared.global_state.total_request_count_on_close.fetchAdd(ctx.request_count, .monotonic);
        _ = shared.global_state.connections_closed_for_avg.fetchAdd(1, .monotonic);
        self.timer_wheel.remove(&ctx.timer_node);
        self.rx_pool.release(ctx.rx_buffer);
        self.tx_pool.release(ctx.tx_buffer);
        ctx.deinit();
        self.allocator.destroy(ctx);

        swallowed.closeQuiet(Net, id);
        if (comptime @hasDecl(Net, "flushPendingTxNotify")) {
            Net.flushPendingTxNotify();
        }

        // P1 级联回收（docs/08 §3.4）：本连接摘除后，仍指向自己（或未
        // 换绑）的对端一并关闭。递归终止由「先 fetchRemove 再级联」保证：
        // 对端回调时本 id 已不在 conn_map，不会来回震荡。
        if (self_peer) |p| {
            if (self.conn_map.get(p)) |pctx| {
                if (worker_bridge.shouldCascadePeer(pctx, id)) {
                    if (pctx.close_reason == null) pctx.close_reason = .bridge_error;
                    cascade = p;
                }
            }
        }
    }
    if (cascade) |p| self.closeConnection(p);
}

/// 设置当前线程的 CPU 亲和性，绑定到指定核心
///
/// CPU 布局（16 核，2 NUMA）：
///   CPU 0-3:  zlstackd IO workers（绑核，处理 AF_XDP RX/TX）
///   CPU 4-7:  NIC IRQ（TxRx-0..3 中断亲和性）
///   CPU 8:    zlstackd processing worker（完成事件卸载）
///   CPU 9-15: zlwebserver workers（本进程，无冲突）
///
/// P0-PERF 修复：原公式 (cpu_id + queue_count) % 8 会将 worker 4-7
/// 回绕到 CPU 0-3，与 zlstackd IO workers 直接竞争 CPU。
/// 8 个 worker × 99.9% CPU 空转 → IO worker 被抢占 → QPS 受限。
/// 新公式：跳过 IO workers(0-3) + NIC IRQ(4-7) + processing(8)，
/// 从 CPU 9 开始分配。
pub fn setAffinity(comptime Net: type, self: anytype) !void {
    _ = Net;
    var target_cpu = self.cpu_id;
    // taskset/launcher 为每个 App 设置了独立的 allowed CPU 集合。
    // 两种构建模式都必须在该集合内选核；否则硬编码的物理 CPU 映射会把
    // 不同 App 的 worker 重叠到同一组 CPU（或扩展到 taskset 之外的 NUMA）。
    var mask: std.os.linux.cpu_set_t = std.mem.zeroes(std.os.linux.cpu_set_t);
    _ = std.os.linux.sched_getaffinity(0, @sizeOf(@TypeOf(mask)), &mask);
    var allowed_cpus: [@typeInfo(std.os.linux.cpu_set_t).array.len * 64]usize = undefined;
    var allowed_count: usize = 0;
    for (mask, 0..) |word, word_index| {
        var bits = word;
        while (bits != 0) {
            const bit = @ctz(bits);
            allowed_cpus[allowed_count] = word_index * 64 + bit;
            allowed_count += 1;
            bits &= bits - 1;
        }
    }
    if (allowed_count > 0) {
        target_cpu = allowed_cpus[self.cpu_id % allowed_count];
        if (comptime build_options.enable_zlstack) {
            const zlcore_socket = @import("zlcore").impl.socket;
            const queue_count = zlcore_socket.getQueueCount(self.allocator);
            // 预留区间：queue_count 个 IO worker + queue_count 个 NIC IRQ + 1 processing worker
            const reserved = queue_count + queue_count + 1;
            std.log.warn("[Worker {}] setAffinity: queue_count={} reserved={} allowed_cpus={} target_cpu={}", .{ self.cpu_id, queue_count, reserved, allowed_count, target_cpu });
        }
    } else if (comptime build_options.enable_zlstack) {
        const zlcore_socket = @import("zlcore").impl.socket;
        const queue_count = zlcore_socket.getQueueCount(self.allocator);
        // 预留区间：queue_count 个 IO worker + queue_count 个 NIC IRQ + 1 processing worker
        const reserved = queue_count + queue_count + 1;
        // 兼容未设置进程 affinity 的旧启动方式。
        const total_cpus = blk: {
            if (std.c.getenv("ZLWEBSERVER_TOTAL_CPUS")) |env_cpus| {
                break :blk std.fmt.parseInt(usize, std.mem.span(env_cpus), 10) catch 16;
            }
            break :blk 16;
        };
        if (total_cpus > reserved) {
            const avail = total_cpus - reserved;
            target_cpu = reserved + (self.cpu_id % avail);
        } else {
            target_cpu = self.cpu_id % total_cpus;
        }
        std.log.warn("[Worker {}] setAffinity: queue_count={} reserved={} allowed_cpus=0 fallback_total_cpus={} target_cpu={}", .{ self.cpu_id, queue_count, reserved, total_cpus, target_cpu });
    }
    try @import("zlcore").utils.cpu_affinity.pinThreadToCore(@intCast(target_cpu));
    const tid = std.os.linux.gettid();
    std.log.warn("[Worker {}] 线程已绑定 CPU {} (tid={})", .{ self.cpu_id, target_cpu, tid });
}

const testing = std.testing;

const MockNet = struct {};

var cleanup_rx: [1]u8 = undefined;
var cleanup_tx: [1]u8 = undefined;

const MockExpired = struct {
    buf: [8]u64 = undefined,
    items: []u64 = &.{},

    pub fn clearRetainingCapacity(self: *@This()) void {
        self.items = self.buf[0..0];
    }
};

const MockTimerWheel = struct {
    fill: []const u64 = &.{},
    expired: *MockExpired = undefined,
    added: usize = 0,
    last_expires: u64 = 0,

    pub fn advance(self: *@This(), _: u64) void {
        @memcpy(self.expired.buf[0..self.fill.len], self.fill);
        self.expired.items = self.expired.buf[0..self.fill.len];
    }

    pub fn add(self: *@This(), node: *zlcore.timer_wheel.TimerNode) void {
        self.added += 1;
        self.last_expires = node.expires;
    }
};

const MockMap = struct {
    const Entry = struct { id: u64, ctx: *ctx_mod.RequestContext };

    entries: []const Entry = &.{},

    pub fn get(self: *@This(), id: u64) ?*ctx_mod.RequestContext {
        for (self.entries) |entry| {
            if (entry.id == id) return entry.ctx;
        }
        return null;
    }
};

const MockWorker = struct {
    active: bool = true,
    expired_conns: MockExpired = .{},
    timer_wheel: MockTimerWheel = .{},
    conn_map: MockMap = .{},
    idle_timeout_ns: i128 = 5 * std.time.ns_per_s,
    closed: [8]u64 = undefined,
    closed_len: usize = 0,

    pub fn hasActiveTcpConns(self: *@This()) bool {
        return self.active;
    }

    pub fn closeConnection(self: *@This(), id: u64) void {
        self.closed[self.closed_len] = id;
        self.closed_len += 1;
    }
};

fn makeCleanupCtx(id: u64, role: ctx_mod.ConnRole, last_active: i128) ctx_mod.RequestContext {
    return .{
        .id = id,
        .role = role,
        .last_active = last_active,
        .arena = std.heap.ArenaAllocator.init(testing.allocator),
        .rx_buffer = cleanup_rx[0..0],
        .tx_buffer = cleanup_tx[0..0],
    };
}

fn initCleanupWorker(worker: *MockWorker, ids: []const u64) void {
    worker.* = .{};
    worker.timer_wheel = .{ .fill = ids, .expired = &worker.expired_conns };
}

test "cleanupTimeouts: idle downstream is closed with timeout reason" {
    var worker = MockWorker{};
    initCleanupWorker(&worker, &.{1});
    var ctxs = [_]ctx_mod.RequestContext{makeCleanupCtx(1, .downstream, 0)};
    defer for (&ctxs) |*ctx| ctx.arena.deinit();
    var entries = [_]MockMap.Entry{.{ .id = 1, .ctx = &ctxs[0] }};
    worker.conn_map = .{ .entries = entries[0..] };

    cleanupTimeouts(MockNet, &worker, 6 * std.time.ns_per_s);

    try testing.expectEqual(@as(usize, 1), worker.closed_len);
    try testing.expectEqual(@as(u64, 1), worker.closed[0]);
    try testing.expectEqual(@as(?ctx_mod.CloseReason, .timeout_cleanup), ctxs[0].close_reason);
}

test "cleanupTimeouts: active downstream is re-armed with refreshed deadline" {
    var worker = MockWorker{};
    initCleanupWorker(&worker, &.{1});
    var ctxs = [_]ctx_mod.RequestContext{makeCleanupCtx(1, .downstream, 0)};
    defer for (&ctxs) |*ctx| ctx.arena.deinit();
    var entries = [_]MockMap.Entry{.{ .id = 1, .ctx = &ctxs[0] }};
    worker.conn_map = .{ .entries = entries[0..] };

    cleanupTimeouts(MockNet, &worker, 3 * std.time.ns_per_s);

    try testing.expectEqual(@as(usize, 0), worker.closed_len);
    try testing.expectEqual(@as(usize, 1), worker.timer_wheel.added);
    // last_active(0) + idle(5s) = 5000ms
    try testing.expectEqual(@as(u64, 5000), worker.timer_wheel.last_expires);
}

test "cleanupTimeouts: upstream role is exempt from timeout scan" {
    var worker = MockWorker{};
    initCleanupWorker(&worker, &.{1});
    var ctxs = [_]ctx_mod.RequestContext{makeCleanupCtx(1, .upstream, 0)};
    defer for (&ctxs) |*ctx| ctx.arena.deinit();
    var entries = [_]MockMap.Entry{.{ .id = 1, .ctx = &ctxs[0] }};
    worker.conn_map = .{ .entries = entries[0..] };

    cleanupTimeouts(MockNet, &worker, 100 * std.time.ns_per_s);

    try testing.expectEqual(@as(usize, 0), worker.closed_len);
    try testing.expectEqual(@as(usize, 0), worker.timer_wheel.added);
}

test "cleanupTimeouts: inactive worker and missing conn id are no-ops" {
    var worker = MockWorker{};
    initCleanupWorker(&worker, &.{99});
    worker.active = false;
    cleanupTimeouts(MockNet, &worker, 6 * std.time.ns_per_s);
    try testing.expectEqual(@as(usize, 0), worker.closed_len);

    worker.active = true;
    cleanupTimeouts(MockNet, &worker, 6 * std.time.ns_per_s);
    try testing.expectEqual(@as(usize, 0), worker.closed_len);
}
