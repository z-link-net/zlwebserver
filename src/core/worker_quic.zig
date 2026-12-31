//! Worker 维护与 QUIC 超时驱动。
// ============================================================================
// Worker 维护与 QUIC 超时驱动（Worker Maintenance / QUIC）
//
// 自 core/worker.zig 拆分（2026-12-05）：TCP 超时清理节拍、代理诊断转储、
// QUIC 优雅排空、到期清理/重传驱动与 TX 观测；函数体逐行原样搬运。
// worker.zig 内保留同名薄转发，主循环收尾顺序不变。
// ============================================================================
const std = @import("std");
const build_options = @import("build_options");
const shared = @import("shared_state.zig");
const zlcore = @import("zlcore");
const hot = @import("hot_counters.zig");

const QuicEngineV2 = zlcore.quic.engine.QuicEngineV2;

/// QUIC deadline 检查节拍：每 16 轮检查一次。
const QUIC_DEADLINE_STRIDE: usize = 16;
/// 长空闲轮次阈值：超过后每轮检查 deadline。
const QUIC_DEADLINE_IDLE_THRESHOLD: usize = 2048; // allow-hardcoded: 调度节拍

/// 阶段 6/7：超时清理、本地计数器刷新、代理诊断与 QUIC/HTTP3 超时/重传驱动
/// （P2 巨型函数拆分 2026-10-27）。原主循环收尾整体搬入，无循环级控制流逃逸；
/// idle_count/has_event 经指针写回（本轮对 has_event 的赋值收尾后不再被读取，保持原样）。
pub fn serviceMaintenance(comptime Net: type, self: anytype, now: i128, idle_count: *usize, has_event: *bool, loop_iter: usize) void {
    _ = has_event;
    // ============================================================================
    // 阶段 6: 定期清理超时连接 + 刷新本地计数器
    // ============================================================================
    cleanupTcpIfDue(Net, self, now, loop_iter);

    // ============================================================================
    // 代理诊断（ZWSPROXY_DIAG=1，默认关闭，每秒一次）
    // ============================================================================
    maybeDumpProxyDiag(Net, self, now);

    // ============================================================================
    // 阶段 7: 定期处理 QUIC/HTTP3 超时与重传驱动
    // ============================================================================
    if (comptime build_options.http3) {
        quicGracefulDrain(Net, self);
        driveQuicTimeouts(Net, self, now, idle_count, loop_iter);
        dumpQuicTxDiag(Net, self, now);
    }
}

/// 阶段 6：定期清理超时连接 + 刷新本地计数器。
fn cleanupTcpIfDue(comptime Net: type, self: anytype, now: i128, loop_iter: usize) void {
    _ = Net;
    if (comptime build_options.http1 or build_options.http2) {
        // 仅当存在活跃 TCP 连接时才检查超时，纯 UDP/H3 负载下彻底消除 128 位减法与清理开销
        if (self.hasActiveTcpConns()) {
            if (now - self.last_cleanup > self.cleanup_interval_ns) {
                self.cleanupTimeouts(now);
                self.last_cleanup = now;
            }
        }
        // P1-3: 定期刷新本地计数器到全局状态（每 64 轮检查一次）
        if ((loop_iter & 63) == 0) {
            hot.flush();
            if (self.local_stats.needsFlush()) {
                self.local_stats.flush();
            }
        }
    }
}

/// 代理诊断（ZWSPROXY_DIAG=1，默认关闭，每秒一次）。
fn maybeDumpProxyDiag(comptime Net: type, self: anytype, now: i128) void {
    _ = Net;
    if (self.proxy_diag_enabled and now - self.last_proxy_diag_ns >= std.time.ns_per_s) {
        self.last_proxy_diag_ns = now;
        self.dumpProxyDiag(now);
    }
}

/// 优雅停机：进程进入 draining 后先给每条连接发 GOAWAY（RFC 9114 §5.2），
/// 客户端据此把新请求换到别的连接，而不是撞上突然的 CONNECTION_CLOSE 后
/// 无从判断请求是否被处理。GOAWAY 只停止受理、不关连接：已受理的请求仍由
/// 下面的超时/TX 驱动正常发完，main_lifecycle.zig 的排空循环负责等它们结束。
/// beginDrain 按连接幂等，重复调用只在有新连接时补发。
fn quicGracefulDrain(comptime Net: type, self: anytype) void {
    _ = Net;
    if (shared.global_state.draining.load(.acquire)) {
        if (self.quic_engine) |engine| engine.beginDrain();
    }
}

/// 阶段 7：QUIC/HTTP3 到期清理，并将重传/PTO/PING 产出的报文立即发出。
fn driveQuicTimeouts(comptime Net: type, self: anytype, now: i128, idle_count: *usize, loop_iter: usize) void {
    const engine = self.quic_engine orelse return;
    if (!self.hot.cached_quic_has_deadline) return;

    var mono_now: u64 = 0;
    if (!quicCleanupDue(Net, self, engine, now, idle_count, loop_iter, &mono_now)) return;
    runQuicCleanup(Net, self, engine, now, loop_iter, mono_now);
}

/// 判断本轮是否需要执行到期清理；需要时把用于 onTimeout 的单调时钟写入 mono_now。
fn quicCleanupDue(
    comptime Net: type,
    self: anytype,
    engine: QuicEngineV2,
    now: i128,
    idle_count: *usize,
    loop_iter: usize,
    mono_now: *u64,
) bool {
    _ = Net;
    var should_cleanup = false;
    mono_now.* = 0;
    if ((loop_iter & (QUIC_DEADLINE_STRIDE - 1)) == 0 or idle_count.* >= QUIC_DEADLINE_IDLE_THRESHOLD) {
        if (engine.nextDeadline()) |earliest| {
            if (self.hot.last_quic_mono_ns >= earliest) {
                should_cleanup = true;
                mono_now.* = self.hot.last_quic_mono_ns;
            } else if (now - self.last_quic_cleanup >= self.quic_cleanup_interval_ns) {
                mono_now.* = self.getMonoTimeNs(loop_iter);
                self.last_quic_cleanup = now;
                if (mono_now.* >= earliest) {
                    should_cleanup = true;
                }
            }
        } else {
            self.hot.cached_quic_has_deadline = false;
        }
    }
    return should_cleanup;
}

/// 执行 QUIC 到期清理，并立即排空引擎产生的出站报文。
fn runQuicCleanup(comptime Net: type, self: anytype, engine: QuicEngineV2, now: i128, loop_iter: usize, mono_now: u64) void {
    var cleanup_now = mono_now;
    if (cleanup_now == 0) {
        cleanup_now = self.getMonoTimeNs(loop_iter);
    }
    self.last_quic_cleanup = now;
    // onTimeout 只处理超时/keepalive、关闭到期连接并将重传/PTO/PING
    // 排入 TX 队列（与 transport 无关），报文由随后的 drainQuicTx 产出。
    engine.onTimeout(cleanup_now);
    if (self.udp_transport) |*transport| {
        _ = self.drainQuicTx(engine, transport, cleanup_now);
        if (comptime @hasDecl(Net, "flushPendingTxNotify")) {
            Net.flushPendingTxNotify();
        }
    }
}

/// B5 TX 观测：每秒转储进程级 QUIC offer/commit/pacing/cwnd 门控计数，
/// 证实限速/饱和负载下 pacing 是否真正门控 TX（计数仅观测，不改行为）。
/// 计数为进程级聚合（跨本 App 全部 worker），各 worker 报出同值。
/// 默认关闭，需显式设置 ZLWEBSERVER_QUIC_TX_DIAG 才输出；仅在秒级窗口查询环境变量。
fn dumpQuicTxDiag(comptime Net: type, self: anytype, now: i128) void {
    _ = Net;
    if (now - self.last_quic_tx_diag_ns < std.time.ns_per_s) return;
    self.last_quic_tx_diag_ns = now;
    if (std.c.getenv("ZLWEBSERVER_QUIC_TX_DIAG") == null) return;
    const c = zlcore.quic.zlquic.engine.native.txCountersSnapshot();
    std.log.warn("[QUIC_TX_DIAG] w={d} offered={d} committed={d} short_writes={d} pacing_gated={d} cwnd_gated={d} poll_calls={d} poll_empty={d} polled_connections={d} expiry_connections={d} app_limited_signals={d}", .{
        self.cpu_id,  c.offered,    c.committed,          c.offered -| c.committed, c.pacing_gated,        c.cwnd_gated,
        c.poll_calls, c.poll_empty, c.polled_connections, c.expiry_connections,     c.app_limited_signals,
    });
}

const testing = std.testing;

const FakeStats = struct {
    needs: bool = false,
    flushes: usize = 0,

    pub fn needsFlush(self: *const FakeStats) bool {
        return self.needs;
    }

    pub fn flush(self: *FakeStats) void {
        self.flushes += 1;
    }
};

const FakeSelf = struct {
    active: bool = true,
    last_cleanup: i128 = 0,
    cleanup_interval_ns: i128 = 10 * std.time.ns_per_ms,
    cleanup_calls: usize = 0,
    local_stats: FakeStats = .{},

    pub fn hasActiveTcpConns(self: *const FakeSelf) bool {
        return self.active;
    }

    pub fn cleanupTimeouts(self: *FakeSelf, now: i128) void {
        _ = now;
        self.cleanup_calls += 1;
    }
};

test "worker_quic: tcp cleanup is throttled to 10ms and skipped without conns" {
    if (comptime !(build_options.http1 or build_options.http2)) return error.SkipZigTest;
    var self = FakeSelf{};
    const base: i128 = 1_000 * std.time.ns_per_ms;
    self.last_cleanup = base;

    cleanupTcpIfDue(void, &self, base + 9 * std.time.ns_per_ms, 1);
    try testing.expectEqual(@as(usize, 0), self.cleanup_calls);
    try testing.expectEqual(base, self.last_cleanup);

    // 阈值判定为严格大于 10ms：恰好 10ms 仍不清理，超过 1ns 才触发。
    cleanupTcpIfDue(void, &self, base + 10 * std.time.ns_per_ms, 2);
    try testing.expectEqual(@as(usize, 0), self.cleanup_calls);

    cleanupTcpIfDue(void, &self, base + 10 * std.time.ns_per_ms + 1, 3);
    try testing.expectEqual(@as(usize, 1), self.cleanup_calls);
    try testing.expectEqual(base + 10 * std.time.ns_per_ms + 1, self.last_cleanup);

    self.active = false;
    cleanupTcpIfDue(void, &self, base + 100 * std.time.ns_per_ms, 4);
    try testing.expectEqual(@as(usize, 1), self.cleanup_calls);
}

test "worker_quic: local stats flush rides the 64-round cadence" {
    if (comptime !(build_options.http1 or build_options.http2)) return error.SkipZigTest;
    var self = FakeSelf{ .active = false };
    self.local_stats.needs = true;

    cleanupTcpIfDue(void, &self, 0, 63);
    try testing.expectEqual(@as(usize, 0), self.local_stats.flushes);
    cleanupTcpIfDue(void, &self, 0, 64);
    try testing.expectEqual(@as(usize, 1), self.local_stats.flushes);
}
