//! Worker 空闲等待与退避。
// ============================================================================
// Worker 空闲等待与退避（Worker Wait）
//
// 自 core/worker.zig 拆分（2026-12-05）：空闲自适应退避、QUIC deadline 超时
// 计算、busy 控制面节拍与 wait(0)/wait(timeout) 调度；函数体逐行原样搬运。
// worker.zig 内保留同名薄转发，主循环节拍与控制流不变。
// ============================================================================
const std = @import("std");
const build_options = @import("build_options");
const decouple = @import("decouple.zig");
const time_util = @import("../utils/time.zig");

/// QUIC 活跃窗口的空闲轮次上限（窗口内保持 0 延迟）。
const QUIC_ACTIVE_IDLE_LIMIT: usize = 8192; // allow-hardcoded: 调度节拍
/// 空闲退避阈值：达到后分别睡眠 5us / 20us / 100us（默认值；运行期可经 [tuning] 覆盖）。
const IDLE_SLEEP_5US_THRESHOLD: usize = 2048; // allow-hardcoded: 调度节拍
const IDLE_SLEEP_20US_THRESHOLD: usize = 8192; // allow-hardcoded: 调度节拍
const IDLE_SLEEP_100US_THRESHOLD: usize = 16384; // allow-hardcoded: 调度节拍
/// 活跃 TCP 连接下陷入内核睡眠前的自旋轮次（[tuning].active_spin_count 可覆盖）。
const ACTIVE_SPIN_COUNT: usize = 32; // allow-hardcoded: 调度节拍

/// 运行期退避阈值与活跃自旋轮次（[tuning]）；原子读写供热加载修改。
/// 4 个原子合并为单实例（守顶层变量棘轮）。
const IdleTuning = struct {
    sleep_5us: std.atomic.Value(usize) = .init(IDLE_SLEEP_5US_THRESHOLD),
    sleep_20us: std.atomic.Value(usize) = .init(IDLE_SLEEP_20US_THRESHOLD),
    sleep_100us: std.atomic.Value(usize) = .init(IDLE_SLEEP_100US_THRESHOLD),
    active_spin_count: std.atomic.Value(usize) = .init(ACTIVE_SPIN_COUNT),
};
var g_idle_tuning: IdleTuning = .{};

/// 设置活跃 TCP 连接下的自旋轮次上限（下限 1）。
pub fn setActiveSpinCount(v: usize) void {
    g_idle_tuning.active_spin_count.store(@max(v, 1), .monotonic);
}

/// 设置退避阈值；强制 5us<20us<100us 严格递增，避免非法配置导致退避错乱。
pub fn setIdleThresholds(t5: usize, t20: usize, t100: usize) void {
    const a = @max(t5, 1);
    const b = @max(t20, a + 1);
    const c = @max(t100, b + 1);
    g_idle_tuning.sleep_5us.store(a, .monotonic);
    g_idle_tuning.sleep_20us.store(b, .monotonic);
    g_idle_tuning.sleep_100us.store(c, .monotonic);
}

const IdleThresholds = struct { t5: usize, t20: usize, t100: usize };

fn idleThresholds() IdleThresholds {
    return .{
        .t5 = g_idle_tuning.sleep_5us.load(.monotonic),
        .t20 = g_idle_tuning.sleep_20us.load(.monotonic),
        .t100 = g_idle_tuning.sleep_100us.load(.monotonic),
    };
}

/// wait_for_events 的流转决策：.cont = 原主循环 continue（跳过本轮收尾），
/// .fallthrough = 自然推进到阶段 6/7。（P2 巨型函数拆分 2026-10-27）
pub const IdleDecision = enum { cont, fallthrough };

/// 阶段 5：空闲自适应退避 / busy 控制面节拍（P2 巨型函数拆分 2026-10-27）。
/// 返回 .cont 对应原主循环 continue（跳过本轮收尾）；.fallthrough 自然推进。
/// idle_count/busy_control_iter 经指针读写，其余语句逐句未动。
pub fn waitForEvents(comptime Net: type, self: anytype, has_event: bool, idle_count: *usize, busy_control_iter: *usize, loop_iter: usize, now: *i128) IdleDecision {
    // ============================================================================
    // 阶段 5: 等待或让步
    // ============================================================================
    // P0-PERF 2026-08-03: 先非阻塞轮询再阻塞等待。
    // 直接用 wait(1) 会导致 epoll_wait(1ms) 阻塞，即使 drainRxRing
    // 在 epoll_wait 返回后能处理 SHM RX ring 中的待处理数据。
    // 实测 97.5% 的 poll 调用为空（662k calls/646k empty），
    // poll 总耗时 749s > 运行时长（~600s），每调用 1.13ms 完全浪费。
    // P0-PERF: 先 wait(0) 无阻塞 drainRxRing，有数据立即处理；
    // 无数据时直接进入 wait(1) 兜底。此前额外的两次 wait(0)
    // 在空闲期只增加 epoll syscall；基线约 99.7% 的 poll 为空，
    // 因此保留一次预检即可兼顾已到达的 SHM/eventfd 与空闲 CPU。
    // P0-3 CPU-OPT 2026-09-03: 空闲自适应退避。wait(0) 预检后，
    // 无事件时按连续空闲轮次递增 epoll 阻塞超时（1→5→20→100ms），
    // worker 阻塞在内核 epoll_wait 真睡眠（0 CPU），eventfd 写入
    //（accept_ready 广播 / rx_efd 数据 / uds 控制面）即时唤醒。
    // 替代原固定 wait(1)+futex 轮询——实测空闲 CPU ~470% 全部浪费
    // 在 futex 每 1ms 醒来重做非阻塞 poll + drainRxRing + reapOn。
    if (!has_event) {
        idle_count.* +%= 1;
        busy_control_iter.* = 0;
        if (spinBeforeSleep(Net, self, idle_count) == .cont) return .cont;

        const quic_dynamic_timeout = quicDynamicTimeout(Net, self, idle_count, loop_iter);
        const idle_timeout = computeIdleTimeout(Net, self, idle_count, quic_dynamic_timeout);
        waitIdle(Net, self, idle_timeout, idle_count, now);
    } else {
        pollControlPlaneIfDue(Net, self, busy_control_iter);
    }
    return .fallthrough;
}

/// 自适应纯用户态自旋：活跃连接期间按 active_spin_count（默认 32 轮）吸收突发间隔；
/// 无活跃连接时 64 轮，尽快进入内核睡眠，避免多 worker 空转烧 CPU。
fn spinBeforeSleep(comptime Net: type, self: anytype, idle_count: *usize) IdleDecision {
    _ = Net;
    const max_spins: usize = if (self.hasActiveTcpConns()) g_idle_tuning.active_spin_count.load(.monotonic) else 64;
    if (idle_count.* <= max_spins) {
        std.atomic.spinLoopHint();
        std.atomic.spinLoopHint();
        std.atomic.spinLoopHint();
        std.atomic.spinLoopHint();
        // 在自旋中让出控制流回主循环阶段 1 统一收割 UDP，消除双倍 SHM 原子轮询；
        // 每 16 轮检查一次待决 accept，有连接时立即跳出进入 wait(0) 收割入队
        if ((idle_count.* & 15) == 0 and decouple.hasPendingAccepts()) {
            // 存在待决 accept，跳出自旋调用 wait(0)
        } else {
            return .cont;
        }
    }
    return .fallthrough;
}

/// HTTP/3 活跃窗口内保持 0 延迟；空闲后按 nextDeadline 计算 1..10ms 超时。
fn quicDynamicTimeout(comptime Net: type, self: anytype, idle_count: *usize, loop_iter: usize) ?i32 {
    _ = Net;
    var quic_dynamic_timeout: ?i32 = null;
    if (comptime build_options.http3) {
        if (self.quic_engine) |engine| {
            // V2: 在活跃 QUIC 交互窗口 (idle_count < 8192) 内保持 0 延迟，避免陷入内核睡眠导致 UDP 队列积压；
            // 每 64 轮检查一次 nextDeadline()，消除每轮虚函数遍历开销
            if (idle_count.* < QUIC_ACTIVE_IDLE_LIMIT) {
                if ((idle_count.* & 63) == 0) {
                    self.hot.cached_quic_has_deadline = (engine.nextDeadline() != null);
                }
                if (self.hot.cached_quic_has_deadline) {
                    quic_dynamic_timeout = 0;
                }
            } else if (engine.nextDeadline()) |earliest| {
                const mono_now = self.getMonoTimeNs(loop_iter);
                if (earliest <= mono_now) {
                    quic_dynamic_timeout = 0;
                } else {
                    const diff_ms = @as(i64, @intCast((earliest - mono_now) / std.time.ns_per_ms));
                    quic_dynamic_timeout = @intCast(@min(@max(diff_ms, 1), 10));
                }
            }
        }
    }
    return quic_dynamic_timeout;
}

/// 计算本轮空闲阻塞超时（代理待决优先 1ms，其次 QUIC deadline，最后按空闲轮次退避）。
fn computeIdleTimeout(comptime Net: type, self: anytype, idle_count: *usize, quic_dynamic_timeout: ?i32) i32 {
    _ = Net;
    return if (self.proxy_pending_count > 0 or
        (@hasField(@TypeOf(self.*), "h3_up_count") and self.h3_up_count > 0))
        @as(i32, 1)
    else if (quic_dynamic_timeout) |qt|
        qt
    else blk: {
        const t = idleThresholds();
        if (idle_count.* >= t.t100) break :blk 100;
        if (idle_count.* >= t.t20) break :blk 20;
        if (idle_count.* >= t.t5) break :blk 5;
        break :blk 1;
    };
}

/// 非阻塞时每 64 轮 wait(0) + spin；否则按 idle_timeout 阻塞等待。
fn waitIdle(comptime Net: type, self: anytype, idle_timeout: i32, idle_count: *usize, now: *i128) void {
    _ = Net;
    // P0-PERF: 当处于非阻塞轮询状态 (idle_timeout == 0) 时，
    // 每 64 轮调用一次 wait(0)，其余轮次保持轻量 spin，消除 epoll_wait(0) 系统调用风暴与高频原子读
    if (idle_timeout == 0) {
        if ((idle_count.* & 63) == 0) {
            const ready_depth = self.event_loop.wait(0) catch 0;
            if (ready_depth > 0) {
                idle_count.* = 0;
                now.* = @intCast(time_util.nanoTimestamp());
            }
        } else {
            std.atomic.spinLoopHint();
        }
    } else {
        const ready_depth = self.event_loop.wait(idle_timeout) catch 0;
        // 阻塞等待返回后立即刷新单调时钟，替代原先 idle_count>=2048 时每轮调用
        // clock_gettime 的逻辑，保证空闲超时精度同时消除忙轮询时钟开销。
        now.* = @intCast(time_util.nanoTimestamp());
        if (ready_depth > 0) {
            idle_count.* = 0;
        }
    }
}

/// busy worker 周期性驱动控制面与底层 Shard 事件收割。
fn pollControlPlaneIfDue(comptime Net: type, self: anytype, busy_control_iter: *usize) void {
    _ = Net;
    // P0-PERF: busy worker 周期性驱动控制面与底层 Shard 事件收割。
    // 达到轮次周期才轮询一次控制面，消除热路径系统调用风暴与每轮原子读。
    busy_control_iter.* +%= 1;
    const poll_interval = decouple.control_busy_poll_interval.*;
    const min_interval: usize = if (!self.hasActiveTcpConns()) 512 else 64;
    const effective_interval = @max(poll_interval, min_interval);
    if (busy_control_iter.* >= effective_interval) {
        busy_control_iter.* = 0;
        _ = self.event_loop.wait(0) catch 0;
    }
}

const testing = std.testing;

const FakeSelf = struct {
    proxy_pending_count: usize = 0,
    pub fn hasActiveTcpConns(self: *const FakeSelf) bool {
        _ = self;
        return false;
    }
};

test "worker_wait: idle timeout follows four-tier backoff" {
    var self = FakeSelf{};
    var idle: usize = 1;
    try testing.expectEqual(@as(i32, 1), computeIdleTimeout(void, &self, &idle, null));
    idle = 2047;
    try testing.expectEqual(@as(i32, 1), computeIdleTimeout(void, &self, &idle, null));
    idle = 2048;
    try testing.expectEqual(@as(i32, 5), computeIdleTimeout(void, &self, &idle, null));
    idle = 8192;
    try testing.expectEqual(@as(i32, 20), computeIdleTimeout(void, &self, &idle, null));
    idle = 16383;
    try testing.expectEqual(@as(i32, 20), computeIdleTimeout(void, &self, &idle, null));
    idle = 16384;
    try testing.expectEqual(@as(i32, 100), computeIdleTimeout(void, &self, &idle, null));
    idle = 1_000_000;
    try testing.expectEqual(@as(i32, 100), computeIdleTimeout(void, &self, &idle, null));
}

test "worker_wait: runtime idle thresholds can be retuned" {
    var self = FakeSelf{};
    var idle: usize = 10;
    setIdleThresholds(10, 20, 30);
    defer setIdleThresholds(IDLE_SLEEP_5US_THRESHOLD, IDLE_SLEEP_20US_THRESHOLD, IDLE_SLEEP_100US_THRESHOLD);
    try testing.expectEqual(@as(i32, 5), computeIdleTimeout(void, &self, &idle, null));
    idle = 20;
    try testing.expectEqual(@as(i32, 20), computeIdleTimeout(void, &self, &idle, null));
    idle = 30;
    try testing.expectEqual(@as(i32, 100), computeIdleTimeout(void, &self, &idle, null));
    // 非法（非递增）配置被钳制为严格递增。
    setIdleThresholds(50, 10, 5);
    idle = 49;
    try testing.expectEqual(@as(i32, 1), computeIdleTimeout(void, &self, &idle, null));
}

test "worker_wait: QUIC deadline and pending proxy override backoff" {
    var self = FakeSelf{};
    var idle: usize = 16384;
    try testing.expectEqual(@as(i32, 7), computeIdleTimeout(void, &self, &idle, 7));
    try testing.expectEqual(@as(i32, 0), computeIdleTimeout(void, &self, &idle, 0));
    self.proxy_pending_count = 1;
    try testing.expectEqual(@as(i32, 1), computeIdleTimeout(void, &self, &idle, 7));
}
