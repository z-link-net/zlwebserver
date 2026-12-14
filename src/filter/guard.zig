//! 流量守卫，为 rate_limit 令牌桶提供接线。
// ============================================================================
// 流量守卫 (Guard) — rate_limit 令牌桶的接线层
// ============================================================================
// P1 修复：TokenBucketFilter 此前造而未装（无任何调用点）。本模块提供
// 进程级全局守卫，供三条协议路径共享同一令牌桶：
// - H1：pipeline.ProcessHandler 前置检查（拒绝 → 429 文本响应 + 关连接）
// - H2：session.respondStream 检查（拒绝 → 帧内 429，不破坏二进制帧边界）
// - H3：http3/adapter.dispatch 检查（拒绝 → 429）
// 配置入口：zlwebserver.toml [guard] 段（默认 enabled=false → 恒允许、零开销）。
// ============================================================================
const std = @import("std");
const server_context = @import("../core/server_context.zig");
const ctx_mod = @import("../pipeline/context.zig");
const http_error = @import("../core/http_error.zig");
const rate_limit = @import("rate_limit.zig");
const time_util = @import("../utils/time.zig");

/// per-IP 令牌桶编译期最大槽数（2 的幂，开放定址 + 线性探测）
const max_per_ip_slots: usize = 4096; // allow-hardcoded: 数组容量单一事实源
/// 默认探测上限（运行时可配：[guard].per_ip_probe）
const default_per_ip_probe_limit: usize = 16;
const TOKENS_MASK: u64 = 0xFFFF_FFFF;
const LAST_FILL_SHIFT: u6 = 32;

/// 单个对端 IP 的令牌桶（全原子，无锁）。ip4==0 视为空槽。
const PerIpEntry = struct {
    ip4: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
    /// packed：低 32 位 tokens(*1000)，高 32 位 last_fill_ms
    state: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
};

pub const Guard = struct {
    /// 令牌桶；null 表示未启用（恒允许）
    bucket: ?rate_limit.TokenBucketFilter = null,
    /// 观测计数（monotonic，仅统计用途）
    allowed: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    rejected: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    // ============================================================================
    // per-IP 令牌桶（WAF L3/L4 身份维度；默认 rate<=0 → 关闭、零开销）
    // ============================================================================
    per_ip_rate: f64 = 0,
    per_ip_capacity: u32 = 0, // 令牌 *1000
    per_ip_table: [max_per_ip_slots]PerIpEntry = [_]PerIpEntry{.{}} ** max_per_ip_slots,
    /// 运行时有效槽数（2 的幂，<= 编译期容量）与探测上限。
    per_ip_slots_active: usize = max_per_ip_slots,
    per_ip_probe_limit: usize = default_per_ip_probe_limit,
    per_ip_allowed: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    per_ip_rejected: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),

    /// 启动/热加载时配置。enabled=false 或 rate<=0 → 关闭（桶置 null）。
    pub fn configure(self: *Guard, enabled: bool, rate: f64, burst: f64) void {
        if (!enabled or rate <= 0.0) {
            self.bucket = null;
            return;
        }
        self.bucket = rate_limit.TokenBucketFilter.init(rate, if (burst > 0.0) burst else rate);
    }

    /// 无上下文判定（H2 会话层 / H3 适配器使用）
    pub fn allowGlobal(self: *Guard) bool {
        if (self.bucket == null) return true;
        if (self.bucket.?.tryAcquire()) {
            _ = self.allowed.fetchAdd(1, .monotonic);
            return true;
        }
        _ = self.rejected.fetchAdd(1, .monotonic);
        return false;
    }

    /// 配置 per-IP 令牌桶（[guard].per_ip_rate/per_ip_burst）。rate<=0 → 关闭并清表。
    pub fn configurePerIp(self: *Guard, rate: f64, burst: f64) void {
        if (rate <= 0.0) {
            self.per_ip_rate = 0;
            self.per_ip_capacity = 0;
            return;
        }
        self.per_ip_rate = rate;
        const cap = if (burst > 0.0) burst else rate;
        self.per_ip_capacity = @truncate(@as(u64, @intFromFloat(cap * 1000.0)));
    }

    /// 配置 per-IP 令牌桶容量与探测粒度（[guard].per_ip_slots/per_ip_probe）。
    /// 槽数归一化为不超过编译期容量的 2 的幂；变更槽数时清空旧表避免错位读取。
    pub fn configurePerIpLimits(self: *Guard, slots: usize, probe: usize) void {
        var normalized: usize = @min(@max(slots, 64), max_per_ip_slots);
        var pow2: usize = 64;
        while (pow2 * 2 <= normalized) pow2 *= 2;
        normalized = pow2;
        if (normalized != self.per_ip_slots_active) {
            for (&self.per_ip_table) |*entry| {
                entry.ip4.store(0, .monotonic);
                entry.state.store(0, .monotonic);
            }
            self.per_ip_slots_active = normalized;
        }
        self.per_ip_probe_limit = @min(@max(probe, 1), 128);
    }

    inline fn perIpIdx(self: *const Guard, ip4: u32) usize {
        var h = ip4 *% 0x9E37_79B1;
        h ^= h >> 16;
        return @intCast(h & (self.per_ip_slots_active - 1));
    }

    fn drainPerIpSlot(self: *Guard, slot: *PerIpEntry, now_ms: u32) bool {
        while (true) {
            const old_state = slot.state.load(.monotonic);
            const old_tokens: u32 = @truncate(old_state & TOKENS_MASK);
            const old_last: u32 = @truncate(old_state >> LAST_FILL_SHIFT);
            const delta_ms: u32 = now_ms -% old_last;
            const addf = (@as(f64, @floatFromInt(delta_ms)) / 1000.0) * self.per_ip_rate;
            var nt = old_tokens;
            var nl = old_last;
            if (addf >= 0.001) {
                const added: u32 = @truncate(@as(u64, @intFromFloat(addf * 1000.0)));
                nt = @min(self.per_ip_capacity, old_tokens +| added);
                nl = now_ms;
            }
            if (nt >= 1000) {
                nt -= 1000;
                const new_state: u64 = (@as(u64, nl) << LAST_FILL_SHIFT) | nt;
                if (slot.state.cmpxchgWeak(old_state, new_state, .monotonic, .monotonic) == null) {
                    _ = self.per_ip_allowed.fetchAdd(1, .monotonic);
                    return true;
                }
                continue;
            }
            _ = self.per_ip_rejected.fetchAdd(1, .monotonic);
            return false;
        }
    }

    /// per-IP 判定：未启用(rate<=0)或身份未知(ip4==0) → 放行；探测耗尽(过载) → 放行(不误杀)。
    pub fn allowPerIp(self: *Guard, ip4: u32) bool {
        if (self.per_ip_rate <= 0.0) return true;
        if (ip4 == 0) return true;
        const now_ms: u32 = @truncate(@as(u64, @intCast(@divTrunc(time_util.nanoTimestamp(), std.time.ns_per_ms))));
        const base = self.perIpIdx(ip4);
        var probe: usize = 0;
        while (probe < self.per_ip_probe_limit) : (probe += 1) {
            const slot = &self.per_ip_table[(base + probe) % self.per_ip_slots_active];
            const cur = slot.ip4.load(.acquire);
            if (cur == 0) {
                if (slot.ip4.cmpxchgStrong(0, ip4, .acq_rel, .monotonic) == null) {
                    // 认领成功：填充初始满桶，直接消耗一个令牌
                    slot.state.store((@as(u64, now_ms) << LAST_FILL_SHIFT) | (self.per_ip_capacity -| 1000), .release);
                    _ = self.per_ip_allowed.fetchAdd(1, .monotonic);
                    return true;
                }
                continue; // 竞争失败：重读本槽（下一轮处理他方写入的同一 ip 或不同 ip）
            }
            if (cur == ip4) return self.drainPerIpSlot(slot, now_ms);
        }
        _ = self.per_ip_allowed.fetchAdd(1, .monotonic);
        return true;
    }

    /// H1 pipeline 判定：全局令牌桶 + per-IP 令牌桶串联（各自默认关闭时恒允许）。
    pub fn allowRequest(self: *Guard, ctx: *ctx_mod.RequestContext) bool {
        if (!self.allowGlobal()) return false;
        if (!self.allowPerIp(ctx.peer_ip4)) return false;
        return true;
    }
};

/// 进程级全局守卫（worker 线程共享同一令牌桶；桶内部 CAS 无锁）
pub var global: Guard = .{};

/// 指定上下文的Guard；未注入时回退进程级实例。
pub fn forContext(server_ctx: *server_context.ServerContext) *Guard {
    if (server_ctx.guard_state) |raw| return @ptrCast(@alignCast(raw));
    return &global;
}

/// 拒绝响应（仅 H1 明文路径使用）：
/// - H2/TLS 连接不能安全插入 HTTP/1 文本（会破坏二进制帧/加密边界）→ 关连接；
/// - 其余写 429 + Connection: close 进 tx，转入 WriteTxBuffer。
pub fn reject(ctx: *ctx_mod.RequestContext) void {
    if (ctx.is_http2 or ctx.is_tls) {
        ctx.close_reason = .pipeline_close;
        ctx.state = .Close;
        return;
    }
    if (http_error.write(ctx, .{ .status = 429, .body = "rate limited", .close = true }) > 0) {
        ctx.state = .WriteTxBuffer;
    } else {
        ctx.close_reason = .pipeline_close;
        ctx.state = .Close;
    }
}

test "guard: Guard disabled by default allows all" {
    var g = Guard{};
    try std.testing.expect(g.allowGlobal());
    g.configure(false, 1.0, 1.0);
    try std.testing.expect(g.allowGlobal());
}

test "guard: Guard rate limits after burst exhaustion" {
    var g = Guard{};
    g.configure(true, 1.0, 3.0); // 3 突发容量
    var allowed: usize = 0;
    for (0..10) |_| {
        if (g.allowGlobal()) allowed += 1;
    }
    try std.testing.expectEqual(@as(usize, 3), allowed);
    try std.testing.expectEqual(@as(u64, 7), g.rejected.load(.monotonic));

    // 关闭后恢复恒允许（热加载 reload 路径语义）
    g.configure(false, 0, 0);
    try std.testing.expect(g.allowGlobal());
}

test "guard: per-IP capacity and probe limits are clamped" {
    var g = Guard{};
    g.configurePerIpLimits(1000, 0);
    // 非 2 的幂向下归一化到 512；探测下限 1。
    try std.testing.expectEqual(@as(usize, 512), g.per_ip_slots_active);
    try std.testing.expectEqual(@as(usize, 1), g.per_ip_probe_limit);

    g.configurePerIpLimits(1, 999);
    try std.testing.expectEqual(@as(usize, 64), g.per_ip_slots_active);
    try std.testing.expectEqual(@as(usize, 128), g.per_ip_probe_limit);

    g.configurePerIpLimits(4096, 16);
    try std.testing.expectEqual(@as(usize, 4096), g.per_ip_slots_active);
    try std.testing.expectEqual(@as(usize, 16), g.per_ip_probe_limit);

    // 槽数变更后仍可正常分配/命中
    g.configurePerIp(1000.0, 1000.0);
    try std.testing.expect(g.allowPerIp(0x0A000001));
    try std.testing.expect(g.allowPerIp(0x0A000002));
}
