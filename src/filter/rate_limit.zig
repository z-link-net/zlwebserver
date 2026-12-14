//! 令牌桶限流器。
// ============================================================================
// 令牌桶限流器 (Token Bucket Rate Limiter)
// A 层过滤器：高性能令牌桶限流
//
// 功能说明：
// - 基于令牌桶算法的请求限流
// - 使用 CAS 循环实现无锁并发访问，修复竞态条件
// - 令牌数量放大 1000 倍存储，避免浮点数精度丢失
// - 支持动态速率和容量配置
//
// 限流逻辑：
// 1. 每次请求到达时计算时间差产生的应增令牌
// 2. 如果令牌充足（>= 1000，即 >= 1 个令牌），消耗一个并允许通过
// 3. 否则拒绝请求（返回 false）
//
// P2-1 优化：使用 packed struct + CAS 循环原子更新 (tokens, last_fill)
// 修复原实现中多线程同时读取相同 last_fill 导致令牌重复计算的问题
// ============================================================================
const std = @import("std");
const ctx_mod = @import("../pipeline/context.zig");

/// 高性能令牌桶限流器 (A: 过滤器)
/// 使用 CAS 循环实现无锁并发访问，原子更新 tokens 和 last_fill
pub const TokenBucketFilter = struct {
    /// 每秒生成的令牌数（令牌填充速率）
    rate: f64,
    /// 桶容量（最大令牌数，控制突发流量，存储为 * 1000）
    capacity: u32,
    /// 打包状态：低 32 位 tokens，高 32 位 last_fill_ms
    state: std.atomic.Value(u64),

    const LAST_FILL_SHIFT: u6 = 32;
    const TOKENS_MASK: u64 = 0xFFFF_FFFF;

    /// 初始化令牌桶限流器
    /// rate: 每秒令牌生成速率，capacity: 桶容量
    pub fn init(rate: f64, capacity: f64) TokenBucketFilter {
        const cap_tokens: u32 = @truncate(@as(u64, @intFromFloat(capacity * 1000.0)));
        const now_ms: u32 = @truncate(@as(u64, @intCast(@divTrunc(@import("../utils/time.zig").nanoTimestamp(), std.time.ns_per_ms))));
        // 打包状态：[last_fill_ms:32][tokens:32]
        const packed_state: u64 = (@as(u64, now_ms) << LAST_FILL_SHIFT) | @as(u64, cap_tokens);
        return .{
            .rate = rate,
            .capacity = cap_tokens,
            .state = std.atomic.Value(u64).init(packed_state),
        };
    }

    /// 无上下文取令牌（P1 接线：guard 层与 H2/H3 路径共用）。
    /// 使用 CAS 循环原子更新 (tokens, last_fill)，修复竞态条件
    pub fn tryAcquire(self: *TokenBucketFilter) bool {
        const now_ms: u32 = @truncate(@as(u64, @intCast(@divTrunc(@import("../utils/time.zig").nanoTimestamp(), std.time.ns_per_ms))));

        while (true) {
            const old_state = self.state.load(.monotonic);
            const old_tokens: u32 = @truncate(old_state & TOKENS_MASK);
            const old_last_fill: u32 = @truncate(old_state >> LAST_FILL_SHIFT);

            // 计算新增令牌
            const delta_ms: u32 = now_ms -% old_last_fill;
            const delta_sec = @as(f64, @floatFromInt(delta_ms)) / 1000.0;
            const new_tokens_float = delta_sec * self.rate;

            var new_tokens: u32 = old_tokens;
            var new_last_fill: u32 = old_last_fill;

            if (new_tokens_float >= 0.001) {
                const added: u32 = @truncate(@as(u64, @intFromFloat(new_tokens_float * 1000.0)));
                new_tokens = @min(self.capacity, old_tokens +| added);
                new_last_fill = now_ms;
            }

            // 尝试消耗一个令牌
            if (new_tokens >= 1000) {
                new_tokens -= 1000;
                // 打包新状态并尝试 CAS
                const new_state: u64 = (@as(u64, new_last_fill) << LAST_FILL_SHIFT) | @as(u64, new_tokens);
                if (self.state.cmpxchgWeak(old_state, new_state, .monotonic, .monotonic) == null) {
                    return true; // 允许通过
                }
                // CAS 失败（其他线程修改了状态），重试
                continue;
            }

            // 令牌不足，拒绝
            return false;
        }
    }

    /// 过滤器接口适配：保留旧签名，委托 tryAcquire
    pub fn preHandle(self: *TokenBucketFilter, ctx: *ctx_mod.RequestContext) bool {
        _ = ctx;
        return self.tryAcquire();
    }
};

test "rate_limit: TokenBucketFilter consume and limit" {
    var tb = TokenBucketFilter.init(100.0, 5.0); // 5 capacity, 100/sec
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var rx_buf: [32]u8 = undefined;
    var tx_buf: [32]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 1,
        .arena = arena,
        .rx_buffer = rx_buf[0..],
        .tx_buffer = tx_buf[0..],
    };

    // 应该允许初始容量 5 次
    var allowed: usize = 0;
    for (0..10) |_| {
        if (tb.preHandle(&ctx)) {
            allowed += 1;
        }
    }
    try std.testing.expectEqual(@as(usize, 5), allowed);
}
