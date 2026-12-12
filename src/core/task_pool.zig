//! 异步任务池。
// ============================================================================
// 异步任务池 (Task Pool)
//
// 用于剥离慢路径业务的异步任务池。
// 将耗时操作（如磁盘 I/O、加解密、复杂计算）分发到独立线程执行，
// 避免阻塞 Worker 事件循环。
// ============================================================================
const std = @import("std");
const ctx_mod = @import("../pipeline/context.zig");

/// 异步任务池
pub const TaskPool = struct {
    allocator: std.mem.Allocator,
    /// 工作线程数组
    threads: []std.Thread,

    /// 创建指定数量的线程池
    pub fn init(allocator: std.mem.Allocator, thread_count: usize) !*TaskPool {
        const self = try allocator.create(TaskPool);
        self.allocator = allocator;
        self.threads = try allocator.alloc(std.Thread, thread_count);
        // 此处应初始化具体的任务队列逻辑（如 MPSC 队列）
        return self;
    }

    /// 释放任务池资源
    pub fn deinit(self: *TaskPool) void {
        self.allocator.free(self.threads);
        self.allocator.destroy(self);
    }

    /// 将慢速业务分发到后台线程执行
    pub fn dispatch(self: *TaskPool, ctx: *ctx_mod.RequestContext, func: fn (*ctx_mod.RequestContext) void) !void {
        _ = self;
        // 生产环境中，这里会推入一个多生产多消费的队列（MPMC）
        // 此处为原理演示：启动一个独立线程执行
        const t = try std.Thread.spawn(.{}, func, .{ctx});
        t.detach();
    }
};

test "task_pool: task pool init and deinit" {
    const pool = try TaskPool.init(std.testing.allocator, 4);
    pool.deinit();
}
