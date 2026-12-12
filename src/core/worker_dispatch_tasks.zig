//! Worker 跨 Worker 任务队列。
// ============================================================================
// Worker 跨 Worker 任务队列（Worker Dispatch Tasks）
//
// 自 worker_dispatch.zig 拆分（2026-12-05）：drainTaskQueue 及其节拍测试。
// ============================================================================
const std = @import("std");
const ctx_mod = @import("../pipeline/context.zig");
const shared = @import("shared_state.zig");
const swallowed = @import("swallowed.zig");

/// 阶段 1：处理跨 Worker 移交队列。返回本轮是否消费过移交任务（对应原 has_event）。
/// 原 while(task_budget) 循环整体搬入，内层 break 仍指向该循环；has_event 赋值
/// 改为局部 consumed 返回值，主循环节拍不变。
pub fn drainTaskQueue(comptime Net: type, self: anytype, now: i128) bool {
    if (self.task_queue.isEmpty()) return false;
    var consumed = false;
    // ============================================================================
    // 阶段 1: 处理跨 Worker 移交队列（优先在事件处理前安装上下文）
    // ============================================================================
    _ = shared.global_state.workers; // 引用避免 unused warning
    var task_budget: usize = 256;
    while (task_budget > 0) : (task_budget -= 1) {
        const next_id = self.task_queue.pop() orelse break;
        consumed = true;
        std.log.debug("[TLS_DBG] Worker {} task_queue pop conn={}", .{ self.cpu_id, next_id });
        if (self.conn_map.contains(next_id)) {
            std.log.debug("[Worker {}] task_queue: conn={} already accepted, updating active status", .{ self.cpu_id, next_id });
            if (self.conn_map.get(next_id)) |ctx| {
                ctx.last_active = now;
            }
        } else {
            self.acceptNewConnection(next_id) catch |err| {
                std.log.err("[Worker {}] Failed to accept stolen/handoff conn={}: {}", .{ self.cpu_id, next_id, err });
                swallowed.closeQuiet(Net, next_id);
            };
        }
    }
    return consumed;
}

const testing = std.testing;

const MockNet = struct {
    pub fn close(_: u64) anyerror!void {}
};

const FakeQueue = struct {
    items: [300]u64 = undefined,
    head: usize = 0,
    len: usize = 0,

    pub fn isEmpty(self: *const FakeQueue) bool {
        return self.head == self.len;
    }

    pub fn pop(self: *FakeQueue) ?u64 {
        if (self.head == self.len) return null;
        const value = self.items[self.head];
        self.head += 1;
        return value;
    }
};

const DrainSelf = struct {
    cpu_id: usize = 0,
    accepted: usize = 0,
    task_queue: FakeQueue = .{},
    conn_map: std.AutoHashMap(u64, *ctx_mod.RequestContext),

    pub fn acceptNewConnection(self: *DrainSelf, _: u64) !void {
        self.accepted += 1;
    }
};

test "worker_dispatch: drain_task_queue consumes at most 256 tasks per round" {
    var map = std.AutoHashMap(u64, *ctx_mod.RequestContext).init(std.testing.allocator);
    defer map.deinit();
    var self = DrainSelf{ .conn_map = map };
    for (0..300) |i| {
        self.task_queue.items[i] = @intCast(i + 1);
    }
    self.task_queue.len = 300;

    const consumed = drainTaskQueue(MockNet, &self, 42);
    try testing.expect(consumed);
    try testing.expectEqual(@as(usize, 256), self.accepted);
    try testing.expectEqual(@as(usize, 44), self.task_queue.len - self.task_queue.head);

    const consumed_rest = drainTaskQueue(MockNet, &self, 43);
    try testing.expect(consumed_rest);
    try testing.expectEqual(@as(usize, 300), self.accepted);
}

test "worker_dispatch: drain_task_queue refreshes existing connection activity" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var rx: [8]u8 = undefined;
    var tx: [8]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 1,
        .arena = arena,
        .rx_buffer = rx[0..],
        .tx_buffer = tx[0..],
    };
    defer ctx.deinit();

    var map = std.AutoHashMap(u64, *ctx_mod.RequestContext).init(std.testing.allocator);
    defer map.deinit();
    try map.put(1, &ctx);

    var self = DrainSelf{ .conn_map = map };
    self.task_queue.items[0] = 1;
    self.task_queue.len = 1;

    const consumed = drainTaskQueue(MockNet, &self, 12_345);
    try testing.expect(consumed);
    try testing.expectEqual(@as(usize, 0), self.accepted);
    try testing.expectEqual(@as(i128, 12_345), ctx.last_active);
}
