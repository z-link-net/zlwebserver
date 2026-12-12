//! 无锁多生产者单消费者分发队列。
const std = @import("std");
const cache_align = @import("cache_align.zig");
const CACHE_LINE_SIZE = cache_align.CACHE_LINE_SIZE;

// 无锁分发队列 (MPSC - Multi-Producer Single-Consumer)
// 多个生产者并发写入，单个消费者读取
// 基于环形缓冲区实现，容量为 2 的幂
pub fn MpscQueue(comptime T: type) type {
    return struct {
        const Self = @This();

        // 环形缓冲区
        buffer: []T,
        // 容量掩码，用于快速取模
        mask: usize,
        // 写指针，生产者写入位置（独立缓存行，防止跨核伪共享）
        head: std.atomic.Value(usize) align(CACHE_LINE_SIZE),
        // 读指针，消费者读取位置（独立缓存行，避免与生产者竞争同一缓存行）
        tail: std.atomic.Value(usize) align(CACHE_LINE_SIZE),
        // 并发自旋锁（独立缓存行）
        lock: std.atomic.Value(bool) align(CACHE_LINE_SIZE),

        // 初始化队列，size_hint 会被向上取整为 2 的幂
        pub fn init(allocator: std.mem.Allocator, size_hint: usize) !Self {
            const size = std.math.ceilPowerOfTwo(usize, size_hint) catch return error.OutOfMemory;
            const buffer = try allocator.alloc(T, size);
            @memset(buffer, std.mem.zeroes(T));

            return .{
                .buffer = buffer,
                .mask = size - 1,
                .head = .init(0),
                .tail = .init(0),
                .lock = .init(false),
            };
        }

        // 释放队列缓冲区
        pub fn deinit(self: *Self, allocator: std.mem.Allocator) void {
            allocator.free(self.buffer);
        }

        // 生产者：多个线程并发写入，带自旋锁保证多生产者线程安全
        // 返回 true 表示成功，false 表示队列满
        pub fn push(self: *Self, item: T) bool {
            while (self.lock.cmpxchgWeak(false, true, .acquire, .monotonic) != null) {
                std.atomic.spinLoopHint();
            }
            defer self.lock.store(false, .release);

            const head = self.head.load(.monotonic);
            // P2-fix: tail 是消费者写入的跨线程共享值，需用 .acquire 与其 .release 配对，
            // 否则在非 TSO 平台可能读到过期 tail，误判队满而丢弃本可接受的连接。
            const tail = self.tail.load(.acquire);

            if (head -% tail >= self.buffer.len) {
                return false;
            }

            self.buffer[head & self.mask] = item;
            self.head.store(head +% 1, .release);
            return true;
        }

        // 消费者：单个线程读取
        // 返回 null 表示队列空
        pub fn pop(self: *Self) ?T {
            const tail = self.tail.load(.acquire);
            const head = self.head.load(.acquire);

            if (tail == head) {
                return null;
            }

            const item = self.buffer[tail & self.mask];
            self.tail.store(tail +% 1, .release);
            return item;
        }

        // 批量弹出多个元素到 out 切片中
        // 返回实际弹出的元素数量
        pub fn popBatch(self: *Self, out: []T) usize {
            const tail = self.tail.load(.acquire);
            const head = self.head.load(.acquire);

            const available = head -% tail;
            if (available == 0) return 0;

            const n = @min(available, out.len);
            for (0..n) |i| {
                out[i] = self.buffer[(tail +% i) & self.mask];
            }

            self.tail.store(tail +% n, .release);
            return n;
        }

        // 返回队列中当前元素数量
        pub fn len(self: *Self) usize {
            const head = self.head.load(.acquire);
            const tail = self.tail.load(.acquire);
            return head -% tail;
        }

        // len 的别名，兼容原 SpscRing 的 count() 接口
        pub fn count(self: *Self) usize {
            return self.len();
        }

        // 返回队列是否为空
        pub fn isEmpty(self: *Self) bool {
            if (self.head.load(.monotonic) == self.tail.load(.monotonic)) return true;
            return self.len() == 0;
        }

        // 返回队列总容量
        pub fn capacity(self: *const Self) usize {
            return self.buffer.len;
        }
    };
}

test {
    _ = MpscQueue(u32);
}

test "mpsc_queue: MpscQueue - basic push and pop" {
    const allocator = std.testing.allocator;

    var queue = try MpscQueue(u32).init(allocator, 16);
    defer queue.deinit(allocator);

    try std.testing.expect(queue.push(42));

    const item = queue.pop();
    try std.testing.expect(item != null);
    try std.testing.expectEqual(@as(u32, 42), item.?);
}

test "mpsc_queue: MpscQueue - queue full returns false" {
    const allocator = std.testing.allocator;

    var queue = try MpscQueue(u32).init(allocator, 4);
    defer queue.deinit(allocator);

    try std.testing.expect(queue.push(1));
    try std.testing.expect(queue.push(2));
    try std.testing.expect(queue.push(3));
    try std.testing.expect(queue.push(4));

    try std.testing.expect(!queue.push(5));
}

test "mpsc_queue: MpscQueue - empty queue returns null" {
    const allocator = std.testing.allocator;

    var queue = try MpscQueue(u32).init(allocator, 16);
    defer queue.deinit(allocator);

    try std.testing.expect(queue.pop() == null);
}

test "mpsc_queue: MpscQueue - len returns correct count" {
    const allocator = std.testing.allocator;

    var queue = try MpscQueue(u32).init(allocator, 16);
    defer queue.deinit(allocator);

    try std.testing.expectEqual(@as(usize, 0), queue.len());

    _ = queue.push(1);
    _ = queue.push(2);
    try std.testing.expectEqual(@as(usize, 2), queue.len());

    _ = queue.pop();
    try std.testing.expectEqual(@as(usize, 1), queue.len());
}

test "mpsc_queue: MpscQueue - popBatch returns multiple items" {
    const allocator = std.testing.allocator;

    var queue = try MpscQueue(u32).init(allocator, 16);
    defer queue.deinit(allocator);

    _ = queue.push(1);
    _ = queue.push(2);
    _ = queue.push(3);

    var out: [10]u32 = undefined;
    const count = queue.popBatch(&out);

    try std.testing.expectEqual(@as(usize, 3), count);
    try std.testing.expectEqual(@as(u32, 1), out[0]);
    try std.testing.expectEqual(@as(u32, 2), out[1]);
    try std.testing.expectEqual(@as(u32, 3), out[2]);
}

test "mpsc_queue: MpscQueue - FIFO order preserved" {
    const allocator = std.testing.allocator;

    var queue = try MpscQueue(u32).init(allocator, 128);
    defer queue.deinit(allocator);

    var i: u32 = 0;
    while (i < 100) : (i += 1) {
        try std.testing.expect(queue.push(i));
    }

    i = 0;
    while (i < 100) : (i += 1) {
        const item = queue.pop();
        try std.testing.expect(item != null);
        try std.testing.expectEqual(i, item.?);
    }

    try std.testing.expect(queue.pop() == null);
}
