//! decouple 模块共享的环形缓冲与消息类型。
// decouple 模块共享的环形缓冲原语与消息类型。

const std = @import("std");
const build_options = @import("build_options");
const zabi = @import("zlcore").zabi;
const socket_traits = @import("zlcore").traits.socket;
const zlcore = @import("zlcore");
const swallowed = @import("swallowed.zig");
const SocketApiAdapter = zlcore.impl.socket;

/// 单连接收发队列容量（-Ddecouple-conn-queue）。
pub const CONN_QUEUE_CAPACITY: usize = build_options.decouple_conn_queue;

pub const HandoffEvent = struct {
    typ: SocketApiAdapter.EventType,
    conn_id: ?u64 = null,
    listener_id: ?u64 = null,
    retries: u16 = 0,
};

pub const SpinLock = struct {
    state: std.atomic.Mutex = .unlocked,

    pub fn lock(self: *SpinLock) void {
        var iters: usize = 0;
        while (!self.state.tryLock()) {
            iters += 1;
            if (iters < 32) {
                std.atomic.spinLoopHint();
            } else {
                std.Thread.yield() catch {
                    swallowed.note(.thread_yield);
                };
                iters = 0;
            }
        }
    }

    pub fn unlock(self: *SpinLock) void {
        self.state.unlock();
    }
};

pub const ConnectRequest = struct {
    host: []const u8,
    port: u16,
    proto: u8 = 0,
    resolved_ip: u32 = 0,
    result_id: ?u64 = null,
    result_err: ?anyerror = null,
    done: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    /// P2 异步外联：发起方宣告放弃（下游已断开/超时）。drain 方在执行 connect 前
    /// 检查；slot 内存由发起方槽池常驻持有，放弃后仍等 done 写回才回收，无 UAF。
    cancelled: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
};

pub const WriteRequest = struct {
    conn_id: u64,
    typ: enum { send, close, release_zc, connect },
    connect_req: ?*ConnectRequest = null,
    handle: ?*anyopaque = null,
};

// 64 字节 Cache-line 对齐的无锁环形队列 (Vyukov Bounded MPSC/MPMC Queue)
// 消除自旋锁抢占、消除上下文切换开销，提供极高吞吐与确定性超低延迟。
pub fn LockFreeRingBuffer(comptime T: type, comptime capacity: usize) type {
    comptime {
        std.debug.assert(std.math.isPowerOfTwo(capacity));
    }
    const mask = capacity - 1;
    const Cell = struct {
        sequence: std.atomic.Value(usize),
        data: T,
    };

    return struct {
        buffer: [capacity]Cell = undefined,
        _pad1: [64]u8 = [_]u8{0} ** 64,
        enqueue_pos: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
        _pad2: [64]u8 = [_]u8{0} ** 64,
        dequeue_pos: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
        _pad3: [64]u8 = [_]u8{0} ** 64,

        pub fn initInPlace(self: *@This()) void {
            self.enqueue_pos = std.atomic.Value(usize).init(0);
            self.dequeue_pos = std.atomic.Value(usize).init(0);
            for (&self.buffer, 0..) |*cell, i| {
                cell.sequence = std.atomic.Value(usize).init(i);
            }
        }

        pub fn push(self: *@This(), item: T) bool {
            var pos = self.enqueue_pos.load(.monotonic);
            while (true) {
                const cell = &self.buffer[pos & mask];
                const seq = cell.sequence.load(.acquire);
                const diff = @as(isize, @bitCast(seq -% pos));
                if (diff == 0) {
                    if (self.enqueue_pos.cmpxchgWeak(pos, pos +% 1, .monotonic, .monotonic)) |next_pos| {
                        pos = next_pos;
                    } else {
                        cell.data = item;
                        cell.sequence.store(pos +% 1, .release);
                        return true;
                    }
                } else if (diff < 0) {
                    return false; // Queue full
                } else {
                    pos = self.enqueue_pos.load(.monotonic);
                }
            }
        }

        pub fn pop(self: *@This()) ?T {
            const pos = self.dequeue_pos.load(.monotonic);
            const cell = &self.buffer[pos & mask];
            const seq = cell.sequence.load(.acquire);
            const diff = @as(isize, @bitCast(seq -% (pos +% 1)));
            if (diff == 0) {
                self.dequeue_pos.store(pos +% 1, .monotonic);
                const item = cell.data;
                cell.sequence.store(pos +% mask +% 1, .release);
                return item;
            }
            return null;
        }

        pub inline fn len(self: *const @This()) usize {
            const enq = self.enqueue_pos.load(.monotonic);
            const deq = self.dequeue_pos.load(.monotonic);
            if (enq >= deq) return enq - deq;
            return 0;
        }
    };
}

// 用于通信的线程安全环形缓冲区
pub fn MutexRingBuffer(comptime T: type, comptime capacity: usize) type {
    return struct {
        lock_state: SpinLock = .{},
        buffer: [capacity]T = undefined,
        head: usize = 0,
        tail: usize = 0,
        size: usize = 0,
        // len() 被等待路径用作无锁的就绪/深度提示；
        // 变更仍由 lock_state 串行化，这个镜像值避免
        // 这些只读检查与生产者/消费者争用。
        size_snapshot: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),

        pub fn init() @This() {
            return .{};
        }

        pub fn push(self: *@This(), item: T) bool {
            self.lock_state.lock();
            defer self.lock_state.unlock();
            if (self.size == capacity) return false;
            self.buffer[self.head] = item;
            self.head = (self.head + 1) % capacity;
            self.size += 1;
            // 该镜像值仅作就绪/深度提示；权威
            // 大小与所有元素访问仍由 lock_state 保护。
            self.size_snapshot.store(self.size, .monotonic);
            return true;
        }

        pub fn pop(self: *@This()) ?T {
            self.lock_state.lock();
            defer self.lock_state.unlock();
            if (self.size == 0) return null;
            const item = self.buffer[self.tail];
            self.tail = (self.tail + 1) % capacity;
            self.size -= 1;
            self.size_snapshot.store(self.size, .monotonic);
            return item;
        }

        pub inline fn len(self: *const @This()) usize {
            return self.size_snapshot.load(.monotonic);
        }
    };
}

pub const IncomingData = union(enum) {
    copied: []const u8,
    zero_copy: struct {
        data: []const u8,
        handle: *anyopaque,
    },
};

pub const OutgoingBuffer = struct {
    data: []const u8,
    off: usize = 0,
};

pub const ConnRoute = struct {
    owner_worker: u16 = 0,
    incoming_queue: MutexRingBuffer(IncomingData, CONN_QUEUE_CAPACITY) = MutexRingBuffer(IncomingData, CONN_QUEUE_CAPACITY).init(),
    outgoing_queue: MutexRingBuffer(OutgoingBuffer, CONN_QUEUE_CAPACITY) = MutexRingBuffer(OutgoingBuffer, CONN_QUEUE_CAPACITY).init(),
    leftover: ?[]const u8 = null,
    leftover_send: ?OutgoingBuffer = null,
    closed: bool = false,
};
