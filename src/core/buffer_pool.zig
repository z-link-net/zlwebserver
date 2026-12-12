//! 预分配缓冲区池，支持零拷贝与 Hugepages。
// ============================================================================
// 预分配缓冲区池 (Buffer Pool)
//
// 零拷贝 Pipeline 的缓冲区池，支持 Hugepages。
// 预分配固定大小的缓冲区块，避免运行时重复分配内存。
// 使用 mmap 分配大块连续内存，优先使用 Hugepages 以降低 TLB Miss。
// ============================================================================
const std = @import("std");

/// 泛型缓冲区池
///
/// buffer_size: 每个缓冲区的大小
/// pool_size:   缓冲区数量
pub fn BufferPool(comptime buffer_size: usize, comptime pool_size: usize) type {
    return struct {
        const Self = @This();

        /// 检查 mmap 返回值是否为错误码
        fn isMmapError(ptr: usize) bool {
            return ptr >= @as(usize, @bitCast(@as(isize, -4095)));
        }

        /// 预分配的大块连续内存起始指针
        buffers: [*]u8 = undefined,
        /// 空闲缓冲区索引栈（LIFO，无锁栈）
        free_indices: [pool_size]usize = undefined,
        /// 空闲栈顶指针（初始 = pool_size，表示栈空）
        free_top: usize = pool_size,
        /// 槽位占用位图：true=当前空闲，false=已被 acquire 持有。
        /// 用于 O(1) 检测双重释放（double release），避免同一缓冲区被两次 acquire 造成立即别名。
        free_slots: [pool_size]bool = [_]bool{true} ** pool_size,

        /// 初始化缓冲区池：使用 mmap 分配大块连续内存
        /// 返回 error.MmapFailed 如果 mmap 分配失败
        pub fn init() !Self {
            // 优先使用 Hugepages（MAP_HUGETLB），失败时回退到普通匿名映射
            const total_size = pool_size * buffer_size;
            var ptr = std.os.linux.mmap(
                null,
                total_size,
                std.os.linux.PROT{ .READ = true, .WRITE = true },
                std.os.linux.MAP{ .TYPE = .PRIVATE, .ANONYMOUS = true, .HUGETLB = true },
                -1,
                0,
            );
            if (isMmapError(ptr)) {
                // Hugepages 不可用，回退到普通匿名映射并记录警告 (Z-7)
                std.log.warn("buffer_pool: MAP_HUGETLB unavailable for size={}, falling back to regular anonymous mmap", .{total_size});
                ptr = std.os.linux.mmap(
                    null,
                    total_size,
                    std.os.linux.PROT{ .READ = true, .WRITE = true },
                    std.os.linux.MAP{ .TYPE = .PRIVATE, .ANONYMOUS = true },
                    -1,
                    0,
                );
                if (isMmapError(ptr)) return error.MmapFailed;
            }

            var self = Self{
                .buffers = @as([*]u8, @ptrFromInt(ptr)),
            };
            // 初始化空闲栈：所有缓冲区索引均可分配
            for (0..pool_size) |i| self.free_indices[i] = i;
            return self;
        }

        /// 从池中取一个缓冲区，返回 null 表示池已耗尽
        pub fn acquire(self: *Self) ?[]u8 {
            if (self.free_top == 0) return null;
            self.free_top -= 1;
            const idx = self.free_indices[self.free_top];
            self.free_slots[idx] = false;
            return self.buffers[idx * buffer_size .. (idx + 1) * buffer_size];
        }

        /// 将缓冲区归还到池中
        pub fn release(self: *Self, buffer: []u8) void {
            const addr = @intFromPtr(buffer.ptr);
            const base_addr = @intFromPtr(self.buffers);
            const total_size = pool_size * buffer_size;

            // 安全检查：拒绝归还不在池范围内的外来指针
            if (addr < base_addr) return;

            const offset = addr - base_addr;
            if (offset >= total_size) return;
            if (offset % buffer_size != 0) return;
            if (self.free_top >= pool_size) return;

            const idx = offset / buffer_size;

            // 双重释放检测：若该槽已处于空闲态，说明是重复归还，直接忽略，
            // 否则会把同一 idx 二次压栈导致后续两次 acquire 返回同一缓冲区（数据串扰）。
            if (self.free_slots[idx]) return;
            self.free_slots[idx] = true;

            self.free_indices[self.free_top] = idx;
            self.free_top += 1;
        }

        /// 释放 mmap 大块内存（关停时回收，避免每 worker 数十 MB 常驻泄漏）
        pub fn deinit(self: *Self) void {
            const total_size = pool_size * buffer_size;
            _ = std.os.linux.munmap(@ptrCast(self.buffers), total_size);
        }
    };
}

test "buffer_pool: buffer pool release ignores external buffer slices" {
    var pool = try BufferPool(64, 4).init();
    const before = pool.free_top;

    var external: [64]u8 = undefined;
    pool.release(external[0..]);

    try std.testing.expectEqual(before, pool.free_top);
}

test "buffer_pool: buffer pool ignores double release (P2-b regression)" {
    var pool = try BufferPool(64, 4).init(); // free_top 初始 = 4
    const a = pool.acquire() orelse return error.TestUnexpectedResult; // ft=3
    const b = pool.acquire() orelse return error.TestUnexpectedResult; // ft=2
    _ = b;
    pool.release(a); // ft=3，a 槽转空闲
    try std.testing.expectEqual(@as(usize, 3), pool.free_top);
    // 再次归还同一缓冲区 a：此时 ft=3 < pool_size=4，容量守卫不会拦截，
    // 必须由 free_slots 位图识别为重复归还并忽略；若无位图则 ft 会误增到 4，
    // 导致后续两次 acquire 返回同一缓冲区（数据串扰）。
    pool.release(a);
    try std.testing.expectEqual(@as(usize, 3), pool.free_top);
}

test "buffer_pool: buffer pool init returns mapped slices" {
    var pool = try BufferPool(64, 4).init();
    const first = pool.acquire() orelse return error.TestUnexpectedResult;

    try std.testing.expect(first.len == 64);
    try std.testing.expect(@intFromPtr(first.ptr) > 0x10000);
}

/// ConnectionState 统一从 pipeline/state.zig 导入
/// 旧的本地 ConnectionState 和 Connection 定义已移除
pub const ConnectionState = @import("../pipeline/state.zig").ConnectionState;
