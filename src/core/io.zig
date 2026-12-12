//! IO 引擎封装。
// ============================================================================
// IO 引擎封装 (IO Engine)
//
// 对底层 Socket API（如 zlstack / posix）的泛型封装，
// 提供 listen / wait / reap 的统一接口。
// 主要用于主线程或简化场景（非 Worker 模式）。
// ============================================================================
const std = @import("std");
const socket_traits = @import("zlcore").traits.socket;

/// 泛型 IO 引擎，Net 为底层 Socket 实现
pub fn Engine(comptime Net: type) type {
    return struct {
        allocator: std.mem.Allocator,

        const Self = @This();

        /// 创建 IO 引擎实例
        pub fn init(allocator: std.mem.Allocator) !Self {
            return Self{ .allocator = allocator };
        }

        /// 在指定端口上监听，返回 listener_id
        pub fn listen(self: *Self, port: u16) !u64 {
            _ = self;
            return try Net.listen(port);
        }

        /// 等待事件就绪（始终等待队列 0）
        pub fn wait(self: *Self, timeout_ms: i32) !usize {
            _ = self;
            return try Net.waitOn(0, timeout_ms);
        }

        /// 收割一个就绪事件（始终收割队列 0）
        pub fn reap(self: *Self) ?socket_traits.SocketEvent {
            _ = self;
            return Net.reapOn(0);
        }
    };
}
