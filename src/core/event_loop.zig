//! 事件循环封装。
// ============================================================================
// 事件循环封装 (Event Loop)
//
// 对 zlstack 的 Net.waitOn / Net.reapOn 的轻量封装，
// 按 CPU 核心编号绑定事件队列。
// 每个 Worker 持有一个独立的 EventLoop 实例。
// ============================================================================
const std = @import("std");
const socket_traits = @import("zlcore").traits.socket;

/// 事件类型（保留扩展，当前仅使用 tcp）
pub const EventType = enum { tcp, udp };

/// 事件描述符
pub const Event = struct {
    conn_id: ?u64,
    type: EventType = .tcp,
};

/// 泛型事件循环，Net 为底层 Socket 实现（如 posix_socket / zlink）
pub fn EventLoop(comptime Net: type) type {
    return struct {
        /// 绑定的 CPU 核心编号
        cpu_id: u16,

        const Self = @This();

        /// 创建事件循环实例
        pub fn init(cpu_id: usize) !Self {
            return Self{ .cpu_id = @intCast(cpu_id) };
        }
        /// 等待事件就绪，返回就绪事件数量
        /// 内部调用 driveCompletions：poll + ingest + advance + flush TX + publish
        pub noinline fn wait(self: Self, timeout: i32) !usize {
            return try Net.waitOn(self.cpu_id, timeout);
        }

        /// 轻量驱动：跳过 poll 系统调用，仅执行 ingest + advance + flush TX
        /// 适用于忙时循环，避免每次迭代都做 poll 带来的系统调用开销
        pub fn driveOnce(self: Self) !usize {
            _ = self;
            return try Net.driveOnce();
        }

        /// 轻量驱动 + 发布事件：跳过 poll，但发布引擎产生的事件供 reap 收割
        /// 忙时循环使用此方法，确保新事件（recv_ready/send_ready）能被及时处理
        pub noinline fn driveAndPublish(self: Self) !usize {
            if (comptime @hasDecl(Net, "driveAndPublishOn")) {
                return try Net.driveAndPublishOn(self.cpu_id);
            } else {
                return try Net.driveAndPublish();
            }
        }

        /// 收割一个就绪事件，返回 null 表示无剩余事件
        pub noinline fn reap(self: Self) ?socket_traits.SocketEvent {
            return Net.reapOn(self.cpu_id);
        }

        /// 批量收割事件，一次 Mutex 操作取出所有就绪事件
        /// 显著减少高 QPS 下的锁竞争开销
        pub noinline fn reapBatch(self: Self, out: []socket_traits.SocketEvent) usize {
            if (comptime @hasDecl(Net, "reapOnBatch")) {
                return Net.reapOnBatch(self.cpu_id, out);
            }
            // 回退：单次 reap 循环
            var count: usize = 0;
            while (count < out.len) {
                out[count] = Net.reapOn(self.cpu_id) orelse break;
                count += 1;
            }
            return count;
        }
    };
}
