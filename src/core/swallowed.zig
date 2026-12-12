//! 清理与观测路径被吞掉错误的统一计数点。
//
// 规范：禁止裸 `catch {}`。连接关闭、epoll 注册、代理请求捕获等失败没有
// 返回通道时，至少累加一个原子计数，便于线上定位客户端断开/资源异常。

const std = @import("std");

pub const Site = enum(u8) {
    /// 连接关闭失败（对端已断开、句柄已回收等）。
    close,
    /// 适配层连接关闭失败。
    close_adapter,
    /// posix epoll 挂载失败。
    mount_epoll,
    /// 代理请求捕获失败。
    proxy_capture,
    /// procfs 观测文件写入失败。
    write_proc,
    /// 运行时初始化失败（启动期尽力而为路径）。
    runtime_init,
    /// 连接队列/过期队列写入失败（OOM）。
    conn_queue,
    /// 线程让出失败（仅避免裸 catch，不影响重试）。
    thread_yield,
};

const SLOT_COUNT = 16;

var counters = [_]std.atomic.Value(u64){std.atomic.Value(u64).init(0)} ** SLOT_COUNT;

comptime {
    if (@typeInfo(Site).@"enum".fields.len > SLOT_COUNT) @compileError("Site 分类超过 SLOT_COUNT");
}

pub inline fn note(site: Site) void {
    _ = counters[@intFromEnum(site)].fetchAdd(1, .monotonic);
}

pub inline fn count(site: Site) u64 {
    return counters[@intFromEnum(site)].load(.monotonic);
}

/// 关闭连接并记录失败；用于 `Net.close(id) catch {}` 的替代。
pub fn closeQuiet(comptime Net: type, id: u64) void {
    Net.close(id) catch {
        note(.close);
    };
}

test "swallowed: counters accumulate per site" {
    const before = count(.close);
    note(.close);
    try std.testing.expectEqual(before + 1, count(.close));
}
