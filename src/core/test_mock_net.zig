//! pipeline 与 worker 测试共用的 Mock Net。
// ============================================================================
// 共享测试 Mock Net（Shared Mock Net）
//
// pipeline_test.zig 与 worker_test.zig 共用：脚本化 recv 字节流、可配 send
// 预算与单条上限，并记录 send 落笔字节。全部状态为文件级 var，测试间通过
// reset() 隔离（Zig 测试在同一进程内顺序执行）。
// ============================================================================
const std = @import("std");

pub const MockNet = struct {
    pub const ZcBuffer = struct {
        data: []const u8,
        handle: *anyopaque,
    };

    /// recv 的预置字节流；耗尽后返回 WouldBlock。
    pub var incoming: []const u8 = "";
    pub var recv_pos: usize = 0;

    pub var recv_calls: usize = 0;
    pub var recv_zc_calls: usize = 0;
    pub var send_calls: usize = 0;

    /// send 的累计预算与单次上限（模拟 POSIX 部分写 + SHM ring 背压）。
    pub var send_budget: usize = std.math.maxInt(usize);
    pub var send_cap: usize = std.math.maxInt(usize);

    /// send 落笔记录，便于字节序与完整性断言。
    pub var sent: [16384]u8 = undefined;
    pub var sent_len: usize = 0;

    pub fn reset() void {
        incoming = "";
        recv_pos = 0;
        recv_calls = 0;
        recv_zc_calls = 0;
        send_calls = 0;
        send_budget = std.math.maxInt(usize);
        send_cap = std.math.maxInt(usize);
        sent_len = 0;
    }

    /// 预置下一段可读字节（从新流首字节开始）。
    pub fn feed(bytes: []const u8) void {
        incoming = bytes;
        recv_pos = 0;
    }

    pub fn recvZc(_: u64) anyerror!ZcBuffer {
        recv_zc_calls += 1;
        return error.NotSupported;
    }

    pub fn recv(_: u64, out: []u8) anyerror!usize {
        recv_calls += 1;
        if (recv_pos >= incoming.len) return error.WouldBlock;
        const n = @min(out.len, incoming.len - recv_pos);
        @memcpy(out[0..n], incoming[recv_pos..][0..n]);
        recv_pos += n;
        return n;
    }

    pub fn releaseZcBuffer(_: *anyopaque) void {}

    pub fn send(_: u64, data: []const u8) anyerror!usize {
        send_calls += 1;
        if (send_budget == 0) return error.WouldBlock;
        const n = @min(@min(data.len, send_budget), send_cap);
        @memcpy(sent[sent_len..][0..n], data[0..n]);
        sent_len += n;
        send_budget -= n;
        return n;
    }

    pub fn close(_: u64) anyerror!void {}
};
