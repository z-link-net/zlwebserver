//! 下游 H1 透明代理 → H2/H2C/TLS H2 上游的会话流绑定。
// ============================================================================
// 与 H1 字节桥的区别：上游是多路复用连接，每条下游请求绑定会话内的一条流；
// 响应已由 client_session 翻译成 H1 字节，直接写回下游 socket。
// 当前按「一条下游连接一个请求」收口：响应结束/失败后关闭下游，上游会话留在池中。
// ============================================================================
const std = @import("std");
const proxy_h1_compress = @import("../handler/proxy_h1_compress.zig");

pub const Link = struct {
    allocator: std.mem.Allocator,
    down_id: u64,
    up_id: u64 = 0,
    /// 兼容 h2_proxy 链接接口的占位字段。
    stream_id: u32 = 0,
    /// 已构造的 H1 请求字节（所有权在 openStream 成功后移交会话）。
    req: []u8,
    req_off: usize = 0,
    ws: bool = false,
    node: ?*anyopaque = null,
    sess_slot: u8 = 0xff,
    sess_epoch: u32 = 0,
    sess_sid: u32 = 0,
    pending_slot: u8 = 0xff,
    pending_epoch: u32 = 0,
    pending_leader: bool = false,
    tries: u8 = 0,
    start_idx: u16 = 0,
    /// 命中的 [[locations]] 索引（no_location = 旧式默认前缀）。
    location_idx: u16 = @import("../pipeline/context.zig").no_location,
    /// 请求开始时捕获的路由快照代际。
    table_gen: u64 = 0,
    down_gone: bool = false,
    started: bool = false,
    done: bool = false,
    /// H1 响应压缩过滤器（client_session 已输出 H1 字节，复用同一过滤器）。
    resp_filter: ?*proxy_h1_compress.State = null,
    /// 已向下游写出至少一个响应字节（失败时决定补 502 还是直接关闭）。
    resp_started: bool = false,
    /// 响应已全部交给下游，但 tx_buffer 仍有暂存字节：flush 后关闭下游。
    close_after_flush: bool = false,
};

pub fn create(
    allocator: std.mem.Allocator,
    down_id: u64,
    req: []const u8,
    tries: u8,
    start_idx: u16,
) !*Link {
    const link = try allocator.create(Link);
    errdefer allocator.destroy(link);
    link.* = .{
        .allocator = allocator,
        .down_id = down_id,
        .req = try allocator.dupe(u8, req),
        .tries = tries,
        .start_idx = start_idx,
    };
    return link;
}

/// H1 代理请求是否为 WebSocket Upgrade：隧道需要 client.zig 的扩展 CONNECT，
/// 不能走普通会话流的请求/响应路径。
pub fn isWebSocketRequest(req: []const u8) bool {
    var it = std.mem.splitSequence(u8, req, "\r\n");
    while (it.next()) |line| {
        if (line.len == 0) break;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        if (!std.ascii.eqlIgnoreCase(name, "upgrade")) continue;
        const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
        return std.ascii.eqlIgnoreCase(value, "websocket");
    }
    return false;
}

pub fn destroy(link: *Link) void {
    const allocator = link.allocator;
    if (link.req.len > 0) allocator.free(link.req);
    allocator.destroy(link);
}

test "h1_h2_proxy: detects websocket upgrade requests" {
    try std.testing.expect(isWebSocketRequest("GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"));
    try std.testing.expect(!isWebSocketRequest("GET / HTTP/1.1\r\nHost: x\r\n\r\n"));
}
