//! HTTP/3 下游代理线程本地钩子。
// ============================================================================
// zlquic 的 H3 dispatcher 同步调用业务层；当下游 H3 请求命中代理前缀时，
// adapter/router 通过本钩子把请求交给当前 Worker 线程异步建连/回源，并把响应
// 标记 deferred，稍后由 Worker 调引擎 http3Respond 分片写回 H3 响应字节（末片带 fin）。
// ============================================================================
const std = @import("std");
const http_types = @import("http_types.zig");
const server_context = @import("server_context.zig");
const ctx_mod = @import("../pipeline/context.zig");

/// 交给 Worker 的 H3 代理意图（切片在同步回调期间有效，Worker 立即拷贝）。
pub const ProxyIntent = struct {
    conn_cid: [20]u8,
    conn_cid_len: u8,
    stream_id: i64,
    method: []const u8,
    path: []const u8,
    authority: []const u8,
    headers: []const http_types.HeaderEntry,
    body: []const u8,
    trailers: []const http_types.HeaderEntry,
    /// RFC 9220 扩展 CONNECT(:protocol=websocket) 双向隧道意图。
    ws: bool = false,
    /// 命中的 [[locations]] 索引（no_location = 旧式默认前缀）。
    location_idx: u16 = ctx_mod.no_location,
    /// 请求派发时捕获的路由快照代际（热加载后该流继续读旧快照）。
    table_gen: u64 = 0,
    /// 对端 IPv4/IPv6 身份与请求 scheme（ACL/转发头占位符用）。
    peer_ip4: u32 = 0,
    peer_ip6: [16]u8 = [_]u8{0} ** 16,
    peer_is_v6: bool = false,
    peer_known: bool = false,
    scheme: []const u8 = "https",
};

/// 当前 worker 线程的宿主描述；enqueue 返回 false 表示拒绝（同步回 502）。
/// 隧道事件（on_data/on_end/on_reset）由引擎在收到下游 QUIC 流数据/END/RESET 时回调。
pub const Host = struct {
    server_ctx: *server_context.ServerContext,
    worker: *anyopaque,
    /// 当前 Worker 的代理响应缓存句柄（*handler/proxy_cache.WorkerCache；未启用为 null）。
    proxy_cache: ?*anyopaque = null,
    enqueue: *const fn (worker: *anyopaque, intent: ProxyIntent) bool,
    tunnel_data: *const fn (worker: *anyopaque, conn_cid: []const u8, stream_id: i64, data: []const u8) void,
    tunnel_end: *const fn (worker: *anyopaque, conn_cid: []const u8, stream_id: i64) void,
    tunnel_reset: *const fn (worker: *anyopaque, conn_cid: []const u8, stream_id: i64) void,
};

threadlocal var g_host: ?Host = null;

pub fn install(host: Host) void {
    g_host = host;
}

pub fn clear() void {
    g_host = null;
}

pub fn active() ?Host {
    return g_host;
}
