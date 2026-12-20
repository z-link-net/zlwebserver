//! HTTP/3 下游流级代理 Link（上游响应流式编码 → H3 帧序列）。
// ============================================================================
// 与 H2 流级代理的区别：
// - H3 响应由 zlquic 引擎的异步响应入口按片写回（http3Respond(cid, sid, data, fin)）；
// - 本模块把上游 H1 响应增量解析为 H3 线上字节（HEADERS / DATA / trailing HEADERS），
//   写入有界待发缓冲 out；Worker 每轮分片交给引擎，上游读取按缓冲上限背压；
// - 不再整段缓存响应体：支持超过 1 MiB 的流式响应与响应 trailers。
// ============================================================================
const std = @import("std");
const resp_parse = @import("../protocol/http1/response_parse.zig");
const time_util = @import("../utils/time.zig");
const runtime_compress = @import("../handler/runtime_compress.zig");
const server_context = @import("server_context.zig");
const h3_server = @import("zlcore").quic.http3.server;
const h3_client = @import("zlcore").quic.zlquic.http3.client;
const worker_proxy_types_mod = @import("worker_proxy_types.zig");
const header_ops = @import("../handler/header_ops.zig");
const proxy_mod = @import("../handler/proxy.zig");
const proxy_retry = @import("../handler/proxy_retry.zig");

/// 待发 H3 线上字节上限：上游读取按此背压，避免大响应整段驻留内存。
pub const max_pending_out_bytes: usize = 1 << 16;
/// WS 握手响应头上限（上游 101 头块）。
const max_ws_head_bytes: usize = 8192; // allow-hardcoded: 握手头上限
/// WS 隧道上行待发缓冲上限（下游 DATA 泵到上游被压住时暂存）。
const max_ws_backlog: usize = 262144; // allow-hardcoded: 256KiB 待发上限

pub const Link = struct {
    allocator: std.mem.Allocator,
    /// Worker 内唯一 id（建连 pending 回查用）。
    id: u64,
    conn_cid: [20]u8 = [_]u8{0} ** 20,
    conn_cid_len: u8 = 0,
    stream_id: i64 = 0,
    /// 已构造好的 H1 请求字节（含 body），发送进度见 req_off。
    req: []u8,
    req_off: usize = 0,
    parser: resp_parse.Parser,
    /// 尚未消费完的上游字节（不完整头部/chunk 行，或下游背压时保留的余量）。
    stage: std.ArrayListUnmanaged(u8) = .empty,
    status: u16 = 0,
    headers: std.ArrayListUnmanaged(h3_server.Header) = .empty,
    owned_strings: std.ArrayListUnmanaged([]u8) = .empty,
    /// 待写回引擎的 H3 线上字节（HEADERS/DATA/trailing HEADERS 帧序列）。
    out: std.ArrayListUnmanaged(u8) = .empty,
    out_off: usize = 0,
    /// 响应头是否已编码进 out。
    head_encoded: bool = false,
    /// 上游响应已完整结束。
    ended: bool = false,
    /// 解析/上游失败（未写出响应时回 502/504/413，写出后截断结束流）。
    failed: bool = false,
    err_status: u16 = 0,
    /// 引擎已接收至少一片响应字节。
    response_started: bool = false,
    /// 引擎已接收带 FIN 的终片。
    fin_sent: bool = false,
    /// 失败后错误响应已编码进 out（避免重复编码）。
    error_queued: bool = false,
    /// 上游读取因下游缓冲满暂停（缓冲恢复后由 worker 重新 arm）。
    upstream_paused: bool = false,
    /// 上游 EOF 已到达但 stage 尚有背压余量，待排空后再执行 finishEof。
    eof_pending: bool = false,
    /// 已丢弃/待回收。
    closed: bool = false,
    /// 已发起建连（service 每轮只启动一次）。
    connect_started: bool = false,
    /// H3/QUIC 上游（h3://）任务挂起中：不走 TCP 建连超时。
    h3_up_pending: bool = false,
    /// 上游连接 id；0 表示未绑定。
    up_id: u64 = 0,
    /// 命中的上游节点（*UpstreamNode 弱引用）。
    node: ?*anyopaque = null,
    tries: u8 = 0,
    start_idx: u16 = 0,
    created_ns: i128 = 0,
    /// RFC 9220 扩展 CONNECT(websocket)：双向隧道流。
    ws: bool = false,
    /// 上游 101 已收到，进入字节隧道（stage ↔ 下游 DATA）。
    ws_open: bool = false,
    /// 握手返回非 101：回落常规 H1 响应解析（错误页原样透传）。
    ws_fallback: bool = false,
    /// 下游已 END_STREAM：待发字节冲完后关闭上游。
    ws_down_end: bool = false,
    /// 上游已 EOF/主动关闭：等待 stage/out 排空后给下游补 FIN。
    up_eof: bool = false,
    /// 下游 DATA 待发队列（隧道上行，仅 ws 使用）。
    ws_up: std.ArrayListUnmanaged(u8) = .empty,
    ws_up_off: usize = 0,
    /// 承载本流的 H2 回源会话池槽（h2_session_none = 非池化上游）。
    sess_slot: u8 = worker_proxy_types_mod.h2_session_none,
    sess_epoch: u32 = 0,
    sess_sid: u32 = 0,
    /// 同节点建连合并：等待中的池槽、世代与发起者标记。
    pending_slot: u8 = worker_proxy_types_mod.h2_session_none,
    pending_epoch: u32 = 0,
    pending_leader: bool = false,
    /// 建连合并等待者随发起者失败轮换节点：service 下一轮重新发起建连。
    retry_connect: bool = false,
    /// 命中的 [[locations]] 索引（no_location = 旧式默认前缀）。
    location_idx: u16 = @import("../pipeline/context.zig").no_location,
    /// 请求开始时捕获的路由快照代际。
    table_gen: u64 = 0,
    /// 响应缓存捕获器（*handler/proxy_cache.Capture；非 WS 缓存 location）。
    cache_fill: ?*@import("../handler/proxy_cache.zig").Capture = null,
    /// 响应头操作与占位符上下文（由 worker 在 enqueue 时注入）。
    resp_ops: []const header_ops.Op = &.{},
    /// 粘性会话 Set-Cookie 头值（选定节点后由 worker 写入；空 = 不注入）。
    sticky_cookie: [128]u8 = undefined, // allow-hardcoded: Set-Cookie 头值内联缓冲
    sticky_cookie_len: u8 = 0,
    ph_peer: [64]u8 = undefined,
    ph_peer_len: u8 = 0,
    ph_host: [256]u8 = undefined,
    ph_host_len: u16 = 0,
    ph_scheme_https: bool = false,
    /// 会话流 WS 上行已发送 END_STREAM。
    sess_ws_end_sent: bool = false,
    /// 代理响应压缩（仅成功解析出 200 + Content-Length 且在阈值内时启用）：
    /// 先缓存响应体，结束/EOF 时用 runtime_compress 编码并改写响应头，再写回 H3 帧。
    server_ctx: ?*anyopaque = null,
    accept_encoding_buf: [64]u8 = undefined,
    accept_encoding_len: usize = 0,
    compress_active: bool = false,
    compress_buf: std.ArrayListUnmanaged(u8) = .empty,
    compress_pending: []u8 = &.{},
    compress_pending_off: usize = 0,
    compress_finish: bool = false,
    end_handled: bool = false,
    /// 响应级重试策略（空 = 关闭；仅非 WS 幂等请求启用）。
    retry_policy: proxy_retry.RetryPolicy = .{},
    /// 重试用请求字节备份（enableRetry 时复制，destroy 释放）。
    retry_req: []u8 = &.{},
    /// 解析器头块上限（重试时重建解析器）。
    max_head_bytes: usize = 0,
    /// 已扣住命中重试状态码的响应（等待 worker 拆链重连）。
    retry_requested: bool = false,
};

/// 配置代理响应压缩上下文（accept-encoding 由下游请求头拷贝）。
pub fn setCompressionContext(link: *Link, server_ctx_ptr: *anyopaque, accept_encoding: []const u8) void {
    link.server_ctx = server_ctx_ptr;
    const n = @min(accept_encoding.len, link.accept_encoding_buf.len);
    @memcpy(link.accept_encoding_buf[0..n], accept_encoding[0..n]);
    link.accept_encoding_len = n;
}

/// 注入 location 响应头操作与占位符上下文。
pub fn setTransformContext(
    link: *Link,
    server_ctx_ptr: *anyopaque,
    location_idx: u16,
    table_gen: u64,
    host: []const u8,
    scheme: []const u8,
    peer_ip: []const u8,
) void {
    const sc: *const server_context.ServerContext = @ptrCast(@alignCast(server_ctx_ptr));
    link.location_idx = location_idx;
    link.table_gen = table_gen;
    link.resp_ops = &.{};
    const locs = &sc.tablesForGen(table_gen).locations;
    if (location_idx != @import("../pipeline/context.zig").no_location and @as(usize, location_idx) < locs.count) {
        link.resp_ops = locs.entries[location_idx].respOps();
    }
    const peer_len = @min(peer_ip.len, link.ph_peer.len);
    link.ph_peer_len = @intCast(peer_len);
    @memcpy(link.ph_peer[0..peer_len], peer_ip[0..peer_len]);
    const hlen = @min(host.len, link.ph_host.len);
    @memcpy(link.ph_host[0..hlen], host[0..hlen]);
    link.ph_host_len = @intCast(hlen);
    link.ph_scheme_https = std.ascii.eqlIgnoreCase(scheme, "https");
}

fn placeholderFor(link: *const Link) header_ops.PlaceholderCtx {
    return .{
        .peer_ip = link.ph_peer[0..link.ph_peer_len],
        .host = link.ph_host[0..link.ph_host_len],
        .scheme = if (link.ph_scheme_https) "https" else "http",
    };
}

/// 写入粘性会话 Set-Cookie 头值（超长截断；空串清除）。
pub fn setStickyHeader(link: *Link, value: []const u8) void {
    const n = @min(value.len, link.sticky_cookie.len);
    if (n > 0) @memcpy(link.sticky_cookie[0..n], value[0..n]);
    link.sticky_cookie_len = @intCast(n);
}

pub fn create(
    allocator: std.mem.Allocator,
    id: u64,
    conn_cid: []const u8,
    stream_id: i64,
    req: []u8,
    is_head: bool,
    ws: bool,
    max_head_bytes: usize,
) !*Link {
    const link = try allocator.create(Link);
    link.* = .{
        .allocator = allocator,
        .id = id,
        .stream_id = stream_id,
        .req = req,
        .parser = resp_parse.Parser.init(max_head_bytes),
        .max_head_bytes = max_head_bytes,
        .created_ns = time_util.nanoTimestamp(),
        .ws = ws,
    };
    const n = @min(conn_cid.len, link.conn_cid.len);
    @memcpy(link.conn_cid[0..n], conn_cid[0..n]);
    link.conn_cid_len = @intCast(n);
    link.parser.is_head = is_head;
    return link;
}

/// 启用响应级重试：保存请求字节备份并记录策略（仅非 WS 幂等请求生效）。
pub fn enableRetry(link: *Link, policy: proxy_retry.RetryPolicy) void {
    if (policy.isEmpty() or link.ws or link.req.len == 0) return;
    if (!proxy_retry.isIdempotentMethod(link.req)) return;
    const dup = link.allocator.dupe(u8, link.req) catch return;
    link.retry_req = dup;
    link.retry_policy = policy;
}

/// 重置 Link 以重放请求到下一节点：恢复请求字节并清理上一轮响应解析状态。
pub fn resetForRetry(link: *Link) bool {
    if (link.retry_req.len == 0) return false;
    if (link.req.len > 0) link.allocator.free(link.req);
    link.req = link.allocator.dupe(u8, link.retry_req) catch {
        link.req = &.{};
        return false;
    };
    link.req_off = 0;
    link.parser = resp_parse.Parser.init(link.max_head_bytes);
    link.stage.clearRetainingCapacity();
    link.status = 0;
    for (link.owned_strings.items) |s| link.allocator.free(s);
    link.owned_strings.clearRetainingCapacity();
    link.headers.clearRetainingCapacity();
    link.out.clearRetainingCapacity();
    link.out_off = 0;
    link.head_encoded = false;
    link.ended = false;
    link.failed = false;
    link.err_status = 0;
    link.response_started = false;
    link.fin_sent = false;
    link.error_queued = false;
    link.upstream_paused = false;
    link.eof_pending = false;
    link.closed = false;
    link.connect_started = false;
    link.h3_up_pending = false;
    link.up_id = 0;
    link.node = null;
    link.ws_open = false;
    link.ws_fallback = false;
    link.ws_down_end = false;
    link.up_eof = false;
    link.ws_up.clearRetainingCapacity();
    link.ws_up_off = 0;
    link.sess_slot = worker_proxy_types_mod.h2_session_none;
    link.sess_epoch = 0;
    link.sess_sid = 0;
    link.pending_slot = worker_proxy_types_mod.h2_session_none;
    link.pending_epoch = 0;
    link.pending_leader = false;
    link.retry_connect = false;
    link.sticky_cookie_len = 0;
    link.compress_active = false;
    link.compress_buf.clearRetainingCapacity();
    if (link.compress_pending.len > 0) {
        link.allocator.free(link.compress_pending);
        link.compress_pending = &.{};
    }
    link.compress_pending_off = 0;
    link.compress_finish = false;
    link.end_handled = false;
    link.sess_ws_end_sent = false;
    if (link.cache_fill) |cap| {
        cap.destroy();
        link.cache_fill = null;
    }
    link.retry_requested = false;
    return true;
}

/// 是否还有下一节点可重试（组内按 tries+1 选点）。
fn canRetryH3(link: *const Link) bool {
    if (link.retry_req.len == 0) return false;
    const raw = link.server_ctx orelse return false;
    const sc: *server_context.ServerContext = @ptrCast(@alignCast(raw));
    const next_tries: u8 = link.tries +% 1;
    return proxy_mod.selectNodeForLocationGen(sc, link.table_gen, link.location_idx, next_tries, link.start_idx) != null;
}

pub fn destroy(link: *Link) void {
    const allocator = link.allocator;
    if (link.req.len > 0) allocator.free(link.req);
    if (link.retry_req.len > 0) allocator.free(link.retry_req);
    link.stage.deinit(allocator);
    link.headers.deinit(allocator);
    for (link.owned_strings.items) |s| allocator.free(s);
    link.owned_strings.deinit(allocator);
    link.out.deinit(allocator);
    link.ws_up.deinit(allocator);
    link.compress_buf.deinit(allocator);
    if (link.compress_pending.len > 0) allocator.free(link.compress_pending);
    if (link.cache_fill) |cap| cap.destroy();
    allocator.destroy(link);
}

pub fn requestSent(link: *const Link) bool {
    return link.req_off >= link.req.len;
}

pub fn pendingOut(link: *const Link) []const u8 {
    return link.out.items[link.out_off..];
}

/// 消费已交给引擎的前缀字节；剩余字节前移保持连续。
pub fn consumeOut(link: *Link, n: usize) void {
    if (n == 0) return;
    const pending_len = link.out.items.len - link.out_off;
    if (n >= pending_len) {
        link.out.clearRetainingCapacity();
        link.out_off = 0;
        return;
    }
    const rem = pending_len - n;
    std.mem.copyForwards(u8, link.out.items[0..rem], link.out.items[link.out_off + n ..]);
    link.out.items.len = rem;
    link.out_off = 0;
}

/// 丢弃尚未交给引擎的待发字节。
pub fn clearOut(link: *Link) void {
    link.out.clearRetainingCapacity();
    link.out_off = 0;
}

pub fn stageEmpty(link: *const Link) bool {
    return link.stage.items.len == 0;
}

/// 是否可继续从上游读取（待发缓冲与解析暂存均未达背压阈值）。
pub fn acceptingInput(link: *const Link) bool {
    return link.out.items.len - link.out_off < max_pending_out_bytes and
        link.stage.items.len < max_pending_out_bytes;
}

fn isDroppedHeader(name: []const u8) bool {
    const dropped = [_][]const u8{
        "connection",         "keep-alive",          "proxy-connection",
        "proxy-authenticate", "proxy-authorization", "te",
        "trailer",            "transfer-encoding",   "upgrade",
        "content-length",
    };
    for (dropped) |d| {
        if (std.ascii.eqlIgnoreCase(name, d)) return true;
    }
    return false;
}

fn validFieldValue(v: []const u8) bool {
    for (v) |ch| {
        if (ch == 0 or ch == '\r' or ch == '\n') return false;
    }
    return true;
}

fn findLineValue(lines: []const resp_parse.Line, name: []const u8) ?[]const u8 {
    for (lines) |line| {
        if (std.ascii.eqlIgnoreCase(line.name, name)) return line.value;
    }
    return null;
}

fn findHeader(link: *const Link, name: []const u8) ?[]const u8 {
    for (link.headers.items) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, name)) return h.value;
    }
    return null;
}

fn setHeaderValue(link: *Link, name: []const u8, value: []const u8) !void {
    const allocator = link.allocator;
    for (link.headers.items) |*h| {
        if (std.ascii.eqlIgnoreCase(h.name, name)) {
            const v = try allocator.dupe(u8, value);
            try link.owned_strings.append(allocator, v);
            h.value = v;
            return;
        }
    }
    const n = try allocator.dupe(u8, name);
    errdefer allocator.free(n);
    const v = try allocator.dupe(u8, value);
    errdefer allocator.free(v);
    try link.owned_strings.append(allocator, n);
    try link.owned_strings.append(allocator, v);
    try link.headers.append(allocator, .{ .name = n, .value = v });
}

/// 响应体收齐：压缩（或回落原文）并编码 H3 HEADERS + 压缩后 DATA 帧。
pub fn finishLink(link: *Link) void {
    if (link.end_handled) return;
    link.end_handled = true;
    if (link.failed) {
        link.ended = true;
        return;
    }
    if (!link.compress_active) {
        link.ended = true;
        return;
    }
    link.compress_active = false;
    const allocator = link.allocator;
    var encoded_ok = false;
    if (link.server_ctx != null and link.compress_buf.items.len > 0) {
        const sc: *const server_context.ServerContext = @ptrCast(@alignCast(link.server_ctx.?));
        const ct = findHeader(link, "content-type") orelse "";
        const cand = runtime_compress.Candidate{
            .accept_encoding = link.accept_encoding_buf[0..link.accept_encoding_len],
            .mime = ct,
            .size = link.compress_buf.items.len,
            .has_range = false,
        };
        if (runtime_compress.encodeOwned(allocator, sc, cand, link.compress_buf.items)) |enc| {
            var cl_buf: [24]u8 = undefined;
            const cl = std.fmt.bufPrint(&cl_buf, "{d}", .{enc.data.len}) catch "";
            if (setHeaderValue(link, "content-length", cl)) |_| {} else |_| {}
            if (setHeaderValue(link, "content-encoding", enc.coding)) |_| {} else |_| {}
            var has_vary = false;
            for (link.headers.items) |h| {
                if (std.ascii.eqlIgnoreCase(h.name, "vary")) has_vary = true;
            }
            if (!has_vary) {
                if (setHeaderValue(link, "vary", "Accept-Encoding")) |_| {} else |_| {}
            }
            h3_server.encodeResponse(.{
                .status = link.status,
                .headers = link.headers.items,
                .body = &.{},
            }, &link.out, allocator) catch {
                allocator.free(enc.data);
                failLink(link, 502);
                return;
            };
            link.compress_pending = @constCast(enc.data);
            link.compress_pending_off = 0;
            link.compress_finish = true;
            link.compress_buf.clearRetainingCapacity();
            encoded_ok = true;
        }
    }
    if (!encoded_ok) {
        h3_server.encodeResponse(.{
            .status = link.status,
            .headers = link.headers.items,
            .body = &.{},
        }, &link.out, allocator) catch {
            failLink(link, 502);
            return;
        };
        if (link.compress_buf.items.len > 0) {
            const copy = allocator.dupe(u8, link.compress_buf.items) catch {
                failLink(link, 502);
                return;
            };
            link.compress_pending = copy;
            link.compress_pending_off = 0;
            link.compress_finish = true;
            link.compress_buf.clearRetainingCapacity();
        } else {
            link.ended = true;
        }
    }
    pumpCompressed(link);
}

/// 将待发响应体（压缩后或回落原文）按 H3 待发上限切成 DATA 帧推入 out。
fn pumpCompressed(link: *Link) void {
    if (link.failed) {
        link.ended = true;
        return;
    }
    while (link.compress_pending_off < link.compress_pending.len) {
        const pending = link.compress_pending.len - link.compress_pending_off;
        const out_pending = link.out.items.len - link.out_off;
        if (out_pending >= max_pending_out_bytes) break;
        const free = max_pending_out_bytes - out_pending;
        const frame_header_max: usize = 9; // DATA 帧头（type + 8 字节 varint 上限）
        if (free <= frame_header_max) break;
        const n = @min(pending, free - frame_header_max);
        h3_server.encodeFrame(h3_server.FrameType.DATA, link.compress_pending[link.compress_pending_off..][0..n], &link.out, link.allocator) catch {
            failLink(link, 502);
            break;
        };
        link.compress_pending_off += n;
    }
    if (!link.failed and link.compress_pending_off >= link.compress_pending.len) {
        if (link.compress_pending.len > 0) {
            link.allocator.free(link.compress_pending);
            link.compress_pending = &.{};
        }
        link.compress_pending_off = 0;
        if (link.compress_finish) {
            link.compress_finish = false;
            link.ended = true;
        }
    }
}

const CollectSink = struct {
    link: *Link,
    allocator: std.mem.Allocator,

    fn appendOwnedHeader(link: *Link, name: []const u8, value: []const u8) bool {
        const nm = link.allocator.alloc(u8, name.len) catch return false;
        for (name, 0..) |ch, i| nm[i] = std.ascii.toLower(ch);
        link.owned_strings.append(link.allocator, nm) catch {
            link.allocator.free(nm);
            return false;
        };
        const val = link.allocator.dupe(u8, value) catch return false;
        link.owned_strings.append(link.allocator, val) catch {
            link.allocator.free(val);
            return false;
        };
        link.headers.append(link.allocator, .{ .name = nm, .value = val }) catch {
            link.allocator.free(val);
            return false;
        };
        return true;
    }

    fn headTransformed(self: *CollectSink, status: u16, lines: []const resp_parse.Line, has_body: bool) bool {
        const link = self.link;
        link.status = status;
        var base: std.ArrayListUnmanaged(header_ops.Line) = .empty;
        defer base.deinit(self.allocator);
        for (lines) |line| {
            if (line.name.len == 0 or line.name.len > 256 or line.name[0] == ':') continue;
            if (isDroppedHeader(line.name)) continue;
            if (!validFieldValue(line.value)) continue;
            base.append(self.allocator, .{ .name = line.name, .value = line.value }) catch {
                failLink(link, 502);
                return false;
            };
        }
        var ops_buf: [header_ops.max_ops_per_direction + 1]header_ops.Op = undefined;
        var op_count: usize = 0;
        for (link.resp_ops) |op| {
            if (op_count >= ops_buf.len - 1) break;
            ops_buf[op_count] = op;
            op_count += 1;
        }
        if (link.sticky_cookie_len > 0) {
            ops_buf[op_count] = .{ .kind = .add, .name = "Set-Cookie", .value = link.sticky_cookie[0..link.sticky_cookie_len] };
            op_count += 1;
        }
        var transformed = header_ops.buildHeaders(self.allocator, base.items, ops_buf[0..op_count], placeholderFor(link), false, false) catch {
            failLink(link, 502);
            return false;
        };
        defer transformed.deinit();
        for (transformed.items.items) |ln| {
            if (!header_ops.isToken(ln.name) or !header_ops.isValidFieldValue(ln.value)) {
                failLink(link, 502);
                return false;
            }
            if (isDroppedHeader(ln.name)) continue;
            if (!appendOwnedHeader(link, ln.name, ln.value)) {
                failLink(link, 502);
                return false;
            }
        }
        const eff = transformed.items.items;
        if (has_body and status == 200 and !link.ws and !link.failed and
            link.server_ctx != null and link.accept_encoding_len > 0)
        {
            var cl_val: ?[]const u8 = null;
            var ct_val: ?[]const u8 = null;
            var has_te = false;
            var has_ce = false;
            for (eff) |ln| {
                if (std.ascii.eqlIgnoreCase(ln.name, "content-length")) cl_val = ln.value;
                if (std.ascii.eqlIgnoreCase(ln.name, "content-type")) ct_val = ln.value;
                if (std.ascii.eqlIgnoreCase(ln.name, "transfer-encoding")) has_te = true;
                if (std.ascii.eqlIgnoreCase(ln.name, "content-encoding")) has_ce = true;
            }
            if (cl_val != null and ct_val != null and !has_te and !has_ce) {
                const cl = std.fmt.parseUnsigned(usize, cl_val.?, 10) catch null;
                if (cl) |size| {
                    const sc: *const server_context.ServerContext = @ptrCast(@alignCast(link.server_ctx.?));
                    if (runtime_compress.canCompressResponse(sc, link.accept_encoding_buf[0..link.accept_encoding_len], ct_val.?, size, false)) {
                        link.compress_active = true;
                        link.head_encoded = true;
                        return true;
                    }
                }
            }
        }
        h3_server.encodeResponse(.{
            .status = status,
            .headers = link.headers.items,
            .body = &.{},
        }, &link.out, self.allocator) catch {
            failLink(link, 502);
            return false;
        };
        link.head_encoded = true;
        return true;
    }

    pub fn head(self: *CollectSink, status: u16, lines: []const resp_parse.Line, has_body: bool) bool {
        const link = self.link;
        if (link.head_encoded) return true;
        if (!link.ws and !link.retry_policy.isEmpty() and link.retry_policy.matches(status) and canRetryH3(link)) {
            // 响应头尚未下发：扣住响应，交由 worker 拆链并切换下一节点。
            link.retry_requested = true;
            return false;
        }
        if (link.resp_ops.len > 0 or link.sticky_cookie_len > 0) return self.headTransformed(status, lines, has_body);
        link.status = status;
        for (lines) |line| {
            if (line.name.len == 0 or line.name.len > 256) continue;
            if (line.name[0] == ':') continue;
            if (isDroppedHeader(line.name)) continue;
            if (!validFieldValue(line.value)) continue;
            const name = self.allocator.alloc(u8, line.name.len) catch {
                failLink(link, 502);
                return false;
            };
            for (line.name, 0..) |ch, i| name[i] = std.ascii.toLower(ch);
            const value = self.allocator.dupe(u8, line.value) catch {
                self.allocator.free(name);
                failLink(link, 502);
                return false;
            };
            link.owned_strings.append(self.allocator, name) catch {
                self.allocator.free(name);
                self.allocator.free(value);
                failLink(link, 502);
                return false;
            };
            link.owned_strings.append(self.allocator, value) catch {
                self.allocator.free(value);
                failLink(link, 502);
                return false;
            };
            link.headers.append(self.allocator, .{ .name = name, .value = value }) catch {
                failLink(link, 502);
                return false;
            };
        }
        // 代理响应压缩预判：仅 200 + 有 body + 有 Content-Length + 无 Transfer-Encoding/
        // Content-Encoding + 客户端接受编码时延迟头部编码，等响应体收齐后压缩。
        if (has_body and status == 200 and !link.ws and !link.failed and
            link.server_ctx != null and link.accept_encoding_len > 0)
        {
            const cl_val = findLineValue(lines, "content-length");
            const ct_val = findLineValue(lines, "content-type");
            const has_te = findLineValue(lines, "transfer-encoding") != null;
            const has_ce = findLineValue(lines, "content-encoding") != null;
            if (cl_val != null and ct_val != null and !has_te and !has_ce) {
                const cl = std.fmt.parseUnsigned(usize, cl_val.?, 10) catch null;
                if (cl) |size| {
                    const sc: *const server_context.ServerContext = @ptrCast(@alignCast(link.server_ctx.?));
                    if (runtime_compress.canCompressResponse(sc, link.accept_encoding_buf[0..link.accept_encoding_len], ct_val.?, size, false)) {
                        link.compress_active = true;
                        link.head_encoded = true;
                        return true;
                    }
                }
            }
        }
        // 头部即编码为 H3 HEADERS 帧（不含 body）；body 在后续分片以 DATA 帧追加。
        h3_server.encodeResponse(.{
            .status = status,
            .headers = link.headers.items,
            .body = &.{},
        }, &link.out, self.allocator) catch {
            failLink(link, 502);
            return false;
        };
        link.head_encoded = true;
        return true;
    }

    pub fn body(self: *CollectSink, data: []const u8) usize {
        const link = self.link;
        if (link.failed) return 0;
        if (link.compress_active) {
            link.compress_buf.appendSlice(link.allocator, data) catch {
                failLink(link, 502);
                return 0;
            };
            return data.len;
        }
        const pending = link.out.items.len - link.out_off;
        if (pending >= max_pending_out_bytes) return 0;
        const free = max_pending_out_bytes - pending;
        const frame_header_max: usize = 9; // DATA 帧头（type + 8 字节 varint 上限）
        if (free <= frame_header_max) return 0;
        const n = @min(data.len, free - frame_header_max);
        if (n == 0) return 0;
        h3_server.encodeFrame(h3_server.FrameType.DATA, data[0..n], &link.out, self.allocator) catch {
            failLink(link, 502);
            return 0;
        };
        return n;
    }

    pub fn trailers(self: *CollectSink, lines: []const resp_parse.Line) bool {
        const link = self.link;
        if (link.failed) return false;
        if (link.compress_active) return true; // 压缩候选要求定长无 chunked，不应走到 trailers
        if (lines.len == 0) return true;
        var header_list: std.ArrayListUnmanaged(h3_server.Header) = .empty;
        defer header_list.deinit(self.allocator);
        var temp_strings: std.ArrayListUnmanaged([]u8) = .empty;
        defer {
            for (temp_strings.items) |s| self.allocator.free(s);
            temp_strings.deinit(self.allocator);
        }
        for (lines) |line| {
            if (line.name.len == 0 or line.name.len > 256) continue;
            if (line.name[0] == ':') continue;
            if (isDroppedHeader(line.name)) continue;
            if (!validFieldValue(line.value)) continue;
            const name = self.allocator.alloc(u8, line.name.len) catch {
                failLink(link, 502);
                return false;
            };
            temp_strings.append(self.allocator, name) catch {
                self.allocator.free(name);
                failLink(link, 502);
                return false;
            };
            for (line.name, 0..) |ch, i| name[i] = std.ascii.toLower(ch);
            const value = self.allocator.dupe(u8, line.value) catch {
                failLink(link, 502);
                return false;
            };
            temp_strings.append(self.allocator, value) catch {
                self.allocator.free(value);
                failLink(link, 502);
                return false;
            };
            header_list.append(self.allocator, .{ .name = name, .value = value }) catch {
                failLink(link, 502);
                return false;
            };
        }
        if (header_list.items.len == 0) return true;
        var block: std.ArrayListUnmanaged(u8) = .empty;
        defer block.deinit(self.allocator);
        h3_server.encodeTrailers(header_list.items, &block, self.allocator) catch {
            failLink(link, 502);
            return false;
        };
        const pending = link.out.items.len - link.out_off;
        if (pending + block.items.len > max_pending_out_bytes) return false;
        link.out.appendSlice(self.allocator, block.items) catch {
            failLink(link, 502);
            return false;
        };
        return true;
    }

    pub fn end(self: *CollectSink) void {
        finishLink(self.link);
    }
};

fn failLink(link: *Link, status: u16) void {
    fail(link, status);
}

/// 标记 Link 失败并按状态码收敛（供 worker 各操作群与响应会话池统一调用）。
pub fn fail(link: *Link, status: u16) void {
    if (link.failed) return;
    link.failed = true;
    link.err_status = status;
}

// ============================================================================
// RFC 9220 WebSocket 隧道（扩展 CONNECT）
// ============================================================================

/// 下游 DATA 负载入队到上游待发缓冲；超上限返回 false（调用方收敛该流）。
pub fn queueWsPayload(link: *Link, data: []const u8) bool {
    if (data.len == 0) return true;
    const queued = link.ws_up.items.len - link.ws_up_off;
    if (queued + data.len > max_ws_backlog) return false;
    link.ws_up.appendSlice(link.allocator, data) catch return false;
    return true;
}

/// 待发往上游的隧道字节（调用方写 socket 后按实际写入量 consume）。
pub fn wsUpstreamPending(link: *const Link) []const u8 {
    return link.ws_up.items[link.ws_up_off..];
}

pub fn consumeWsUpstream(link: *Link, n: usize) void {
    link.ws_up_off += @min(n, link.ws_up.items.len - link.ws_up_off);
    if (link.ws_up_off == link.ws_up.items.len) {
        link.ws_up.clearRetainingCapacity();
        link.ws_up_off = 0;
    }
}

/// 下游已 END_STREAM：worker 在待发字节冲完后关闭上游。
pub fn markWsDownEnd(link: *Link) void {
    link.ws_down_end = true;
}

/// 追加一段上游 H1 响应字节并推进解析器；空切片用于消费背压积压的 stage 余量。
pub fn feed(link: *Link, data: []const u8) void {
    if (link.failed or link.ended) return;
    if (data.len > 0) {
        if (link.cache_fill) |cap| cap.feed(data);
        link.stage.appendSlice(link.allocator, data) catch {
            failLink(link, 502);
            return;
        };
    }
    if (link.ws and !link.ws_fallback) {
        wsProcessStage(link);
        pumpCompressed(link);
        return;
    }
    processStage(link);
    pumpCompressed(link);
}

fn consumeStage(link: *Link, n: usize) void {
    if (n == 0) return;
    if (n >= link.stage.items.len) {
        link.stage.clearRetainingCapacity();
        return;
    }
    const rest = link.stage.items.len - n;
    std.mem.copyForwards(u8, link.stage.items[0..rest], link.stage.items[n..]);
    link.stage.items.len = rest;
}

/// WS 阶段推进：握手前找 `\r\n\r\n` 并校验 101；握手后把 stage 字节编成 DATA 帧。
fn wsProcessStage(link: *Link) void {
    if (!link.ws_open) {
        const data = link.stage.items;
        const head_end = std.mem.indexOf(u8, data, "\r\n\r\n") orelse {
            if (data.len > max_ws_head_bytes) failLink(link, 502);
            return;
        };
        const head = data[0..head_end];
        const status = wsStatus(head);
        if (status == null or status.? != 101) {
            // 非 101（含非法状态行）：回落常规响应解析（错误页原样透传）。
            link.ws_fallback = true;
            processStage(link);
            return;
        }
        const subproto = wsHeaderValue(head, "sec-websocket-protocol") orelse "";
        var headers: [1]h3_server.Header = undefined;
        var hcount: usize = 0;
        if (subproto.len > 0 and subproto.len < 256 and validFieldValue(subproto)) {
            headers[0] = .{ .name = "sec-websocket-protocol", .value = subproto };
            hcount = 1;
        }
        h3_server.encodeResponse(.{
            .status = 200,
            .headers = headers[0..hcount],
            .body = &.{},
        }, &link.out, link.allocator) catch {
            failLink(link, 502);
            return;
        };
        link.head_encoded = true;
        link.ws_open = true;
        consumeStage(link, head_end + 4);
    }
    wsPumpData(link);
}

/// 把 stage 中的隧道字节按待发上限切成 DATA 帧追加到 out。
fn wsPumpData(link: *Link) void {
    while (link.stage.items.len > 0 and !link.failed) {
        const pending = link.out.items.len - link.out_off;
        if (pending >= max_pending_out_bytes) break;
        const free = max_pending_out_bytes - pending;
        const frame_header_max: usize = 9; // DATA 帧头（type + 8 字节 varint 上限）
        if (free <= frame_header_max) break;
        const n = @min(link.stage.items.len, free - frame_header_max);
        if (n == 0) break;
        h3_server.encodeFrame(h3_server.FrameType.DATA, link.stage.items[0..n], &link.out, link.allocator) catch {
            failLink(link, 502);
            return;
        };
        consumeStage(link, n);
    }
}

/// 解析上游状态行里的 3 位状态码；非法返回 null。
fn wsStatus(head: []const u8) ?u16 {
    if (!std.mem.startsWith(u8, head, "HTTP/1.")) return null;
    const sp = std.mem.indexOfScalar(u8, head, ' ') orelse return null;
    if (head.len < sp + 4) return null;
    return std.fmt.parseUnsigned(u16, head[sp + 1 .. sp + 4], 10) catch null;
}

/// 在头块里找字段值（大小写不敏感；返回 trim 后的切片）。
fn wsHeaderValue(head: []const u8, name: []const u8) ?[]const u8 {
    var it = std.mem.splitSequence(u8, head, "\r\n");
    _ = it.next(); // 状态行
    while (it.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        if (!std.ascii.eqlIgnoreCase(std.mem.trim(u8, line[0..colon], " \t"), name)) continue;
        return std.mem.trim(u8, line[colon + 1 ..], " \t");
    }
    return null;
}

fn processStage(link: *Link) void {
    var off: usize = 0;
    var sink = CollectSink{ .link = link, .allocator = link.allocator };
    while (off < link.stage.items.len) {
        const step = link.parser.advance(link.stage.items[off..], &sink) catch {
            failLink(link, 502);
            break;
        };
        off += step.consumed;
        if (link.failed or step.blocked or step.consumed == 0) break;
        if (link.ended) {
            off = link.stage.items.len;
            break;
        }
    }
    if (off > 0) {
        if (off >= link.stage.items.len) {
            link.stage.clearRetainingCapacity();
        } else {
            const rest = link.stage.items.len - off;
            std.mem.copyForwards(u8, link.stage.items[0..rest], link.stage.items[off..]);
            link.stage.items.len = rest;
        }
    }
}

/// 上游 EOF：until-close 响应在此收尾，截断/未收头按 502 失败。
pub fn finishEof(link: *Link) void {
    if (link.failed or link.ended) return;
    if (link.ws and !link.ws_fallback) {
        if (!link.ws_open) {
            failLink(link, 502);
            return;
        }
        wsPumpData(link);
        if (link.failed) return;
        if (link.stage.items.len == 0) link.ended = true;
        return;
    }
    var sink = CollectSink{ .link = link, .allocator = link.allocator };
    link.parser.eof(&sink) catch {
        failLink(link, 502);
        return;
    };
    if (!link.ended and !link.failed) failLink(link, 502);
}

/// 尚未写出任何响应字节时把错误响应编码进 out（调用方随后以 fin=true 写出）。
pub fn prepareError(link: *Link, status: u16) void {
    if (link.error_queued) return;
    link.failed = true;
    link.err_status = status;
    link.error_queued = true;
    link.stage.clearRetainingCapacity();
    link.out.clearRetainingCapacity();
    link.out_off = 0;
    const headers = [_]h3_server.Header{
        .{ .name = "content-type", .value = "text/plain" },
    };
    const body: []const u8 = switch (status) {
        504 => "Gateway Timeout",
        413 => "Payload Too Large",
        else => "Bad Gateway",
    };
    h3_server.encodeResponse(.{
        .status = status,
        .headers = &headers,
        .body = body,
    }, &link.out, link.allocator) catch return;
}

/// 编码错误响应（502/504/413 等），返回调用方拥有的字节。
pub fn encodeError(allocator: std.mem.Allocator, status: u16) ![]u8 {
    const headers = [_]h3_server.Header{
        .{ .name = "content-type", .value = "text/plain" },
    };
    const body: []const u8 = switch (status) {
        504 => "Gateway Timeout",
        413 => "Payload Too Large",
        else => "Bad Gateway",
    };
    var out: std.ArrayListUnmanaged(u8) = .empty;
    errdefer out.deinit(allocator);
    try h3_server.encodeResponse(.{
        .status = status,
        .headers = &headers,
        .body = body,
    }, &out, allocator);
    return out.toOwnedSlice(allocator);
}

// ============================================================================
// 单元测试
// ============================================================================

const testing = std.testing;

test "h3_proxy: enableRetry backs up request and resetForRetry restores it" {
    const req = try testing.allocator.dupe(u8, "GET /api HTTP/1.1\r\nHost: up\r\n\r\n");
    const link = try create(testing.allocator, 1, "", 1, req, false, false, 4096);
    defer destroy(link);
    enableRetry(link, @import("../handler/proxy_retry.zig").parsePolicy("503").?);
    try testing.expect(link.retry_req.len > 0);
    try testing.expect(link.retry_policy.matches(503));
    try testing.expect(resetForRetry(link));
    try testing.expectEqualStrings("GET /api HTTP/1.1\r\nHost: up\r\n\r\n", link.req);
    // POST 非幂等：不启用重试。
    const req2 = try testing.allocator.dupe(u8, "POST /api HTTP/1.1\r\nHost: up\r\nContent-Length: 0\r\n\r\n");
    const link2 = try create(testing.allocator, 2, "", 3, req2, false, false, 4096);
    defer destroy(link2);
    enableRetry(link2, @import("../handler/proxy_retry.zig").parsePolicy("503").?);
    try testing.expect(link2.retry_req.len == 0);
    try testing.expect(!resetForRetry(link2));
}

fn decodeWire(allocator: std.mem.Allocator, wire: []const u8) !h3_client.ClientResponse {
    var hc = h3_client.HttpClient3.init(allocator);
    return hc.decodeResponse(wire);
}

test "h3_proxy: streams upstream headers and body into H3 wire frames" {
    const link = try create(testing.allocator, 1, &.{ 1, 2, 3 }, 4, try testing.allocator.dupe(u8, "GET / HTTP/1.1\r\nHost: up\r\n\r\n"), false, false, 8192);
    defer destroy(link);

    feed(link, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n");
    try testing.expectEqual(@as(u16, 200), link.status);
    feed(link, "2\r\nok\r\n0\r\n\r\n");
    try testing.expect(link.ended);
    var resp = try decodeWire(testing.allocator, link.out.items);
    defer resp.deinit(testing.allocator);
    try testing.expectEqual(@as(u16, 200), resp.status);
    try testing.expectEqualStrings("ok", resp.body.items);
    var saw_ct = false;
    for (resp.headers.items) |h| {
        try testing.expect(!std.ascii.eqlIgnoreCase(h.name, "transfer-encoding"));
        if (std.mem.eql(u8, h.name, "content-type")) {
            saw_ct = true;
            try testing.expectEqualStrings("text/plain", h.value);
        }
    }
    try testing.expect(saw_ct);
}

test "h3_proxy: partial head waits across feed calls" {
    const link = try create(testing.allocator, 2, &.{ 1, 2, 3 }, 8, try testing.allocator.dupe(u8, "GET / HTTP/1.1\r\nHost: up\r\n\r\n"), false, false, 8192);
    defer destroy(link);

    feed(link, "HTTP/1.1 200 OK\r\nContent-Len");
    try testing.expectEqual(@as(u16, 0), link.status);
    feed(link, "gth: 5\r\n\r\nhello");
    try testing.expectEqual(@as(u16, 200), link.status);
    try testing.expect(link.ended);
    var resp = try decodeWire(testing.allocator, link.out.items);
    defer resp.deinit(testing.allocator);
    try testing.expectEqualStrings("hello", resp.body.items);
}

test "h3_proxy: truncated content-length on eof fails with 502" {
    const link = try create(testing.allocator, 3, &.{ 1, 2, 3 }, 12, try testing.allocator.dupe(u8, "GET / HTTP/1.1\r\nHost: up\r\n\r\n"), false, false, 8192);
    defer destroy(link);

    feed(link, "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nab");
    finishEof(link);
    try testing.expect(link.failed);
    try testing.expectEqual(@as(u16, 502), link.err_status);
}

test "h3_proxy: response trailers are encoded as trailing HEADERS" {
    const link = try create(testing.allocator, 4, &.{ 1, 2, 3 }, 16, try testing.allocator.dupe(u8, "GET / HTTP/1.1\r\nHost: up\r\n\r\n"), false, false, 8192);
    defer destroy(link);

    feed(link, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\nX-Checksum: abc123\r\nX-Trace: t1\r\n\r\n");
    try testing.expect(link.ended);
    var resp = try decodeWire(testing.allocator, link.out.items);
    defer resp.deinit(testing.allocator);
    try testing.expectEqual(@as(u16, 200), resp.status);
    try testing.expectEqualStrings("ok", resp.body.items);
    try testing.expectEqual(@as(usize, 2), resp.trailers.items.len);
    try testing.expectEqualStrings("x-checksum", resp.trailers.items[0].name);
    try testing.expectEqualStrings("abc123", resp.trailers.items[0].value);
    try testing.expectEqualStrings("x-trace", resp.trailers.items[1].name);
    try testing.expectEqualStrings("t1", resp.trailers.items[1].value);
}

test "h3_proxy: large body streams under bounded pending output" {
    const link = try create(testing.allocator, 5, &.{ 1, 2, 3 }, 20, try testing.allocator.dupe(u8, "GET / HTTP/1.1\r\nHost: up\r\n\r\n"), false, false, 8192);
    defer destroy(link);
    const total: usize = max_pending_out_bytes * 2 + 1234;
    const chunk = [_]u8{'Z'} ** 4096;
    var sent: usize = 0;
    var hdr_buf: [128]u8 = undefined;
    const hdr = try std.fmt.bufPrint(&hdr_buf, "HTTP/1.1 200 OK\r\nContent-Length: {d}\r\n\r\n", .{total});
    feed(link, hdr);
    var collected: std.ArrayListUnmanaged(u8) = .empty;
    defer collected.deinit(testing.allocator);
    // 逐批喂入并按 worker 语义排出 out；out 不得无界增长。
    while (sent < total) {
        const n = @min(chunk.len, total - sent);
        feed(link, chunk[0..n]);
        sent += n;
        try testing.expect(pendingOut(link).len <= max_pending_out_bytes);
        try collected.appendSlice(testing.allocator, pendingOut(link));
        consumeOut(link, pendingOut(link).len);
        feed(link, &.{});
    }
    // 排空背压 stage 余量直至解析结束。
    while (!link.ended and !link.failed) {
        feed(link, &.{});
        if (pendingOut(link).len == 0 and link.stage.items.len == 0) break;
        try testing.expect(pendingOut(link).len <= max_pending_out_bytes);
        try collected.appendSlice(testing.allocator, pendingOut(link));
        consumeOut(link, pendingOut(link).len);
    }
    try testing.expect(link.ended);
    try testing.expect(link.stage.items.len == 0);
    try testing.expect(collected.items.len > 0);
    var resp = try decodeWire(testing.allocator, collected.items);
    defer resp.deinit(testing.allocator);
    try testing.expectEqual(@as(u16, 200), resp.status);
    try testing.expectEqual(total, resp.body.items.len);
    try testing.expectEqual(@as(u8, 'Z'), resp.body.items[0]);
    try testing.expectEqual(@as(u8, 'Z'), resp.body.items[total - 1]);
}

test "h3_proxy: ws 101 maps to H3 200 and streams tunnel DATA frames" {
    const req = try testing.allocator.dupe(u8, "GET /chat HTTP/1.1\r\nHost: up\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n");
    const link = try create(testing.allocator, 6, &.{ 1, 2, 3 }, 24, req, false, true, 8192);
    defer destroy(link);

    feed(link, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nSec-WebSocket-Protocol: chat\r\n\r\n");
    try testing.expect(link.ws_open);
    try testing.expect(!link.ws_fallback);
    // 隧道载荷按 DATA 帧流式编码。
    feed(link, "PING-0");
    feed(link, "PING-1");
    try testing.expect(!link.ended);

    var resp = try decodeWire(testing.allocator, pendingOut(link));
    defer resp.deinit(testing.allocator);
    try testing.expectEqual(@as(u16, 200), resp.status);
    try testing.expectEqualStrings("PING-0PING-1", resp.body.items);
    var saw_subproto = false;
    for (resp.headers.items) |h| {
        if (std.mem.eql(u8, h.name, "sec-websocket-protocol")) {
            saw_subproto = true;
            try testing.expectEqualStrings("chat", h.value);
        }
    }
    try testing.expect(saw_subproto);

    // 下游上行队列按写入量消费。
    try testing.expect(queueWsPayload(link, "up-1"));
    try testing.expect(queueWsPayload(link, "up-2"));
    try testing.expectEqualStrings("up-1up-2", wsUpstreamPending(link));
    consumeWsUpstream(link, 4);
    try testing.expectEqualStrings("up-2", wsUpstreamPending(link));
    consumeWsUpstream(link, 4);
    try testing.expectEqual(@as(usize, 0), wsUpstreamPending(link).len);

    // 上游 EOF 结束隧道流（由 worker 以 FIN 写回）。
    finishEof(link);
    try testing.expect(link.ended);
    try testing.expect(!link.failed);
}

test "h3_proxy: ws non-101 falls back to normal response and truncated handshake fails" {
    const req = try testing.allocator.dupe(u8, "GET /chat HTTP/1.1\r\nHost: up\r\n\r\n");
    const link = try create(testing.allocator, 7, &.{ 1, 2, 3 }, 28, req, false, true, 8192);
    defer destroy(link);

    feed(link, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 3\r\n\r\nbad");
    try testing.expect(link.ws_fallback);
    try testing.expect(!link.ws_open);
    try testing.expect(link.ended);
    var resp = try decodeWire(testing.allocator, pendingOut(link));
    defer resp.deinit(testing.allocator);
    try testing.expectEqual(@as(u16, 502), resp.status);
    try testing.expectEqualStrings("bad", resp.body.items);

    const req2 = try testing.allocator.dupe(u8, "GET /chat HTTP/1.1\r\nHost: up\r\n\r\n");
    const link2 = try create(testing.allocator, 8, &.{ 1, 2, 3 }, 32, req2, false, true, 8192);
    defer destroy(link2);
    // 握手未完成即 EOF：按 502 收敛。
    finishEof(link2);
    try testing.expect(link2.failed);
    try testing.expectEqual(@as(u16, 502), link2.err_status);
}

test "h3_proxy: ws tunnel data streams under bounded pending output without loss" {
    const req = try testing.allocator.dupe(u8, "GET /chat HTTP/1.1\r\nHost: up\r\n\r\n");
    const link = try create(testing.allocator, 9, &.{ 1, 2, 3 }, 36, req, false, true, 8192);
    defer destroy(link);
    feed(link, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n");

    const total: usize = max_pending_out_bytes + 4096;
    const big = try testing.allocator.alloc(u8, total);
    defer testing.allocator.free(big);
    @memset(big, 'W');
    feed(link, big);
    try testing.expect(pendingOut(link).len <= max_pending_out_bytes);
    try testing.expect(link.stage.items.len > 0);

    var collected: std.ArrayListUnmanaged(u8) = .empty;
    defer collected.deinit(testing.allocator);
    while (link.stage.items.len > 0 or pendingOut(link).len > 0) {
        if (pendingOut(link).len == 0) feed(link, &.{});
        try testing.expect(pendingOut(link).len <= max_pending_out_bytes);
        try collected.appendSlice(testing.allocator, pendingOut(link));
        consumeOut(link, pendingOut(link).len);
    }
    finishEof(link);
    try testing.expect(link.ended);
    var resp = try decodeWire(testing.allocator, collected.items);
    defer resp.deinit(testing.allocator);
    try testing.expectEqual(@as(u16, 200), resp.status);
    try testing.expectEqual(total, resp.body.items.len);
    try testing.expectEqual(@as(u8, 'W'), resp.body.items[0]);
    try testing.expectEqual(@as(u8, 'W'), resp.body.items[total - 1]);
}
