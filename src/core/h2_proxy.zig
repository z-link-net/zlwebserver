//! 下游 H2 → 上游 H1 代理的流级桥（H2 Proxy Link）。
// ============================================================================
// 与 H1 字节桥的区别：H2 是帧语义 + 每连接多流，不能把上下游 socket 直接
// 互绑。每条被代理的 H2 流持有一个 Link：
//   - 请求侧：H2 请求体在派发前已完整聚集，一次性构造 H1 请求字节（req）；
//   - 响应侧：上游 H1 字节经 response_parse 增量解析，逐段翻译成 H2 帧；
//   - 背压：上游未成帧字节留在 stage，写不下就停止读取上游 socket。
//
// 所有权：Link 由下游连接（h2_links[stream_idx]）持有；上游连接只持弱指针
// （h2_link），上游断开时仅解绑，不释放 Link（释放统一由下游侧完成）。
// ============================================================================
const std = @import("std");
const ctx_mod = @import("../pipeline/context.zig");
const http_types = @import("../core/http_types.zig");
const h2resp = @import("../protocol/http2/session_response.zig");
const h2stream = @import("../protocol/http2/session_stream.zig");
const hpack_enc = @import("../protocol/http2/hpack_encode.zig");
const resp_parse = @import("../protocol/http1/response_parse.zig");
const session_constants = @import("../protocol/http2/session_constants.zig");
const proxy_mod = @import("../handler/proxy.zig");
const sites_mod = @import("../handler/sites.zig");
const time_util = @import("../utils/time.zig");
const runtime_compress = @import("../handler/runtime_compress.zig");
const server_context = @import("server_context.zig");
const worker_base = @import("worker_base.zig");
const worker_proxy_types_mod = @import("worker_proxy_types.zig");
const route_table = @import("../router/route_table.zig");
const header_ops = @import("../handler/header_ops.zig");
const proxy_retry = @import("../handler/proxy_retry.zig");

pub const status_bad_gateway: u16 = 502;
/// WS 握手响应头上限（上游 101/错误页头）。
const max_ws_head_bytes: usize = 8192; // allow-hardcoded: 握手头上限
/// WS 隧道上行待发缓冲上限（下游 DATA 泵到上游 socket 被压住时暂存）。
const max_ws_backlog: usize = 262144; // allow-hardcoded: 256KiB 待发上限
pub const status_payload_too_large: u16 = 413;
pub const status_gateway_timeout: u16 = 504;

pub const Link = struct {
    allocator: std.mem.Allocator,
    down_id: u64,
    /// 上游连接 id；上游关闭后置 0（余下只剩向下游收尾）。
    up_id: u64,
    stream_id: u32,
    /// 下游 h2_streams 槽位下标（流槽位会被回收，命中前需校验 stream_id）。
    stream_idx: usize,
    /// 已构造好的 H1 请求字节（含 body），发送进度见 req_off。
    req: []u8,
    req_off: usize = 0,
    parser: resp_parse.Parser,
    /// 上游已读、尚未成帧的字节；满则暂停读取（背压）。
    stage: [worker_base.WORKER_IO_BUFFER_SIZE]u8 = undefined,
    stage_len: usize = 0,
    /// 响应头 HPACK 块（编码一次，发送失败可原样重试）。
    hdr_block: std.ArrayListUnmanaged(u8) = .empty,
    /// 响应尾随头 HPACK 块（chunked 上游的 trailer 段）。
    trailer_block: std.ArrayListUnmanaged(u8) = .empty,
    hdr_encoded: bool = false,
    /// 响应头是否已写入下游 tx 缓冲。
    hdr_sent: bool = false,
    /// END_STREAM 是否已随 HEADERS（无 body）或 trailing HEADERS（trailers）发出。
    end_stream_sent: bool = false,
    /// 上游响应已完整结束。
    ended: bool = false,
    /// 本流已向下游收尾（槽位已回收）。
    stream_closed: bool = false,
    /// 待下发的错误状态码（上游失败/解析失败时为 502/504）。
    err_status: ?u16 = null,
    err_off: usize = 0,
    /// 建连尝试次数与轮询起始下标（与 H1 建桥同口径）。
    tries: u8 = 0,
    start_idx: u16 = 0,
    /// 命中的上游节点（*UpstreamNode 弱引用，least_conn 计数用）。
    node: ?*anyopaque = null,
    /// 下游已关闭：Link 只等 serviceH2Proxy 回收，不再驱动任何 I/O。
    down_gone: bool = false,
    /// 建连起始时刻（用于兜底建连超时，避免 pending 失联导致 Link 泄漏）。
    created_ns: i128 = 0,
    /// 是否已计入请求完成统计（每条流只计一次）。
    counted: bool = false,
    /// 承载本流的 H2 回源会话池槽（worker_proxy_types.h2_session_none = 非池化上游）；
    /// sess_slot/sess_epoch/sess_sid 三者一起标识会话内的上游流。
    sess_slot: u8 = worker_proxy_types_mod.h2_session_none,
    sess_epoch: u32 = 0,
    sess_sid: u32 = 0,
    /// 同节点建连合并：等待中的池槽、世代与发起者标记（pending_slot=none 表示未参与）。
    pending_slot: u8 = worker_proxy_types_mod.h2_session_none,
    pending_epoch: u32 = 0,
    pending_leader: bool = false,
    /// RFC 8441 扩展 CONNECT(websocket)：本 Link 是双向隧道，不是一次性请求/响应。
    ws: bool = false,
    /// 上游 101 已收到，进入字节隧道（stage ↔ 下游 DATA）。
    ws_open: bool = false,
    /// 握手返回非 101：回落常规 H1 响应解析（错误页/重定向原样透传）。
    ws_fallback: bool = false,
    /// 下游已 END_STREAM：待发字节冲完后关闭上游。
    ws_down_end: bool = false,
    /// 上游已 EOF：等待 stage 冲完后给下游补 END_STREAM。
    up_eof: bool = false,
    /// 下游 DATA 待发队列（隧道上行，仅 ws 使用）。
    ws_up: std.ArrayListUnmanaged(u8) = .empty,
    ws_up_off: usize = 0,
    /// H3/QUIC 上游（h3://）：任务挂起中；整段合成 H1 响应分块搬入 stage。
    h3_pending: bool = false,
    h3_resp: std.ArrayListUnmanaged(u8) = .empty,
    h3_resp_off: usize = 0,
    /// 代理响应压缩（200 + Content-Length + 可压缩 MIME 时缓冲后在 EOF 压缩写回）。
    server_ctx: ?*anyopaque = null,
    /// 命中的 [[locations]] 索引（no_location = 旧式默认前缀）。
    location_idx: u16 = ctx_mod.no_location,
    /// 请求开始时捕获的路由快照代际。
    table_gen: u64 = 0,
    /// 响应缓存捕获器（*handler/proxy_cache.Capture；仅缓存 location 的非 WS 流）。
    cache_fill: ?*@import("../handler/proxy_cache.zig").Capture = null,
    /// 响应头操作与占位符上下文（由 worker 在创建 Link 后注入）。
    resp_ops: []const header_ops.Op = &.{},
    /// 粘性会话 Set-Cookie 头值（选定节点后由 worker 写入；空 = 不注入）。
    sticky_cookie: [128]u8 = undefined, // allow-hardcoded: Set-Cookie 头值内联缓冲
    sticky_cookie_len: u8 = 0,
    ph_peer: [16]u8 = undefined,
    ph_peer_len: u8 = 0,
    ph_host: [256]u8 = undefined,
    ph_host_len: u16 = 0,
    ph_scheme_https: bool = false,
    accept_encoding_buf: [64]u8 = undefined,
    accept_encoding_len: usize = 0,
    compress_active: bool = false,
    compress_status: u16 = 0,
    compress_buf: std.ArrayListUnmanaged(u8) = .empty,
    compress_lines: std.ArrayListUnmanaged(OwnedLine) = .empty,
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

const OwnedLine = struct {
    name: []u8,
    value: []u8,
};

pub fn setCompressionContextFromH1(link: *Link, server_ctx_ptr: *anyopaque, h1_req: []const u8) void {
    link.server_ctx = server_ctx_ptr;
    // 从已构造的 H1 请求头中提取 accept-encoding（请求行之后、首个空行之前）。
    const head_end = std.mem.indexOf(u8, h1_req, "\r\n\r\n") orelse h1_req.len;
    var it = std.mem.splitSequence(u8, h1_req[0..head_end], "\r\n");
    _ = it.next(); // request line
    while (it.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        if (!std.ascii.eqlIgnoreCase(std.mem.trim(u8, line[0..colon], " \t"), "accept-encoding")) continue;
        const val = std.mem.trim(u8, line[colon + 1 ..], " \t");
        const n = @min(val.len, link.accept_encoding_buf.len);
        @memcpy(link.accept_encoding_buf[0..n], val[0..n]);
        link.accept_encoding_len = n;
        return;
    }
}

/// 创建 Link。req 所有权转移给 Link。
pub fn create(
    allocator: std.mem.Allocator,
    down_id: u64,
    stream_idx: usize,
    stream_id: u32,
    req: []u8,
    is_head: bool,
    ws: bool,
    max_head_bytes: usize,
) !*Link {
    const link = try allocator.create(Link);
    link.* = .{
        .allocator = allocator,
        .down_id = down_id,
        .up_id = 0,
        .stream_id = stream_id,
        .stream_idx = stream_idx,
        .req = req,
        .parser = resp_parse.Parser.init(max_head_bytes),
        .max_head_bytes = max_head_bytes,
        .created_ns = time_util.nanoTimestamp(),
        .ws = ws,
    };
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
/// 返回 false 表示无请求备份/内存不足（调用方按失败收敛）。
pub fn resetForRetry(link: *Link) bool {
    if (link.retry_req.len == 0) return false;
    if (link.req.len > 0) link.allocator.free(link.req);
    link.req = link.allocator.dupe(u8, link.retry_req) catch {
        link.req = &.{};
        return false;
    };
    link.req_off = 0;
    link.parser = resp_parse.Parser.init(link.max_head_bytes);
    link.stage_len = 0;
    link.hdr_block.clearRetainingCapacity();
    link.trailer_block.clearRetainingCapacity();
    link.hdr_encoded = false;
    link.hdr_sent = false;
    link.end_stream_sent = false;
    link.ended = false;
    link.end_handled = false;
    link.err_status = null;
    link.err_off = 0;
    link.compress_active = false;
    link.compress_status = 0;
    link.compress_buf.clearRetainingCapacity();
    for (link.compress_lines.items) |ln| {
        link.allocator.free(ln.name);
        link.allocator.free(ln.value);
    }
    link.compress_lines.clearRetainingCapacity();
    link.up_id = 0;
    link.node = null;
    link.h3_pending = false;
    link.h3_resp.clearRetainingCapacity();
    link.h3_resp_off = 0;
    link.sess_slot = worker_proxy_types_mod.h2_session_none;
    link.sess_epoch = 0;
    link.sess_sid = 0;
    link.pending_slot = worker_proxy_types_mod.h2_session_none;
    link.pending_epoch = 0;
    link.pending_leader = false;
    link.ws_open = false;
    link.ws_fallback = false;
    link.ws_down_end = false;
    link.up_eof = false;
    link.sticky_cookie_len = 0;
    link.retry_requested = false;
    return true;
}

/// 是否还有下一节点可重试（组内按 tries+1 选点）。
fn canRetryH2(link: *const Link) bool {
    if (link.retry_req.len == 0) return false;
    const raw = link.server_ctx orelse return false;
    const sc: *server_context.ServerContext = @ptrCast(@alignCast(raw));
    const next_tries: u8 = link.tries +% 1;
    return proxy_mod.selectNodeForLocationGen(sc, link.table_gen, link.location_idx, next_tries, link.start_idx) != null;
}

pub fn destroy(link: *Link) void {
    const allocator = link.allocator;
    allocator.free(link.req);
    if (link.retry_req.len > 0) allocator.free(link.retry_req);
    link.hdr_block.deinit(allocator);
    link.trailer_block.deinit(allocator);
    link.ws_up.deinit(allocator);
    link.h3_resp.deinit(allocator);
    link.compress_buf.deinit(allocator);
    for (link.compress_lines.items) |ln| {
        allocator.free(ln.name);
        allocator.free(ln.value);
    }
    link.compress_lines.deinit(allocator);
    allocator.destroy(link);
}

/// 请求字节是否已全部写入上游 socket。
pub fn requestSent(link: *const Link) bool {
    return link.req_off >= link.req.len;
}

/// stage 已满：必须停止读取上游，否则只能丢数据。
pub fn stageFull(link: *const Link) bool {
    return link.stage_len >= link.stage.len;
}

/// 下游流槽位是否仍属于本 Link（客户端 RST_STREAM 会回收槽位）。
pub fn streamAlive(dctx: *ctx_mod.RequestContext, link: *const Link) ?*ctx_mod.H2StreamState {
    if (link.stream_idx >= dctx.h2_streams.len) return null;
    const s = &dctx.h2_streams[link.stream_idx];
    if (!s.active or s.stream_id != link.stream_id) return null;
    return s;
}

const Sink = struct {
    link: *Link,
    dctx: *ctx_mod.RequestContext,
    s: *ctx_mod.H2StreamState,

    pub fn head(self: *Sink, status: u16, lines: []const resp_parse.Line, has_body: bool) bool {
        const link = self.link;
        if (link.err_status != null) return false; // 已转入错误收尾
        if (!link.ws and !link.retry_policy.isEmpty() and link.retry_policy.matches(status) and canRetryH2(link)) {
            // 响应头尚未下发：扣住响应，交由 worker 拆链并切换下一节点。
            link.retry_requested = true;
            return false;
        }
        if (link.resp_ops.len > 0 or link.sticky_cookie_len > 0) return self.headTransformed(status, lines, has_body);
        if (!link.hdr_encoded and has_body and status == 200 and !link.ws and
            link.server_ctx != null and link.accept_encoding_len > 0)
        {
            const cl_val = findRespLine(lines, "content-length");
            const ct_val = findRespLine(lines, "content-type");
            const has_te = findRespLine(lines, "transfer-encoding") != null;
            const has_ce = findRespLine(lines, "content-encoding") != null;
            if (cl_val != null and ct_val != null and !has_te and !has_ce) {
                const cl = std.fmt.parseUnsigned(usize, cl_val.?, 10) catch null;
                if (cl) |size| {
                    const sc: *const server_context.ServerContext = @ptrCast(@alignCast(link.server_ctx.?));
                    if (runtime_compress.canCompressResponse(sc, link.accept_encoding_buf[0..link.accept_encoding_len], ct_val.?, size, false)) {
                        // 延迟头部编码：拷贝过滤后的响应头，响应体收齐后统一压缩/回落。
                        for (lines) |line| {
                            if (line.name.len == 0 or line.name.len > 256 or line.name[0] == ':') continue;
                            if (isDroppedResponseHeader(line.name)) continue;
                            if (!isFieldValue(line.value)) continue;
                            const nm = link.allocator.alloc(u8, line.name.len) catch {
                                link.err_status = status_bad_gateway;
                                return false;
                            };
                            for (line.name, 0..) |ch, i| nm[i] = std.ascii.toLower(ch);
                            const val = link.allocator.dupe(u8, line.value) catch {
                                link.allocator.free(nm);
                                link.err_status = status_bad_gateway;
                                return false;
                            };
                            link.compress_lines.append(link.allocator, .{ .name = nm, .value = val }) catch {
                                link.allocator.free(nm);
                                link.allocator.free(val);
                                link.err_status = status_bad_gateway;
                                return false;
                            };
                        }
                        link.compress_status = status;
                        link.compress_active = true;
                        link.hdr_encoded = true;
                        return true;
                    }
                }
            }
        }
        if (!link.hdr_encoded) {
            encodeHeadBlock(link, status, lines);
            link.hdr_encoded = true;
        }
        const end_stream = !has_body;
        if (!h2resp.writeHeadersBlock(self.dctx, self.link.stream_id, link.hdr_block.items, end_stream)) return false;
        link.hdr_sent = true;
        link.end_stream_sent = end_stream;
        return true;
    }

    fn headTransformed(self: *Sink, status: u16, lines: []const resp_parse.Line, has_body: bool) bool {
        const link = self.link;
        if (link.hdr_encoded) return self.emitHeadOnly(status, has_body);
        var base: std.ArrayListUnmanaged(header_ops.Line) = .empty;
        defer base.deinit(link.allocator);
        for (lines) |line| {
            if (line.name.len == 0 or line.name.len > 256 or line.name[0] == ':') continue;
            if (isDroppedResponseHeader(line.name)) continue;
            if (!isFieldValue(line.value)) continue;
            base.append(link.allocator, .{ .name = line.name, .value = line.value }) catch {
                link.err_status = status_bad_gateway;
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
        var transformed = header_ops.buildHeaders(link.allocator, base.items, ops_buf[0..op_count], placeholderFor(link), false, false) catch {
            link.err_status = status_bad_gateway;
            return false;
        };
        defer transformed.deinit();
        for (transformed.items.items) |ln| {
            if (!header_ops.isToken(ln.name) or !header_ops.isValidFieldValue(ln.value)) {
                link.err_status = status_bad_gateway;
                return false;
            }
        }
        const eff = transformed.items.items;
        if (has_body and status == 200 and !link.ws and
            link.server_ctx != null and link.accept_encoding_len > 0)
        {
            const cl_val = findTransformedLine(eff, "content-length");
            const ct_val = findTransformedLine(eff, "content-type");
            const has_te = findTransformedLine(eff, "transfer-encoding") != null;
            const has_ce = findTransformedLine(eff, "content-encoding") != null;
            if (cl_val != null and ct_val != null and !has_te and !has_ce) {
                const cl = std.fmt.parseUnsigned(usize, cl_val.?, 10) catch null;
                if (cl) |size| {
                    const sc: *const server_context.ServerContext = @ptrCast(@alignCast(link.server_ctx.?));
                    if (runtime_compress.canCompressResponse(sc, link.accept_encoding_buf[0..link.accept_encoding_len], ct_val.?, size, false)) {
                        for (eff) |ln| {
                            const nm = link.allocator.alloc(u8, ln.name.len) catch {
                                link.err_status = status_bad_gateway;
                                return false;
                            };
                            for (ln.name, 0..) |ch, i| nm[i] = std.ascii.toLower(ch);
                            const val = link.allocator.dupe(u8, ln.value) catch {
                                link.allocator.free(nm);
                                link.err_status = status_bad_gateway;
                                return false;
                            };
                            link.compress_lines.append(link.allocator, .{ .name = nm, .value = val }) catch {
                                link.allocator.free(nm);
                                link.allocator.free(val);
                                link.err_status = status_bad_gateway;
                                return false;
                            };
                        }
                        link.compress_status = status;
                        link.compress_active = true;
                        link.hdr_encoded = true;
                        return true;
                    }
                }
            }
        }
        encodeHeadBlockFromTransformed(link, status, eff);
        link.hdr_encoded = true;
        return self.emitHeadOnly(status, has_body);
    }

    fn emitHeadOnly(self: *Sink, status: u16, has_body: bool) bool {
        _ = status;
        const link = self.link;
        const end_stream = !has_body;
        if (!h2resp.writeHeadersBlock(self.dctx, self.link.stream_id, link.hdr_block.items, end_stream)) return false;
        link.hdr_sent = true;
        link.end_stream_sent = end_stream;
        return true;
    }

    pub fn body(self: *Sink, data: []const u8) usize {
        if (self.link.compress_active) {
            self.link.compress_buf.appendSlice(self.link.allocator, data) catch {
                self.link.err_status = status_bad_gateway;
                return 0;
            };
            return data.len;
        }
        if (self.link.end_stream_sent) return 0;
        return h2resp.streamData(self.dctx, self.s, data);
    }

    /// chunked 上游的 trailer 段 → 下游 trailing HEADERS(END_STREAM)。
    pub fn trailers(self: *Sink, lines: []const resp_parse.Line) bool {
        const link = self.link;
        if (link.err_status != null) return true; // 已进入错误收尾：丢弃 trailers
        if (link.compress_active) return true; // 压缩候选要求定长无 chunked，不应走到 trailers
        encodeTrailersBlock(link, lines);
        if (link.trailer_block.items.len == 0) return true; // 无可用字段：留待空 DATA 收尾
        if (!h2resp.writeTrailersBlock(self.dctx, link.stream_id, link.trailer_block.items)) return false;
        link.end_stream_sent = true;
        return true;
    }

    pub fn end(self: *Sink) void {
        if (self.link.end_handled) return;
        self.link.end_handled = true;
        if (self.link.compress_active) {
            finishCompression(self.link, self.dctx, self.s);
        } else {
            self.link.ended = true;
        }
    }
};

fn findHostInH1Request(req: []const u8) []const u8 {
    const head_end = std.mem.indexOf(u8, req, "\r\n\r\n") orelse req.len;
    var it = std.mem.splitSequence(u8, req[0..head_end], "\r\n");
    _ = it.next();
    while (it.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        if (!std.ascii.eqlIgnoreCase(name, "host")) continue;
        return std.mem.trim(u8, line[colon + 1 ..], " \t");
    }
    return "";
}

/// 注入 location 响应头操作与占位符上下文（从 H1 请求字节提取 Host）。
pub fn setTransformContextFromH1(
    link: *Link,
    server_ctx_ptr: *anyopaque,
    location_idx: u16,
    table_gen: u64,
    peer_ip: []const u8,
    is_https: bool,
) void {
    const sc: *const server_context.ServerContext = @ptrCast(@alignCast(server_ctx_ptr));
    link.location_idx = location_idx;
    link.table_gen = table_gen;
    link.resp_ops = &.{};
    const locs = &sc.tablesForGen(table_gen).locations;
    if (location_idx != ctx_mod.no_location and @as(usize, location_idx) < locs.count) {
        const loc = &locs.entries[location_idx];
        link.resp_ops = loc.respOps();
    }
    const n_peer = @min(peer_ip.len, link.ph_peer.len);
    @memcpy(link.ph_peer[0..n_peer], peer_ip[0..n_peer]);
    link.ph_peer_len = @intCast(n_peer);
    const host = findHostInH1Request(link.req);
    const n = @min(host.len, link.ph_host.len);
    @memcpy(link.ph_host[0..n], host[0..n]);
    link.ph_host_len = @intCast(n);
    link.ph_scheme_https = is_https;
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

fn findRespLine(lines: []const resp_parse.Line, name: []const u8) ?[]const u8 {
    for (lines) |line| {
        if (std.ascii.eqlIgnoreCase(line.name, name)) return line.value;
    }
    return null;
}

fn findTransformedLine(lines: []const header_ops.Line, name: []const u8) ?[]const u8 {
    for (lines) |line| {
        if (std.ascii.eqlIgnoreCase(line.name, name)) return line.value;
    }
    return null;
}

fn findOwnedLine(lines: []const OwnedLine, name: []const u8) ?[]const u8 {
    for (lines) |line| {
        if (std.ascii.eqlIgnoreCase(line.name, name)) return line.value;
    }
    return null;
}

fn setOrAddLine(link: *Link, name: []const u8, value: []const u8) !void {
    const allocator = link.allocator;
    for (link.compress_lines.items) |*ln| {
        if (!std.ascii.eqlIgnoreCase(ln.name, name)) continue;
        const nv = try allocator.dupe(u8, value);
        allocator.free(ln.value);
        ln.value = nv;
        return;
    }
    const nm = try allocator.dupe(u8, name);
    errdefer allocator.free(nm);
    const val = try allocator.dupe(u8, value);
    errdefer allocator.free(val);
    try link.compress_lines.append(allocator, .{ .name = nm, .value = val });
}

fn encodeHeadBlockFromOwned(link: *Link, status: u16) void {
    link.hdr_block.clearRetainingCapacity();
    var status_buf: [8]u8 = undefined;
    const status_text = std.fmt.bufPrint(&status_buf, "{d}", .{status}) catch return;
    hpack_enc.appendFieldList(&link.hdr_block, link.allocator, ":status", status_text) catch {
        link.hdr_block.clearRetainingCapacity();
        return;
    };
    for (link.compress_lines.items) |ln| {
        hpack_enc.appendFieldList(&link.hdr_block, link.allocator, ln.name, ln.value) catch return;
    }
}

fn finishCompression(link: *Link, dctx: *ctx_mod.RequestContext, s: *ctx_mod.H2StreamState) void {
    link.compress_active = false;
    const allocator = link.allocator;
    var body: []const u8 = link.compress_buf.items;
    var owned_body: ?[]const u8 = null;
    if (link.server_ctx != null and body.len > 0) {
        const sc: *const server_context.ServerContext = @ptrCast(@alignCast(link.server_ctx.?));
        const ct = findOwnedLine(link.compress_lines.items, "content-type") orelse "";
        const cand = runtime_compress.Candidate{
            .accept_encoding = link.accept_encoding_buf[0..link.accept_encoding_len],
            .mime = ct,
            .size = body.len,
            .has_range = false,
        };
        if (runtime_compress.encodeOwned(allocator, sc, cand, body)) |enc| {
            var cl_buf: [24]u8 = undefined;
            const cl = std.fmt.bufPrint(&cl_buf, "{d}", .{enc.data.len}) catch "";
            var headers_ok = true;
            setOrAddLine(link, "content-length", cl) catch {
                headers_ok = false;
            };
            if (headers_ok) {
                setOrAddLine(link, "content-encoding", enc.coding) catch {
                    headers_ok = false;
                };
            }
            if (headers_ok) {
                var has_vary = false;
                for (link.compress_lines.items) |ln| {
                    if (std.ascii.eqlIgnoreCase(ln.name, "vary")) has_vary = true;
                }
                if (!has_vary) setOrAddLine(link, "vary", "Accept-Encoding") catch {
                    headers_ok = false;
                };
            }
            if (headers_ok) {
                body = enc.data;
                owned_body = enc.data;
            } else {
                allocator.free(enc.data);
            }
        }
    }
    encodeHeadBlockFromOwned(link, link.compress_status);
    const has_body = body.len > 0;
    if (!h2resp.writeHeadersBlock(dctx, link.stream_id, link.hdr_block.items, !has_body)) {
        if (owned_body) |b| allocator.free(b);
        link.compress_buf.deinit(allocator);
        link.compress_buf = .empty;
        link.err_status = status_bad_gateway;
        return;
    }
    link.hdr_sent = true;
    if (!has_body) {
        link.end_stream_sent = true;
        link.ended = true;
    } else {
        h2resp.sendResponseBodyTrailers(dctx, s, link.stream_id, body, false, &.{});
        if (owned_body) |b| allocator.free(b);
        if (streamAlive(dctx, link) == null) {
            link.end_stream_sent = true;
            link.stream_closed = true;
            link.ended = true;
        }
    }
    link.compress_buf.deinit(allocator);
    link.compress_buf = .empty;
}

fn encodeHeadBlock(link: *Link, status: u16, lines: []const resp_parse.Line) void {
    link.hdr_block.clearRetainingCapacity();
    var status_buf: [8]u8 = undefined;
    const status_text = std.fmt.bufPrint(&status_buf, "{d}", .{status}) catch return;
    hpack_enc.appendFieldList(&link.hdr_block, link.allocator, ":status", status_text) catch {
        link.hdr_block.clearRetainingCapacity();
        return;
    };
    var lower: [256]u8 = undefined;
    for (lines) |line| {
        if (line.name.len == 0 or line.name.len > lower.len or line.name[0] == ':') continue;
        if (isDroppedResponseHeader(line.name)) continue;
        if (!isFieldValue(line.value)) continue;
        for (line.name, 0..) |ch, i| lower[i] = std.ascii.toLower(ch);
        hpack_enc.appendFieldList(&link.hdr_block, link.allocator, lower[0..line.name.len], line.value) catch return;
    }
}

fn encodeHeadBlockFromTransformed(link: *Link, status: u16, lines: []const header_ops.Line) void {
    link.hdr_block.clearRetainingCapacity();
    var status_buf: [8]u8 = undefined;
    const status_text = std.fmt.bufPrint(&status_buf, "{d}", .{status}) catch return;
    hpack_enc.appendFieldList(&link.hdr_block, link.allocator, ":status", status_text) catch {
        link.hdr_block.clearRetainingCapacity();
        return;
    };
    var lower: [256]u8 = undefined;
    for (lines) |line| {
        if (line.name.len == 0 or line.name.len > lower.len or line.name[0] == ':') continue;
        if (isDroppedResponseHeader(line.name)) continue;
        if (!isFieldValue(line.value)) continue;
        for (line.name, 0..) |ch, i| lower[i] = std.ascii.toLower(ch);
        hpack_enc.appendFieldList(&link.hdr_block, link.allocator, lower[0..line.name.len], line.value) catch return;
    }
}

/// 尾随头编码：与响应头同一套过滤（去掉伪头/逐跳头/非法值），但无 `:status`。
fn encodeTrailersBlock(link: *Link, lines: []const resp_parse.Line) void {
    link.trailer_block.clearRetainingCapacity();
    var lower: [256]u8 = undefined;
    for (lines) |line| {
        if (line.name.len == 0 or line.name.len > lower.len or line.name[0] == ':') continue;
        if (isDroppedResponseHeader(line.name)) continue;
        if (!isFieldValue(line.value)) continue;
        for (line.name, 0..) |ch, i| lower[i] = std.ascii.toLower(ch);
        hpack_enc.appendFieldList(&link.trailer_block, link.allocator, lower[0..line.name.len], line.value) catch return;
    }
}

fn isDroppedResponseHeader(name: []const u8) bool {
    const dropped = [_][]const u8{
        "connection",         "keep-alive", "proxy-connection",
        "proxy-authenticate", "trailer",    "transfer-encoding",
        "upgrade",
    };
    for (dropped) |d| {
        if (std.ascii.eqlIgnoreCase(name, d)) return true;
    }
    return false;
}

fn isFieldValue(v: []const u8) bool {
    for (v) |ch| {
        if (ch == 0 or ch == '\r' or ch == '\n') return false;
    }
    return true;
}

pub const DriveResult = struct {
    /// 从 stage 消费的字节数（调用方据此前移 stage）。
    consumed: usize = 0,
    /// 下游暂时写不下（窗口或 tx 缓冲），需保留余量稍后重试。
    blocked: bool = false,
};

/// 把 stage 中的上游字节推进解析器并翻译成 H2 帧。
pub fn driveResponse(link: *Link, dctx: *ctx_mod.RequestContext, s: *ctx_mod.H2StreamState) resp_parse.Error!DriveResult {
    return driveResponseSlice(link, dctx, s, link.stage[0..link.stage_len]);
}

/// 同 driveResponse，但直接从调用方缓冲解析（H2 回源会话路径不经 link.stage，
/// 避免把明文再拷一次；消费进度由调用方按 consumed 从会话缓冲侧推进）。
pub fn driveResponseSlice(
    link: *Link,
    dctx: *ctx_mod.RequestContext,
    s: *ctx_mod.H2StreamState,
    data: []const u8,
) resp_parse.Error!DriveResult {
    if (link.err_status != null) return .{ .blocked = true };
    var sink = Sink{ .link = link, .dctx = dctx, .s = s };
    const step = try link.parser.advance(data, &sink);
    if (!link.ws and link.cache_fill != null and step.consumed > 0) {
        link.cache_fill.?.feed(data[0..step.consumed]);
    }
    return .{ .consumed = step.consumed, .blocked = step.blocked };
}

// ============================================================================
// RFC 8441 WebSocket 隧道（扩展 CONNECT）
// ============================================================================

/// 下游 DATA 负载入队到上游待发缓冲；超上限返回 false（调用方 RST 该流）。
pub fn queueWsPayload(link: *Link, allocator: std.mem.Allocator, data: []const u8) bool {
    if (data.len == 0) return true;
    const queued = link.ws_up.items.len - link.ws_up_off;
    if (queued + data.len > max_ws_backlog) return false;
    link.ws_up.appendSlice(allocator, data) catch return false;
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

/// WS 链路推进：握手阶段识别上游 101，之后把 stage 字节逐段编成下游 DATA 帧。
/// 返回 blocked 表示下游窗口/发送缓冲写不下，调用方停止读上游。
pub fn driveWs(link: *Link, dctx: *ctx_mod.RequestContext, s: *ctx_mod.H2StreamState) resp_parse.Error!DriveResult {
    return driveWsSlice(link, dctx, s, link.stage[0..link.stage_len]);
}

/// 同 driveWs，但直接从调用方缓冲推进（H2 回源会话路径不经 link.stage）。
pub fn driveWsSlice(link: *Link, dctx: *ctx_mod.RequestContext, s: *ctx_mod.H2StreamState, data: []const u8) resp_parse.Error!DriveResult {
    if (link.err_status != null) return .{ .blocked = true };
    if (link.ws_fallback) return driveResponseSlice(link, dctx, s, data);
    if (!link.ws_open) return driveWsHandshake(link, dctx, s, data);
    var consumed: usize = 0;
    while (consumed < data.len) {
        const chunk = data[consumed..];
        const n = h2resp.streamData(dctx, s, chunk);
        consumed += n;
        if (n < chunk.len) return .{ .consumed = consumed, .blocked = true };
    }
    return .{ .consumed = consumed };
}

fn driveWsHandshake(link: *Link, dctx: *ctx_mod.RequestContext, s: *ctx_mod.H2StreamState, data: []const u8) resp_parse.Error!DriveResult {
    const head_end = std.mem.indexOf(u8, data, "\r\n\r\n") orelse {
        if (data.len > max_ws_head_bytes) {
            link.err_status = status_bad_gateway;
            link.err_off = 0;
        }
        return .{ .consumed = 0 };
    };
    const head = data[0..head_end];
    const status = wsStatus(head);
    if (status == null or status.? != 101) {
        // 非 101（含非法状态行）：交回常规解析器，错误页/重定向原样透传给下游。
        link.ws_fallback = true;
        return driveResponseSlice(link, dctx, s, data);
    }
    const subproto = wsHeaderValue(head, "sec-websocket-protocol") orelse "";
    if (!writeWsAccept(link, dctx, subproto)) return .{ .consumed = 0, .blocked = true };
    link.ws_open = true;
    link.hdr_sent = true;
    return .{ .consumed = head_end + 4 };
}

/// 下游响应：RFC 8441 §5 用 2xx（这里是 200）表示隧道建立，不再回 101。
/// `sec-websocket-protocol` 用于子协议协商回执，其余 101 头（含 Accept）不需要。
fn writeWsAccept(link: *Link, dctx: *ctx_mod.RequestContext, subproto: []const u8) bool {
    var block: [256]u8 = undefined;
    var n: usize = 0;
    block[n] = 0x88; // HPACK 静态表索引 8 = :status: 200
    n += 1;
    if (subproto.len > 0 and subproto.len < block.len - 32) {
        const name = "sec-websocket-protocol";
        block[n] = 0x00; // literal without indexing, new name
        n += 1;
        block[n] = @intCast(name.len);
        n += 1;
        @memcpy(block[n..][0..name.len], name);
        n += name.len;
        block[n] = @intCast(subproto.len);
        n += 1;
        @memcpy(block[n..][0..subproto.len], subproto);
        n += subproto.len;
    }
    return h2resp.writeHeadersBlock(dctx, link.stream_id, block[0..n], false);
}

/// 解析状态行里的 3 位状态码；非法返回 null。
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

/// 上游 EOF：隧道把 END_STREAM 补发给下游并回收流；握手未完成则按 502 失败。
/// 返回 true 表示本流已收尾。
pub fn finishWsEof(link: *Link, dctx: *ctx_mod.RequestContext, s: *ctx_mod.H2StreamState) bool {
    if (link.stream_closed) return true;
    if (!link.ws_open) {
        // 握手都没完成：按网关错误收敛。
        link.err_status = status_bad_gateway;
        link.err_off = 0;
        return false;
    }
    if (!h2resp.endStream(dctx, s)) return false;
    clearLinkSlot(link, dctx);
    link.ended = true;
    link.stream_closed = true;
    return true;
}

/// 上游 EOF：until-close 响应在此收尾，其余截断状态返回错误。
pub fn finishEof(link: *Link, dctx: *ctx_mod.RequestContext, s: *ctx_mod.H2StreamState) resp_parse.Error!void {
    var sink = Sink{ .link = link, .dctx = dctx, .s = s };
    try link.parser.eof(&sink);
}

/// 消费 stage 前 n 字节（保留未消费余量）。
pub fn consumeStage(link: *Link, n: usize) void {
    if (n == 0) return;
    if (n >= link.stage_len) {
        link.stage_len = 0;
        return;
    }
    const rest = link.stage_len - n;
    std.mem.copyForwards(u8, link.stage[0..rest], link.stage[n..link.stage_len]);
    link.stage_len = rest;
}

/// 解除下游流槽指向本 Link 的弱指针（仅当仍指向本 Link 时清除）。
/// 不变式：h2_links[idx] 非空 ⟺ 该槽位仍属于这条 Link 的活跃下游流。
/// 下游流槽一经回收就会被新流复用，任何延迟清理都会让新流的派发读到悬垂 Link。
fn clearLinkSlot(link: *Link, dctx: *ctx_mod.RequestContext) void {
    if (link.stream_idx >= dctx.h2_links.len) return;
    const cur = dctx.h2_links[link.stream_idx];
    if (cur != null and cur == @as(?*anyopaque, @ptrCast(link))) dctx.h2_links[link.stream_idx] = null;
}

/// 释放下游流槽并同步解链。
fn releaseDownstream(link: *Link, dctx: *ctx_mod.RequestContext, s: *ctx_mod.H2StreamState) void {
    clearLinkSlot(link, dctx);
    h2stream.releaseStream(dctx, s);
}

/// 标记失败：已发响应头则只能 RST_STREAM，否则回 502/504。
pub fn failStream(link: *Link, dctx: *ctx_mod.RequestContext, s: *ctx_mod.H2StreamState, status: u16) void {
    if (link.hdr_sent or link.stream_closed) {
        h2resp.writeRstStream(dctx, link.stream_id, session_constants.ERR_CANCEL);
        releaseDownstream(link, dctx, s);
        link.stream_closed = true;
        return;
    }
    link.err_status = status;
    link.err_off = 0;
}

/// 推进错误响应下发；返回 true 表示本流已收尾。
pub fn emitErrorProgress(link: *Link, dctx: *ctx_mod.RequestContext) bool {
    const status = link.err_status orelse return false;
    const s = streamAlive(dctx, link) orelse {
        link.stream_closed = true;
        return true;
    };
    if (!link.hdr_sent) {
        if (!h2resp.emitResponseHeaders(dctx, link.stream_id, status, true)) return false;
        link.hdr_sent = true;
    }
    const body = statusText(status);
    const written = h2resp.streamData(dctx, s, body[link.err_off..]);
    link.err_off += written;
    if (link.err_off < body.len) return false;
    if (!h2resp.endStream(dctx, s)) return false;
    clearLinkSlot(link, dctx);
    link.stream_closed = true;
    return true;
}

/// 上游正常结束：END_STREAM 已随 HEADERS/trailers 发出则直接回收，否则补空 DATA。
pub fn finishStream(link: *Link, dctx: *ctx_mod.RequestContext) bool {
    if (link.stream_closed) return true;
    const s = streamAlive(dctx, link) orelse {
        link.stream_closed = true;
        return true;
    };
    if (link.end_stream_sent) {
        releaseDownstream(link, dctx, s);
        link.stream_closed = true;
        return true;
    }
    if (!h2resp.endStream(dctx, s)) return false;
    clearLinkSlot(link, dctx);
    link.stream_closed = true;
    return true;
}

fn statusText(status: u16) []const u8 {
    return switch (status) {
        status_gateway_timeout => "Gateway Timeout",
        status_payload_too_large => "Payload Too Large",
        else => "Bad Gateway",
    };
}

/// 无 Link 的失败路径（Link 槽位耗尽 / 请求构造失败）：直接写帧级错误响应。
pub fn failStreamDirect(dctx: *ctx_mod.RequestContext, s: *ctx_mod.H2StreamState, stream_id: u32, status: u16) void {
    const body = statusText(status);
    if (!h2resp.emitResponseHeaders(dctx, stream_id, status, true)) {
        h2stream.releaseStream(dctx, s);
        return;
    }
    h2resp.sendResponseBody(dctx, s, stream_id, body, false);
}

/// 下游 H2 请求是否命中代理前缀（与 router_gen 的判定顺序保持一致）。
pub fn resolveProxyLocation(dctx: *ctx_mod.RequestContext, req: *const http_types.HttpRequest) ?u16 {
    const host = req.host() orelse dctx.host;
    return route_table.resolveProxyFor(dctx.server_ctx, host, req.uri);
}

pub fn isProxyHit(dctx: *ctx_mod.RequestContext, req: *const http_types.HttpRequest) bool {
    return resolveProxyLocation(dctx, req) != null;
}

// ============================================================================
// 测试
// ============================================================================

const testing = std.testing;

fn testCtx(rx: []u8, tx: []u8) ctx_mod.RequestContext {
    return .{
        .id = 1,
        .arena = std.heap.ArenaAllocator.init(testing.allocator),
        .rx_buffer = rx,
        .tx_buffer = tx,
    };
}

test "h2_proxy: head + body translate into HEADERS/DATA/END_STREAM frames" {
    var rx: [16]u8 = undefined;
    var tx: [128]u8 = undefined;
    var dctx = testCtx(rx[0..], tx[0..]);
    defer dctx.deinit();
    var s = ctx_mod.H2StreamState{ .active = true, .stream_id = 1, .tx_window = 65535 };
    defer s.reset(testing.allocator);
    dctx.h2_streams[0] = s;
    const slot = &dctx.h2_streams[0];

    const req = try testing.allocator.dupe(u8, "GET / HTTP/1.1\r\nHost: up\r\n\r\n");
    const link = try create(testing.allocator, 1, 0, 1, req, false, false, 4096);
    defer destroy(link);

    const head = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n";
    @memcpy(link.stage[0..head.len], head);
    link.stage_len = head.len;
    const r1 = try driveResponse(link, &dctx, slot);
    try testing.expectEqual(head.len, r1.consumed);
    consumeStage(link, r1.consumed);
    try testing.expect(link.hdr_sent);
    try testing.expect(!link.ended);

    @memcpy(link.stage[0..2], "ok");
    link.stage_len = 2;
    const r2 = try driveResponse(link, &dctx, slot);
    try testing.expectEqual(@as(usize, 2), r2.consumed);
    consumeStage(link, r2.consumed);
    try testing.expect(link.ended);
    try testing.expect(finishStream(link, &dctx));
    try testing.expect(link.stream_closed);
    try testing.expect(!slot.active);

    // 帧序：HEADERS(:status 200) → DATA("ok") → DATA(END_STREAM)
    try testing.expectEqual(@as(u8, 0x01), dctx.tx_buffer[3]);
    try testing.expect(std.mem.indexOf(u8, dctx.tx_buffer[0..dctx.tx_len], ":status") != null);
    try testing.expect(std.mem.indexOf(u8, dctx.tx_buffer[0..dctx.tx_len], "200") != null);
}

test "h2_proxy: retry policy holds matching status and reset restores request" {
    var sc = server_context.ServerContext{};
    proxy_mod.resetUpstreamsForTestFor(&sc);
    defer proxy_mod.resetUpstreamsForTestFor(&sc);
    try testing.expect(proxy_mod.addUpstreamWithProtoFor(&sc, .tcp, "127.0.0.1", 9000));
    try testing.expect(proxy_mod.addUpstreamWithProtoFor(&sc, .tcp, "127.0.0.1", 9001));
    var rx: [16]u8 = undefined;
    var tx: [128]u8 = undefined;
    var dctx = testCtx(rx[0..], tx[0..]);
    defer dctx.deinit();
    dctx.h2_streams[0] = .{ .active = true, .stream_id = 1, .tx_window = 65535 };
    defer dctx.h2_streams[0].reset(testing.allocator);
    const slot = &dctx.h2_streams[0];

    const req = try testing.allocator.dupe(u8, "GET /api HTTP/1.1\r\nHost: up\r\n\r\n");
    const link = try create(testing.allocator, 1, 0, 1, req, false, false, 4096);
    defer destroy(link);
    link.server_ctx = @ptrCast(&sc);
    link.table_gen = 0;
    link.location_idx = ctx_mod.no_location;
    link.start_idx = 0;
    enableRetry(link, @import("../handler/proxy_retry.zig").parsePolicy("503").?);
    try testing.expect(link.retry_req.len > 0);

    const head = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n";
    @memcpy(link.stage[0..head.len], head);
    link.stage_len = head.len;
    const r = try driveResponse(link, &dctx, slot);
    try testing.expect(r.blocked);
    try testing.expectEqual(@as(usize, 0), r.consumed);
    try testing.expect(link.retry_requested);
    try testing.expect(!link.hdr_sent);

    try testing.expect(resetForRetry(link));
    try testing.expect(!link.retry_requested);
    try testing.expectEqualStrings("GET /api HTTP/1.1\r\nHost: up\r\n\r\n", link.req);
}

test "h2_proxy: sticky set-cookie header is injected into translated response" {
    var rx: [16]u8 = undefined;
    var tx: [512]u8 = undefined;
    var dctx = testCtx(rx[0..], tx[0..]);
    defer dctx.deinit();
    dctx.h2_streams[0] = .{ .active = true, .stream_id = 1, .tx_window = 65535 };
    defer dctx.h2_streams[0].reset(testing.allocator);
    const slot = &dctx.h2_streams[0];

    const req = try testing.allocator.dupe(u8, "GET / HTTP/1.1\r\nHost: up\r\n\r\n");
    const link = try create(testing.allocator, 1, 0, 1, req, false, false, 4096);
    defer destroy(link);
    setStickyHeader(link, "zl_sticky=0123456789abcdef; Path=/; HttpOnly");

    const input = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    @memcpy(link.stage[0..input.len], input);
    link.stage_len = input.len;
    _ = try driveResponse(link, &dctx, slot);
    try testing.expect(std.mem.indexOf(u8, dctx.tx_buffer[0..dctx.tx_len], "set-cookie") != null);
    try testing.expect(std.mem.indexOf(u8, dctx.tx_buffer[0..dctx.tx_len], "zl_sticky=0123456789abcdef") != null);
}

test "h2_proxy: window exhaustion blocks body and resumes without re-sending headers" {
    var rx: [16]u8 = undefined;
    var tx: [64]u8 = undefined;
    var dctx = testCtx(rx[0..], tx[0..]);
    defer dctx.deinit();
    dctx.h2_streams[0] = .{ .active = true, .stream_id = 3, .tx_window = 0 };
    const slot = &dctx.h2_streams[0];
    defer slot.reset(testing.allocator);

    const req = try testing.allocator.dupe(u8, "GET / HTTP/1.1\r\nHost: up\r\n\r\n");
    const link = try create(testing.allocator, 1, 0, 3, req, false, false, 4096);
    defer destroy(link);

    const input = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody";
    @memcpy(link.stage[0..input.len], input);
    link.stage_len = input.len;
    const head_len = std.mem.indexOf(u8, input, "\r\n\r\n").? + 4;
    const r1 = try driveResponse(link, &dctx, slot);
    // 头部能发出，body 因窗口为 0 卡住。
    try testing.expectEqual(head_len, r1.consumed);
    try testing.expect(r1.blocked);
    try testing.expect(link.hdr_sent);
    consumeStage(link, r1.consumed);

    const tx_after_head = dctx.tx_len;
    slot.tx_window = 65535;
    const r2 = try driveResponse(link, &dctx, slot);
    try testing.expectEqual(@as(usize, 4), r2.consumed);
    try testing.expect(link.ended);
    try testing.expect(dctx.tx_len > tx_after_head);
}

test "h2_proxy: no-body response ends on HEADERS and releases the stream" {
    var rx: [16]u8 = undefined;
    var tx: [64]u8 = undefined;
    var dctx = testCtx(rx[0..], tx[0..]);
    defer dctx.deinit();
    dctx.h2_streams[0] = .{ .active = true, .stream_id = 5, .tx_window = 65535 };
    const slot = &dctx.h2_streams[0];
    defer slot.reset(testing.allocator);

    const req = try testing.allocator.dupe(u8, "HEAD / HTTP/1.1\r\nHost: up\r\n\r\n");
    const link = try create(testing.allocator, 1, 0, 5, req, true, false, 4096);
    defer destroy(link);

    const input = "HTTP/1.1 204 No Content\r\n\r\n";
    @memcpy(link.stage[0..input.len], input);
    link.stage_len = input.len;
    const r = try driveResponse(link, &dctx, slot);
    try testing.expectEqual(input.len, r.consumed);
    try testing.expect(link.end_stream_sent);
    try testing.expect(link.ended);
    try expectHeaderEndStream(dctx.tx_buffer[0..dctx.tx_len]);
    try testing.expect(finishStream(link, &dctx));
    try testing.expect(!slot.active);
}

fn expectHeaderEndStream(frame: []const u8) !void {
    try testing.expect(frame.len >= 9);
    try testing.expectEqual(@as(u8, 0x01), frame[3]); // HEADERS
    try testing.expectEqual(@as(u8, 0x05), frame[4]); // END_STREAM | END_HEADERS
}

test "h2_proxy: upstream chunked trailers become trailing HEADERS(END_STREAM)" {
    var rx: [16]u8 = undefined;
    var tx: [256]u8 = undefined;
    var dctx = testCtx(rx[0..], tx[0..]);
    defer dctx.deinit();
    dctx.h2_streams[0] = .{ .active = true, .stream_id = 11, .tx_window = 65535 };
    const slot = &dctx.h2_streams[0];
    defer slot.reset(testing.allocator);

    const req = try testing.allocator.dupe(u8, "GET / HTTP/1.1\r\nHost: up\r\n\r\n");
    const link = try create(testing.allocator, 1, 0, 11, req, false, false, 4096);
    defer destroy(link);

    const input = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\nX-Upstream: stub\r\n\r\n";
    @memcpy(link.stage[0..input.len], input);
    link.stage_len = input.len;
    const r = try driveResponse(link, &dctx, slot);
    try testing.expectEqual(input.len, r.consumed);
    try testing.expect(link.ended);
    try testing.expect(link.end_stream_sent);
    try testing.expect(finishStream(link, &dctx));

    // 帧序：HEADERS(:status) → DATA("ok") → trailing HEADERS(END_STREAM|END_HEADERS)
    var off: usize = 0;
    var frame_types: [8]u8 = undefined;
    var frame_flags: [8]u8 = undefined;
    var n_frames: usize = 0;
    while (off + 9 <= dctx.tx_len and n_frames < frame_types.len) {
        const len = (@as(usize, dctx.tx_buffer[off]) << 16) |
            (@as(usize, dctx.tx_buffer[off + 1]) << 8) |
            dctx.tx_buffer[off + 2];
        frame_types[n_frames] = dctx.tx_buffer[off + 3];
        frame_flags[n_frames] = dctx.tx_buffer[off + 4];
        n_frames += 1;
        off += 9 + len;
    }
    try testing.expectEqual(@as(usize, 3), n_frames);
    try testing.expectEqual(@as(u8, 0x01), frame_types[0]);
    try testing.expectEqual(@as(u8, 0x00), frame_types[1]);
    try testing.expectEqual(@as(u8, 0x01), frame_types[2]);
    try testing.expectEqual(@as(u8, 0x05), frame_flags[2]);
    try testing.expect(std.mem.indexOf(u8, dctx.tx_buffer[0..dctx.tx_len], "x-upstream") != null);
    try testing.expect(std.mem.indexOf(u8, dctx.tx_buffer[0..dctx.tx_len], "stub") != null);
    try testing.expect(!slot.active);
}

test "h2_proxy: upstream failure maps to 502 frames when headers not sent" {
    var rx: [16]u8 = undefined;
    var tx: [128]u8 = undefined;
    var dctx = testCtx(rx[0..], tx[0..]);
    defer dctx.deinit();
    dctx.h2_streams[0] = .{ .active = true, .stream_id = 7, .tx_window = 65535 };
    const slot = &dctx.h2_streams[0];
    defer slot.reset(testing.allocator);

    const req = try testing.allocator.dupe(u8, "GET / HTTP/1.1\r\nHost: up\r\n\r\n");
    const link = try create(testing.allocator, 1, 0, 7, req, false, false, 4096);
    defer destroy(link);

    failStream(link, &dctx, slot, status_bad_gateway);
    try testing.expectEqual(status_bad_gateway, link.err_status.?);
    try testing.expect(emitErrorProgress(link, &dctx));
    try testing.expect(link.stream_closed);
    try testing.expect(!slot.active);
    try testing.expectEqual(@as(u8, 0x01), dctx.tx_buffer[3]); // HEADERS
    // 502 不在 HPACK 静态表：字面量编码，末帧为 DATA(END_STREAM)。
    try testing.expect(std.mem.indexOf(u8, dctx.tx_buffer[0..dctx.tx_len], "Bad Gateway") != null);
}

test "h2_proxy: failure after headers emits RST_STREAM instead of a second head" {
    var rx: [16]u8 = undefined;
    var tx: [64]u8 = undefined;
    var dctx = testCtx(rx[0..], tx[0..]);
    defer dctx.deinit();
    dctx.h2_streams[0] = .{ .active = true, .stream_id = 9, .tx_window = 65535 };
    const slot = &dctx.h2_streams[0];
    defer slot.reset(testing.allocator);

    const req = try testing.allocator.dupe(u8, "GET / HTTP/1.1\r\nHost: up\r\n\r\n");
    const link = try create(testing.allocator, 1, 0, 9, req, false, false, 4096);
    defer destroy(link);

    const input = "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nab";
    @memcpy(link.stage[0..input.len], input);
    link.stage_len = input.len;
    _ = try driveResponse(link, &dctx, slot);
    try testing.expect(link.hdr_sent);
    try testing.expectError(resp_parse.Error.TruncatedBody, finishEof(link, &dctx, slot));

    const before = dctx.tx_len;
    failStream(link, &dctx, slot, status_bad_gateway);
    try testing.expect(link.stream_closed);
    try testing.expect(!slot.active);
    try testing.expectEqual(before + 13, dctx.tx_len); // RST_STREAM 帧
    try testing.expectEqual(@as(u8, 0x03), dctx.tx_buffer[before + 3]);
}

// ============================================================================
// RFC 8441 WebSocket 隧道
// ============================================================================

test "h2_proxy: ws handshake 101 becomes downstream 200 and tunnel DATA" {
    var rx: [16]u8 = undefined;
    var tx: [256]u8 = undefined;
    var dctx = testCtx(rx[0..], tx[0..]);
    defer dctx.deinit();
    dctx.h2_streams[0] = .{ .active = true, .stream_id = 3, .tx_window = 65535 };
    const slot = &dctx.h2_streams[0];
    defer slot.reset(testing.allocator);

    const req = try testing.allocator.dupe(u8, "GET /chat HTTP/1.1\r\nHost: up\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n");
    const link = try create(testing.allocator, 1, 0, 3, req, false, true, 4096);
    defer destroy(link);

    const input = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nSec-WebSocket-Protocol: chat\r\n\r\nWS-HELLO";
    @memcpy(link.stage[0..input.len], input);
    link.stage_len = input.len;

    const r1 = try driveWs(link, &dctx, slot);
    try testing.expect(link.ws_open);
    const head_len = std.mem.indexOf(u8, input, "\r\n\r\n").? + 4;
    try testing.expectEqual(head_len, r1.consumed);
    consumeStage(link, r1.consumed);

    const r2 = try driveWs(link, &dctx, slot);
    try testing.expectEqual(@as(usize, 8), r2.consumed);
    consumeStage(link, r2.consumed);
    try testing.expectEqual(@as(usize, 0), link.stage_len);

    // 下游帧：HEADERS(:status 200 + sec-websocket-protocol) → DATA("WS-HELLO")
    try testing.expectEqual(@as(u8, 0x01), dctx.tx_buffer[3]);
    try testing.expectEqual(@as(u8, 0x04), dctx.tx_buffer[4]); // 只有 END_HEADERS，隧道保持开启
    try testing.expect(std.mem.indexOf(u8, dctx.tx_buffer[0..dctx.tx_len], "sec-websocket-protocol") != null);
    try testing.expect(std.mem.indexOf(u8, dctx.tx_buffer[0..dctx.tx_len], "chat") != null);
    try testing.expect(std.mem.indexOf(u8, dctx.tx_buffer[0..dctx.tx_len], "WS-HELLO") != null);

    // 上游 EOF → 下游补 END_STREAM 并回收流槽。
    try testing.expect(finishWsEof(link, &dctx, slot));
    try testing.expect(link.stream_closed);
    try testing.expect(!slot.active);
}

test "h2_proxy: ws non-101 handshake falls back to regular response translation" {
    var rx: [16]u8 = undefined;
    var tx: [256]u8 = undefined;
    var dctx = testCtx(rx[0..], tx[0..]);
    defer dctx.deinit();
    dctx.h2_streams[0] = .{ .active = true, .stream_id = 5, .tx_window = 65535 };
    const slot = &dctx.h2_streams[0];
    defer slot.reset(testing.allocator);

    const req = try testing.allocator.dupe(u8, "GET /chat HTTP/1.1\r\nHost: up\r\n\r\n");
    const link = try create(testing.allocator, 1, 0, 5, req, false, true, 4096);
    defer destroy(link);

    const input = "HTTP/1.1 404 Not Found\r\nContent-Length: 3\r\n\r\nbad";
    @memcpy(link.stage[0..input.len], input);
    link.stage_len = input.len;

    const r = try driveWs(link, &dctx, slot);
    try testing.expect(link.ws_fallback);
    try testing.expectEqual(input.len, r.consumed);
    try testing.expect(link.hdr_sent);
    try testing.expect(link.ended);
    try testing.expect(std.mem.indexOf(u8, dctx.tx_buffer[0..dctx.tx_len], "bad") != null);
}

test "h2_proxy: ws eof before handshake maps to 502" {
    var rx: [16]u8 = undefined;
    var tx: [64]u8 = undefined;
    var dctx = testCtx(rx[0..], tx[0..]);
    defer dctx.deinit();
    dctx.h2_streams[0] = .{ .active = true, .stream_id = 9, .tx_window = 65535 };
    const slot = &dctx.h2_streams[0];
    defer slot.reset(testing.allocator);

    const req = try testing.allocator.dupe(u8, "GET /chat HTTP/1.1\r\nHost: up\r\n\r\n");
    const link = try create(testing.allocator, 1, 0, 9, req, false, true, 4096);
    defer destroy(link);

    try testing.expect(!finishWsEof(link, &dctx, slot));
    try testing.expectEqual(status_bad_gateway, link.err_status.?);
    try testing.expect(!link.stream_closed);
}

test "h2_proxy: ws upstream queue copies payload and enforces backlog cap" {
    const req = try testing.allocator.dupe(u8, "GET / HTTP/1.1\r\nHost: h\r\n\r\n");
    const link = try create(testing.allocator, 1, 0, 7, req, false, true, 4096);
    defer destroy(link);

    try testing.expect(queueWsPayload(link, testing.allocator, "abc"));
    try testing.expectEqualStrings("abc", wsUpstreamPending(link));
    consumeWsUpstream(link, 1);
    try testing.expectEqualStrings("bc", wsUpstreamPending(link));
    consumeWsUpstream(link, 2);
    try testing.expectEqual(@as(usize, 0), wsUpstreamPending(link).len);

    const big = try testing.allocator.alloc(u8, max_ws_backlog + 1);
    defer testing.allocator.free(big);
    @memset(big, 'x');
    try testing.expect(!queueWsPayload(link, testing.allocator, big));
}
