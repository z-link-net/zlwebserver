//! HTTP/2 帧处理与请求派发。
// ============================================================================
// HTTP/2 帧处理与请求派发（HTTP/2 Frames）
//
// 自 session.zig 拆分（2026-12-05）：HEADERS 头块解码与统一路由派发、
// SETTINGS/PING/HEADERS/CONTINUATION/DATA/WINDOW_UPDATE/RST_STREAM 处理。
// session.zig 保留前导码/帧循环/缓冲紧凑。
// ============================================================================
const std = @import("std");
const ctx_mod = @import("../../pipeline/context.zig");
const shared = @import("../../core/shared_state.zig");
const hot = @import("../../core/hot_counters.zig");
const http_types = @import("../../core/http_types.zig");
const router_gen = @import("../../router/router_gen.zig");
const hpack = @import("hpack.zig");
const enc = @import("hpack_encode.zig");
const range_response = @import("../../handler/range_response.zig");
const parser_gen = @import("../http1/parser_gen.zig");
const preflight = @import("../../filter/preflight.zig");
const auth_mod = @import("../../filter/auth.zig");
const time_util = @import("../../utils/time.zig");
const proxy_cache_mod = @import("../../handler/proxy_cache.zig");
const proxy_request = @import("../../handler/proxy_request.zig");
const proxy_mod = @import("../../handler/proxy.zig");
const h2_proxy = @import("../../core/h2_proxy.zig");
const header_ops = @import("../../handler/header_ops.zig");
const route_table = @import("../../router/route_table.zig");

const c = @import("session_constants.zig");
const resp = @import("session_response.zig");
const stream = @import("session_stream.zig");
const priority = @import("priority.zig");

fn isH2Token(s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |ch| {
        const ok = std.ascii.isAlphanumeric(ch) or switch (ch) {
            '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~' => true,
            else => false,
        };
        if (!ok) return false;
    }
    return true;
}

/// HTTP/2 字段名：必须是 lowercase token（RFC 9113 §8.2）。
fn isH2FieldName(name: []const u8) bool {
    if (!isH2Token(name)) return false;
    for (name) |ch| {
        if (ch >= 'A' and ch <= 'Z') return false;
    }
    return true;
}

/// 伪头值：非空、无空白/控制字符/CR/LF/NUL。
fn isH2PseudoValue(v: []const u8) bool {
    if (v.len == 0) return false;
    for (v) |ch| {
        if (ch <= 0x20 or ch == 0x7f) return false;
    }
    return true;
}

/// 普通头值：不得含 NUL/CR/LF/控制字符（RFC 9110 field-value；允许 HTAB）。
fn isH2FieldValue(v: []const u8) bool {
    for (v) |ch| {
        if (ch == 0x7f) return false;
        if (ch < 0x20 and ch != '\t') return false;
    }
    return true;
}

fn isForbiddenH2Header(name: []const u8) bool {
    const forbidden = [_][]const u8{
        "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade",
    };
    for (forbidden) |f| {
        if (std.ascii.eqlIgnoreCase(name, f)) return true;
    }
    return false;
}

fn validateRequestHeaders(headers: []const hpack.HeaderField) bool {
    var seen_regular = false;
    var seen_method = false;
    var seen_path = false;
    var seen_scheme = false;
    var seen_authority = false;
    var seen_protocol = false;
    var method: []const u8 = "";
    for (headers) |h| {
        if (h.name.len == 0) return false;
        if (h.name[0] == ':') {
            if (seen_regular) return false;
            if (std.mem.eql(u8, h.name, ":method")) {
                if (seen_method or !isH2PseudoValue(h.value) or !isH2Token(h.value)) return false;
                seen_method = true;
                method = h.value;
            } else if (std.mem.eql(u8, h.name, ":path")) {
                if (seen_path or !isH2PseudoValue(h.value) or h.value[0] != '/') return false;
                seen_path = true;
            } else if (std.mem.eql(u8, h.name, ":scheme")) {
                if (seen_scheme or !isH2PseudoValue(h.value) or !isH2Token(h.value)) return false;
                seen_scheme = true;
            } else if (std.mem.eql(u8, h.name, ":authority")) {
                if (seen_authority or !isH2PseudoValue(h.value)) return false;
                seen_authority = true;
            } else if (std.mem.eql(u8, h.name, ":protocol")) {
                if (seen_protocol or !isH2PseudoValue(h.value) or !isH2Token(h.value)) return false;
                seen_protocol = true;
            } else {
                return false;
            }
        } else {
            seen_regular = true;
            if (!isH2FieldName(h.name)) return false;
            if (isForbiddenH2Header(h.name)) return false;
            if (std.ascii.eqlIgnoreCase(h.name, "te")) {
                const v = std.mem.trim(u8, h.value, " \t");
                if (!std.ascii.eqlIgnoreCase(v, "trailers")) return false;
            }
            if (!isH2FieldValue(h.value)) return false;
        }
    }
    // 保持与旧实现一致的默认回退（缺省 method/path 时由后续逻辑按 GET / 处理），
    // 但任何出现的伪头值都必须合法；:protocol 只能随 CONNECT，扩展 CONNECT 需完整 path/scheme。
    const is_connect = std.mem.eql(u8, method, "CONNECT");
    if (seen_protocol and (!is_connect or !seen_path or !seen_scheme)) return false;
    return true;
}

/// 请求 trailers 字段校验：合法 token 名 + 头值不得含 CR/LF/NUL。
fn validTrailerField(name: []const u8, value: []const u8) bool {
    if (name.len == 0 or !isH2Token(name)) return false;
    return isH2FieldValue(value);
}

/// trailers 中不得透传的字段：逐跳头与消息定界/路由头（RFC 9113 §8.1.2）。
fn isDroppedTrailer(name: []const u8) bool {
    const dropped = [_][]const u8{
        "connection",         "keep-alive",          "proxy-connection",
        "proxy-authenticate", "proxy-authorization", "te",
        "trailer",            "transfer-encoding",   "upgrade",
        "host",               "content-length",
    };
    for (dropped) |d| {
        if (std.ascii.eqlIgnoreCase(name, d)) return true;
    }
    return false;
}

/// 从 :method 伪头字面量映射到内部 Method（未知一律 GET，与旧行为一致）。
fn methodFromPseudo(v: []const u8) http_types.Method {
    if (std.mem.eql(u8, v, "POST")) return .POST;
    if (std.mem.eql(u8, v, "PUT")) return .PUT;
    if (std.mem.eql(u8, v, "DELETE")) return .DELETE;
    if (std.mem.eql(u8, v, "HEAD")) return .HEAD;
    if (std.mem.eql(u8, v, "OPTIONS")) return .OPTIONS;
    if (std.mem.eql(u8, v, "PATCH")) return .PATCH;
    if (std.mem.eql(u8, v, "CONNECT")) return .CONNECT;
    return .GET;
}

/// h2c Upgrade：把合成的 stream 1 HEADERS 块交给统一派发。
pub fn dispatchUpgrade(ctx: *ctx_mod.RequestContext) !void {
    if (ctx.h2_upgrade_block_len == 0) return;
    const block = ctx.h2_upgrade_block_buf[0..ctx.h2_upgrade_block_len];
    ctx.h2_upgrade_block_len = 0;
    try dispatchHeaderBlock(ctx, 1, block, true);
}

/// 解码完整头部块并派发请求。**fail-closed**：
/// - HPACK 解压失败（非法索引/Huffman 损坏）→ 连接级 COMPRESSION_ERROR，GOAWAY + 返回错误关闭连接；
/// - 头字段数超 h2_max_headers → 流级 PROTOCOL_ERROR（RST 该流，连接继续服务其它流）。
/// 绝不回退默认 GET /（旧实现吞掉 decode 错误伪造空请求，属 fail-open）。
/// 把请求头序列化进流槽位（HPACK 解码切片指向瞬时 rx 缓冲，带 body 的请求
/// 必须留存副本，直到 DATA/END_STREAM 或 trailers 派发时使用）。
fn storeRequestHeaders(slot: *ctx_mod.H2StreamState, allocator: std.mem.Allocator, headers: []const hpack.HeaderField, cap: usize) !bool {
    slot.hdr_blob.clearRetainingCapacity();
    slot.hdr_count = 0;
    var total: usize = 0;
    for (headers) |h| {
        const need = 8 + h.name.len + h.value.len;
        if (h.name.len > 0xFFFFFFFF or h.value.len > 0xFFFFFFFF or total + need > cap) {
            slot.hdr_blob.clearRetainingCapacity();
            return false;
        }
        var len_buf: [4]u8 = undefined;
        std.mem.writeInt(u32, &len_buf, @intCast(h.name.len), .big);
        try slot.hdr_blob.appendSlice(allocator, &len_buf);
        try slot.hdr_blob.appendSlice(allocator, h.name);
        std.mem.writeInt(u32, &len_buf, @intCast(h.value.len), .big);
        try slot.hdr_blob.appendSlice(allocator, &len_buf);
        try slot.hdr_blob.appendSlice(allocator, h.value);
        total += need;
    }
    slot.hdr_count = headers.len;
    return true;
}

/// 从流槽位反序列化请求头；返回的切片指向流内 blob（派发期间有效）。
fn loadRequestHeaders(s: *const ctx_mod.H2StreamState, out: []http_types.HeaderEntry) []http_types.HeaderEntry {
    const blob = s.hdr_blob.items;
    var pos: usize = 0;
    var i: usize = 0;
    while (i < s.hdr_count and i < out.len and pos + 4 <= blob.len) {
        const name_len = std.mem.readInt(u32, blob[pos..][0..4], .big);
        pos += 4;
        if (pos + name_len > blob.len) break;
        const name = blob[pos..][0..name_len];
        pos += name_len;
        if (pos + 4 > blob.len) break;
        const value_len = std.mem.readInt(u32, blob[pos..][0..4], .big);
        pos += 4;
        if (pos + value_len > blob.len) break;
        const value = blob[pos..][0..value_len];
        pos += value_len;
        out[i] = .{ .name = name, .value = value };
        i += 1;
    }
    return out[0..i];
}

fn dispatchHeaderBlock(
    ctx: *ctx_mod.RequestContext,
    stream_id: u32,
    block: []const u8,
    end_stream: bool,
) !void {
    // 连接级 HPACK 解码器（动态表跨请求保持）：惰性分配自 conn_gpa，仅 H2 连接付出。
    if (ctx.h2_decoder == null) {
        const d = ctx.conn_gpa.create(hpack.Decoder) catch return error.OutOfMemory;
        d.* = hpack.Decoder.init(ctx.conn_gpa);
        ctx.h2_decoder = d;
    }
    const decoder = ctx.h2_decoder.?;
    decoder.beginRequest(ctx.arena.allocator()); // 本次请求的临时串走 arena
    var hp_headers: [ctx_mod.h2_max_headers]hpack.HeaderField = undefined;
    const n = decoder.decode(block, &hp_headers) catch |err| {
        switch (err) {
            error.HpackTooManyHeaders => {
                // HPACK 动态表解码已部分推进；必须作为连接级压缩错误收敛，
                // 不能仅 RST 流后继续复用失步的解码器。
                resp.writeGoaway(ctx, c.ERR_COMPRESSION);
                return error.H2CompressionError;
            },
            else => {
                std.log.warn("HPACK decode failed conn={} stream={} err={} block_len={}", .{ ctx.id, stream_id, err, block.len });
                resp.writeGoaway(ctx, c.ERR_COMPRESSION);
                return error.H2CompressionError;
            },
        }
    };

    // 运行时头字段上限（[tuning].h2_max_headers，<= 编译期数组容量）。
    if (n > ctx.server_ctx.h2_header_limit) {
        resp.writeRstStream(ctx, stream_id, c.ERR_PROTOCOL);
        return;
    }

    // 已存在的活跃流收到第二个 HEADERS：这是 trailers（RFC 7540 §8.1）。
    // 必须携带 END_STREAM，且不得含伪头；按已累积的 body 结束请求，
    // 不能当作新请求重新开流（否则会清空 body 并误派发为 GET /）。
    if (stream.findStream(ctx, stream_id)) |existing| {
        if (!end_stream) {
            resp.writeRstStream(ctx, stream_id, c.ERR_PROTOCOL);
            stream.releaseStream(ctx, existing);
            return;
        }
        var trailer_entries: [ctx_mod.h2_max_headers]http_types.HeaderEntry = undefined;
        var tcnt: usize = 0;
        for (hp_headers[0..n]) |h| {
            if (h.name.len > 0 and h.name[0] == ':') {
                resp.writeRstStream(ctx, stream_id, c.ERR_PROTOCOL);
                stream.releaseStream(ctx, existing);
                return;
            }
            if (!validTrailerField(h.name, h.value)) {
                resp.writeRstStream(ctx, stream_id, c.ERR_PROTOCOL);
                stream.releaseStream(ctx, existing);
                return;
            }
            if (isDroppedTrailer(h.name)) continue;
            if (tcnt < trailer_entries.len) {
                trailer_entries[tcnt] = .{ .name = h.name, .value = h.value };
                tcnt += 1;
            }
        }
        if (existing.expect_len) |want| {
            if (existing.body.items.len != want) {
                resp.writeRstStream(ctx, stream_id, c.ERR_PROTOCOL);
                stream.releaseStream(ctx, existing);
                return;
            }
        }
        var entries: [ctx_mod.h2_max_headers]http_types.HeaderEntry = undefined;
        const held = loadRequestHeaders(existing, entries[0..]);
        respondStream(ctx, existing, stream_id, existing.method, existing.getPath(), existing.body.items, held, trailer_entries[0..tcnt]);
        return;
    }

    if (!validateRequestHeaders(hp_headers[0..n])) {
        resp.writeRstStream(ctx, stream_id, c.ERR_PROTOCOL);
        return;
    }

    var req_path: []const u8 = "/";
    var req_method: http_types.Method = .GET;
    var req_protocol: []const u8 = "";
    var req_scheme: []const u8 = "";
    var req_authority: []const u8 = "";
    var method_raw: []const u8 = "";
    var has_path = false;
    for (hp_headers[0..n]) |h| {
        if (std.mem.eql(u8, h.name, ":path")) {
            req_path = h.value;
            has_path = true;
        } else if (std.mem.eql(u8, h.name, ":method")) {
            method_raw = h.value;
            req_method = methodFromPseudo(h.value);
        } else if (std.mem.eql(u8, h.name, ":protocol")) {
            req_protocol = h.value;
        } else if (std.mem.eql(u8, h.name, ":scheme")) {
            req_scheme = h.value;
        } else if (std.mem.eql(u8, h.name, ":authority")) {
            req_authority = h.value;
        }
    }
    // 记录连接级 :authority/:scheme（服务端 PUSH_PROMISE 复用）。
    const auth_copy = @min(req_authority.len, ctx.h2_authority_buf.len);
    @memcpy(ctx.h2_authority_buf[0..auth_copy], req_authority[0..auth_copy]);
    ctx.h2_authority_len = auth_copy;
    ctx.h2_scheme_https = std.ascii.eqlIgnoreCase(req_scheme, "https");
    const is_connect = std.mem.eql(u8, method_raw, "CONNECT");
    // RFC 8441 §4：`:protocol` 只能随 CONNECT 出现，其它方法带该伪头一律 PROTOCOL_ERROR。
    if (req_protocol.len > 0 and !is_connect) {
        resp.writeRstStream(ctx, stream_id, c.ERR_PROTOCOL);
        return;
    }
    const ws = req_protocol.len > 0 and std.ascii.eqlIgnoreCase(req_protocol, "websocket");
    // 扩展 CONNECT 必须带 :scheme 与 :path（RFC 8441 §4），否则协议错误。
    if (req_protocol.len > 0 and (!has_path or req_scheme.len == 0)) {
        resp.writeRstStream(ctx, stream_id, c.ERR_PROTOCOL);
        return;
    }

    // P0：槽位满回 REFUSED_STREAM（避免客户端悬挂）
    const slot = stream.openStream(ctx, stream_id) orelse {
        resp.writeRstStream(ctx, stream_id, c.ERR_REFUSED_STREAM);
        return;
    };
    slot.method = req_method;
    slot.setPath(req_path);
    slot.body.clearRetainingCapacity();
    slot.expect_len = null;
    if (req_protocol.len > 0 and !ws) {
        // 不认识的扩展协议：按 RFC 8441 §4 用 501 拒绝（而不是当成普通请求转发）。
        emitSimpleResponse(ctx, slot, stream_id, 501, "unsupported :protocol");
        return;
    }
    if (is_connect and req_protocol.len == 0) {
        // 传统 CONNECT（隧道到任意主机）不在代理语义内：501，避免被误当作 GET 转发。
        emitSimpleResponse(ctx, slot, stream_id, 501, "CONNECT tunneling not supported");
        return;
    }
    if (ws) {
        var ws_host: []const u8 = req_authority;
        if (ws_host.len == 0) {
            for (hp_headers[0..n]) |h| {
                if (std.ascii.eqlIgnoreCase(h.name, "host")) {
                    ws_host = h.value;
                    break;
                }
            }
        }
        const match_path = if (std.mem.indexOfScalar(u8, req_path, '?')) |q| req_path[0..q] else req_path;
        slot.table_gen = ctx.server_ctx.tablesGeneration();
        const location_idx = route_table.resolveProxyFor(ctx.server_ctx, ws_host, match_path) orelse {
            emitSimpleResponse(ctx, slot, stream_id, 403, "websocket proxy not allowed");
            return;
        };
        if (!handlePreflightH2(ctx, slot, stream_id, hp_headers[0..n], location_idx)) return;
        startWsProxyStream(ctx, slot, stream_id, req_path, req_authority, ws_host, hp_headers[0..n], end_stream, location_idx);
        return;
    }
    if (!end_stream) {
        for (hp_headers[0..n]) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, "content-length")) {
                slot.expect_len = std.fmt.parseUnsigned(usize, h.value, 10) catch null;
            }
        }
        // 请求体后续到达：先留存头副本，派发时（DATA/END_STREAM 或 trailers）回填。
        if (!try storeRequestHeaders(slot, ctx.conn_gpa, hp_headers[0..n], ctx.server_ctx.h2_header_block_limit)) {
            resp.writeRstStream(ctx, stream_id, c.ERR_PROTOCOL);
            stream.releaseStream(ctx, slot);
            return;
        }
    }

    if (end_stream) {
        var entries: [ctx_mod.h2_max_headers]http_types.HeaderEntry = undefined;
        for (hp_headers[0..n], 0..) |h, i| {
            entries[i] = .{ .name = h.name, .value = h.value };
        }
        respondStream(ctx, slot, stream_id, req_method, req_path, &.{}, entries[0..n], &.{});
    }
    // 无 END_STREAM：等待后续 DATA 汇聚请求体
}

/// 解析响应头中的 `Link: <path>; rel=preload`（服务端推送触发），
/// 解析成功返回路径切片（写入 out 缓冲），否则 null。
fn parsePreloadPath(value: []const u8, out: []u8) ?[]const u8 {
    if (value.len == 0) return null;
    // 要求包含 rel=preload（大小写不敏感；支持的参数形式 rel="preload" / rel=preload）。
    var has_preload = false;
    var idx: usize = 0;
    while (idx + 4 <= value.len) : (idx += 1) {
        if (std.ascii.eqlIgnoreCase(value[idx .. idx + 4], "rel=")) {
            var p = idx + 4;
            if (p < value.len and value[p] == '"') p += 1;
            if (p + 7 <= value.len and std.ascii.eqlIgnoreCase(value[p .. p + 7], "preload")) {
                has_preload = true;
                break;
            }
        }
    }
    if (!has_preload) return null;
    const lt = std.mem.indexOfScalar(u8, value, '<') orelse return null;
    const gt = std.mem.indexOfScalarPos(u8, value, lt + 1, '>') orelse return null;
    const path = std.mem.trim(u8, value[lt + 1 .. gt], " \t");
    if (path.len == 0 or path.len > out.len or path[0] != '/') return null;
    if (std.mem.indexOf(u8, path, "://") != null) return null;
    @memcpy(out[0..path.len], path);
    return out[0..path.len];
}

const max_pushes_per_response: usize = 2;
const max_push_body_bytes: usize = 1 << 16;

/// 在关联流上写出 PUSH_PROMISE 并预开推送流槽位；返回已分配推送流 ID 列表。
fn queuePushPromises(
    ctx: *ctx_mod.RequestContext,
    stream_id: u32,
    headers: []const http_types.HeaderEntry,
    out_ids: *[max_pushes_per_response]u32,
    out_cnt: *usize,
) void {
    out_cnt.* = 0;
    if (!ctx.h2_peer_enable_push) return;
    // 对端 SETTINGS_MAX_CONCURRENT_STREAMS 限制服务端发起的偶数流数量。
    var active_even: u32 = 0;
    for (&ctx.h2_streams) |*st| {
        if (st.active and (st.stream_id & 1) == 0) active_even += 1;
    }
    var remaining_push: u32 = if (ctx.h2_peer_max_concurrent_streams > active_even)
        ctx.h2_peer_max_concurrent_streams - active_even
    else
        0;
    if (remaining_push == 0) return;
    var path_buf: [256]u8 = undefined;
    for (headers) |h| {
        if (!std.ascii.eqlIgnoreCase(h.name, "link")) continue;
        const ppath = parsePreloadPath(h.value, &path_buf) orelse continue;
        if (out_cnt.* >= max_pushes_per_response) break;
        if (remaining_push == 0) break;
        if (ctx.h2_next_push_id > 0x7FFFFFFE) break;
        const promised = ctx.h2_next_push_id;
        const slot = stream.openStream(ctx, promised) orelse break;
        slot.method = .GET;
        slot.setPath(ppath);
        var block: std.ArrayListUnmanaged(u8) = .empty;
        defer block.deinit(ctx.conn_gpa);
        const authority = ctx.h2_authority_buf[0..ctx.h2_authority_len];
        const scheme = if (ctx.h2_scheme_https) "https" else "http";
        enc.appendFieldList(&block, ctx.conn_gpa, ":method", "GET") catch {
            stream.releaseStream(ctx, slot);
            break;
        };
        enc.appendFieldList(&block, ctx.conn_gpa, ":scheme", scheme) catch {
            stream.releaseStream(ctx, slot);
            break;
        };
        enc.appendFieldList(&block, ctx.conn_gpa, ":authority", authority) catch {
            stream.releaseStream(ctx, slot);
            break;
        };
        enc.appendFieldList(&block, ctx.conn_gpa, ":path", ppath) catch {
            stream.releaseStream(ctx, slot);
            break;
        };
        if (!resp.writePushPromise(ctx, stream_id, promised, block.items)) {
            stream.releaseStream(ctx, slot);
            break;
        }
        out_ids[out_cnt.*] = promised;
        out_cnt.* += 1;
        remaining_push -= 1;
        ctx.h2_next_push_id = promised + 2;
    }
}

/// 推送流响应：复用统一路由生成静态/动态响应，写入推送流；失败以 RST_STREAM(CANCEL) 收敛。
fn sendPushedResponses(ctx: *ctx_mod.RequestContext, ids: []const u32) void {
    for (ids) |sid| {
        const slot = stream.findStream(ctx, sid) orelse continue;
        const ppath = slot.getPath();
        const authority = ctx.h2_authority_buf[0..ctx.h2_authority_len];
        const host_entries = [_]http_types.HeaderEntry{.{ .name = "host", .value = authority }};
        const req = http_types.HttpRequest{
            .method = .GET,
            .uri = ppath,
            .version = .http2,
            .stream_id = sid,
            .headers = .{ .entries = &host_entries },
        };
        var res = http_types.HttpResponse{};
        router_gen.dispatchUnifiedFor(ctx.server_ctx, &req, &res);
        if (res.defer_response or res.status != 200 or res.body.len > max_push_body_bytes) {
            // 与 H3 推送一致：仅推 200 且正文 ≤64 KiB 的资源，不推延迟/超限响应。
            resp.writeRstStream(ctx, sid, c.ERR_CANCEL);
            stream.releaseStream(ctx, slot);
            continue;
        }
        const has_body = res.body.len > 0 or res.trailers.len > 0;
        if (!resp.emitResponseHeadersEx(ctx, sid, res.status, res.headers, has_body)) {
            resp.writeRstStream(ctx, sid, c.ERR_CANCEL);
            stream.releaseStream(ctx, slot);
            continue;
        }
        if (!has_body) {
            stream.releaseStream(ctx, slot);
        } else {
            resp.sendResponseBodyTrailers(ctx, slot, sid, res.body, res.body_stable, res.trailers);
            ctx.request_count += 1;
            hot.responseComplete();
        }
    }
}

/// H2 前置门禁：防火墙 → location ACL → 限流 → 鉴权；拒绝以帧内状态码收敛。
fn handlePreflightH2(
    ctx: *ctx_mod.RequestContext,
    s: *ctx_mod.H2StreamState,
    stream_id: u32,
    headers: anytype,
    location_idx: ?u16,
) bool {
    const loc = location_idx orelse ctx_mod.no_location;
    const gen = s.table_gen;
    const need_auth = preflight.authPolicyFor(ctx.server_ctx, gen, loc) != null;
    const authz: ?[]const u8 = if (need_auth) auth_mod.authorizationFromPairs(headers) else null;
    // 仅配置鉴权策略时才需要当前时间；关闭鉴权时避免每请求一次 clock_gettime。
    const now_secs: i64 = if (need_auth) time_util.epochSecs() else 0;
    switch (preflight.decidePeerForLocation(
        ctx.server_ctx,
        gen,
        loc,
        ctx.peerAddr(),
        ctx.peer_ip4,
        ctx.peer_known,
        authz,
        now_secs,
    )) {
        .allow => return true,
        .firewall_reject, .acl_reject => {
            const msg = "forbidden";
            if (resp.emitResponseHeaders(ctx, stream_id, 403, msg.len > 0)) {
                resp.sendResponseBody(ctx, s, stream_id, msg, false);
            } else {
                stream.releaseStream(ctx, s);
            }
            return false;
        },
        .guard_reject => {
            const msg = "rate limited";
            if (resp.emitResponseHeaders(ctx, stream_id, 429, msg.len > 0)) {
                resp.sendResponseBody(ctx, s, stream_id, msg, false);
            } else {
                stream.releaseStream(ctx, s);
            }
            return false;
        },
        .auth_reject => {
            const msg = "unauthorized";
            const policy = preflight.authPolicyFor(ctx.server_ctx, gen, loc);
            var ch_buf: [192]u8 = undefined;
            const ch = if (policy) |p| auth_mod.challenge(p, &ch_buf) else "Bearer realm=\"restricted\"";
            const hdrs = [_]http_types.HeaderEntry{.{ .name = "www-authenticate", .value = ch }};
            if (resp.emitResponseHeadersEx(ctx, stream_id, 401, &hdrs, msg.len > 0)) {
                resp.sendResponseBody(ctx, s, stream_id, msg, false);
            } else {
                stream.releaseStream(ctx, s);
            }
            return false;
        },
    }
}

/// 统一派发 + 响应（含 guard 限流检查）。s 必须为已激活槽位。
fn respondStream(
    ctx: *ctx_mod.RequestContext,
    s: *ctx_mod.H2StreamState,
    stream_id: u32,
    method: http_types.Method,
    path: []const u8,
    body: []const u8,
    hdr_entries: []const http_types.HeaderEntry,
    trailers: []const http_types.HeaderEntry,
) void {
    s.table_gen = ctx.server_ctx.tablesGeneration();
    const req = http_types.HttpRequest{
        .method = method,
        .uri = path,
        .version = .http2,
        .stream_id = stream_id,
        .headers = .{ .entries = hdr_entries },
        .body = body,
        .trailers = trailers,
    };
    const resolved_location = h2_proxy.resolveProxyLocation(ctx, &req);
    // WAF L3/L4 + location ACL + 令牌桶限流 + 鉴权：判定顺序收敛到 filter/preflight.zig。
    // 命中回**帧内** 401/403/429：二进制帧不能塞 H1 明文文本。
    if (!handlePreflightH2(ctx, s, stream_id, hdr_entries, resolved_location)) return;
    // 下游 H2 命中代理路由：先查 per-worker 缓存，未命中再流级异步回源。
    if (resolved_location) |location_idx| {
        if (tryServeHitH2(ctx, s, stream_id, &req, location_idx)) return;
        startProxyStream(ctx, s, stream_id, &req, location_idx);
        return;
    }
    var res = http_types.HttpResponse{};
    router_gen.dispatchUnifiedFor(ctx.server_ctx, &req, &res);
    // 统一 Range 语义：内置/动态路由等内存响应也支持单段 206/416。
    range_response.applyAlloc(ctx.arena.allocator(), &req, &res);

    const head_only = method == .HEAD;
    const has_trailers = res.trailers.len > 0 and !head_only;
    const has_body = (res.body.len > 0 or has_trailers) and !head_only;
    // 服务器推送（Link: rel=preload）：必须在原始响应 END_STREAM 之前写 PUSH_PROMISE；
    // 实际推送响应在原响应写完后派发（避免覆盖 threadlocal 响应头缓冲）。
    var push_ids: [max_pushes_per_response]u32 = undefined;
    var push_cnt: usize = 0;
    if (!head_only) queuePushPromises(ctx, stream_id, res.headers, &push_ids, &push_cnt);
    if (!resp.emitResponseHeadersEx(ctx, stream_id, res.status, res.headers, has_body)) {
        stream.releaseStream(ctx, s); // tx 满：丢弃本响应（与旧行为一致），但必须回收槽位
        for (push_ids[0..push_cnt]) |pid| {
            if (stream.findStream(ctx, pid)) |ps| {
                resp.writeRstStream(ctx, pid, c.ERR_CANCEL);
                stream.releaseStream(ctx, ps);
            }
        }
        return;
    }
    if (head_only or (res.body.len == 0 and !has_trailers)) {
        stream.releaseStream(ctx, s);
    } else {
        resp.sendResponseBodyTrailers(ctx, s, stream_id, res.body, res.body_stable, res.trailers);
    }
    ctx.request_count += 1;
    hot.responseComplete();
    sendPushedResponses(ctx, push_ids[0..push_cnt]);
}

/// 帧内简易响应（错误/拒绝）：写完头与体后回收槽位。
fn emitSimpleResponse(
    ctx: *ctx_mod.RequestContext,
    s: *ctx_mod.H2StreamState,
    stream_id: u32,
    status: u16,
    msg: []const u8,
) void {
    if (!resp.emitResponseHeaders(ctx, stream_id, status, msg.len > 0)) {
        stream.releaseStream(ctx, s);
        return;
    }
    if (msg.len == 0) {
        stream.releaseStream(ctx, s);
        return;
    }
    resp.sendResponseBody(ctx, s, stream_id, msg, false);
}

/// RFC 8441 扩展 CONNECT(websocket)：构造 H1 升级请求并标记 WS 隧道意图。
/// 与普通请求不同，**立即派发**（不等 END_STREAM）：隧道流在会话期间一直开着，
/// 后续 DATA 由 `handleDataFrame` 直接转进 Link 的上游待发队列。
fn startWsProxyStream(
    ctx: *ctx_mod.RequestContext,
    s: *ctx_mod.H2StreamState,
    stream_id: u32,
    path: []const u8,
    authority: []const u8,
    ws_host: []const u8,
    hp_headers: []const hpack.HeaderField,
    end_stream: bool,
    location_idx: u16,
) void {
    var entries: [ctx_mod.h2_max_headers]http_types.HeaderEntry = undefined;
    var cnt: usize = 0;
    for (hp_headers) |h| {
        if (h.name.len == 0 or h.name[0] == ':') continue;
        if (cnt >= entries.len) break;
        entries[cnt] = .{ .name = h.name, .value = h.value };
        cnt += 1;
    }
    var peer_buf: [64]u8 = undefined;
    const tf_opt = proxy_request.transformForGen(
        ctx.server_ctx,
        s.table_gen,
        location_idx,
        ws_host,
        if (ctx.h2_scheme_https) "https" else "http",
        ctx.formatPeer(&peer_buf),
        ctx.peer_known,
    );
    const out = if (tf_opt) |tf|
        proxy_request.buildWsUpgradeRequestWithTransform(ctx.conn_gpa, path, authority, entries[0..cnt], tf) catch {
            emitSimpleResponse(ctx, s, stream_id, h2_proxy.status_bad_gateway, "websocket upgrade build failed");
            return;
        }
    else
        proxy_request.buildWsUpgradeRequest(ctx.conn_gpa, path, authority, entries[0..cnt]) catch {
            emitSimpleResponse(ctx, s, stream_id, h2_proxy.status_bad_gateway, "websocket upgrade build failed");
            return;
        };
    s.body.clearAndFree(ctx.conn_gpa);
    s.proxy_req = out;
    s.proxy_ws = true;
    // 客户端已在 HEADERS 上半关闭：握手后即关闭上游（由 worker 读该标记）。
    s.proxy_ws_down_end = end_stream;
    s.proxy_location_idx = location_idx;
    s.proxy_intent = true;
}

/// H2 缓存命中：直接以帧写回缓存响应，失败回退上游。
fn tryServeHitH2(
    ctx: *ctx_mod.RequestContext,
    s: *ctx_mod.H2StreamState,
    stream_id: u32,
    req: *const http_types.HttpRequest,
    location_idx: u16,
) bool {
    if (req.method != .GET) return false;
    if (req.headers.get("range") != null) return false;
    if (req.headers.get("authorization") != null or req.headers.get("cookie") != null) return false;
    if (proxy_cache_mod.cacheBypassValues(req.headers.get("cache-control"), req.headers.get("pragma"))) return false;
    const cache = proxy_cache_mod.cacheFromCtx(ctx) orelse return false;
    const gen = s.table_gen;
    const ttl = proxy_cache_mod.locationTtl(ctx.server_ctx, gen, location_idx);
    if (ttl == 0) return false;
    const host = req.host() orelse "";
    const ae = req.headers.get("accept-encoding") orelse "";
    var key_buf: [proxy_cache_mod.max_key_len]u8 = undefined;
    const key = proxy_cache_mod.buildKey(&key_buf, gen, location_idx, "GET", host, req.uri, ae) orelse return false;
    const now_ms: i64 = @intCast(@divFloor(time_util.nanoTimestamp(), std.time.ns_per_ms));
    const view = proxy_cache_mod.lookupView(cache, key, now_ms) orelse return false;
    const body_copy = ctx.arena.allocator().dupe(u8, view.body) catch return false;

    var entries: [ctx_mod.h2_max_headers]http_types.HeaderEntry = undefined;
    var cnt: usize = 0;
    var lines = std.mem.splitSequence(u8, view.head, "\r\n");
    _ = lines.next();
    while (lines.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (name.len == 0 or cnt >= entries.len - 1) continue;
        // 逐跳头与旧 Age 不进入 H2 响应头；Age 按缓存时间重算。
        if (std.ascii.eqlIgnoreCase(name, "connection") or
            std.ascii.eqlIgnoreCase(name, "keep-alive") or
            std.ascii.eqlIgnoreCase(name, "age") or
            std.ascii.eqlIgnoreCase(name, "transfer-encoding"))
        {
            continue;
        }
        entries[cnt] = .{ .name = name, .value = value };
        cnt += 1;
    }
    var age_buf: [32]u8 = undefined;
    const age_text = std.fmt.bufPrint(&age_buf, "{d}", .{view.age_secs}) catch "0";
    entries[cnt] = .{ .name = "age", .value = age_text };
    cnt += 1;

    if (!resp.emitResponseHeadersEx(ctx, stream_id, view.status, entries[0..cnt], body_copy.len > 0)) {
        stream.releaseStream(ctx, s);
        return true;
    }
    if (body_copy.len == 0) {
        stream.releaseStream(ctx, s);
    } else {
        resp.sendResponseBodyTrailers(ctx, s, stream_id, body_copy, true, &.{});
    }
    ctx.request_count += 1;
    hot.responseComplete();
    return true;
}

/// H2 流级代理：构造 H1 请求字节并标记 intent，建连由 worker 在下一轮完成。
/// 构造失败/超限按帧内错误响应收尾（不能把 502 留给 router_gen，否则会
/// 与服务端「H2 一律 502」的限制混淆）。
fn startProxyStream(
    ctx: *ctx_mod.RequestContext,
    s: *ctx_mod.H2StreamState,
    stream_id: u32,
    req: *const http_types.HttpRequest,
    location_idx: u16,
) void {
    var peer_buf: [64]u8 = undefined;
    const host = req.host() orelse "";
    const gen = s.table_gen;
    const tf_opt = proxy_request.transformForGen(
        ctx.server_ctx,
        gen,
        location_idx,
        host,
        if (ctx.h2_scheme_https) "https" else "http",
        ctx.formatPeer(&peer_buf),
        ctx.peer_known,
    );
    const out = if (tf_opt) |tf|
        proxy_request.buildH1RequestWithTransform(
            ctx.conn_gpa,
            req.method.asString(),
            req.uri,
            host,
            req.headers.entries,
            req.body,
            req.trailers,
            tf,
        ) catch {
            h2_proxy.failStreamDirect(ctx, s, stream_id, h2_proxy.status_bad_gateway);
            return;
        }
    else
        proxy_request.buildH1Request(
            ctx.conn_gpa,
            req.method.asString(),
            req.uri,
            host,
            req.headers.entries,
            req.body,
            req.trailers,
        ) catch {
            h2_proxy.failStreamDirect(ctx, s, stream_id, h2_proxy.status_bad_gateway);
            return;
        };
    if (out.len > proxy_mod.paramsForLocationGen(ctx.server_ctx, gen, location_idx).max_buffered_request) {
        ctx.conn_gpa.free(out);
        h2_proxy.failStreamDirect(ctx, s, stream_id, h2_proxy.status_payload_too_large);
        return;
    }
    // 缓存 location（无响应头改写）的 GET 流：创建捕获器，随 Link 捕获原始响应字节。
    if (ctx.proxy_cache != null and req.method == .GET and req.headers.get("range") == null and req.headers.get("authorization") == null and req.headers.get("cookie") == null) {
        const ttl = proxy_cache_mod.locationTtl(ctx.server_ctx, gen, location_idx);
        if (ttl > 0) {
            const loc = &ctx.server_ctx.tablesForGen(gen).locations.entries[location_idx];
            if (loc.resp_op_count == 0) {
                if (proxy_cache_mod.cacheFromCtx(ctx)) |cache| {
                    const ae = req.headers.get("accept-encoding") orelse "";
                    if (proxy_cache_mod.Capture.createForRequest(
                        ctx.arena.allocator(),
                        cache,
                        gen,
                        location_idx,
                        "GET",
                        host,
                        req.uri,
                        ae,
                        ttl,
                    )) |cap| {
                        s.cache_fill = @ptrCast(cap);
                    }
                }
            }
        }
    }
    // 请求体已并入 H1 请求字节，释放流槽里的副本，避免峰值 2×body。
    s.body.clearAndFree(ctx.conn_gpa);
    s.proxy_req = out;
    s.proxy_location_idx = location_idx;
    s.proxy_intent = true;
}

/// SETTINGS 帧（RFC 7540 §6.5）。
pub fn handleSettingsFrame(ctx: *ctx_mod.RequestContext, frame_flags: u8, payload: []const u8) !void {
    // ACK 直接消费 (RFC 7540 §6.5.3)
    if ((frame_flags & 0x01) != 0) return;
    // §6.5：SETTINGS 负载必须为 6 字节倍数，残段为连接级 PROTOCOL_ERROR
    // （旧实现静默丢弃残段）
    if (payload.len % 6 != 0) {
        resp.writeGoaway(ctx, c.ERR_PROTOCOL);
        return error.H2ProtocolError;
    }
    resp.appendBytes(ctx, &c.SETTINGS_ACK);
    // 应用设置项（§6.5.2）：目前仅 INITIAL_WINDOW_SIZE 影响发送行为
    var pidx: usize = 0;
    while (pidx + 6 <= payload.len) {
        const id = std.mem.readInt(u16, payload[pidx..][0..2], .big);
        const value = std.mem.readInt(u32, payload[pidx + 2 ..][0..4], .big);
        pidx += 6;
        if (id == 4) {
            if (value > 0x7FFFFFFF) {
                // 窗口超 2^31-1：连接级 FLOW_CONTROL_ERROR (RFC 7540 §6.9.2)
                return error.H2FlowControlError;
            }
            const new_win: i64 = @intCast(value);
            const delta = new_win - ctx.h2_stream_init_window;
            ctx.h2_stream_init_window = new_win;
            if (delta != 0) {
                for (&ctx.h2_streams) |*st| {
                    if (!st.active) continue;
                    st.tx_window += delta;
                    if (st.tx_window > c.WINDOW_MAX) return error.H2FlowControlError;
                }
            }
        }
        if (id == 2) {
            // RFC 7540 §6.5.2：ENABLE_PUSH 只能为 0/1，其它值 → PROTOCOL_ERROR。
            if (value > 1) {
                resp.writeGoaway(ctx, c.ERR_PROTOCOL);
                return error.H2ProtocolError;
            }
            ctx.h2_peer_enable_push = value == 1;
        }
        if (id == 3) {
            // RFC 7540 §6.5.2：对端允许的并发流上限（影响服务端推送流数量）。
            ctx.h2_peer_max_concurrent_streams = value;
        }
        if (id == 5) {
            // 对端 SETTINGS_MAX_FRAME_SIZE（§6.5.2）：合法范围 [2^14, 2^24-1]，
            // 越界为连接级 PROTOCOL_ERROR；据此封顶我们发出的 DATA 帧大小。
            if (value < 16384 or value > 16777215) {
                resp.writeGoaway(ctx, c.ERR_PROTOCOL);
                return error.H2ProtocolError;
            }
            ctx.h2_peer_max_frame_size = value;
        }
        // 其余设置项（如 MAX_CONCURRENT_STREAMS）仅记录 ACK，不改变发送行为
    }
}

/// PING 帧（RFC 7540 §6.7）。
pub fn handlePingFrame(ctx: *ctx_mod.RequestContext, frame_flags: u8, payload: []const u8) !void {
    // §6.7：非 ACK 的 PING 负载必须恰为 8 字节 → 否则连接级 FRAME_SIZE_ERROR
    // （旧实现静默忽略畸形 PING）
    if ((frame_flags & 0x01) == 0 and payload.len != 8) {
        resp.writeGoaway(ctx, c.ERR_FRAME_SIZE);
        return error.H2ProtocolError;
    }
    // 收到客户端的 PING 时回复 PING ACK (RFC 7540 §6.7)
    if ((frame_flags & 0x01) == 0 and payload.len == 8) {
        var ping_ack: [17]u8 = undefined;
        resp.writeFrameHeader(ping_ack[0..9], 8, 0x06, 0x01, 0);
        @memcpy(ping_ack[9..17], payload);
        resp.appendBytes(ctx, &ping_ack);
    }
}

/// HEADERS 帧（应用层 HTTP 请求，RFC 7540 §6.2）。
pub fn handleHeadersFrame(ctx: *ctx_mod.RequestContext, stream_id: u32, frame_flags: u8, payload: []const u8) !void {
    // §5.1/§8.1：客户端-initiated 流号必须为奇数，流 0 不得承载 HEADERS；
    // 违规为连接级 PROTOCOL_ERROR（旧实现 continue 静默吞帧，攻击者可
    // 零成本灌注偶数流头）
    if (stream_id == 0 or stream_id & 1 == 0) {
        resp.writeGoaway(ctx, c.ERR_PROTOCOL);
        return error.H2ProtocolError;
    }
    var hpack_block = payload;
    if (frame_flags & 0x08 != 0) { // PADDED（§6.2：pad_len 必须落在块内，否则连接级 PROTOCOL_ERROR）
        if (hpack_block.len == 0) {
            resp.writeGoaway(ctx, c.ERR_PROTOCOL);
            return error.H2ProtocolError;
        }
        const pad_len = hpack_block[0];
        if (hpack_block.len < 1 + @as(usize, pad_len)) {
            resp.writeGoaway(ctx, c.ERR_PROTOCOL);
            return error.H2ProtocolError;
        }
        hpack_block = hpack_block[1 .. hpack_block.len - pad_len];
    }
    if (frame_flags & 0x20 != 0) { // PRIORITY（§6.2：必须携带 5 字节前置）
        if (hpack_block.len < 5) {
            resp.writeGoaway(ctx, c.ERR_FRAME_SIZE);
            return error.H2ProtocolError;
        }
        priority.handleHeadersPriority(ctx, stream_id, hpack_block[0..5]) catch |err| {
            const code: u32 = if (err == error.H2FrameSizeError) c.ERR_FRAME_SIZE else c.ERR_PROTOCOL;
            resp.writeGoaway(ctx, code);
            return error.H2ProtocolError;
        };
        hpack_block = hpack_block[5..];
    }
    const end_stream = (frame_flags & 0x01) != 0;
    if (frame_flags & 0x04 != 0) {
        // END_HEADERS：块已完整，解码 + 派发（fail-closed）
        try dispatchHeaderBlock(ctx, stream_id, hpack_block, end_stream);
    } else {
        // 无 END_HEADERS：进入聚合，等待 CONTINUATION（§6.10）。
        // 必须拷贝进 arena：rx_buffer 稍后会被压缩/复用，不能持有其切片。
        if (hpack_block.len > ctx.server_ctx.h2_header_block_limit) {
            resp.writeGoaway(ctx, c.ERR_PROTOCOL);
            return error.H2ProtocolError;
        }
        ctx.h2_hdr_block.clearRetainingCapacity();
        ctx.h2_hdr_block.appendSlice(ctx.conn_gpa, hpack_block) catch {
            resp.writeGoaway(ctx, c.ERR_PROTOCOL);
            return error.H2ProtocolError;
        };
        ctx.h2_hdr_stream_id = stream_id;
        ctx.h2_hdr_end_stream = end_stream;
        ctx.h2_hdr_pending = true;
    }
}

/// CONTINUATION 帧（RFC 7540 §6.10）。
pub fn handleContinuationFrame(ctx: *ctx_mod.RequestContext, stream_id: u32, frame_flags: u8, payload: []const u8) !void {
    if (!ctx.h2_hdr_pending or stream_id != ctx.h2_hdr_stream_id) {
        resp.writeGoaway(ctx, c.ERR_PROTOCOL); // 无对应 HEADERS / 流号不匹配
        return error.H2ProtocolError;
    }
    if (ctx.h2_hdr_block.items.len + payload.len > ctx.server_ctx.h2_header_block_limit) {
        resp.writeGoaway(ctx, c.ERR_PROTOCOL); // 无界聚合防护
        return error.H2ProtocolError;
    }
    ctx.h2_hdr_block.appendSlice(ctx.conn_gpa, payload) catch {
        resp.writeGoaway(ctx, c.ERR_PROTOCOL);
        return error.H2ProtocolError;
    };
    if (frame_flags & 0x04 != 0) { // END_HEADERS → 块齐备，整体解码派发
        const end_stream = ctx.h2_hdr_end_stream;
        const sid = ctx.h2_hdr_stream_id;
        try dispatchHeaderBlock(ctx, sid, ctx.h2_hdr_block.items, end_stream);
        ctx.h2_hdr_block.clearRetainingCapacity();
        ctx.h2_hdr_pending = false;
        ctx.h2_hdr_end_stream = false;
        ctx.h2_hdr_stream_id = 0;
    }
}

/// DATA 帧（RFC 7540 §6.1）。
pub fn handleDataFrame(ctx: *ctx_mod.RequestContext, stream_id: u32, frame_flags: u8, payload: []const u8) !void {
    // §6.1：流 0 上的 DATA 为连接级 PROTOCOL_ERROR（旧实现对僵尸流静默归还窗口）
    if (stream_id == 0) {
        resp.writeGoaway(ctx, c.ERR_PROTOCOL);
        return error.H2ProtocolError;
    }
    var data = payload;
    if (frame_flags & 0x08 != 0) { // PADDED（§6.1：pad_len 必须落在帧内）
        if (data.len == 0) {
            resp.writeGoaway(ctx, c.ERR_PROTOCOL);
            return error.H2ProtocolError;
        }
        const pad_len = data[0];
        if (data.len < 1 + @as(usize, pad_len)) {
            resp.writeGoaway(ctx, c.ERR_PROTOCOL);
            return error.H2ProtocolError;
        }
        data = data[1 .. data.len - pad_len];
    }
    const is_end_stream = (frame_flags & 0x01) != 0;
    if (stream.findStream(ctx, stream_id)) |s| {
        if (s.proxy_ws) {
            // RFC 8441 隧道：DATA 负载逐帧转给上游连接，不做请求体汇聚。
            resp.accountRx(ctx, s, data.len);
            const idx = stream.slotIndex(ctx, s);
            const raw = if (idx < ctx.h2_links.len) ctx.h2_links[idx] else null;
            const link: ?*h2_proxy.Link = if (raw) |p| @ptrCast(@alignCast(p)) else null;
            if (data.len > 0) {
                const ok = if (link) |l| h2_proxy.queueWsPayload(l, ctx.conn_gpa, data) else false;
                if (!ok) {
                    resp.writeRstStream(ctx, stream_id, c.ERR_CANCEL);
                    stream.releaseStream(ctx, s);
                    return;
                }
            }
            if (is_end_stream) {
                if (link) |l| {
                    h2_proxy.markWsDownEnd(l);
                } else {
                    // 上游 Link 已回收：直接重置下游流
                    resp.writeRstStream(ctx, stream_id, c.ERR_CANCEL);
                    stream.releaseStream(ctx, s);
                }
            }
            return;
        }
        // P2-config：请求体上限沿用 max_body_bytes（与 H1 同一配置）
        if (s.body.items.len + data.len > parser_gen.max_body_bytes) {
            resp.writeRstStream(ctx, stream_id, c.ERR_CANCEL);
            stream.releaseStream(ctx, s);
            resp.accountRx(ctx, null, data.len); // 连接级窗口仍需归还
            return;
        }
        // RFC 9113 §8.1：声明 Content-Length 时 DATA 总和不得超出（防走私）。
        if (s.expect_len) |want| {
            if (s.body.items.len + data.len > want) {
                resp.writeRstStream(ctx, stream_id, c.ERR_PROTOCOL);
                stream.releaseStream(ctx, s);
                resp.accountRx(ctx, null, data.len);
                return;
            }
        }
        if (data.len > 0) {
            s.body.appendSlice(ctx.conn_gpa, data) catch {
                resp.writeRstStream(ctx, stream_id, c.ERR_CANCEL);
                stream.releaseStream(ctx, s);
                return;
            };
        }
        resp.accountRx(ctx, s, data.len);
        if (is_end_stream) {
            // 声明 Content-Length 时 DATA 总和必须正好相等，否则为流级 PROTOCOL_ERROR。
            if (s.expect_len) |want| {
                if (s.body.items.len != want) {
                    resp.writeRstStream(ctx, stream_id, c.ERR_PROTOCOL);
                    stream.releaseStream(ctx, s);
                    return;
                }
            }
            var entries: [ctx_mod.h2_max_headers]http_types.HeaderEntry = undefined;
            const held = loadRequestHeaders(s, entries[0..]);
            respondStream(ctx, s, stream_id, s.method, s.getPath(), s.body.items, held, &.{});
        }
    } else {
        // 已重置/从未打开的僵尸流：不缓存数据，但必须归还连接级窗口 (§6.1)
        resp.accountRx(ctx, null, data.len);
    }
}

/// WINDOW_UPDATE 帧（RFC 7540 §6.9）。
pub fn handleWindowUpdateFrame(ctx: *ctx_mod.RequestContext, stream_id: u32, payload: []const u8) !void {
    // §6.9：负载必须恰为 4 字节 → 否则连接级 FRAME_SIZE_ERROR
    if (payload.len != 4) {
        resp.writeGoaway(ctx, c.ERR_FRAME_SIZE);
        return error.H2ProtocolError;
    }
    const increment = std.mem.readInt(u32, payload[0..4], .big);
    if (increment == 0) {
        // RFC 7540 §6.9.1: 增量为 0 是 PROTOCOL_ERROR（保持旧实现的宽容策略）
        std.log.warn("H2: WINDOW_UPDATE increment=0 conn={} stream={}", .{ ctx.id, stream_id });
        return;
    }
    if (stream_id == 0) {
        const new_win = ctx.h2_conn_tx_window + @as(i64, increment);
        if (new_win > c.WINDOW_MAX) return error.H2FlowControlError;
        ctx.h2_conn_tx_window = new_win;
        flushAllPendingStreams(ctx);
    } else if (stream.findStream(ctx, stream_id)) |st| {
        const new_win = st.tx_window + @as(i64, increment);
        if (new_win > c.WINDOW_MAX) {
            resp.writeRstStream(ctx, stream_id, c.ERR_FLOW_CONTROL);
            stream.releaseStream(ctx, st);
            return;
        }
        st.tx_window = new_win;
        resp.flushPendingData(ctx, st);
    }
}

/// RST_STREAM 帧（RFC 7540 §6.4）。
pub fn handleRstStreamFrame(ctx: *ctx_mod.RequestContext, stream_id: u32, payload: []const u8) !void {
    // §6.4：负载必须恰为 4 字节（错误码）→ 否则连接级 FRAME_SIZE_ERROR
    if (payload.len != 4) {
        resp.writeGoaway(ctx, c.ERR_FRAME_SIZE);
        return error.H2ProtocolError;
    }
    // P0-fix：对端重置流必须立即回收槽位（旧实现不清理 → 4 槽泄漏耗尽后全连接瘫痪）
    if (stream.findStream(ctx, stream_id)) |st| {
        stream.releaseStream(ctx, st);
    }
}

/// 本轮输入帧处理完毕：对仍滞留响应的流再按当前窗口尝试冲刷一次。
/// 覆盖「窗口在帧间恢复但无新 WINDOW_UPDATE 触发」的边角情形。
/// 按优先级树排序：祖先流优先，兄弟分支按权重降序（同权重按流 ID 升序）。
pub fn flushAllPendingStreams(ctx: *ctx_mod.RequestContext) void {
    var list: [ctx_mod.h2_max_streams]*ctx_mod.H2StreamState = undefined;
    var n: usize = 0;
    for (&ctx.h2_streams) |*st| {
        if (!st.active) continue;
        if (st.pend_borrowed == null and st.pend_tx.items.len == 0) continue;
        if (n < list.len) {
            list[n] = st;
            n += 1;
        }
    }
    // 插入排序（流数上限 <= 128，开销可忽略；保持稳定确定性）。
    var i: usize = 1;
    while (i < n) : (i += 1) {
        const key = list[i];
        var j: usize = i;
        while (j > 0 and priority.streamBefore(ctx, key.stream_id, list[j - 1].stream_id)) : (j -= 1) {
            list[j] = list[j - 1];
        }
        list[j] = key;
    }
    // 加权轮转：每流每轮最多发送 weight * 1 KiB；祖先仍可发送时后代让路。
    // 轮间持续到本轮无进展或连接窗口耗尽，从而在竞争流之间按权重分配字节。
    const quantum: usize = 1 << 10;
    var progress = true;
    while (progress and ctx.h2_conn_tx_window > 0) {
        progress = false;
        for (list[0..n]) |st| {
            if (ctx.h2_conn_tx_window <= 0) break;
            if (priority.pendingAncestorBlocks(ctx, st.stream_id)) continue;
            const weight = priority.weightOf(ctx, st.stream_id);
            const budget = @as(usize, weight) * quantum;
            if (resp.flushPendingDataBudget(ctx, st, budget) > 0) progress = true;
        }
    }
}

test "session_frames: request header store/load roundtrip and cap" {
    var slot = ctx_mod.H2StreamState{};
    defer slot.reset(std.testing.allocator);

    const hs = [_]hpack.HeaderField{
        .{ .name = ":method", .value = "POST" },
        .{ .name = "content-type", .value = "application/grpc" },
    };
    try std.testing.expect(try storeRequestHeaders(&slot, std.testing.allocator, &hs, 4096));
    var out: [ctx_mod.h2_max_headers]http_types.HeaderEntry = undefined;
    const held = loadRequestHeaders(&slot, out[0..]);
    try std.testing.expectEqual(@as(usize, 2), held.len);
    try std.testing.expectEqualStrings(":method", held[0].name);
    try std.testing.expectEqualStrings("POST", held[0].value);
    try std.testing.expectEqualStrings("content-type", held[1].name);
    try std.testing.expectEqualStrings("application/grpc", held[1].value);

    // 超 cap 时拒绝且清空，避免无界留存。
    try std.testing.expect(!try storeRequestHeaders(&slot, std.testing.allocator, &hs, 8));
    try std.testing.expectEqual(@as(usize, 0), slot.hdr_count);
}

test "session_frames: H2 server push emits PUSH_PROMISE for Link rel=preload" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var tx_buf: [4096]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 1,
        .arena = arena,
        .rx_buffer = &.{},
        .tx_buffer = tx_buf[0..],
        .conn_gpa = arena.allocator(),
    };
    defer ctx.deinit();
    const authority = "example.test";
    @memcpy(ctx.h2_authority_buf[0..authority.len], authority);
    ctx.h2_authority_len = authority.len;
    ctx.h2_scheme_https = true;

    const slot = stream.openStream(&ctx, 1) orelse return error.TestUnexpectedResult;
    slot.setPath("/index.html");
    const headers = [_]http_types.HeaderEntry{
        .{ .name = "link", .value = "</style.css>; rel=preload" },
    };
    var ids: [max_pushes_per_response]u32 = undefined;
    var cnt: usize = 0;
    queuePushPromises(&ctx, 1, &headers, &ids, &cnt);
    try std.testing.expectEqual(@as(usize, 1), cnt);
    try std.testing.expectEqual(@as(u32, 2), ids[0]);
    try std.testing.expect(ctx.tx_len >= 13);
    try std.testing.expectEqual(@as(u8, 0x05), ctx.tx_buffer[3]); // PUSH_PROMISE
    try std.testing.expectEqual(@as(u32, 2), std.mem.readInt(u32, ctx.tx_buffer[9..13], .big));

    // 对端未启用 push：不得再写 PUSH_PROMISE。
    ctx.h2_peer_enable_push = false;
    const before = ctx.tx_len;
    queuePushPromises(&ctx, 1, &headers, &ids, &cnt);
    try std.testing.expectEqual(@as(usize, 0), cnt);
    try std.testing.expectEqual(before, ctx.tx_len);

    // 对端 MAX_CONCURRENT_STREAMS=1：已有偶数推送流 2 占用额度，不得再推。
    ctx.h2_peer_enable_push = true;
    ctx.h2_peer_max_concurrent_streams = 1;
    ctx.tx_len = 0;
    queuePushPromises(&ctx, 1, &headers, &ids, &cnt);
    try std.testing.expectEqual(@as(usize, 0), cnt);
}

test "session_frames: H2 weighted scheduler shares connection window by weight" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var tx_buf: [65536]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 1,
        .arena = arena,
        .rx_buffer = &.{},
        .tx_buffer = tx_buf[0..],
        .conn_gpa = arena.allocator(),
        .h2_conn_tx_window = 20 * 1024,
    };
    defer ctx.deinit();

    const alloc = std.testing.allocator;
    const body = try alloc.alloc(u8, 100 * 1024);
    defer alloc.free(body);
    @memset(body, 'x');

    const s1 = stream.openStream(&ctx, 1) orelse return error.TestUnexpectedResult;
    s1.pend_borrowed = body;
    s1.tx_window = 65535;
    const s3 = stream.openStream(&ctx, 3) orelse return error.TestUnexpectedResult;
    s3.pend_borrowed = body;
    s3.tx_window = 65535;

    // 权重 8 与 2：竞争 20 KiB 连接窗口时按 4:1 分配。
    var p1: [5]u8 = undefined;
    std.mem.writeInt(u32, p1[0..4], 0, .big);
    p1[4] = 7; // 权重 = 7 + 1
    try priority.handlePriorityFrame(&ctx, 1, &p1);
    var p3: [5]u8 = undefined;
    std.mem.writeInt(u32, p3[0..4], 0, .big);
    p3[4] = 1; // 权重 = 1 + 1
    try priority.handlePriorityFrame(&ctx, 3, &p3);

    flushAllPendingStreams(&ctx);
    try std.testing.expectEqual(@as(usize, 16 * 1024), s1.pend_off);
    try std.testing.expectEqual(@as(usize, 4 * 1024), s3.pend_off);
    try std.testing.expectEqual(@as(i64, 0), ctx.h2_conn_tx_window);
}

test "session_frames: H2 dependent stream yields while ancestor is sendable" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var tx_buf: [65536]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 2,
        .arena = arena,
        .rx_buffer = &.{},
        .tx_buffer = tx_buf[0..],
        .conn_gpa = arena.allocator(),
        .h2_conn_tx_window = 20 * 1024,
    };
    defer ctx.deinit();

    const alloc = std.testing.allocator;
    const body = try alloc.alloc(u8, 100 * 1024);
    defer alloc.free(body);
    @memset(body, 'y');

    const s1 = stream.openStream(&ctx, 1) orelse return error.TestUnexpectedResult;
    s1.pend_borrowed = body;
    s1.tx_window = 65535;
    const s3 = stream.openStream(&ctx, 3) orelse return error.TestUnexpectedResult;
    s3.pend_borrowed = body;
    s3.tx_window = 65535;

    // 3 依赖 1：即使 3 权重更高，1 仍有可发送数据时 3 必须让路。
    var p3: [5]u8 = undefined;
    std.mem.writeInt(u32, p3[0..4], 1, .big);
    p3[4] = 255;
    try priority.handlePriorityFrame(&ctx, 3, &p3);

    flushAllPendingStreams(&ctx);
    try std.testing.expectEqual(@as(usize, 20 * 1024), s1.pend_off);
    try std.testing.expectEqual(@as(usize, 0), s3.pend_off);
}
