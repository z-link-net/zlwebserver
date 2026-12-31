//! HTTP/2 帧写出与发送流控。
// ============================================================================
// HTTP/2 帧写出与发送流控（HTTP/2 Response I/O）
//
// 自 session.zig 拆分（2026-12-05）：帧头/控制帧/DATA 帧写出、状态码
// HPACK 编码、流级与连接级发送窗口、滞留响应体冲刷、接收窗口归还。
// ============================================================================
const std = @import("std");
const ctx_mod = @import("../../pipeline/context.zig");
const http_types = @import("../../core/http_types.zig");
const c = @import("session_constants.zig");
const stream = @import("session_stream.zig");
const enc = @import("hpack_encode.zig");

// ============================================================================
// 帧写出辅助
// ============================================================================

pub inline fn appendBytes(ctx: *ctx_mod.RequestContext, bytes: []const u8) void {
    if (bytes.len == 0) return;
    // tx 缓冲满时丢弃该帧（控制帧/数据帧皆然），绝不越界写
    if (ctx.tx_len + bytes.len > ctx.tx_buffer.len) return;
    @memcpy(ctx.tx_buffer[ctx.tx_len .. ctx.tx_len + bytes.len], bytes);
    ctx.tx_len += bytes.len;
}

pub fn writeFrameHeader(out: []u8, length: u24, ftype: u8, flags: u8, stream_id: u32) void {
    out[0] = @intCast((length >> 16) & 0xFF);
    out[1] = @intCast((length >> 8) & 0xFF);
    out[2] = @intCast(length & 0xFF);
    out[3] = ftype;
    out[4] = flags;
    // R 位恒 0（RFC 7540 §4.1）；掩码后写入，避免位宽转换
    std.mem.writeInt(u32, out[5..9], stream_id & 0x7FFFFFFF, .big);
}

/// 写 PUSH_PROMISE 帧（RFC 7540 §6.6）：payload = 4B promised_stream_id + HPACK 请求头块。
/// 返回 false 表示超帧上限或 tx 容量不足（调用方放弃本次推送）。
pub fn writePushPromise(
    ctx: *ctx_mod.RequestContext,
    stream_id: u32,
    promised_stream_id: u32,
    block: []const u8,
) bool {
    if (block.len + 4 > c.MAX_FRAME_SIZE) return false;
    const total = 9 + 4 + block.len;
    if (ctx.tx_len + total > ctx.tx_buffer.len) return false;
    var hdr: [9]u8 = undefined;
    writeFrameHeader(hdr[0..9], @intCast(4 + block.len), 0x05, 0x04, stream_id); // END_HEADERS
    appendBytes(ctx, hdr[0..9]);
    var promised: [4]u8 = undefined;
    std.mem.writeInt(u32, &promised, promised_stream_id & 0x7FFFFFFF, .big);
    appendBytes(ctx, &promised);
    appendBytes(ctx, block);
    return true;
}

pub fn writeRstStream(ctx: *ctx_mod.RequestContext, stream_id: u32, code: u32) void {
    var f: [13]u8 = undefined;
    writeFrameHeader(f[0..9], 4, 0x03, 0, stream_id);
    std.mem.writeInt(u32, f[9..13], code, .big);
    appendBytes(ctx, &f);
}

pub fn writeWindowUpdate(ctx: *ctx_mod.RequestContext, stream_id: u32, inc: u32) void {
    if (inc == 0) return;
    var f: [13]u8 = undefined;
    writeFrameHeader(f[0..9], 4, 0x08, 0, stream_id);
    std.mem.writeInt(u32, f[9..13], inc, .big);
    appendBytes(ctx, &f);
}

pub fn writeDataFrame(ctx: *ctx_mod.RequestContext, stream_id: u32, payload: []const u8, end_stream: bool) void {
    if (ctx.tx_len + 9 + payload.len > ctx.tx_buffer.len) return;
    var hdr: [9]u8 = undefined;
    writeFrameHeader(hdr[0..9], @intCast(payload.len), 0x00, if (end_stream) @as(u8, 0x01) else 0, stream_id);
    appendBytes(ctx, hdr[0..9]);
    appendBytes(ctx, payload);
}

/// 写 GOAWAY 帧（连接级错误：last_stream_id=0 表示不再受理任何新流）
pub fn writeGoaway(ctx: *ctx_mod.RequestContext, error_code: u32) void {
    var f: [17]u8 = undefined;
    writeFrameHeader(f[0..9], 8, 0x07, 0, 0);
    std.mem.writeInt(u32, f[9..13], 0, .big); // last_stream_id
    std.mem.writeInt(u32, f[13..17], error_code, .big);
    appendBytes(ctx, &f);
}

/// HPACK 静态表可索引状态码（RFC 7541 A.1: [8]=200 [9]=204 [11]=304 [13]=404 [14]=500）。
/// 旧实现把 204/304/500 编错索引且其余全部回退 200——非索引状态码改走字面量编码。
pub fn statusIndex(status: u16) ?u8 {
    return switch (status) {
        200 => 0x88,
        204 => 0x89,
        206 => 0x8A,
        304 => 0x8B,
        404 => 0x8D,
        500 => 0x8E,
        else => null,
    };
}

/// 写响应 HEADERS 帧（单块 header：:status）。返回 false 表示 tx 容量不足。
pub fn emitResponseHeaders(ctx: *ctx_mod.RequestContext, stream_id: u32, status: u16, has_body: bool) bool {
    var frame: [14]u8 = undefined; // 9 帧头 + 最多 5 字节字面量 :status
    var plen: usize = 1;
    if (statusIndex(status)) |idx| {
        frame[9] = idx;
    } else {
        const digits = std.fmt.bufPrint(frame[11..14], "{d}", .{status}) catch return false;
        if (digits.len != 3) return false; // 状态码必须是 3 位（HPACK 字面量长度固定 3）
        frame[9] = 0x18; // literal header field without indexing, name index 24 (:status)
        frame[10] = 0x03; // value 长度 3（无 Huffman）
        plen = 5;
    }
    const flags: u8 = 0x04 | if (has_body) @as(u8, 0) else @as(u8, 0x01);
    writeFrameHeader(frame[0..9], @intCast(plen), 0x01, flags, stream_id);
    if (ctx.tx_len + 9 + plen > ctx.tx_buffer.len) return false;
    appendBytes(ctx, frame[0 .. 9 + plen]);
    return true;
}

/// HPACK 整数编码（RFC 7541 §5.1）：7 位前缀（此处固定用于字符串长度）。
fn writeInt7(out: []u8, off: *usize, value: usize) bool {
    if (value < 127) {
        if (off.* + 1 > out.len) return false;
        out[off.*] = @intCast(value);
        off.* += 1;
        return true;
    }
    if (off.* + 1 > out.len) return false;
    out[off.*] = 127;
    off.* += 1;
    var v = value - 127;
    while (v >= 128) {
        if (off.* + 1 > out.len) return false;
        out[off.*] = @intCast((v % 128) + 128);
        off.* += 1;
        v /= 128;
    }
    if (off.* + 1 > out.len) return false;
    out[off.*] = @intCast(v);
    off.* += 1;
    return true;
}

/// 写 :status（已索引则单字节；否则字面量 name index 8）。
fn writeStatus(out: []u8, off: *usize, status: u16) bool {
    if (statusIndex(status)) |idx| {
        if (off.* + 1 > out.len) return false;
        out[off.*] = idx;
        off.* += 1;
        return true;
    }
    if (off.* + 5 > out.len) return false;
    const digits = std.fmt.bufPrint(out[off.* + 2 .. off.* + 5], "{d}", .{status}) catch return false;
    if (digits.len != 3) return false;
    out[off.*] = 0x18; // literal without indexing, name index 8 (:status)
    out[off.* + 1] = 0x03;
    off.* += 5;
    return true;
}

/// 写一个字面量头（无索引、新名、无 Huffman）。名字必须已小写（HTTP/2 要求）。
fn writeLiteral(out: []u8, off: *usize, name: []const u8, value: []const u8) bool {
    // RFC 9113 §8.2.1：HTTP/2 头字段名必须为小写（配置注入的 [[headers]] 可能含大写）。
    var lower: [128]u8 = undefined;
    if (name.len > lower.len) return false;
    for (name, 0..) |ch, i| lower[i] = std.ascii.toLower(ch);
    const lname = lower[0..name.len];
    if (off.* + 1 > out.len) return false;
    out[off.*] = 0x00; // literal header field without indexing, new name
    off.* += 1;
    if (!writeInt7(out, off, lname.len)) return false;
    if (off.* + lname.len > out.len) return false;
    @memcpy(out[off.* .. off.* + lname.len], lname);
    off.* += lname.len;
    if (!writeInt7(out, off, value.len)) return false;
    if (off.* + value.len > out.len) return false;
    @memcpy(out[off.* .. off.* + value.len], value);
    off.* += value.len;
    return true;
}

/// 写响应 HEADERS 帧并附带任意响应头。`headers` 为空时退化为仅 :status，
/// 与 `emitResponseHeaders` 字节级一致（保留既有最快路径与定长测试）。
pub fn emitResponseHeadersEx(
    ctx: *ctx_mod.RequestContext,
    stream_id: u32,
    status: u16,
    headers: []const http_types.HeaderEntry,
    has_body: bool,
) bool {
    if (headers.len == 0) return emitResponseHeaders(ctx, stream_id, status, has_body);
    var payload: [1024]u8 = undefined; // allow-hardcoded: HPACK 响应头块栈上限
    var off: usize = 0;
    if (!writeStatus(&payload, &off, status)) return false;
    for (headers) |h| {
        if (!writeLiteral(&payload, &off, h.name, h.value)) {
            // 编码超缓冲（极端静态头）：退回仅 :status，保证帧结构有效。
            return emitResponseHeaders(ctx, stream_id, status, has_body);
        }
    }
    if (ctx.tx_len + 9 + off > ctx.tx_buffer.len) return false;
    const flags: u8 = 0x04 | if (has_body) @as(u8, 0) else @as(u8, 0x01);
    var hdr: [9]u8 = undefined;
    writeFrameHeader(hdr[0..9], @intCast(off), 0x01, flags, stream_id);
    appendBytes(ctx, hdr[0..9]);
    appendBytes(ctx, payload[0..off]);
    return true;
}

/// 写调用方已编码好的 HEADERS 块（代理响应头走此路径：头块由上游响应决定，
/// 可能超过 `emitResponseHeadersEx` 的 1024B 栈上限，因此不做降级，容量不足
/// 返回 false 交由调用方重试）。
pub fn writeHeadersBlock(ctx: *ctx_mod.RequestContext, stream_id: u32, block: []const u8, end_stream: bool) bool {
    if (block.len > c.MAX_FRAME_SIZE) return false;
    if (ctx.tx_len + 9 + block.len > ctx.tx_buffer.len) return false;
    const flags: u8 = 0x04 | if (end_stream) @as(u8, 0x01) else @as(u8, 0x00);
    var hdr: [9]u8 = undefined;
    writeFrameHeader(hdr[0..9], @intCast(block.len), 0x01, flags, stream_id);
    appendBytes(ctx, hdr[0..9]);
    appendBytes(ctx, block);
    return true;
}

/// 写调用方已编码好的 trailing HEADERS(END_STREAM|END_HEADERS)（代理响应 trailers）。
/// 容量/帧上限不足返回 false，调用方保留字节稍后重试。
pub fn writeTrailersBlock(ctx: *ctx_mod.RequestContext, stream_id: u32, block: []const u8) bool {
    if (block.len == 0 or block.len > c.MAX_FRAME_SIZE) return false;
    if (ctx.tx_len + 9 + block.len > ctx.tx_buffer.len) return false;
    var hdr: [9]u8 = undefined;
    writeFrameHeader(hdr[0..9], @intCast(block.len), 0x01, 0x05, stream_id);
    appendBytes(ctx, hdr[0..9]);
    appendBytes(ctx, block);
    return true;
}

// ============================================================================
// 发送流控
// ============================================================================

inline fn windowAvail(win: i64) usize {
    if (win <= 0) return 0;
    return @intCast(@min(win, c.WINDOW_MAX));
}

/// 出向 DATA 帧上限：对端已在 SETTINGS_MAX_FRAME_SIZE 中声明可接收的上限，
/// 据此放大（不超过 RFC 上限），避免固定 16384 在对端放宽后浪费分帧开销。
pub fn dataFrameCap(peer_max: u32) usize {
    return @min(@as(usize, peer_max), c.MAX_FRAME_SIZE_LIMIT);
}

/// 计算本轮可发送的 DATA 负载字节数：受流级窗口、连接级窗口、
/// 帧上限、tx 缓冲容量（预留 9 字节帧头）四重约束。
fn sendableChunk(ctx: *ctx_mod.RequestContext, s: *const ctx_mod.H2StreamState, remaining: usize) usize {
    const stream_avail = windowAvail(s.tx_window);
    const conn_avail = windowAvail(ctx.h2_conn_tx_window);
    if (stream_avail == 0 or conn_avail == 0) return 0;
    if (ctx.tx_len + 9 > ctx.tx_buffer.len) return 0;
    const max_fs = dataFrameCap(ctx.h2_peer_max_frame_size);
    var chunk = @min(remaining, max_fs);
    chunk = @min(chunk, ctx.tx_buffer.len - ctx.tx_len - 9);
    chunk = @min(chunk, stream_avail);
    chunk = @min(chunk, conn_avail);
    return chunk;
}

/// 增量写响应体：按窗口/容量逐帧写出，不置 END_STREAM。
/// 返回真正成帧的字节数；余量由调用方保留以做背压（代理流专用）。
pub fn streamData(ctx: *ctx_mod.RequestContext, s: *ctx_mod.H2StreamState, data: []const u8) usize {
    var off: usize = 0;
    while (off < data.len) {
        const chunk = sendableChunk(ctx, s, data.len - off);
        if (chunk == 0) break;
        writeDataFrame(ctx, s.stream_id, data[off .. off + chunk], false);
        s.tx_window -= @intCast(chunk);
        ctx.h2_conn_tx_window -= @intCast(chunk);
        off += chunk;
    }
    return off;
}

/// 结束响应流：发空 DATA(END_STREAM) 并回收槽位。
/// tx 容量不足返回 false（调用方保留槽位，下轮重试）。
pub fn endStream(ctx: *ctx_mod.RequestContext, s: *ctx_mod.H2StreamState) bool {
    if (ctx.tx_len + 9 > ctx.tx_buffer.len) return false;
    writeDataFrame(ctx, s.stream_id, "", true);
    stream.releaseStream(ctx, s);
    return true;
}

fn validTrailerValue(v: []const u8) bool {
    for (v) |ch| {
        if (ch == 0 or ch == '\r' or ch == '\n') return false;
    }
    return true;
}

/// 将响应 trailers 编码为 HPACK（literal, no indexing；名称小写化），存入流槽位。
fn encodeResponseTrailers(ctx: *ctx_mod.RequestContext, s: *ctx_mod.H2StreamState, trailers: []const http_types.HeaderEntry) void {
    s.trailer_block.clearRetainingCapacity();
    s.has_trailers = false;
    var lower: [256]u8 = undefined;
    for (trailers) |t| {
        if (t.name.len == 0 or t.name.len > lower.len or t.name[0] == ':') continue;
        if (!validTrailerValue(t.value)) continue;
        for (t.name, 0..) |ch, i| lower[i] = std.ascii.toLower(ch);
        enc.appendFieldList(&s.trailer_block, ctx.conn_gpa, lower[0..t.name.len], t.value) catch {
            s.trailer_block.clearRetainingCapacity();
            return;
        };
        s.has_trailers = true;
    }
}

/// 写 trailing HEADERS(END_STREAM|END_HEADERS)；超帧上限或 tx 不足返回 false。
fn writeTrailersFrame(ctx: *ctx_mod.RequestContext, stream_id: u32, block: []const u8) bool {
    if (block.len == 0 or block.len > c.MAX_FRAME_SIZE) return false;
    if (ctx.tx_len + 9 + block.len > ctx.tx_buffer.len) return false;
    var hdr: [9]u8 = undefined;
    writeFrameHeader(hdr[0..9], @intCast(block.len), 0x01, 0x05, stream_id); // END_STREAM|END_HEADERS
    appendBytes(ctx, hdr[0..9]);
    appendBytes(ctx, block);
    return true;
}

/// body 已全部发出：有 trailers 则发 trailing HEADERS，否则以空 DATA 收尾；随后回收槽位。
fn finishBody(ctx: *ctx_mod.RequestContext, s: *ctx_mod.H2StreamState, stream_id: u32) void {
    if (s.has_trailers) {
        if (!writeTrailersFrame(ctx, stream_id, s.trailer_block.items)) {
            writeDataFrame(ctx, stream_id, "", true);
        }
        s.trailer_block.clearRetainingCapacity();
        s.has_trailers = false;
    }
    stream.releaseStream(ctx, s);
}

/// 发送响应体（fin 语义：全部发完即结束流）。窗口/容量不足时：
/// - `body_stable=true`（静态 mmap）：只记录剩余切片，零拷贝等待 WINDOW_UPDATE；
/// - 否则复制到 s.pend_tx，避免调用方缓冲在回调返回后失效。
pub fn sendResponseBody(ctx: *ctx_mod.RequestContext, s: *ctx_mod.H2StreamState, stream_id: u32, data: []const u8, body_stable: bool) void {
    sendResponseBodyTrailers(ctx, s, stream_id, data, body_stable, &.{});
}

/// 同 sendResponseBody，但支持响应 trailers：有 trailers 时 DATA 不置 END_STREAM，
/// body 发完后改发 trailing HEADERS(END_STREAM)。
pub fn sendResponseBodyTrailers(ctx: *ctx_mod.RequestContext, s: *ctx_mod.H2StreamState, stream_id: u32, data: []const u8, body_stable: bool, trailers: []const http_types.HeaderEntry) void {
    encodeResponseTrailers(ctx, s, trailers);
    var off: usize = 0;
    while (off < data.len) {
        const chunk = sendableChunk(ctx, s, data.len - off);
        if (chunk == 0) break;
        const is_last = off + chunk == data.len and !s.has_trailers;
        writeDataFrame(ctx, stream_id, data[off .. off + chunk], is_last);
        s.tx_window -= @intCast(chunk);
        ctx.h2_conn_tx_window -= @intCast(chunk);
        off += chunk;
    }
    if (off == data.len) {
        finishBody(ctx, s, stream_id); // 无 trailers 时 END_STREAM 已随末帧 DATA/HEADERS 发出
        return;
    }
    if (body_stable) {
        s.pend_borrowed = data[off..];
    } else {
        s.pend_tx.appendSlice(ctx.conn_gpa, data[off..]) catch {
            // 分配失败：无法滞留，取消该流避免客户端永久悬挂
            writeRstStream(ctx, stream_id, c.ERR_CANCEL);
            stream.releaseStream(ctx, s);
            return;
        };
        s.pend_borrowed = null;
    }
    s.pend_off = 0;
    s.pend_fin = true;
}

/// WINDOW_UPDATE 驱动冲刷滞留响应体。
pub fn flushPendingData(ctx: *ctx_mod.RequestContext, s: *ctx_mod.H2StreamState) void {
    _ = flushPendingDataBudget(ctx, s, std.math.maxInt(usize));
}

/// 增量冲刷响应体，最多写出 max_bytes（按依赖树加权调度的单轮配额）。
/// 返回真正成帧的字节数；未写完时保留 pend 状态供下一轮继续。
pub fn flushPendingDataBudget(ctx: *ctx_mod.RequestContext, s: *ctx_mod.H2StreamState, max_bytes: usize) usize {
    const src: []const u8 = s.pend_borrowed orelse s.pend_tx.items;
    if (src.len == 0 or max_bytes == 0) return 0;
    var sent: usize = 0;
    while (s.pend_off < src.len and sent < max_bytes) {
        const want = @min(src.len - s.pend_off, max_bytes - sent);
        const chunk = sendableChunk(ctx, s, want);
        if (chunk == 0) break;
        const is_last = s.pend_fin and !s.has_trailers and s.pend_off + chunk == src.len;
        writeDataFrame(ctx, s.stream_id, src[s.pend_off .. s.pend_off + chunk], is_last);
        s.tx_window -= @intCast(chunk);
        ctx.h2_conn_tx_window -= @intCast(chunk);
        s.pend_off += chunk;
        sent += chunk;
    }
    if (s.pend_off >= src.len) {
        if (s.pend_fin) {
            finishBody(ctx, s, s.stream_id);
        } else {
            s.pend_tx.clearRetainingCapacity();
            s.pend_borrowed = null;
            s.pend_off = 0;
        }
    }
    return sent;
}

/// 接收窗口归还（§6.1/§6.9.1）：流级与连接级独立累计，达阈值补窗。
pub fn accountRx(ctx: *ctx_mod.RequestContext, s: ?*ctx_mod.H2StreamState, n: usize) void {
    if (n == 0) return;
    const inc: u32 = if (n > std.math.maxInt(u32)) std.math.maxInt(u32) else @intCast(n);
    ctx.h2_rx_conn_unacked +%= inc;
    if (ctx.h2_rx_conn_unacked >= c.RX_ACK_THRESHOLD) {
        writeWindowUpdate(ctx, 0, ctx.h2_rx_conn_unacked);
        ctx.h2_rx_conn_unacked = 0;
    }
    if (s) |st| {
        st.rx_unacked +%= inc;
        if (st.rx_unacked >= c.RX_ACK_THRESHOLD) {
            writeWindowUpdate(ctx, st.stream_id, st.rx_unacked);
            st.rx_unacked = 0;
        }
    }
}

test "session_response: emitResponseHeadersEx status-only matches legacy bytes" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx: [16]u8 = undefined;
    var tx: [256]u8 = undefined;
    var ctx = ctx_mod.RequestContext{ .id = 1, .arena = arena, .rx_buffer = rx[0..], .tx_buffer = tx[0..] };
    defer ctx.deinit();

    try std.testing.expect(emitResponseHeadersEx(&ctx, 1, 200, &.{}, true));
    try std.testing.expectEqual(@as(usize, 10), ctx.tx_len); // 9 帧头 + 1 字节 :status
    try std.testing.expectEqual(@as(u8, 0x01), ctx.tx_buffer[3]); // HEADERS
    try std.testing.expectEqual(@as(u8, 0x04), ctx.tx_buffer[4]); // END_HEADERS
    try std.testing.expectEqual(@as(u8, 0x88), ctx.tx_buffer[9]); // indexed 200
}

test "session_response: emitResponseHeadersEx encodes extra headers as literals" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx: [16]u8 = undefined;
    var tx: [1024]u8 = undefined;
    var ctx = ctx_mod.RequestContext{ .id = 2, .arena = arena, .rx_buffer = rx[0..], .tx_buffer = tx[0..] };
    defer ctx.deinit();

    const entries = [_]http_types.HeaderEntry{
        .{ .name = "etag", .value = "\"a-1\"" },
        .{ .name = "content-type", .value = "text/css" },
    };
    try std.testing.expect(emitResponseHeadersEx(&ctx, 1, 200, &entries, true));
    const plen: usize = (@as(usize, ctx.tx_buffer[0]) << 16) |
        (@as(usize, ctx.tx_buffer[1]) << 8) |
        ctx.tx_buffer[2];
    try std.testing.expect(plen > 1);
    const payload = ctx.tx_buffer[9 .. 9 + plen];
    try std.testing.expect(std.mem.indexOf(u8, payload, ":status") == null); // 状态用索引，非明文
    try std.testing.expectEqual(@as(u8, 0x88), payload[0]);
    try std.testing.expect(std.mem.indexOf(u8, payload, "etag") != null);
    try std.testing.expect(std.mem.indexOf(u8, payload, "\"a-1\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, payload, "content-type") != null);
    try std.testing.expect(std.mem.indexOf(u8, payload, "text/css") != null);
}

test "session_response: data frame cap honours peer MAX_FRAME_SIZE up to RFC limit" {
    try std.testing.expectEqual(@as(usize, 16384), dataFrameCap(16384));
    try std.testing.expectEqual(@as(usize, 65535), dataFrameCap(65535));
    try std.testing.expectEqual(c.MAX_FRAME_SIZE_LIMIT, dataFrameCap(0xFFFFFFFF));
    // 非法小值保守保留（发送更小帧仍合法）。
    try std.testing.expectEqual(@as(usize, 1024), dataFrameCap(1024));
}

test "session_response: writeHeadersBlock refuses overflow instead of dropping frames" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx: [16]u8 = undefined;
    var tx: [64]u8 = undefined;
    var ctx = ctx_mod.RequestContext{ .id = 3, .arena = arena, .rx_buffer = rx[0..], .tx_buffer = tx[0..] };
    defer ctx.deinit();

    // 头块放得下：END_HEADERS 置位，END_STREAM 按参数决定。
    try std.testing.expect(writeHeadersBlock(&ctx, 1, "abc", false));
    try std.testing.expectEqual(@as(u8, 0x04), ctx.tx_buffer[4]);
    try std.testing.expect(writeHeadersBlock(&ctx, 3, "de", true));
    try std.testing.expectEqual(@as(u8, 0x05), ctx.tx_buffer[16]);

    // 剩余容量不足：返回 false 且 tx_len 不变（不静默丢帧）。
    const before = ctx.tx_len;
    var big: [64]u8 = undefined;
    try std.testing.expect(!writeHeadersBlock(&ctx, 5, big[0..], false));
    try std.testing.expectEqual(before, ctx.tx_len);
    // 超过单帧上限：同样拒绝。
    ctx.tx_len = 0;
    var huge: [c.MAX_FRAME_SIZE + 1]u8 = undefined;
    try std.testing.expect(!writeHeadersBlock(&ctx, 7, huge[0..], false));
}

test "session_response: streamData writes partial window-limited frames without END_STREAM" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx: [16]u8 = undefined;
    var tx: [64]u8 = undefined;
    var ctx = ctx_mod.RequestContext{ .id = 4, .arena = arena, .rx_buffer = rx[0..], .tx_buffer = tx[0..] };
    defer ctx.deinit();
    var s = ctx_mod.H2StreamState{ .active = true, .stream_id = 1, .tx_window = 10 };
    defer s.reset(std.testing.allocator);

    const data = "0123456789ABCDEF";
    const written = streamData(&ctx, &s, data);
    // 流窗口 10、tx 缓冲 64（首帧 9 字节头）→ 只剩 55；窗口先耗尽。
    try std.testing.expectEqual(@as(usize, 10), written);
    try std.testing.expectEqual(@as(i64, 0), s.tx_window);
    try std.testing.expectEqual(@as(usize, 19), ctx.tx_len);
    try std.testing.expectEqual(@as(u8, 0x00), ctx.tx_buffer[4]); // 无 END_STREAM
    try std.testing.expect(s.active);

    // 窗口耗尽后返回 0，余量由调用方保留。
    try std.testing.expectEqual(@as(usize, 0), streamData(&ctx, &s, data));
    try std.testing.expectEqual(@as(usize, 19), ctx.tx_len);
}

test "session_response: endStream emits empty DATA with END_STREAM and releases slot" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx: [16]u8 = undefined;
    var tx: [16]u8 = undefined;
    var ctx = ctx_mod.RequestContext{ .id = 5, .arena = arena, .rx_buffer = rx[0..], .tx_buffer = tx[0..] };
    defer ctx.deinit();
    var s = ctx_mod.H2StreamState{ .active = true, .stream_id = 9, .tx_window = 10 };
    defer s.reset(std.testing.allocator);

    try std.testing.expect(endStream(&ctx, &s));
    try std.testing.expectEqual(@as(usize, 9), ctx.tx_len);
    try std.testing.expectEqual(@as(u8, 0x01), ctx.tx_buffer[4]);
    try std.testing.expectEqual(@as(u32, 9), std.mem.readInt(u32, ctx.tx_buffer[5..9], .big));
    try std.testing.expect(!s.active);

    // tx 容量不足时拒绝并保留槽位。
    var s2 = ctx_mod.H2StreamState{ .active = true, .stream_id = 11, .tx_window = 10 };
    defer s2.reset(std.testing.allocator);
    try std.testing.expect(!endStream(&ctx, &s2));
    try std.testing.expect(s2.active);
}
