//! HTTP/2 帧写出与发送流控。
// ============================================================================
// HTTP/2 帧写出与发送流控（HTTP/2 Response I/O）
//
// 自 session.zig 拆分（2026-12-05）：帧头/控制帧/DATA 帧写出、状态码
// HPACK 编码、流级与连接级发送窗口、滞留响应体冲刷、接收窗口归还。
// ============================================================================
const std = @import("std");
const ctx_mod = @import("../../pipeline/context.zig");
const c = @import("session_constants.zig");
const stream = @import("session_stream.zig");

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

// ============================================================================
// 发送流控
// ============================================================================

inline fn windowAvail(win: i64) usize {
    if (win <= 0) return 0;
    return @intCast(@min(win, c.WINDOW_MAX));
}

/// 计算本轮可发送的 DATA 负载字节数：受流级窗口、连接级窗口、
/// 帧上限、tx 缓冲容量（预留 9 字节帧头）四重约束。
fn sendableChunk(ctx: *ctx_mod.RequestContext, s: *const ctx_mod.H2StreamState, remaining: usize) usize {
    const stream_avail = windowAvail(s.tx_window);
    const conn_avail = windowAvail(ctx.h2_conn_tx_window);
    if (stream_avail == 0 or conn_avail == 0) return 0;
    if (ctx.tx_len + 9 > ctx.tx_buffer.len) return 0;
    const max_fs = if (ctx.h2_peer_max_frame_size < c.MAX_FRAME_SIZE) ctx.h2_peer_max_frame_size else c.MAX_FRAME_SIZE;
    var chunk = @min(remaining, max_fs);
    chunk = @min(chunk, ctx.tx_buffer.len - ctx.tx_len - 9);
    chunk = @min(chunk, stream_avail);
    chunk = @min(chunk, conn_avail);
    return chunk;
}

/// 发送响应体（fin 语义：全部发完即结束流）。窗口/容量不足时：
/// - `body_stable=true`（静态 mmap）：只记录剩余切片，零拷贝等待 WINDOW_UPDATE；
/// - 否则复制到 s.pend_tx，避免调用方缓冲在回调返回后失效。
pub fn sendResponseBody(ctx: *ctx_mod.RequestContext, s: *ctx_mod.H2StreamState, stream_id: u32, data: []const u8, body_stable: bool) void {
    var off: usize = 0;
    while (off < data.len) {
        const chunk = sendableChunk(ctx, s, data.len - off);
        if (chunk == 0) break;
        const is_last = off + chunk == data.len;
        writeDataFrame(ctx, stream_id, data[off .. off + chunk], is_last);
        s.tx_window -= @intCast(chunk);
        ctx.h2_conn_tx_window -= @intCast(chunk);
        off += chunk;
    }
    if (off == data.len) {
        stream.releaseStream(ctx, s); // END_STREAM 已发出（或空响应体）→ 回收槽位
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
    const src: []const u8 = s.pend_borrowed orelse s.pend_tx.items;
    if (src.len == 0) return;
    while (s.pend_off < src.len) {
        const chunk = sendableChunk(ctx, s, src.len - s.pend_off);
        if (chunk == 0) return;
        const is_last = s.pend_fin and s.pend_off + chunk == src.len;
        writeDataFrame(ctx, s.stream_id, src[s.pend_off .. s.pend_off + chunk], is_last);
        s.tx_window -= @intCast(chunk);
        ctx.h2_conn_tx_window -= @intCast(chunk);
        s.pend_off += chunk;
    }
    if (s.pend_fin) {
        stream.releaseStream(ctx, s);
    } else {
        s.pend_tx.clearRetainingCapacity();
        s.pend_borrowed = null;
        s.pend_off = 0;
    }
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
