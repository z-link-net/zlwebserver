//! HTTP/2 会话处理器。
// ============================================================================
// HTTP/2 会话处理器 (HTTP/2 Session Handler)
// ============================================================================
// 负责处理客户端的 HTTP/2 连接前导码、帧解码以及请求/响应多路复用。
// 严格对齐 RFC 7540 与 RFC 7541 规范：
// - 自动响应 Connection Preface 与 SETTINGS ACK 握手
// - 支持 PING ACK 保活响应
// - 发送流控接线（RFC 7540 §5.1/§6.9）：连接级 + 流级双窗口；窗口不足时
//   响应体滞留 pend_tx，由 WINDOW_UPDATE 到达驱动冲刷（旧实现完全忽略流控）
// - 接收窗口归还（§6.1）：未归还字节达到阈值即发 WINDOW_UPDATE
// - 流槽位治理：槽位数 = ctx_mod.h2_max_streams 且与通告的
//   MAX_CONCURRENT_STREAMS 一致；槽位满对新流回 REFUSED_STREAM；
//   RST_STREAM 立即回收槽位（修复旧实现的槽位泄漏）
// - HEADERS 解码后的请求头直通统一路由；无 HPACK 静态表索引的状态码
//   用字面量编码（旧实现把所有未知状态码错误映射为索引 200）
//
// 2026-12-05 拆分：协议常量 → session_constants.zig，帧写出/流控 →
// session_response.zig，流槽位 → session_stream.zig，帧处理/派发 →
// session_frames.zig；本文件保留前导码、帧循环与缓冲紧凑。
// ============================================================================

const std = @import("std");
const ctx_mod = @import("../../pipeline/context.zig");
const c = @import("session_constants.zig");
const frames = @import("session_frames.zig");
const resp = @import("session_response.zig");
const priority = @import("priority.zig");

// 对外 API 兼容 re-export。
pub const PREFACE = c.PREFACE;
pub const MAX_FRAME_SIZE = c.MAX_FRAME_SIZE;
pub const ERR_PROTOCOL = c.ERR_PROTOCOL;
pub const ERR_REFUSED_STREAM = c.ERR_REFUSED_STREAM;
pub const ERR_FRAME_SIZE = c.ERR_FRAME_SIZE;

/// HTTP/2 帧头（9 字节，RFC 7540 §4.1）。
const FrameHeader = struct {
    frame_len: u24,
    frame_type: u8,
    frame_flags: u8,
    stream_id: u32,
};

/// 解析 9 字节帧头。
fn decodeFrameHeader(rx: []const u8) FrameHeader {
    const frame_len = (@as(u24, rx[0]) << 16) | (@as(u24, rx[1]) << 8) | rx[2];
    const stream_id = (@as(u32, rx[5] & 0x7F) << 24) |
        (@as(u31, rx[6]) << 16) |
        (@as(u31, rx[7]) << 8) |
        rx[8];
    return .{
        .frame_len = frame_len,
        .frame_type = rx[3],
        .frame_flags = rx[4],
        .stream_id = stream_id,
    };
}

/// 处理客户端连接前导码（Connection Preface）。
/// 返回 false 表示需要等待更多数据；返回 true 时可继续解析帧（pos 已推进）。
fn consumePreface(ctx: *ctx_mod.RequestContext, pos: *usize) !bool {
    if (ctx.h2_preface_received) return true;

    if (ctx.rx_len >= PREFACE.len and std.mem.startsWith(u8, ctx.rx_buffer[0..ctx.rx_len], PREFACE)) {
        pos.* += PREFACE.len;
        ctx.h2_preface_received = true;

        // 向客户端发送服务端的初始 SETTINGS 帧 (RFC 7540 §3.5)
        const settings = c.serverSettingsFor(ctx.server_ctx.h2_max_streams);
        resp.appendBytes(ctx, &settings);
        try frames.dispatchUpgrade(ctx);
        return true;
    } else if (ctx.rx_len < PREFACE.len and std.mem.startsWith(u8, PREFACE, ctx.rx_buffer[0..ctx.rx_len])) {
        // 前导码部分到达，必须等待接收完整的前导码
        return false;
    } else if (ctx.is_tls and ctx.rx_len >= 9 and !std.mem.startsWith(u8, PREFACE, ctx.rx_buffer[0..@min(ctx.rx_len, PREFACE.len)])) {
        // 在已协商 h2 的 TLS 连接上，若已接收到后续有效 HTTP/2 帧（如 SETTINGS ACK / HEADERS），
        // 容错视作前导码已就绪，直接进入帧解析，防止因并发或粘包丢态导致的误杀
        ctx.h2_preface_received = true;
        return true;
    } else if (ctx.rx_len < PREFACE.len) {
        return false; // 等待接收完整的前导码
    } else {
        std.log.err("InvalidH2Preface conn={}: rx_len={} bytes={x}", .{ ctx.id, ctx.rx_len, ctx.rx_buffer[0..@min(ctx.rx_len, 32)] });
        return error.InvalidH2Preface;
    }
}

/// 消费已解析的帧字节并向前紧凑 rx 缓冲区。
fn compactRxBuffer(ctx: *ctx_mod.RequestContext, pos: usize) void {
    if (pos == 0) return;
    if (pos < ctx.rx_len) {
        std.mem.copyForwards(u8, ctx.rx_buffer[0 .. ctx.rx_len - pos], ctx.rx_buffer[pos..ctx.rx_len]);
        ctx.rx_len -= pos;
    } else {
        ctx.rx_len = 0;
    }
}

/// 处理 HTTP/2 缓冲区中的数据并生成响应帧
/// 返回 true 表示有数据写入 tx_buffer 需要发送
pub fn processHttp2(ctx: *ctx_mod.RequestContext) !bool {
    var pos: usize = 0;

    // 1. 处理客户端连接前导码 (Connection Preface)
    if (!try consumePreface(ctx, &pos)) return false;

    // 2. 循环解析 HTTP/2 帧 (RFC 7540 §4.1)
    while (pos + 9 <= ctx.rx_len) {
        const hdr = decodeFrameHeader(ctx.rx_buffer[pos..][0..9]);

        // RFC 7540 §6.5.2：对端必须遵守本端通告的 SETTINGS_MAX_FRAME_SIZE（默认
        // 16384）。超限帧在循环入口即连接级 PROTOCOL_ERROR——旧实现先走"等待填满"
        // 分支，恶意超大帧使连接永久停滞并挤占整个 rx_buffer。
        if (hdr.frame_len > MAX_FRAME_SIZE) {
            resp.writeGoaway(ctx, ERR_PROTOCOL);
            return error.H2ProtocolError;
        }

        if (pos + 9 + hdr.frame_len > ctx.rx_len) {
            break; // 帧负载不完整，等待更多数据
        }

        const payload = ctx.rx_buffer[pos + 9 .. pos + 9 + hdr.frame_len];
        pos += 9 + hdr.frame_len;

        // RFC 7540 §6.10：CONTINUATION 必须紧随其 HEADERS，二者之间不得插入其它帧。
        if (ctx.h2_hdr_pending and hdr.frame_type != 0x09) {
            resp.writeGoaway(ctx, ERR_PROTOCOL);
            return error.H2ProtocolError;
        }

        switch (hdr.frame_type) {
            0x04 => try frames.handleSettingsFrame(ctx, hdr.frame_flags, payload),
            0x06 => try frames.handlePingFrame(ctx, hdr.frame_flags, payload),
            0x01 => try frames.handleHeadersFrame(ctx, hdr.stream_id, hdr.frame_flags, payload),
            0x09 => try frames.handleContinuationFrame(ctx, hdr.stream_id, hdr.frame_flags, payload),
            0x00 => try frames.handleDataFrame(ctx, hdr.stream_id, hdr.frame_flags, payload),
            0x08 => try frames.handleWindowUpdateFrame(ctx, hdr.stream_id, payload),
            0x02 => {
                // PRIORITY 帧（RFC 7540 §6.3）：解析依赖/权重写入优先级树；
                // 畸形长度 → FRAME_SIZE_ERROR，自依赖/成环 → PROTOCOL_ERROR。
                priority.handlePriorityFrame(ctx, hdr.stream_id, payload) catch |err| {
                    const code: u32 = if (err == error.H2FrameSizeError) c.ERR_FRAME_SIZE else c.ERR_PROTOCOL;
                    resp.writeGoaway(ctx, code);
                    return error.H2ProtocolError;
                };
            },
            0x03 => try frames.handleRstStreamFrame(ctx, hdr.stream_id, payload),
            0x05 => {
                // PUSH_PROMISE：服务器不得接收（§6.6/§8.2）→ 连接级 PROTOCOL_ERROR
                resp.writeGoaway(ctx, ERR_PROTOCOL);
                return error.H2ProtocolError;
            },
            0x07 => {
                // GOAWAY 帧
                ctx.close_reason = .pipeline_close;
                ctx.state = .Close;
                return false;
            },
            else => {
                // 忽略其他扩展帧（未知类型按 RFC 7540 §4.1 可安全丢弃；
                // 超长帧已在循环入口统一裁决，此处无需重复）
            },
        }
    }

    // 本轮输入帧处理完毕：对仍滞留响应的流再按当前窗口尝试冲刷一次
    frames.flushAllPendingStreams(ctx);

    // 3. 消费已解析的数据并向前紧凑缓冲区
    compactRxBuffer(ctx, pos);

    return ctx.tx_len > 0;
}
