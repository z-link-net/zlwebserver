//! HTTP/2 协议常量。
// ============================================================================
// HTTP/2 协议常量（HTTP/2 Session Constants）
//
// 自 session.zig 拆分（2026-12-05）：前导码、帧上限、流控阈值、错误码与
// 服务端 SETTINGS 帧。session/response/frames 共同引用，避免循环依赖。
// ============================================================================
const std = @import("std");
const ctx_mod = @import("../../pipeline/context.zig");

pub const PREFACE = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// 流控窗口上限（RFC 7540 §6.5.2: 2^31-1）
pub const WINDOW_MAX: i64 = 2147483647;
/// 单 DATA 帧最大负载（SETTINGS_MAX_FRAME_SIZE 默认值）
pub const MAX_FRAME_SIZE: usize = 16384;
/// SETTINGS_MAX_FRAME_SIZE 合法上限（RFC 7540 §6.5.2：2^24-1）
pub const MAX_FRAME_SIZE_LIMIT: usize = 16777215; // allow-hardcoded: RFC 7540 帧上限
/// 接收侧窗口归还阈值：累计未归还 DATA 字节达到该值才发 WINDOW_UPDATE。
/// 选默认 MAX_FRAME_SIZE 保证普通小帧不触发额外控制帧（输出确定性，
/// 现有精确 tx 长度断言的测试不受影响）。
pub const RX_ACK_THRESHOLD: u32 = 16384;

// RFC 7540 §7 错误码
pub const ERR_PROTOCOL: u32 = 0x1;
pub const ERR_FLOW_CONTROL: u32 = 0x3;
pub const ERR_REFUSED_STREAM: u32 = 0x5;
pub const ERR_FRAME_SIZE: u32 = 0x6;
pub const ERR_CANCEL: u32 = 0x7;
/// RFC 7540 §7：HPACK 解压失败 = 连接级 COMPRESSION_ERROR
pub const ERR_COMPRESSION: u32 = 0x9;

/// 服务端连接前导 SETTINGS 帧。
/// MAX_CONCURRENT_STREAMS(id=3) 由 ctx_mod.h2_max_streams 在 comptime 派生，
/// 保证通告值与实际流槽位数恒一致（旧实现手写 0x04 需人工同步，易失配）。
pub const SERVER_SETTINGS = blk: {
    var s = [_]u8{
        // ============================================================================
        // 帧头 (9 bytes)
        // ============================================================================
        0x00, 0x00, 0x12, // length = 18 (3 settings × 6 bytes)
        0x04, // type = SETTINGS
        0x00, // flags = 0
        0x00, 0x00, 0x00, 0x00, // stream_id = 0
        // ============================================================================
        // 载荷：3 个 settings × 6 字节
        // ============================================================================
        0x00, 0x03, 0x00, 0x00, 0x00, 0x00, // id=3 MAX_CONCURRENT_STREAMS（value 下方 comptime 填充）
        0x00, 0x04, 0x00, 0x00, 0xFF, 0xFF, // id=4 INITIAL_WINDOW_SIZE = 65535
        // RFC 8441 §3：允许对端使用扩展 CONNECT（:protocol）建立隧道。必须在收到
        // 扩展 CONNECT 之前通告，否则对端不能使用该能力。
        0x00, 0x08, 0x00, 0x00, 0x00, 0x01, // id=8 SETTINGS_ENABLE_CONNECT_PROTOCOL = 1
    };
    const v: u32 = @intCast(ctx_mod.h2_max_streams);
    s[11] = @intCast((v >> 24) & 0xFF);
    s[12] = @intCast((v >> 16) & 0xFF);
    s[13] = @intCast((v >> 8) & 0xFF);
    s[14] = @intCast(v & 0xFF);
    break :blk s;
};

/// 服务端 SETTINGS ACK 帧（ACK 客户端的 SETTINGS）
/// 帧头 9 字节: length=0, type=0x04, flags=0x01(ACK), stream_id=0
pub const SETTINGS_ACK = [_]u8{ 0x00, 0x00, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00 };

/// 运行时 SETTINGS 帧：在编译期模板上覆盖 MAX_CONCURRENT_STREAMS，
/// 使通告值与 `ServerContext.h2_max_streams` 一致（<= 构建期槽位容量）。
pub fn serverSettingsFor(max_streams: u32) [SERVER_SETTINGS.len]u8 {
    var s = SERVER_SETTINGS;
    s[11] = @intCast((max_streams >> 24) & 0xFF);
    s[12] = @intCast((max_streams >> 16) & 0xFF);
    s[13] = @intCast((max_streams >> 8) & 0xFF);
    s[14] = @intCast(max_streams & 0xFF);
    return s;
}

test "session_constants: runtime settings override max concurrent streams" {
    const s = serverSettingsFor(8);
    try std.testing.expectEqual(@as(u32, 8), std.mem.readInt(u32, s[11..15][0..4], .big));
}
