//! Pipeline 的 HTTP/2 适配。
// ============================================================================
// Pipeline HTTP/2 适配（Pipeline HTTP/2 Flow）
//
// 自 pipeline.zig 拆分（2026-12-05）：HTTP/2 识别与帧驱动状态推进。
// 状态机主体仍保留在 pipeline.zig，避免热路径跨文件。
// ============================================================================
const std = @import("std");
const ctx_mod = @import("context.zig");
const pipeline = @import("pipeline.zig");
const tls_engine_mod = @import("../protocol/tls/tls_engine.zig");
const http2_session = @import("../protocol/http2/session.zig");

const StateFlow = pipeline.StateFlow;

/// 判断当前请求是否为 HTTP/2（已标记 / 明文 PRI 魔数 / TLS ALPN）。
pub fn detectHttp2(ctx: *const ctx_mod.RequestContext) bool {
    const req_bytes = ctx.requestBytes();
    const h2_magic = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    return ctx.is_http2 or
        (req_bytes.len >= h2_magic.len and req_bytes[0] == 'P' and std.mem.startsWith(u8, req_bytes, h2_magic)) or
        (ctx.is_tls and (if (tls_engine_mod.engineFor(ctx.server_ctx)) |engine| engine.getAlpn(ctx.id) == .h2 else false));
}

/// HTTP/2：驱动帧处理并按 tx/rx 情况推进状态。
pub fn handleHttp2Frames(ctx: *ctx_mod.RequestContext) anyerror!StateFlow {
    if (ctx.hasZeroCopyRx()) {
        try ctx.promoteZeroCopyToOwned();
    }
    const rx_before = ctx.rx_len;
    const has_tx = http2_session.processHttp2(ctx) catch |err| {
        std.log.err("HTTP/2 处理失败 conn={}: {any}", .{ ctx.id, err });
        ctx.close_reason = .pipeline_error;
        ctx.state = .Close;
        return .loop;
    };
    std.log.debug("[H2_DBG] processHttp2 conn={} rx_len={} has_tx={} tx_len={}", .{ ctx.id, ctx.rx_len, has_tx, ctx.tx_len });
    if (ctx.state == .Close) {
        return .loop;
    }
    if (has_tx) {
        ctx.state = .WriteTxBuffer;
        return .loop;
    }
    if (ctx.rx_len >= 9 and ctx.rx_len != rx_before) {
        // 缓冲区内可能包含后续完整帧（如紧跟在 SETTINGS ACK 后的 HEADERS 帧），
        // 继续解析。P0-fix：仅当本轮确实消费了帧才 continue，否则残留半帧
        // 会无限重入本状态自旋（rx_len 不变 → 忙等死循环）。
        return .loop;
    }
    // 消费完控制帧或等待后续半包数据，转入 ReadRxBuffer 继续读取
    ctx.state = .ReadRxBuffer;
    return .loop;
}
