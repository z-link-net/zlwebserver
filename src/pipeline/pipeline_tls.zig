//! Pipeline 的 TLS 响应发送。
// ============================================================================
// Pipeline TLS 响应发送（Pipeline TLS Flow）
//
// 自 pipeline.zig 拆分（2026-12-05）：TLS 连接响应加密发送、流式文件发送、
// 完成打点与 Keep-Alive 推进。状态机主体仍保留在 pipeline.zig。
// ============================================================================
const std = @import("std");
const ctx_mod = @import("context.zig");
const pipeline = @import("pipeline.zig");
const tls_engine_mod = @import("../protocol/tls/tls_engine.zig");
const h2_frames = @import("../protocol/http2/session_frames.zig");

const StateFlow = pipeline.StateFlow;

/// TLS 连接响应：加密发送缓冲数据/文件，然后进入完成与 Keep-Alive 处理。
/// 返回 null 表示当前连接不走 TLS 分支。
pub fn writeTlsResponse(comptime Net: type, ctx: *ctx_mod.RequestContext) ?StateFlow {
    const engine = tls_engine_mod.engineFor(ctx.server_ctx) orelse return null;
    if (!ctx.is_tls) {
        if (!engine.isTls(ctx.id)) return null;
        ctx.is_tls = true;
    }

    // 上一轮 WouldBlock 可能只把密文留在 TLS 连接内、明文已全部消费；
    // 此时必须在完成响应前先把滞留密文冲刷干净，状态保持 WriteTxBuffer。
    if (ctx.tls_tx_pending and ctx.tx_off >= ctx.tx_len and ctx.tx_file_data.len == 0) {
        const pending = engine.flushPendingTx(ctx.id, Net) catch |err| {
            std.log.err("TLS flush pending error conn={}: {any}", .{ ctx.id, err });
            ctx.close_reason = .pipeline_error;
            ctx.state = .Close;
            return .loop;
        };
        if (pending) return .stop;
        ctx.tls_tx_pending = false;
    }

    // H2/TLS：tx_buffer 排空后继续冲刷窗口允许的滞留 DATA。否则大响应会停在
    // “等 WINDOW_UPDATE”与“等 buffer 排空”之间（10MB 初始窗口下尤其明显）。
    while (true) {
        if (sendTlsBuffered(Net, engine, ctx)) |flow| return flow;
        if (sendTlsFile(Net, engine, ctx)) |flow| return flow;
        if (!ctx.is_http2) break;
        ctx.tx_len = 0;
        ctx.tx_off = 0;
        h2_frames.flushAllPendingStreams(ctx);
        if (ctx.tx_len == 0) break;
    }

    pipeline.markResponseComplete(ctx);
    return finishTlsKeepAlive(Net, engine, ctx);
}

/// TLS 连接发送 100 Continue 临时响应；非 TLS 返回 null 由调用方走明文路径。
pub fn writeContinue(comptime Net: type, ctx: *ctx_mod.RequestContext) ?StateFlow {
    const engine = tls_engine_mod.engineFor(ctx.server_ctx) orelse return null;
    if (!ctx.is_tls) {
        if (!engine.isTls(ctx.id)) return null;
        ctx.is_tls = true;
    }
    if (ctx.tx_off >= ctx.tx_len) {
        if (ctx.tls_tx_pending) {
            const pending = engine.flushPendingTx(ctx.id, Net) catch |err| {
                std.log.err("TLS 100-continue flush error conn={}: {any}", .{ ctx.id, err });
                ctx.close_reason = .pipeline_error;
                ctx.state = .Close;
                return .loop;
            };
            if (pending) return .stop;
            ctx.tls_tx_pending = false;
        }
        ctx.tx_len = 0;
        ctx.tx_off = 0;
        ctx.state = .ReadRxBuffer;
        return .loop;
    }
    const tx_chunk = ctx.tx_buffer[ctx.tx_off..ctx.tx_len];
    const outcome = engine.encryptAndSend(ctx.id, tx_chunk, Net) catch |err| {
        std.log.err("TLS 100-continue encryptAndSend error conn={}: {any}", .{ ctx.id, err });
        ctx.close_reason = .pipeline_error;
        ctx.state = .Close;
        return .loop;
    };
    ctx.tx_off += outcome.consumed;
    ctx.tls_tx_pending = outcome.pending;
    if (outcome.pending) return .stop;
    if (ctx.tx_off < ctx.tx_len) return .stop;
    ctx.tx_len = 0;
    ctx.tx_off = 0;
    ctx.state = .ReadRxBuffer;
    if (comptime @hasDecl(Net, "flushPendingTxNotify")) {
        Net.flushPendingTxNotify();
    }
    return .loop;
}

/// TLS 加密发送 tx_buffer 中的响应头/响应体。
fn sendTlsBuffered(comptime Net: type, engine: *tls_engine_mod.TlsEngine, ctx: *ctx_mod.RequestContext) ?StateFlow {
    if (ctx.tx_off >= ctx.tx_len) return null;
    const tx_chunk = ctx.tx_buffer[ctx.tx_off..ctx.tx_len];
    std.log.debug("[H2_DBG] 发送 TLS 响应 conn={} len={}", .{ ctx.id, tx_chunk.len });
    const outcome = engine.encryptAndSend(ctx.id, tx_chunk, Net) catch |err| {
        std.log.err("TLS encryptAndSend error conn={}: {any}", .{ ctx.id, err });
        ctx.close_reason = .pipeline_error;
        ctx.state = .Close;
        return .loop;
    };
    ctx.tx_off += outcome.consumed;
    ctx.tls_tx_pending = outcome.pending;
    if (outcome.pending) return .stop;
    if (ctx.tx_off < ctx.tx_len) return .stop;
    ctx.tx_off = ctx.tx_len;
    if (comptime @hasDecl(Net, "flushPendingTxNotify")) {
        Net.flushPendingTxNotify();
    }
    return null;
}

/// TLS 加密发送流式文件数据。
fn sendTlsFile(comptime Net: type, engine: *tls_engine_mod.TlsEngine, ctx: *ctx_mod.RequestContext) ?StateFlow {
    if (!(ctx.tx_file_data.len > 0 and ctx.tx_file_off < ctx.tx_file_data.len)) return null;
    const tx_file_chunk = ctx.tx_file_data[ctx.tx_file_off..];
    const outcome = engine.encryptAndSend(ctx.id, tx_file_chunk, Net) catch |err| {
        std.log.err("TLS encryptAndSend file error conn={}: {any}", .{ ctx.id, err });
        ctx.close_reason = .pipeline_error;
        ctx.state = .Close;
        return .loop;
    };
    ctx.tx_file_off += outcome.consumed;
    ctx.tls_tx_pending = outcome.pending;
    if (outcome.pending) return .stop;
    if (ctx.tx_file_off < ctx.tx_file_data.len) return .stop;
    ctx.tx_file_off = ctx.tx_file_data.len;
    return null;
}

/// TLS 连接 Keep-Alive 判定与下一请求状态推进。
fn finishTlsKeepAlive(comptime Net: type, engine: *tls_engine_mod.TlsEngine, ctx: *ctx_mod.RequestContext) StateFlow {
    if (!pipeline.keepAliveAllowed(ctx)) {
        ctx.close_reason = .pipeline_close;
        ctx.state = .Close;
        return .loop;
    }
    ctx.resetForNextRequest();
    if (ctx.rx_len > 0) {
        ctx.state = .ParseComptime;
        return .loop;
    }
    const pt_len = engine.decrypt(ctx.id, &.{}, ctx.rx_buffer, Net) catch |err| {
        std.log.err("TLS 解密失败 conn={}: {any}", .{ ctx.id, err });
        ctx.close_reason = .pipeline_close;
        ctx.state = .Close;
        return .loop;
    };
    if (pt_len > 0) {
        ctx.rx_len = pt_len;
        ctx.state = .ParseComptime;
        return .loop;
    }
    ctx.state = .ReadRxBuffer;
    return .loop;
}
