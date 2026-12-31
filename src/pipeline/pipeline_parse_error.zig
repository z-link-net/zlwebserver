//! 解析硬错误 → 连接状态的中止/响应收敛（自 pipeline.zig 拆出，控制行数棘轮）。
const ctx_mod = @import("context.zig");
const http_error = @import("../core/http_error.zig");

const StateFlow = @import("pipeline.zig").StateFlow;

/// framing/size 硬错误 → H1 明文回明确 4xx 并关闭；H2/TLS 二进制路径仅关连接。
pub fn reject(ctx: *ctx_mod.RequestContext, err: anyerror) StateFlow {
    if (ctx.is_http2 or ctx.is_tls) {
        ctx.close_reason = .pipeline_error;
        ctx.state = .Close;
        return .loop;
    }
    const status: u16 = switch (err) {
        error.UnsupportedTransferEncoding => 411,
        error.UnsupportedExpectation => 417,
        error.RequestTooLarge => 413,
        else => 400,
    };
    if (http_error.write(ctx, .{ .status = status, .close = true }) > 0) {
        ctx.state = .WriteTxBuffer;
    } else {
        ctx.close_reason = .pipeline_error;
        ctx.state = .Close;
    }
    return .loop;
}
