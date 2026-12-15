//! `Expect: 100-continue` 临时响应（自 pipeline.zig 拆出，控制行数棘轮）。
const ctx_mod = @import("context.zig");
const tls_flow = @import("pipeline_tls.zig");

const StateFlow = @import("pipeline.zig").StateFlow;

const interim = "HTTP/1.1 100 Continue\r\n\r\n";

/// 请求体未收齐且客户端期待 100：装载临时响应并进入 WriteContinue。
pub fn begin(ctx: *ctx_mod.RequestContext) bool {
    if (!ctx.expect_continue or ctx.continue_sent) return false;
    if (interim.len > ctx.tx_buffer.len) return false;
    @memcpy(ctx.tx_buffer[0..interim.len], interim);
    ctx.tx_len = interim.len;
    ctx.tx_off = 0;
    ctx.continue_sent = true;
    ctx.state = .WriteContinue;
    return true;
}

/// 发送临时响应；完成后回到 ReadRxBuffer 继续收请求体。
pub fn writeState(comptime Net: type, comptime has_stats: bool, do_profile: bool, ctx: *ctx_mod.RequestContext) anyerror!StateFlow {
    _ = has_stats;
    _ = do_profile;
    if (tls_flow.writeContinue(Net, ctx)) |flow| return flow;
    if (ctx.tx_off >= ctx.tx_len) {
        ctx.tx_len = 0;
        ctx.tx_off = 0;
        ctx.state = .ReadRxBuffer;
        return .loop;
    }
    const chunk = ctx.tx_buffer[ctx.tx_off..ctx.tx_len];
    const n = Net.send(ctx.id, chunk) catch |err| switch (err) {
        error.WouldBlock => return .stop,
        else => return err,
    };
    ctx.tx_off += n;
    if (ctx.tx_off < ctx.tx_len) return .stop;
    ctx.tx_len = 0;
    ctx.tx_off = 0;
    ctx.state = .ReadRxBuffer;
    return .loop;
}
