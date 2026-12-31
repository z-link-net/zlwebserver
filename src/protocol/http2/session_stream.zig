//! HTTP/2 流槽位管理。
// ============================================================================
// HTTP/2 流槽位管理（HTTP/2 Stream Slots）
//
// 自 session.zig 拆分（2026-12-05）：槽位查找、打开/复用与回收。
// ============================================================================
const ctx_mod = @import("../../pipeline/context.zig");
const priority = @import("priority.zig");

pub fn findStream(ctx: *ctx_mod.RequestContext, stream_id: u32) ?*ctx_mod.H2StreamState {
    for (&ctx.h2_streams) |*s| {
        if (s.active and s.stream_id == stream_id) return s;
    }
    return null;
}

/// 流槽位在 `ctx.h2_streams` 中的下标：`ctx.h2_links` 与槽位一一对应，
/// 协议层据此取回 worker 挂的代理 Link（扩展 CONNECT 隧道的数据转发需要）。
pub fn slotIndex(ctx: *ctx_mod.RequestContext, s: *const ctx_mod.H2StreamState) usize {
    const base = @intFromPtr(&ctx.h2_streams[0]);
    return (@intFromPtr(s) - base) / @sizeOf(ctx_mod.H2StreamState);
}

/// 打开（或复用）流槽位。槽位满返回 null，由调用方回 REFUSED_STREAM。
pub fn openStream(ctx: *ctx_mod.RequestContext, stream_id: u32) ?*ctx_mod.H2StreamState {
    var active: usize = 0;
    var free: ?*ctx_mod.H2StreamState = null;
    for (&ctx.h2_streams) |*s| {
        if (s.active) {
            if (s.stream_id == stream_id) return s;
            active += 1;
        } else if (free == null) {
            free = s;
        }
    }
    if (active >= @as(usize, ctx.server_ctx.h2_max_streams)) return null;
    if (free) |s| {
        s.active = true;
        s.stream_id = stream_id;
        s.method = .GET;
        s.path_len = 0;
        s.tx_window = ctx.h2_stream_init_window;
        s.rx_unacked = 0;
        s.pend_off = 0;
        s.pend_fin = false;
        s.hdr_count = 0;
        s.expect_len = null;
        s.has_trailers = false;
        return s;
    }
    return null;
}

/// 回收槽位：释放 body/滞留队列与流控状态。
pub fn releaseStream(ctx: *ctx_mod.RequestContext, s: *ctx_mod.H2StreamState) void {
    priority.detachStream(ctx, s.stream_id);
    s.reset(ctx.conn_gpa);
}
