//! HTTP/2 优先级依赖树（RFC 7540 §5.3 / §6.3）与发送顺序调度。
// ============================================================================
// 每连接维护最近声明的依赖/权重表（容量 = h2_max_streams + 8，LRU 淘汰）；
// PRIORITY 帧与 HEADERS(priority flag) 均写入该表并校验自依赖/成环；
// flushAllPendingStreams 按依赖树优先级顺序冲刷滞留响应（祖先优先，兄弟按
// 权重降序）。仅用于服务端发送调度，不影响协议帧合法性判定。
// ============================================================================
const std = @import("std");
const ctx_mod = @import("../../pipeline/context.zig");
const c = @import("session_constants.zig");

const Entry = ctx_mod.H2PriorityEntry;
const MAX_DEPTH: usize = 32;

fn findEntry(ctx: *ctx_mod.RequestContext, sid: u32) ?*Entry {
    for (ctx.h2_priorities[0..ctx.h2_priority_count]) |*e| {
        if (e.stream_id == sid) return e;
    }
    return null;
}

fn touch(ctx: *ctx_mod.RequestContext, e: *Entry) void {
    ctx.h2_priority_seq +%= 1;
    e.used_seq = ctx.h2_priority_seq;
}

fn getOrAdd(ctx: *ctx_mod.RequestContext, sid: u32) ?*Entry {
    if (findEntry(ctx, sid)) |e| {
        touch(ctx, e);
        return e;
    }
    if (ctx.h2_priority_count < ctx.h2_priorities.len) {
        const e = &ctx.h2_priorities[ctx.h2_priority_count];
        ctx.h2_priority_count += 1;
        e.* = .{ .stream_id = sid };
        touch(ctx, e);
        return e;
    }
    // 表满：淘汰最久未使用的节点（优先淘汰非活跃流节点）。
    var victim: ?*Entry = null;
    for (ctx.h2_priorities[0..ctx.h2_priority_count]) |*e| {
        if (victim == null or e.used_seq < victim.?.used_seq) victim = e;
    }
    if (victim) |v| {
        v.* = .{ .stream_id = sid };
        touch(ctx, v);
    }
    return victim;
}

fn parentOf(ctx: *const ctx_mod.RequestContext, sid: u32) u32 {
    if (findEntry(@constCast(ctx), sid)) |e| return e.parent;
    return 0;
}

/// 沿 parent 链检测是否成环（RFC 7540 §5.3.1：依赖自身或形成环 → PROTOCOL_ERROR）。
fn wouldCycle(ctx: *ctx_mod.RequestContext, sid: u32, parent: u32) bool {
    if (parent == sid) return true;
    var cur = parent;
    var steps: usize = 0;
    while (cur != 0 and steps < MAX_DEPTH) : (steps += 1) {
        if (cur == sid) return true;
        cur = parentOf(ctx, cur);
    }
    return false;
}

fn validateAndStore(ctx: *ctx_mod.RequestContext, sid: u32, parent: u32, weight_byte: u8, exclusive: bool) !void {
    if (sid == 0) return error.H2ProtocolError;
    if (parent == sid or wouldCycle(ctx, sid, parent)) return error.H2ProtocolError;
    const e = getOrAdd(ctx, sid) orelse return;
    e.parent = parent;
    e.weight = @as(u16, weight_byte) + 1;
    if (exclusive) {
        for (ctx.h2_priorities[0..ctx.h2_priority_count]) |*other| {
            if (other.stream_id == sid or other.stream_id == parent) continue;
            if (other.parent == parent) other.parent = sid;
        }
    }
}

/// PRIORITY 帧（RFC 7540 §6.3）：payload 必须 5 字节，否则连接级 FRAME_SIZE_ERROR。
pub fn handlePriorityFrame(ctx: *ctx_mod.RequestContext, stream_id: u32, payload: []const u8) !void {
    if (payload.len != 5) return error.H2FrameSizeError;
    if (stream_id == 0) return error.H2ProtocolError;
    const dep_raw = std.mem.readInt(u32, payload[0..4], .big);
    const exclusive = (dep_raw & 0x80000000) != 0;
    const parent = dep_raw & 0x7FFFFFFF;
    try validateAndStore(ctx, stream_id, parent, payload[4], exclusive);
}

/// HEADERS 帧内嵌 PRIORITY（5 字节）：与独立 PRIORITY 帧同口径校验/记录。
pub fn handleHeadersPriority(ctx: *ctx_mod.RequestContext, stream_id: u32, priority_bytes: []const u8) !void {
    if (priority_bytes.len < 5) return error.H2FrameSizeError;
    const dep_raw = std.mem.readInt(u32, priority_bytes[0..4], .big);
    const exclusive = (dep_raw & 0x80000000) != 0;
    const parent = dep_raw & 0x7FFFFFFF;
    try validateAndStore(ctx, stream_id, parent, priority_bytes[4], exclusive);
}

/// 查询流权重（未声明时按 RFC 7540 默认 16）。
pub fn weightOf(ctx: *ctx_mod.RequestContext, sid: u32) u16 {
    if (ctx.h2_priority_count == 0) return 16;
    if (findEntry(ctx, sid)) |e| return e.weight;
    return 16;
}

/// 流关闭时从依赖树移除：子节点挂到其祖父，并按原兄弟权重比例分配被移除
/// 节点的权重（RFC 7540 §5.3.4）。无优先级记录的流为 no-op。
pub fn detachStream(ctx: *ctx_mod.RequestContext, sid: u32) void {
    if (sid == 0 or ctx.h2_priority_count == 0) return;
    var idx: ?usize = null;
    for (ctx.h2_priorities[0..ctx.h2_priority_count], 0..) |e, i| {
        if (e.stream_id == sid) {
            idx = i;
            break;
        }
    }
    const removed_idx = idx orelse return;
    const removed = ctx.h2_priorities[removed_idx];

    var child_total: u32 = 0;
    for (ctx.h2_priorities[0..ctx.h2_priority_count]) |e| {
        if (e.parent == sid and e.stream_id != sid) child_total += e.weight;
    }
    if (child_total > 0) {
        for (ctx.h2_priorities[0..ctx.h2_priority_count]) |*e| {
            if (e.parent != sid or e.stream_id == sid) continue;
            const scaled = (@as(u32, e.weight) * @as(u32, removed.weight)) / child_total;
            e.weight = @intCast(@max(@as(u32, 1), @min(scaled, @as(u32, std.math.maxInt(u16)))));
            e.parent = removed.parent;
        }
    }

    ctx.h2_priority_count -= 1;
    ctx.h2_priorities[removed_idx] = ctx.h2_priorities[ctx.h2_priority_count];
    ctx.h2_priorities[ctx.h2_priority_count] = .{};
}

/// 依赖树调度：祖先仍有可发送数据时，后代不得抢占（RFC 7540 §5.3.2）。
/// 祖先被窗口卡住（tx_window=0）时允许后代推进；连接窗口为 0 时调度已停止。
pub fn pendingAncestorBlocks(ctx: *ctx_mod.RequestContext, sid: u32) bool {
    if (ctx.h2_priority_count == 0 or ctx.h2_conn_tx_window <= 0) return false;
    var cur = parentOf(ctx, sid);
    var steps: usize = 0;
    while (cur != 0 and steps < MAX_DEPTH) : (steps += 1) {
        for (&ctx.h2_streams) |*st| {
            if (!st.active or st.stream_id != cur) continue;
            const pending = st.pend_borrowed != null or st.pend_tx.items.len > 0;
            if (pending and st.tx_window > 0) return true;
            break;
        }
        cur = parentOf(ctx, cur);
    }
    return false;
}

const PathIds = struct { ids: [MAX_DEPTH]u32 = undefined, weights: [MAX_DEPTH]u16 = undefined, len: usize = 0 };

fn buildPath(ctx: *ctx_mod.RequestContext, sid: u32) PathIds {
    var chain: [MAX_DEPTH]Entry = undefined;
    var n: usize = 0;
    var cur = sid;
    while (n < MAX_DEPTH) : (n += 1) {
        var e: Entry = .{ .stream_id = cur };
        if (findEntry(ctx, cur)) |found| e = found.*;
        chain[n] = e;
        if (cur == 0) {
            n += 1;
            break;
        }
        cur = e.parent;
        if (cur == 0) {
            // 追加根节点 0（默认权重 16）
            if (n + 1 < MAX_DEPTH) {
                chain[n + 1] = .{ .stream_id = 0, .parent = 0, .weight = 16 };
                n += 2;
            }
            break;
        }
    }
    var p: PathIds = .{};
    var i: usize = n;
    while (i > 0) {
        i -= 1;
        if (p.len < p.ids.len) {
            p.ids[p.len] = chain[i].stream_id;
            p.weights[p.len] = chain[i].weight;
            p.len += 1;
        }
    }
    return p;
}

/// 依赖树排序比较：祖先优先；兄弟分支按权重降序（相同按流 ID 升序）。
pub fn streamBefore(ctx: *ctx_mod.RequestContext, a_id: u32, b_id: u32) bool {
    if (a_id == b_id) return false;
    if (ctx.h2_priority_count == 0) return a_id < b_id;
    const pa = buildPath(ctx, a_id);
    const pb = buildPath(ctx, b_id);
    const n = @min(pa.len, pb.len);
    var i: usize = 0;
    while (i < n) : (i += 1) {
        if (pa.ids[i] != pb.ids[i]) {
            if (i == 0) return a_id < b_id;
            if (pa.weights[i] != pb.weights[i]) return pa.weights[i] > pb.weights[i];
            return pa.ids[i] < pb.ids[i];
        }
    }
    if (pa.len != pb.len) return pa.len < pb.len; // 祖先（路径更短）优先
    return a_id < b_id;
}

test "h2 priority: PRIORITY frame parses dependencies, weights and rejects cycles" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var rx: [16]u8 = undefined;
    var tx: [256]u8 = undefined;
    var ctx = ctx_mod.RequestContext{ .id = 1, .arena = arena, .rx_buffer = rx[0..], .tx_buffer = tx[0..] };
    defer ctx.deinit();

    // stream 1 -> dep 0, weight 255+1 = 256
    var p1: [5]u8 = undefined;
    std.mem.writeInt(u32, p1[0..4], 0, .big);
    p1[4] = 255;
    try handlePriorityFrame(&ctx, 1, &p1);
    try std.testing.expectEqual(@as(u16, 256), weightOf(&ctx, 1));

    // stream 3 depends on 1, exclusive
    var p3: [5]u8 = undefined;
    std.mem.writeInt(u32, p3[0..4], 0x80000000 | 1, .big);
    p3[4] = 0;
    try handlePriorityFrame(&ctx, 3, &p3);
    try std.testing.expectEqual(@as(u16, 1), weightOf(&ctx, 3));
    try std.testing.expect(streamBefore(&ctx, 1, 3)); // ancestor first

    // self dependency / cycle → protocol error
    try std.testing.expectError(error.H2ProtocolError, handlePriorityFrame(&ctx, 3, &[_]u8{ 0, 0, 0, 3, 0 }));
    var pcycle: [5]u8 = undefined;
    std.mem.writeInt(u32, pcycle[0..4], 3, .big);
    pcycle[4] = 0;
    try std.testing.expectError(error.H2ProtocolError, handlePriorityFrame(&ctx, 1, &pcycle));

    // malformed length → frame size error
    try std.testing.expectError(error.H2FrameSizeError, handlePriorityFrame(&ctx, 5, &[_]u8{ 0, 0, 0, 0 }));

    // sibling weight ordering: weight 200 before weight 1
    var pa: [5]u8 = undefined;
    std.mem.writeInt(u32, pa[0..4], 0, .big);
    pa[4] = 199;
    try handlePriorityFrame(&ctx, 5, &pa);
    var pb: [5]u8 = undefined;
    std.mem.writeInt(u32, pb[0..4], 0, .big);
    pb[4] = 0;
    try handlePriorityFrame(&ctx, 7, &pb);
    try std.testing.expect(streamBefore(&ctx, 5, 7));
    try std.testing.expect(!streamBefore(&ctx, 7, 5));
    _ = c;
}

test "h2 priority: closed stream redistributes weight to children and reparents them" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var rx: [16]u8 = undefined;
    var tx: [256]u8 = undefined;
    var ctx = ctx_mod.RequestContext{ .id = 3, .arena = arena, .rx_buffer = rx[0..], .tx_buffer = tx[0..] };
    defer ctx.deinit();

    var p1: [5]u8 = undefined;
    std.mem.writeInt(u32, p1[0..4], 0, .big);
    p1[4] = 99; // weight 100
    try handlePriorityFrame(&ctx, 1, &p1);
    var p3: [5]u8 = undefined;
    std.mem.writeInt(u32, p3[0..4], 1, .big);
    p3[4] = 9; // weight 10
    try handlePriorityFrame(&ctx, 3, &p3);
    var p5: [5]u8 = undefined;
    std.mem.writeInt(u32, p5[0..4], 1, .big);
    p5[4] = 29; // weight 30
    try handlePriorityFrame(&ctx, 5, &p5);
    var p7: [5]u8 = undefined;
    std.mem.writeInt(u32, p7[0..4], 3, .big);
    p7[4] = 0; // weight 1
    try handlePriorityFrame(&ctx, 7, &p7);

    detachStream(&ctx, 1);
    try std.testing.expectEqual(@as(u16, 25), weightOf(&ctx, 3));
    try std.testing.expectEqual(@as(u16, 75), weightOf(&ctx, 5));
    try std.testing.expect(streamBefore(&ctx, 5, 3));
    // 孙节点仍挂在 3 下；再次移除 3 时按唯一子节点比例继承其权重。
    detachStream(&ctx, 3);
    try std.testing.expectEqual(@as(u16, 25), weightOf(&ctx, 7));
    try std.testing.expect(streamBefore(&ctx, 5, 7));
    // 无记录流为 no-op。
    detachStream(&ctx, 9);
}
