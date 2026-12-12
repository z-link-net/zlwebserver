//! Worker UDP/QUIC DCID 亲和路由。
// ============================================================================
// Worker UDP / QUIC DCID 亲和路由（UDP Route）
//
// 自 worker_ops_udp.zig 拆分（2026-12-05）：QUIC varint 解析、短/长头 DCID
// 亲和决策、逐包路由与唤醒合并，以及对应的纯函数测试。worker_ops_udp.zig
// 保留 re-export 与入站/出站排空逻辑，调用方零改动。
// ============================================================================
const std = @import("std");
const ops_init = @import("worker_ops_init.zig");
const shared = @import("shared_state.zig");

/// QUIC DCID 首字节仅承载 u8 worker_id，因此可路由 worker 数上限为 256。
/// 必须与 worker_ops_init.zig 中 `@intCast(cpu_id % 256)` 的编码宽度保持一致。
pub const max_routable_workers: usize = 256;

/// 引擎 short header 解析下限（`dgram.data.len > max_connection_id_length`）。
/// 与 worker_ops_init.zig 构造 QuicConfig 时的 quic_cid_len 共用同一来源。
pub const quic_max_cid_len: usize = ops_init.quic_cid_len;

/// QUIC v1 版本号（RFC 9000 §15）与长头包类型位（§17.2）。
const quic_version_1: u32 = 0x0000_0001;
const long_header_type_mask: u8 = 0x30;
const long_header_initial: u8 = 0x00;
const long_header_handshake: u8 = 0x02;
const long_header_retry: u8 = 0x03;
/// 合并包扫描上限：正常客户端最多几个包，避免异常报文触发长链遍历。
const max_coalesced_scan: usize = 8;

const QuicVarInt = struct {
    value: u64,
    len: usize,
};

/// 读取 QUIC varint（2-bit 长度前缀：1/2/4/8 字节），越界返回 null。
fn readQuicVarInt(data: []const u8, offset: usize) ?QuicVarInt {
    if (offset >= data.len) return null;
    const prefix: u3 = @intCast(data[offset] >> 6);
    const len: usize = @as(usize, 1) << prefix;
    if (len > data.len - offset) return null;
    var value: u64 = data[offset] & 0x3f;
    var i: usize = 1;
    while (i < len) : (i += 1) value = (value << 8) | @as(u64, data[offset + i]);
    return .{ .value = value, .len = len };
}

/// 短头 DCID 亲和路由决策结果。
pub const UdpRouteTarget = union(enum) {
    /// 本核处理（包长不足 / 目标即本核 / 单 worker）。
    local,
    /// 转发到指定 worker 下标。
    forward: usize,
    /// DCID 首字节指向不存在的 worker。
    invalid_target,
};

/// 短头 DCID 亲和路由的纯决策函数（调用方需先确认首字节为短头且 `pkt_len >= 2`）。
/// `dcid_first_byte` 即 `pkt.data[1]`。
pub fn decideShortHeaderRoute(pkt_len: usize, dcid_first_byte: u8, cid_len: usize, total_workers: usize, self_idx: usize) UdpRouteTarget {
    std.debug.assert(total_workers <= max_routable_workers);
    // 引擎仅在 len > cid_len 时才解析完整 DCID；不足的包会在本核被丢弃，
    // 不应为它触发跨核队列与唤醒。
    if (pkt_len <= cid_len) return .local;
    if (total_workers <= 1) return .local;
    const target: usize = dcid_first_byte;
    if (target == self_idx) return .local;
    if (target >= total_workers) return .invalid_target;
    return .{ .forward = target };
}

/// 长头 DCID 亲和路由的纯决策函数。
/// 支持一个 UDP 数据报内合并多个 QUIC 长头包：依次扫描，遇到 v1 Handshake
/// 即按其服务端签发 SCID 的首字节决定归属；Initial/0-RTT 继续向后扫描，
/// Initial 本身必须留在本核建连，Retry/版本协商/短头则终止扫描。
pub fn decideLongHeaderRoute(datagram: []const u8, cid_len: usize, total_workers: usize, self_idx: usize) UdpRouteTarget {
    std.debug.assert(total_workers <= max_routable_workers);
    var pos: usize = 0;
    var scanned: usize = 0;
    while (pos < datagram.len and scanned < max_coalesced_scan) : (scanned += 1) {
        // 长头布局：[pos]=flags, [pos+1..pos+5]=version, [pos+5]=DCID len, [pos+6..]=DCID
        if (datagram.len - pos < 6) return .local;
        const first = datagram[pos];
        if ((first & 0x80) == 0) return .local; // 短头只能位于末尾，不能再向后扫描
        if ((first & 0x40) == 0) return .local;
        const version: u32 = (@as(u32, datagram[pos + 1]) << 24) |
            (@as(u32, datagram[pos + 2]) << 16) |
            (@as(u32, datagram[pos + 3]) << 8) |
            @as(u32, datagram[pos + 4]);
        if (version != quic_version_1) return .local;
        const dcid_len: usize = datagram[pos + 5];
        var p = pos + 6;
        if (dcid_len > datagram.len - p) return .local;
        const dcid_first = if (dcid_len == 0) 0 else datagram[p];
        p += dcid_len;
        const ptype = (first & long_header_type_mask) >> 4;
        if (ptype == long_header_handshake) {
            // Handshake 的 DCID 是服务端签发的 SCID，可直接用于亲和判定。
            if (dcid_len != cid_len) return .local;
            if (total_workers <= 1) return .local;
            const target: usize = dcid_first;
            if (target == self_idx) return .local;
            if (target >= total_workers) return .invalid_target;
            return .{ .forward = target };
        }
        if (ptype == long_header_retry) return .local; // Retry 无 Length 字段，无法继续
        // 跳过 SCID
        if (p >= datagram.len) return .local;
        const scid_len: usize = datagram[p];
        p += 1;
        if (scid_len > datagram.len - p) return .local;
        p += scid_len;
        // Initial 额外携带 Token（varint 长度 + token）
        if (ptype == long_header_initial) {
            const token = readQuicVarInt(datagram, p) orelse return .local;
            p += token.len;
            const token_len: usize = std.math.cast(usize, token.value) orelse return .local;
            if (token_len > datagram.len - p) return .local;
            p += token_len;
        }
        // Length = Packet Number + Payload，下一包从 p + Length 开始
        const len_field = readQuicVarInt(datagram, p) orelse return .local;
        p += len_field.len;
        const payload_len: usize = std.math.cast(usize, len_field.value) orelse return .local;
        if (payload_len > datagram.len - p) return .local;
        const next = p + payload_len;
        if (next <= pos) return .local;
        pos = next;
    }
    return .local;
}

/// 逐包路由：短头与 v1 Handshake 长头按 DCID worker 亲和转发，其余压实为本地前缀；
/// 返回本地包数。
pub fn routeUdpBatch(comptime Net: type, self: anytype, got: usize) usize {
    const total_workers = shared.global_state.workers.len;
    var local_n: usize = 0;
    var short_headers_batch: u64 = 0;
    var wake_targets = std.bit_set.StaticBitSet(max_routable_workers).initEmpty();
    for (self.udp_recv_views[0..got], 0..) |*pkt, pkt_idx| {
        // RX GRO 流水线预取：提前 2 个报文将数据载入 CPU L1 Cache
        if (pkt_idx + 2 < got) {
            const next_data = self.udp_recv_views[pkt_idx + 2].data;
            if (next_data.len > 0) {
                @prefetch(next_data.ptr, .{ .cache = .data, .locality = 3 });
            }
        }
        if (total_workers > 1 and pkt.data.len >= 2) {
            // P3-ROUTING: 基于 QUIC DCID Worker 亲和性路由
            // 1. Short Header：DCID 首字节 = 服务端编码的 worker_id，用于 1-RTT 迁移纠正。
            // 2. Long Header：仅 v1 Handshake 可转发（其 DCID 是服务端签发的 SCID）；
            //    Initial 必须在本核建连，0-RTT/Retry/版本协商一律留在本核。
            const first_byte = pkt.data[0];
            const decision = if ((first_byte & 0x80) == 0) blk: {
                short_headers_batch += 1;
                break :blk decideShortHeaderRoute(pkt.data.len, pkt.data[1], quic_max_cid_len, total_workers, self.cpu_id);
            } else decideLongHeaderRoute(pkt.data, quic_max_cid_len, total_workers, self.cpu_id);
            switch (decision) {
                .local => {},
                .invalid_target => self.path_diag.peer_route_invalid.raw += 1,
                .forward => |target_idx| {
                    const target_worker: @TypeOf(self) = @ptrCast(@alignCast(shared.global_state.workers[target_idx]));
                    if (target_worker.udp_peer_ring) |pr| {
                        if (pr.push(pkt.*)) {
                            if ((first_byte & 0x80) == 0) {
                                self.path_diag.peer_forwarded.raw += 1;
                            } else {
                                self.path_diag.long_header_forwarded.raw += 1;
                            }
                            target_worker.hot.udp_pending.store(true, .release);
                            // 同一批可能多次命中同一目标：合并为批末一次 eventfd 唤醒。
                            wake_targets.set(target_idx);
                            // 已移交目标核：本核既不 ingest 也不 release（目标核负责）。
                            continue;
                        }
                        self.path_diag.peer_push_failed.raw += 1;
                    } else {
                        // 目标 worker 未完成 HTTP/3 初始化：无法移交，回退本地 ingest。
                        self.path_diag.peer_ring_unavailable.raw += 1;
                    }
                },
            }
        }
        // 本地目的包：空包释放，其余压实进 [0..local_n) 待批量 ingest。
        if (pkt.data.len == 0) {
            pkt.release();
            continue;
        }
        if (local_n != pkt_idx) self.udp_recv_views[local_n] = pkt.*;
        local_n += 1;
    }
    // P2 优化：唤醒在批末合并，每个目标 worker 最多一次 eventfd 写。
    if (comptime @hasDecl(Net, "wakeWorker")) {
        var it = wake_targets.iterator(.{});
        while (it.next()) |target_idx| {
            Net.wakeWorker(@intCast(target_idx));
        }
    }
    if (short_headers_batch > 0) {
        self.path_diag.short_header.raw += short_headers_batch;
    }
    return local_n;
}

test "route: DCID affinity decisions cover boundaries" {
    const expect = std.testing.expect;

    // 未收满完整 DCID：不得跨核转发
    try expect(std.meta.eql(@as(UdpRouteTarget, .local), decideShortHeaderRoute(quic_max_cid_len, 3, quic_max_cid_len, 4, 0)));
    try expect(std.meta.eql(@as(UdpRouteTarget, .local), decideShortHeaderRoute(2, 3, quic_max_cid_len, 4, 0)));

    // 收满 DCID 后按首字节转发
    try expect(std.meta.eql(UdpRouteTarget{ .forward = 3 }, decideShortHeaderRoute(quic_max_cid_len + 1, 3, quic_max_cid_len, 4, 0)));

    // 目标即本核 / 单 worker：本地处理
    try expect(std.meta.eql(@as(UdpRouteTarget, .local), decideShortHeaderRoute(9, 0, 8, 4, 0)));
    try expect(std.meta.eql(@as(UdpRouteTarget, .local), decideShortHeaderRoute(9, 3, 8, 1, 0)));

    // 越界目标单独计数，不转发
    try expect(std.meta.eql(@as(UdpRouteTarget, .invalid_target), decideShortHeaderRoute(9, 4, 8, 4, 0)));

    // u8 worker_id 上限边界
    try expect(std.meta.eql(UdpRouteTarget{ .forward = 255 }, decideShortHeaderRoute(9, 255, 8, max_routable_workers, 0)));
    try expect(std.meta.eql(@as(UdpRouteTarget, .invalid_target), decideShortHeaderRoute(9, 255, 8, 4, 0)));
}

test "route: wake targets collapse duplicates" {
    var set = std.bit_set.StaticBitSet(max_routable_workers).initEmpty();
    set.set(3);
    set.set(3);
    set.set(7);
    try std.testing.expectEqual(@as(usize, 2), set.count());
}

const TestLongHeader = struct {
    bytes: [32]u8 = undefined,
    len: usize = 0,

    fn slice(self: *const TestLongHeader) []const u8 {
        return self.bytes[0..self.len];
    }
};

/// 构造测试用长头：flags(1) + version(4) + dcid_len(1) + dcid。
fn makeTestLongHeader(packet_type: u8, version: u32, dcid: []const u8) TestLongHeader {
    var pkt: TestLongHeader = .{};
    const header_len = 6 + dcid.len;
    std.debug.assert(header_len <= pkt.bytes.len);
    pkt.bytes[0] = 0x80 | 0x40 | (packet_type << 4) | 0x01;
    pkt.bytes[1] = @intCast(version >> 24);
    pkt.bytes[2] = @intCast((version >> 16) & 0xff);
    pkt.bytes[3] = @intCast((version >> 8) & 0xff);
    pkt.bytes[4] = @intCast(version & 0xff);
    pkt.bytes[5] = @intCast(dcid.len);
    @memcpy(pkt.bytes[6..header_len], dcid);
    pkt.len = header_len;
    return pkt;
}

test "route: long header forwards only v1 handshake with server CID" {
    const expect = std.testing.expect;
    const dcid = [_]u8{ 3, 1, 2, 3, 4, 5, 6, 7 };

    // v1 Handshake 且 DCID[0]=3 → 转发到 worker 3
    const hs = makeTestLongHeader(2, quic_version_1, &dcid);
    try expect(std.meta.eql(UdpRouteTarget{ .forward = 3 }, decideLongHeaderRoute(hs.slice(), dcid.len, 4, 0)));

    // Initial 必须本核建连；0-RTT / Retry / 版本协商一律本地
    const initial = makeTestLongHeader(0, quic_version_1, &dcid);
    try expect(std.meta.eql(@as(UdpRouteTarget, .local), decideLongHeaderRoute(initial.slice(), dcid.len, 4, 0)));
    const zero_rtt = makeTestLongHeader(1, quic_version_1, &dcid);
    try expect(std.meta.eql(@as(UdpRouteTarget, .local), decideLongHeaderRoute(zero_rtt.slice(), dcid.len, 4, 0)));
    const retry = makeTestLongHeader(3, quic_version_1, &dcid);
    try expect(std.meta.eql(@as(UdpRouteTarget, .local), decideLongHeaderRoute(retry.slice(), dcid.len, 4, 0)));
    const vn = makeTestLongHeader(0, 0, &dcid);
    try expect(std.meta.eql(@as(UdpRouteTarget, .local), decideLongHeaderRoute(vn.slice(), dcid.len, 4, 0)));

    // DCID 长度必须等于服务端签发长度；截断包不转发
    const short_cid = makeTestLongHeader(2, quic_version_1, dcid[0..4]);
    try expect(std.meta.eql(@as(UdpRouteTarget, .local), decideLongHeaderRoute(short_cid.slice(), dcid.len, 4, 0)));
    try expect(std.meta.eql(@as(UdpRouteTarget, .local), decideLongHeaderRoute(hs.slice()[0 .. hs.len - 1], dcid.len, 4, 0)));

    // fixed bit = 0 的非法长头不转发
    var no_fixed = makeTestLongHeader(2, quic_version_1, &dcid);
    no_fixed.bytes[0] &= ~@as(u8, 0x40);
    try expect(std.meta.eql(@as(UdpRouteTarget, .local), decideLongHeaderRoute(no_fixed.slice(), dcid.len, 4, 0)));

    // 目标即本核 / 越界
    try expect(std.meta.eql(@as(UdpRouteTarget, .local), decideLongHeaderRoute(hs.slice(), dcid.len, 4, 3)));
    const bad_dcid = [_]u8{ 9, 0, 0, 0, 0, 0, 0, 0 };
    const bad = makeTestLongHeader(2, quic_version_1, &bad_dcid);
    try expect(std.meta.eql(@as(UdpRouteTarget, .invalid_target), decideLongHeaderRoute(bad.slice(), bad_dcid.len, 4, 0)));
}

test "route: quic varint parses and rejects truncated values" {
    const two = [_]u8{ 0x40, 0x2a };
    const v = readQuicVarInt(&two, 0).?;
    try std.testing.expectEqual(@as(u64, 42), v.value);
    try std.testing.expectEqual(@as(usize, 2), v.len);

    const truncated = [_]u8{0xc0}; // 前缀 3 = 8 字节，但数据不足
    try std.testing.expect(readQuicVarInt(&truncated, 0) == null);
}

/// 追加一个测试用长头包，返回新的结束偏移。
/// Initial 的 Token 与 Length 使用 1 字节 varint（测试值均 < 64）。
fn appendTestCoalescedLong(out: []u8, pos: usize, packet_type: u8, version: u32, dcid: []const u8, token: []const u8, payload_len: usize) usize {
    var p = pos;
    out[p] = 0x80 | 0x40 | (packet_type << 4) | 0x01;
    p += 1;
    out[p] = @intCast(version >> 24);
    out[p + 1] = @intCast((version >> 16) & 0xff);
    out[p + 2] = @intCast((version >> 8) & 0xff);
    out[p + 3] = @intCast(version & 0xff);
    p += 4;
    out[p] = @intCast(dcid.len);
    p += 1;
    @memcpy(out[p..][0..dcid.len], dcid);
    p += dcid.len;
    out[p] = 0; // SCID len = 0
    p += 1;
    if (packet_type == long_header_initial) {
        std.debug.assert(token.len < 64);
        out[p] = @intCast(token.len);
        p += 1;
        @memcpy(out[p..][0..token.len], token);
        p += token.len;
    }
    std.debug.assert(payload_len < 64);
    out[p] = @intCast(payload_len);
    p += 1;
    @memset(out[p..][0..payload_len], 0xab);
    p += payload_len;
    return p;
}

test "route: coalesced datagram routes by later handshake" {
    const expect = std.testing.expect;
    const client_dcid = [_]u8{ 0, 1, 2, 3, 4, 5, 6, 7 };
    const server_dcid = [_]u8{ 3, 1, 2, 3, 4, 5, 6, 7 };
    var buf: [256]u8 = undefined;

    // Initial + Handshake：按 Handshake 的 DCID 转发
    var n = appendTestCoalescedLong(&buf, 0, long_header_initial, quic_version_1, &client_dcid, "", 4);
    n = appendTestCoalescedLong(&buf, n, long_header_handshake, quic_version_1, &server_dcid, "", 4);
    try expect(std.meta.eql(UdpRouteTarget{ .forward = 3 }, decideLongHeaderRoute(buf[0..n], 8, 4, 0)));

    // 0-RTT + Handshake：0-RTT 无 token，可继续扫描
    n = appendTestCoalescedLong(&buf, 0, 1, quic_version_1, &client_dcid, "", 4);
    n = appendTestCoalescedLong(&buf, n, long_header_handshake, quic_version_1, &server_dcid, "", 4);
    try expect(std.meta.eql(UdpRouteTarget{ .forward = 3 }, decideLongHeaderRoute(buf[0..n], 8, 4, 0)));

    // 仅 Initial：客户端 DCID 不可用于亲和
    n = appendTestCoalescedLong(&buf, 0, long_header_initial, quic_version_1, &server_dcid, "", 4);
    try expect(std.meta.eql(@as(UdpRouteTarget, .local), decideLongHeaderRoute(buf[0..n], 8, 4, 0)));

    // Initial 声明长度超过实际数据：放弃扫描
    const initial_end = appendTestCoalescedLong(&buf, 0, long_header_initial, quic_version_1, &client_dcid, "", 4);
    try expect(std.meta.eql(@as(UdpRouteTarget, .local), decideLongHeaderRoute(buf[0 .. initial_end - 2], 8, 4, 0)));

    // 超过合并包扫描上限：第 9 个包不再检查
    var m: usize = 0;
    for (0..max_coalesced_scan) |_| {
        m = appendTestCoalescedLong(&buf, m, long_header_initial, quic_version_1, &client_dcid, "", 4);
    }
    m = appendTestCoalescedLong(&buf, m, long_header_handshake, quic_version_1, &server_dcid, "", 4);
    try expect(std.meta.eql(@as(UdpRouteTarget, .local), decideLongHeaderRoute(buf[0..m], 8, 4, 0)));
}
