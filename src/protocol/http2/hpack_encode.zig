//! 最小 HPACK 编码器（h2c Upgrade 合成请求、H2 上游客户端请求共用）。
//! 采用 "literal header field without indexing, new name"（0x00 + 名称 + 值），
//! 不使用 Huffman/动态表，因此不改变连接级解码器状态。
const std = @import("std");

/// 普通头字段（名称/值均指向调用方持有的缓冲区）。
pub const Field = struct { name: []const u8, value: []const u8 };

fn appendInt7List(list: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator, value: usize) !void {
    if (value < 127) {
        try list.append(allocator, @intCast(value));
        return;
    }
    try list.append(allocator, 127);
    var rest = value - 127;
    while (rest >= 128) {
        try list.append(allocator, @intCast((rest & 0x7f) | 0x80));
        rest >>= 7;
    }
    try list.append(allocator, @intCast(rest));
}

/// 向动态字节表追加一个 "literal without indexing, new name" 字段。
pub fn appendFieldList(list: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator, name: []const u8, value: []const u8) !void {
    try list.append(allocator, 0x00);
    try appendInt7List(list, allocator, name.len);
    try list.appendSlice(allocator, name);
    try appendInt7List(list, allocator, value.len);
    try list.appendSlice(allocator, value);
}

/// 编码完整 H2 请求头块：伪头在前，普通头随后（调用方已过滤逐跳头）。
pub fn encodeRequestList(
    list: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
    method: []const u8,
    scheme: []const u8,
    path: []const u8,
    authority: []const u8,
    extra: []const Field,
) !void {
    try appendFieldList(list, allocator, ":method", method);
    try appendFieldList(list, allocator, ":scheme", scheme);
    try appendFieldList(list, allocator, ":path", path);
    try appendFieldList(list, allocator, ":authority", authority);
    for (extra) |f| try appendFieldList(list, allocator, f.name, f.value);
}

fn appendInt7(buf: []u8, pos: *usize, value: usize) !void {
    if (value < 127) {
        if (pos.* >= buf.len) return error.NoSpace;
        buf[pos.*] = @intCast(value);
        pos.* += 1;
        return;
    }
    if (pos.* >= buf.len) return error.NoSpace;
    buf[pos.*] = 127;
    pos.* += 1;
    var rest = value - 127;
    while (rest >= 128) {
        if (pos.* >= buf.len) return error.NoSpace;
        buf[pos.*] = @intCast((rest & 0x7f) | 0x80);
        pos.* += 1;
        rest >>= 7;
    }
    if (pos.* >= buf.len) return error.NoSpace;
    buf[pos.*] = @intCast(rest);
    pos.* += 1;
}

fn appendField(buf: []u8, pos: *usize, name: []const u8, value: []const u8) !void {
    if (pos.* >= buf.len) return error.NoSpace;
    buf[pos.*] = 0x00;
    pos.* += 1;
    try appendInt7(buf, pos, name.len);
    if (pos.* + name.len > buf.len) return error.NoSpace;
    @memcpy(buf[pos.*..][0..name.len], name);
    pos.* += name.len;
    try appendInt7(buf, pos, value.len);
    if (pos.* + value.len > buf.len) return error.NoSpace;
    @memcpy(buf[pos.*..][0..value.len], value);
    pos.* += value.len;
}

/// 编码升级请求的 HEADERS 负载（:method/:scheme/:path/:authority）。
pub fn encodeUpgradeRequest(buf: []u8, method: []const u8, path: []const u8, authority: []const u8) !usize {
    var pos: usize = 0;
    try appendField(buf, &pos, ":method", method);
    try appendField(buf, &pos, ":scheme", "http");
    try appendField(buf, &pos, ":path", path);
    try appendField(buf, &pos, ":authority", authority);
    return pos;
}

test "hpack_encode: literal request block decodes to pseudo headers" {
    const hpack = @import("hpack.zig");
    var block: [256]u8 = undefined;
    const len = try encodeUpgradeRequest(&block, "GET", "/up", "example.test");
    var decoder = hpack.Decoder.init(std.testing.allocator);
    defer decoder.reset();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    decoder.beginRequest(arena.allocator());
    var headers: [8]hpack.HeaderField = undefined;
    const n = try decoder.decode(block[0..len], &headers);
    try std.testing.expectEqual(@as(usize, 4), n);
    try std.testing.expectEqualStrings(":method", headers[0].name);
    try std.testing.expectEqualStrings("GET", headers[0].value);
    try std.testing.expectEqualStrings(":authority", headers[3].name);
    try std.testing.expectEqualStrings("example.test", headers[3].value);
}

test "hpack_encode: dynamic request block carries ordinary headers" {
    const hpack = @import("hpack.zig");
    var block: std.ArrayListUnmanaged(u8) = .empty;
    defer block.deinit(std.testing.allocator);
    const extra = [_]Field{
        .{ .name = "content-type", .value = "application/json" },
        .{ .name = "content-length", .value = "2" },
    };
    try encodeRequestList(&block, std.testing.allocator, "POST", "https", "/api", "example.test:443", &extra);

    var decoder = hpack.Decoder.init(std.testing.allocator);
    defer decoder.reset();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    decoder.beginRequest(arena.allocator());
    var headers: [8]hpack.HeaderField = undefined;
    const n = try decoder.decode(block.items, &headers);
    try std.testing.expectEqual(@as(usize, 6), n);
    try std.testing.expectEqualStrings(":method", headers[0].name);
    try std.testing.expectEqualStrings("POST", headers[0].value);
    try std.testing.expectEqualStrings(":scheme", headers[1].name);
    try std.testing.expectEqualStrings("https", headers[1].value);
    try std.testing.expectEqualStrings("content-type", headers[4].name);
    try std.testing.expectEqualStrings("application/json", headers[4].value);
    try std.testing.expectEqualStrings("content-length", headers[5].name);
    try std.testing.expectEqualStrings("2", headers[5].value);
}
