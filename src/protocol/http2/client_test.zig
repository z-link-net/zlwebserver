//! HTTP/2 上游客户端单测：请求翻译、响应翻译、流控与 trailers。
const std = @import("std");
const m = @import("client.zig");
const hpack = @import("hpack.zig");
const enc = @import("hpack_encode.zig");

const Client = m.Client;
const PREFACE = m.PREFACE;
const FrameType = m.FrameType;
const Flag = m.Flag;

// ============================================================================
// 测试
// ============================================================================
const testing = std.testing;

const TestFrame = struct { ftype: u8, flags: u8, sid: u32, payload: []const u8 };

fn nextFrame(bytes: []const u8, off: *usize) ?TestFrame {
    if (bytes.len - off.* < 9) return null;
    const h = bytes[off.*..];
    const len: usize = (@as(usize, h[0]) << 16) | (@as(usize, h[1]) << 8) | h[2];
    if (bytes.len - off.* < 9 + len) return null;
    const f = TestFrame{
        .ftype = h[3],
        .flags = h[4],
        .sid = std.mem.readInt(u32, h[5..9], .big) & 0x7fffffff,
        .payload = bytes[off.* + 9 .. off.* + 9 + len],
    };
    off.* += 9 + len;
    return f;
}

fn frameBytes(ftype: u8, flags: u8, sid: u32, payload: []const u8, out: []u8) []const u8 {
    out[0] = @intCast((payload.len >> 16) & 0xFF);
    out[1] = @intCast((payload.len >> 8) & 0xFF);
    out[2] = @intCast(payload.len & 0xFF);
    out[3] = ftype;
    out[4] = flags;
    std.mem.writeInt(u32, out[5..9], sid, .big);
    @memcpy(out[9 .. 9 + payload.len], payload);
    return out[0 .. 9 + payload.len];
}

fn encodeServerHeaders(block: *std.ArrayListUnmanaged(u8), fields: []const enc.Field) !void {
    for (fields) |f| try enc.appendFieldList(block, testing.allocator, f.name, f.value);
}

test "h2 client: GET translated to HEADERS then response back to HTTP/1.1" {
    var c = try Client.init(testing.allocator, "https", "upstream.test:443");
    defer c.deinit();
    const req = "GET /hello HTTP/1.1\r\nHost: upstream.test:443\r\nAccept: */*\r\n\r\n";
    try c.writeRequest(req);

    var off: usize = 0;
    const out = c.pendingOutput();
    try testing.expect(std.mem.startsWith(u8, out, PREFACE));
    off += PREFACE.len;
    const settings = nextFrame(out, &off).?;
    try testing.expectEqual(FrameType.settings, settings.ftype);
    const headers = nextFrame(out, &off).?;
    try testing.expectEqual(FrameType.headers, headers.ftype);
    try testing.expect(headers.flags & Flag.end_headers != 0);
    try testing.expect(headers.flags & Flag.end_stream != 0);
    try testing.expectEqual(@as(u32, 1), headers.sid);

    var decoder = hpack.Decoder.init(testing.allocator);
    defer decoder.reset();
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    decoder.beginRequest(arena.allocator());
    var decoded: [16]hpack.HeaderField = undefined;
    const n = try decoder.decode(headers.payload, &decoded);
    try testing.expectEqual(@as(usize, 5), n);
    try testing.expectEqualStrings(":method", decoded[0].name);
    try testing.expectEqualStrings("GET", decoded[0].value);
    try testing.expectEqualStrings(":scheme", decoded[1].name);
    try testing.expectEqualStrings("https", decoded[1].value);
    try testing.expectEqualStrings(":path", decoded[2].name);
    try testing.expectEqualStrings("/hello", decoded[2].value);
    try testing.expectEqualStrings(":authority", decoded[3].name);
    try testing.expectEqualStrings("upstream.test:443", decoded[3].value);

    var block: std.ArrayListUnmanaged(u8) = .empty;
    defer block.deinit(testing.allocator);
    try encodeServerHeaders(&block, &.{
        .{ .name = ":status", .value = "200" },
        .{ .name = "content-length", .value = "2" },
        .{ .name = "content-type", .value = "text/plain" },
    });
    var fbuf: [512]u8 = undefined;
    var stream: std.ArrayListUnmanaged(u8) = .empty;
    defer stream.deinit(testing.allocator);
    try stream.appendSlice(testing.allocator, frameBytes(FrameType.settings, 0, 0, "", &fbuf));
    try stream.appendSlice(testing.allocator, frameBytes(FrameType.headers, Flag.end_headers, 1, block.items, &fbuf));
    try stream.appendSlice(testing.allocator, frameBytes(FrameType.data, Flag.end_stream, 1, "OK", &fbuf));
    try c.feed(stream.items);

    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\ncontent-length: 2\r\ncontent-type: text/plain\r\nConnection: close\r\n\r\nOK", c.plaintext());
    try testing.expect(c.isFinished());

    // 上游 SETTINGS 必须被 ACK，DATA 触发窗口归还。
    var ack_seen = false;
    var win_seen = false;
    var pos: usize = PREFACE.len;
    while (nextFrame(c.pendingOutput(), &pos)) |f| {
        if (f.ftype == FrameType.settings and f.flags & Flag.ack != 0) ack_seen = true;
        if (f.ftype == FrameType.window_update) win_seen = true;
    }
    try testing.expect(ack_seen);
    try testing.expect(win_seen);
}

test "h2 client: honours peer SETTINGS_MAX_FRAME_SIZE for outbound DATA frames" {
    var c = try Client.init(testing.allocator, "http", "plain.test");
    defer c.deinit();

    // 注入服务端 SETTINGS：MAX_FRAME_SIZE(id=5) = 32768。
    var fbuf: [256]u8 = undefined;
    var stream: std.ArrayListUnmanaged(u8) = .empty;
    defer stream.deinit(testing.allocator);
    const settings_payload = [_]u8{ 0x00, 0x05, 0x00, 0x00, 0x80, 0x00 };
    try stream.appendSlice(testing.allocator, frameBytes(FrameType.settings, 0, 0, &settings_payload, &fbuf));
    try c.feed(stream.items);

    const body_len: usize = 40000;
    var req: std.ArrayListUnmanaged(u8) = .empty;
    defer req.deinit(testing.allocator);
    try req.appendSlice(testing.allocator, "POST /big HTTP/1.1\r\nHost: plain.test\r\nContent-Length: 40000\r\n\r\n");
    try req.appendNTimes(testing.allocator, 'x', body_len);
    try c.writeRequest(req.items);

    var max_data: usize = 0;
    var pos: usize = PREFACE.len;
    while (nextFrame(c.pendingOutput(), &pos)) |f| {
        if (f.ftype == FrameType.data and f.payload.len > max_data) max_data = f.payload.len;
    }
    try testing.expectEqual(@as(usize, 32768), max_data);
}

test "h2 client: no content-length response is framed as chunked with trailers" {
    var c = try Client.init(testing.allocator, "http", "plain.test");
    defer c.deinit();
    try c.writeRequest("GET /x HTTP/1.1\r\nHost: plain.test\r\n\r\n");

    var block: std.ArrayListUnmanaged(u8) = .empty;
    defer block.deinit(testing.allocator);
    try encodeServerHeaders(&block, &.{.{ .name = ":status", .value = "200" }});
    var tblock: std.ArrayListUnmanaged(u8) = .empty;
    defer tblock.deinit(testing.allocator);
    try encodeServerHeaders(&tblock, &.{.{ .name = "grpc-status", .value = "0" }});

    var fbuf: [512]u8 = undefined;
    var stream: std.ArrayListUnmanaged(u8) = .empty;
    defer stream.deinit(testing.allocator);
    try stream.appendSlice(testing.allocator, frameBytes(FrameType.headers, Flag.end_headers, 1, block.items, &fbuf));
    try stream.appendSlice(testing.allocator, frameBytes(FrameType.data, 0, 1, "ab", &fbuf));
    try stream.appendSlice(testing.allocator, frameBytes(FrameType.headers, Flag.end_headers | Flag.end_stream, 1, tblock.items, &fbuf));
    try c.feed(stream.items);

    try testing.expectEqualStrings(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nab\r\n0\r\ngrpc-status: 0\r\n\r\n",
        c.plaintext(),
    );
}

test "h2 client: POST body becomes DATA with END_STREAM" {
    var c = try Client.init(testing.allocator, "http", "plain.test");
    defer c.deinit();
    try c.writeRequest("POST /p HTTP/1.1\r\nHost: plain.test\r\nContent-Length: 4\r\n\r\na");
    try c.writeRequestBody("bcd");

    var off: usize = 0;
    const out = c.pendingOutput();
    off += PREFACE.len;
    _ = nextFrame(out, &off).?; // SETTINGS
    const headers = nextFrame(out, &off).?;
    try testing.expect(headers.flags & Flag.end_stream == 0);
    const d1 = nextFrame(out, &off).?;
    try testing.expectEqual(FrameType.data, d1.ftype);
    try testing.expectEqualStrings("a", d1.payload);
    const d2 = nextFrame(out, &off).?;
    try testing.expectEqual(FrameType.data, d2.ftype);
    try testing.expect(d2.flags & Flag.end_stream != 0);
    try testing.expectEqualStrings("bcd", d2.payload);
    try testing.expect(c.isFinished() == false);
}

test "h2 client: chunked request is decoded into DATA frames" {
    var c = try Client.init(testing.allocator, "http", "plain.test");
    defer c.deinit();
    try c.writeRequest("POST /p HTTP/1.1\r\nHost: plain.test\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhe\r\n3\r\nllo\r\n0\r\n\r\n");

    var off: usize = 0;
    const out = c.pendingOutput();
    off += PREFACE.len;
    _ = nextFrame(out, &off).?;
    const headers = nextFrame(out, &off).?;
    try testing.expect(headers.flags & Flag.end_stream == 0);
    var joined: [64]u8 = undefined;
    var jlen: usize = 0;
    var end_seen = false;
    while (nextFrame(out, &off)) |f| {
        if (f.ftype != FrameType.data) continue;
        if (f.flags & Flag.end_stream != 0) end_seen = true;
        @memcpy(joined[jlen..][0..f.payload.len], f.payload);
        jlen += f.payload.len;
    }
    try testing.expectEqualStrings("hello", joined[0..jlen]);
    try testing.expect(end_seen);
}

test "h2 client: chunked request trailers forwarded as trailing HEADERS" {
    var c = try Client.init(testing.allocator, "http", "plain.test");
    defer c.deinit();
    try c.writeRequest("POST /p HTTP/1.1\r\nHost: plain.test\r\nTransfer-Encoding: chunked\r\nTE: trailers\r\n\r\n" ++
        "2\r\nhe\r\n3\r\nllo\r\n0\r\nX-Trace: abc\r\nX-Done: 1\r\n\r\n");

    var off: usize = PREFACE.len;
    const out = c.pendingOutput();
    _ = nextFrame(out, &off).?; // 客户端 SETTINGS
    const req_headers = nextFrame(out, &off).?;
    try testing.expectEqual(FrameType.headers, req_headers.ftype);
    try testing.expect(req_headers.flags & Flag.end_stream == 0);

    var joined: [64]u8 = undefined;
    var jlen: usize = 0;
    var trailer: ?TestFrame = null;
    while (nextFrame(out, &off)) |f| {
        if (f.ftype == FrameType.data) {
            try testing.expect(f.flags & Flag.end_stream == 0);
            @memcpy(joined[jlen..][0..f.payload.len], f.payload);
            jlen += f.payload.len;
        } else if (f.ftype == FrameType.headers) {
            trailer = f;
        }
    }
    try testing.expectEqualStrings("hello", joined[0..jlen]);
    const t = trailer orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u32, 1), t.sid);
    try testing.expect(t.flags & Flag.end_headers != 0);
    try testing.expect(t.flags & Flag.end_stream != 0);

    var decoder = hpack.Decoder.init(testing.allocator);
    defer decoder.reset();
    var fields: [8]hpack.HeaderField = undefined;
    const n = try decoder.decode(t.payload, &fields);
    try testing.expectEqual(@as(usize, 2), n);
    try testing.expectEqualStrings("x-trace", fields[0].name);
    try testing.expectEqualStrings("abc", fields[0].value);
    try testing.expectEqualStrings("x-done", fields[1].name);
    try testing.expectEqualStrings("1", fields[1].value);
}

test "h2 client: oversized request trailers split into CONTINUATION" {
    var c = try Client.init(testing.allocator, "http", "plain.test");
    defer c.deinit();
    var req: std.ArrayListUnmanaged(u8) = .empty;
    defer req.deinit(testing.allocator);
    try req.appendSlice(testing.allocator, "POST /p HTTP/1.1\r\nHost: plain.test\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\nX-Big: ");
    try req.appendNTimes(testing.allocator, 'z', 20000);
    try req.appendSlice(testing.allocator, "\r\n\r\n");
    try c.writeRequest(req.items);

    var off: usize = PREFACE.len;
    const out = c.pendingOutput();
    _ = nextFrame(out, &off).?; // 客户端 SETTINGS
    _ = nextFrame(out, &off).?; // 请求 HEADERS
    var cont_seen = false;
    var end_stream_on_headers = false;
    var saw_data = false;
    while (nextFrame(out, &off)) |f| {
        if (f.ftype == FrameType.data) saw_data = true;
        if (f.ftype == FrameType.headers and f.flags & Flag.end_stream != 0) end_stream_on_headers = true;
        if (f.ftype == FrameType.continuation) cont_seen = true;
    }
    try testing.expect(saw_data);
    try testing.expect(end_stream_on_headers);
    try testing.expect(cont_seen);
}

test "h2 client: response body beyond content-length is truncated" {
    var c = try Client.init(testing.allocator, "http", "plain.test");
    defer c.deinit();
    try c.writeRequest("GET / HTTP/1.1\r\nHost: plain.test\r\n\r\n");

    var block: std.ArrayListUnmanaged(u8) = .empty;
    defer block.deinit(testing.allocator);
    try encodeServerHeaders(&block, &.{
        .{ .name = ":status", .value = "200" },
        .{ .name = "content-length", .value = "2" },
    });
    var fbuf: [512]u8 = undefined;
    var stream: std.ArrayListUnmanaged(u8) = .empty;
    defer stream.deinit(testing.allocator);
    try stream.appendSlice(testing.allocator, frameBytes(FrameType.headers, Flag.end_headers, 1, block.items, &fbuf));
    try stream.appendSlice(testing.allocator, frameBytes(FrameType.data, Flag.end_stream, 1, "OKEXTRA", &fbuf));
    try c.feed(stream.items);

    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\ncontent-length: 2\r\nConnection: close\r\n\r\nOK", c.plaintext());
}

test "h2 client: conflicting content-length fails closed with 502" {
    var c = try Client.init(testing.allocator, "http", "plain.test");
    defer c.deinit();
    try c.writeRequest("GET / HTTP/1.1\r\nHost: plain.test\r\n\r\n");

    var block: std.ArrayListUnmanaged(u8) = .empty;
    defer block.deinit(testing.allocator);
    try encodeServerHeaders(&block, &.{
        .{ .name = ":status", .value = "200" },
        .{ .name = "content-length", .value = "2" },
        .{ .name = "content-length", .value = "3" },
    });
    var fbuf: [512]u8 = undefined;
    var stream: std.ArrayListUnmanaged(u8) = .empty;
    defer stream.deinit(testing.allocator);
    try stream.appendSlice(testing.allocator, frameBytes(FrameType.headers, Flag.end_headers, 1, block.items, &fbuf));
    try c.feed(stream.items);

    try testing.expect(std.mem.startsWith(u8, c.plaintext(), "HTTP/1.1 502 Bad Gateway"));
    try testing.expect(c.isFinished());
}

test "h2 client: invalid content-length fails closed with 502" {
    var c = try Client.init(testing.allocator, "http", "plain.test");
    defer c.deinit();
    try c.writeRequest("GET / HTTP/1.1\r\nHost: plain.test\r\n\r\n");

    var block: std.ArrayListUnmanaged(u8) = .empty;
    defer block.deinit(testing.allocator);
    try encodeServerHeaders(&block, &.{
        .{ .name = ":status", .value = "200" },
        .{ .name = "content-length", .value = "abc" },
    });
    var fbuf: [512]u8 = undefined;
    var stream: std.ArrayListUnmanaged(u8) = .empty;
    defer stream.deinit(testing.allocator);
    try stream.appendSlice(testing.allocator, frameBytes(FrameType.headers, Flag.end_headers, 1, block.items, &fbuf));
    try c.feed(stream.items);

    try testing.expect(std.mem.startsWith(u8, c.plaintext(), "HTTP/1.1 502 Bad Gateway"));
    try testing.expect(c.isFinished());
}

test "h2 client: response header block split across CONTINUATION" {
    var c = try Client.init(testing.allocator, "http", "plain.test");
    defer c.deinit();
    try c.writeRequest("GET / HTTP/1.1\r\nHost: plain.test\r\n\r\n");

    var block: std.ArrayListUnmanaged(u8) = .empty;
    defer block.deinit(testing.allocator);
    try encodeServerHeaders(&block, &.{
        .{ .name = ":status", .value = "200" },
        .{ .name = "x-long", .value = "v" },
    });
    const mid = block.items.len / 2;
    var fbuf: [512]u8 = undefined;
    var stream: std.ArrayListUnmanaged(u8) = .empty;
    defer stream.deinit(testing.allocator);
    try stream.appendSlice(testing.allocator, frameBytes(FrameType.headers, Flag.end_stream, 1, block.items[0..mid], &fbuf));
    try stream.appendSlice(testing.allocator, frameBytes(FrameType.continuation, Flag.end_headers, 1, block.items[mid..], &fbuf));
    try c.feed(stream.items);
    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\nx-long: v\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n", c.plaintext());
}

test "h2 client: HEAD response suppresses body" {
    var c = try Client.init(testing.allocator, "http", "plain.test");
    defer c.deinit();
    try c.writeRequest("HEAD / HTTP/1.1\r\nHost: plain.test\r\n\r\n");

    var block: std.ArrayListUnmanaged(u8) = .empty;
    defer block.deinit(testing.allocator);
    try encodeServerHeaders(&block, &.{
        .{ .name = ":status", .value = "200" },
        .{ .name = "content-length", .value = "5" },
    });
    var fbuf: [512]u8 = undefined;
    var stream: std.ArrayListUnmanaged(u8) = .empty;
    defer stream.deinit(testing.allocator);
    try stream.appendSlice(testing.allocator, frameBytes(FrameType.headers, Flag.end_headers, 1, block.items, &fbuf));
    try stream.appendSlice(testing.allocator, frameBytes(FrameType.data, Flag.end_stream, 1, "hello", &fbuf));
    try c.feed(stream.items);
    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\ncontent-length: 5\r\nConnection: close\r\n\r\n", c.plaintext());
}

test "h2 client: CRLF in response header fails closed" {
    var c = try Client.init(testing.allocator, "http", "plain.test");
    defer c.deinit();
    try c.writeRequest("GET / HTTP/1.1\r\nHost: plain.test\r\n\r\n");

    var block: std.ArrayListUnmanaged(u8) = .empty;
    defer block.deinit(testing.allocator);
    try encodeServerHeaders(&block, &.{
        .{ .name = ":status", .value = "200" },
        .{ .name = "x-test", .value = "safe\r\nInjected: 1" },
    });
    var fbuf: [512]u8 = undefined;
    var stream: std.ArrayListUnmanaged(u8) = .empty;
    defer stream.deinit(testing.allocator);
    try stream.appendSlice(testing.allocator, frameBytes(FrameType.headers, Flag.end_headers | Flag.end_stream, 1, block.items, &fbuf));
    try c.feed(stream.items);

    const out = c.plaintext();
    try testing.expect(std.mem.startsWith(u8, out, "HTTP/1.1 502 Bad Gateway"));
    try testing.expect(std.mem.indexOf(u8, out, "Injected") == null);
    try testing.expect(c.isFinished());
}

test "h2 client: oversized inbound frame fails closed" {
    var c = try Client.init(testing.allocator, "http", "plain.test");
    defer c.deinit();
    try c.writeRequest("GET / HTTP/1.1\r\nHost: plain.test\r\n\r\n");

    var frame: [9]u8 = undefined;
    const len: usize = 16385; // 大于 RFC 7540 默认 MAX_FRAME_SIZE
    frame[0] = @intCast((len >> 16) & 0xFF);
    frame[1] = @intCast((len >> 8) & 0xFF);
    frame[2] = @intCast(len & 0xFF);
    frame[3] = FrameType.data;
    frame[4] = 0;
    std.mem.writeInt(u32, frame[5..9], 1, .big);
    try c.feed(&frame);

    try testing.expect(std.mem.startsWith(u8, c.plaintext(), "HTTP/1.1 502 Bad Gateway"));
    try testing.expect(c.isFinished());
}

test "h2 client: upstream RST_STREAM mid-body does not fabricate a complete chunked response" {
    var c = try Client.init(testing.allocator, "http", "plain.test");
    defer c.deinit();
    try c.writeRequest("GET /stream HTTP/1.1\r\nHost: plain.test\r\n\r\n");

    var block: std.ArrayListUnmanaged(u8) = .empty;
    defer block.deinit(testing.allocator);
    try encodeServerHeaders(&block, &.{
        .{ .name = ":status", .value = "200" },
    });
    var fbuf: [512]u8 = undefined;
    var stream: std.ArrayListUnmanaged(u8) = .empty;
    defer stream.deinit(testing.allocator);
    try stream.appendSlice(testing.allocator, frameBytes(FrameType.headers, Flag.end_headers, 1, block.items, &fbuf));
    try stream.appendSlice(testing.allocator, frameBytes(FrameType.data, 0, 1, "hello", &fbuf));
    try stream.appendSlice(testing.allocator, frameBytes(FrameType.rst_stream, 0, 1, &.{ 0, 0, 0, 0 }, &fbuf));
    try c.feed(stream.items);

    const out = c.plaintext();
    try testing.expect(std.mem.startsWith(u8, out, "HTTP/1.1 200 OK"));
    try testing.expect(std.mem.indexOf(u8, out, "5\r\nhello\r\n") != null);
    // 截断检测：不得补 chunked 终止块，否则下游会误判为完整响应。
    try testing.expect(std.mem.indexOf(u8, out, "0\r\n\r\n") == null);
    try testing.expect(c.isFinished());
}

test "h2 client: oversized mid-body frame truncates instead of completing chunked response" {
    var c = try Client.init(testing.allocator, "http", "plain.test");
    defer c.deinit();
    try c.writeRequest("GET /stream HTTP/1.1\r\nHost: plain.test\r\n\r\n");

    var block: std.ArrayListUnmanaged(u8) = .empty;
    defer block.deinit(testing.allocator);
    try encodeServerHeaders(&block, &.{
        .{ .name = ":status", .value = "200" },
    });
    var fbuf: [512]u8 = undefined;
    var stream: std.ArrayListUnmanaged(u8) = .empty;
    defer stream.deinit(testing.allocator);
    try stream.appendSlice(testing.allocator, frameBytes(FrameType.headers, Flag.end_headers, 1, block.items, &fbuf));
    try stream.appendSlice(testing.allocator, frameBytes(FrameType.data, 0, 1, "hi", &fbuf));
    // 只给帧头，长度 16385 > 通告的 MAX_FRAME_SIZE，feed 入口即失败收敛。
    const len: usize = 16385;
    var bad: [9]u8 = undefined;
    bad[0] = @intCast((len >> 16) & 0xFF);
    bad[1] = @intCast((len >> 8) & 0xFF);
    bad[2] = @intCast(len & 0xFF);
    bad[3] = FrameType.data;
    bad[4] = 0;
    std.mem.writeInt(u32, bad[5..9], 1, .big);
    try stream.appendSlice(testing.allocator, &bad);
    try c.feed(stream.items);

    const out = c.plaintext();
    try testing.expect(std.mem.startsWith(u8, out, "HTTP/1.1 200 OK"));
    try testing.expect(std.mem.indexOf(u8, out, "2\r\nhi\r\n") != null);
    try testing.expect(std.mem.indexOf(u8, out, "0\r\n\r\n") == null);
    try testing.expect(c.isFinished());
}

test "h2 client: stalled send window bounds queued body" {
    var c = try Client.init(testing.allocator, "http", "plain.test");
    defer c.deinit();
    try c.writeRequest("POST /upload HTTP/1.1\r\nHost: plain.test\r\nContent-Length: 400000\r\n\r\n");
    const body = try testing.allocator.alloc(u8, 400_000);
    defer testing.allocator.free(body);
    @memset(body, 'a');
    try testing.expectError(error.UpstreamBodyBacklog, c.writeRequestBody(body));
    try testing.expect(c.isFinished());
}

test "h2 client: request header names are lowercased for HTTP/2" {
    var c = try Client.init(testing.allocator, "http", "up.test");
    defer c.deinit();
    try c.writeRequest(
        "POST /p HTTP/1.1\r\nHost: up.test\r\nContent-Length: 2\r\nAccept-Encoding: identity\r\n\r\nhi",
    );

    var off: usize = 0;
    const out = c.pendingOutput();
    try testing.expect(std.mem.startsWith(u8, out, PREFACE));
    off += PREFACE.len;
    _ = nextFrame(out, &off).?; // SETTINGS
    const headers = nextFrame(out, &off).?;
    try testing.expectEqual(FrameType.headers, headers.ftype);

    var decoder = hpack.Decoder.init(testing.allocator);
    defer decoder.reset();
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    decoder.beginRequest(arena.allocator());
    var decoded: [16]hpack.HeaderField = undefined;
    const n = try decoder.decode(headers.payload, &decoded);

    var saw_cl = false;
    var saw_ae = false;
    for (decoded[0..n]) |h| {
        for (h.name) |ch| try testing.expect(!std.ascii.isUpper(ch));
        if (std.mem.eql(u8, h.name, "content-length")) saw_cl = true;
        if (std.mem.eql(u8, h.name, "accept-encoding")) saw_ae = true;
    }
    try testing.expect(saw_cl);
    try testing.expect(saw_ae);
}

test "h2 client: H1 websocket upgrade translated to extended CONNECT tunnel" {
    var c = try Client.init(testing.allocator, "http", "plain.test");
    defer c.deinit();
    const req = "GET /chat HTTP/1.1\r\nHost: ws.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" ++
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: echo\r\n\r\n";
    try c.writeRequest(req);

    var off: usize = PREFACE.len;
    const settings = nextFrame(c.pendingOutput(), &off).?;
    try testing.expectEqual(FrameType.settings, settings.ftype);
    const headers = nextFrame(c.pendingOutput(), &off).?;
    try testing.expectEqual(FrameType.headers, headers.ftype);
    try testing.expect(headers.flags & Flag.end_stream == 0);

    var decoder = hpack.Decoder.init(testing.allocator);
    defer decoder.reset();
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    decoder.beginRequest(arena.allocator());
    var decoded: [16]hpack.HeaderField = undefined;
    const n = try decoder.decode(headers.payload, &decoded);
    var saw_method = false;
    var saw_proto = false;
    var saw_path = false;
    var saw_auth = false;
    var saw_sp = false;
    for (decoded[0..n]) |h| {
        if (std.mem.eql(u8, h.name, ":method") and std.mem.eql(u8, h.value, "CONNECT")) saw_method = true;
        if (std.mem.eql(u8, h.name, ":protocol") and std.mem.eql(u8, h.value, "websocket")) saw_proto = true;
        if (std.mem.eql(u8, h.name, ":path") and std.mem.eql(u8, h.value, "/chat")) saw_path = true;
        if (std.mem.eql(u8, h.name, ":authority") and std.mem.eql(u8, h.value, "ws.test")) saw_auth = true;
        if (std.mem.eql(u8, h.name, "sec-websocket-protocol") and std.mem.eql(u8, h.value, "echo")) saw_sp = true;
        try testing.expect(!std.mem.eql(u8, h.name, "sec-websocket-key"));
        try testing.expect(!std.mem.eql(u8, h.name, "upgrade"));
        try testing.expect(!std.mem.eql(u8, h.name, "connection"));
    }
    try testing.expect(saw_method and saw_proto and saw_path and saw_auth and saw_sp);

    // 后续下行字节直接作为隧道 DATA 帧（无 END_STREAM）。
    c.consumeOutput(c.pendingOutput().len);
    try c.writeRequest("PING-0");
    var pos: usize = 0;
    const df = nextFrame(c.pendingOutput(), &pos).?;
    try testing.expectEqual(FrameType.data, df.ftype);
    try testing.expectEqualStrings("PING-0", df.payload);
    try testing.expect(df.flags & Flag.end_stream == 0);

    // 上游 200 + 隧道载荷 → 合成 H1 101（按下游 key 重算 Accept）+ 原始字节。
    var block: std.ArrayListUnmanaged(u8) = .empty;
    defer block.deinit(testing.allocator);
    try encodeServerHeaders(&block, &.{
        .{ .name = ":status", .value = "200" },
        .{ .name = "sec-websocket-protocol", .value = "echo" },
    });
    var fbuf: [512]u8 = undefined;
    var stream: std.ArrayListUnmanaged(u8) = .empty;
    defer stream.deinit(testing.allocator);
    try stream.appendSlice(testing.allocator, frameBytes(FrameType.headers, Flag.end_headers, 1, block.items, &fbuf));
    try stream.appendSlice(testing.allocator, frameBytes(FrameType.data, 0, 1, "PONG-0", &fbuf));
    try stream.appendSlice(testing.allocator, frameBytes(FrameType.data, Flag.end_stream, 1, "PONG-1", &fbuf));
    try c.feed(stream.items);

    const plain = c.plaintext();
    try testing.expect(std.mem.startsWith(u8, plain, "HTTP/1.1 101 Switching Protocols\r\n"));
    try testing.expect(std.mem.indexOf(u8, plain, "Upgrade: websocket\r\n") != null);
    try testing.expect(std.mem.indexOf(u8, plain, "Connection: Upgrade\r\n") != null);
    try testing.expect(std.mem.indexOf(u8, plain, "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n") != null);
    try testing.expect(std.mem.indexOf(u8, plain, "sec-websocket-protocol: echo\r\n") != null);
    try testing.expect(std.mem.endsWith(u8, plain, "\r\n\r\nPONG-0PONG-1"));
    try testing.expect(std.mem.indexOf(u8, plain, "Transfer-Encoding") == null);
    try testing.expect(c.isFinished());
}
