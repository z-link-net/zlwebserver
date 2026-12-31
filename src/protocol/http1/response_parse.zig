//! HTTP/1.x 响应增量解析（代理回源方向）。
// ============================================================================
// 上游 H1 响应 → 下游 H2 帧的翻译前置：本模块只做「字节 → 语义事件」，
// 不持有缓冲、不碰 socket，全部切片都指向调用方传入的缓冲区，
// 因此可以零拷贝地把上游数据分帧下发。
//
// 使用约定（背压正确性的关键）：
// - advance() 返回 consumed 表示调用方可以丢弃的字节数；
// - sink.body 返回本次真正接收的字节数，小于给定时 advance 立即返回
//   blocked=true，未接收的字节仍留在调用方缓冲，下轮重试即可；
// - sink.head 返回 false 表示「现在写不下」，此时 consumed 不包含头部字节；
// - until_close 模式只在 eof() 时才发 end，语义对应 `Connection: close`。
// ============================================================================
const std = @import("std");

/// 响应头字段（名称保持上游大小写，转 HPACK 前由调用方小写化）。
pub const Line = struct {
    name: []const u8,
    value: []const u8,
};

/// 单次响应可接受的头字段数上限（与 H2 侧 h2_max_headers 同量级）。
pub const max_header_lines: usize = 128;

pub const Error = error{
    HeadTooLarge,
    TooManyHeaders,
    MalformedStatusLine,
    MalformedHeader,
    ConflictingContentLength,
    TransferEncodingConflict,
    SwitchingProtocols,
    TruncatedBody,
    MalformedChunk,
};

const Mode = enum {
    head,
    fixed,
    chunked_size,
    chunked_data,
    chunked_crlf,
    chunked_trailers,
    until_close,
    done,
};

pub const Parser = struct {
    mode: Mode = .head,
    /// 已发出的响应状态码（0 表示尚未收到最终响应头，仅用于诊断）。
    status: u16 = 0,
    /// 请求方法为 HEAD 时不得等待响应体（RFC 9110 §9.3.2）。
    is_head: bool = false,
    /// 头部与 chunked 分帧行允许的最大字节数。
    max_head_bytes: usize,
    /// fixed / chunked_data 模式下剩余的 body 字节数。
    remaining: usize = 0,

    pub fn init(max_head_bytes: usize) Parser {
        return .{ .max_head_bytes = max_head_bytes };
    }

    pub const Step = struct {
        consumed: usize = 0,
        /// sink 暂时接收不了数据（下游窗口/发送缓冲满），调用方保留余量稍后重试。
        blocked: bool = false,
    };

    /// 推进一步解析。sink 需提供以下方法（comptime duck typing）：
    ///   fn head(self: *Sink, status: u16, lines: []const Line, has_body: bool) bool
    ///   fn body(self: *Sink, data: []const u8) usize
    ///   fn trailers(self: *Sink, lines: []const Line) bool
    ///   fn end(self: *Sink) void
    /// trailers/head 返回 false 表示下游写不下，本函数返回 blocked 且不消费对应字节。
    pub fn advance(self: *Parser, data: []const u8, sink: anytype) Error!Step {
        var off: usize = 0;
        while (true) {
            switch (self.mode) {
                .head => {
                    const head_len = std.mem.indexOf(u8, data[off..], "\r\n\r\n") orelse {
                        if (data.len - off > self.max_head_bytes) return Error.HeadTooLarge;
                        return .{ .consumed = off };
                    };
                    if (head_len + 4 > self.max_head_bytes) return Error.HeadTooLarge;
                    const head = data[off .. off + head_len];
                    const status = try parseStatusLine(head);
                    var lines: [max_header_lines]Line = undefined;
                    const first_eol = std.mem.indexOf(u8, head, "\r\n") orelse head.len;
                    const count = try parseHeaderLines(head[first_eol..], lines[0..]);

                    var content_length: ?usize = null;
                    var saw_te = false;
                    var chunked = false;
                    for (lines[0..count]) |line| {
                        if (std.ascii.eqlIgnoreCase(line.name, "content-length")) {
                            const n = std.fmt.parseUnsigned(usize, line.value, 10) catch return Error.MalformedHeader;
                            if (content_length) |prev| {
                                if (prev != n) return Error.ConflictingContentLength;
                            }
                            content_length = n;
                        } else if (std.ascii.eqlIgnoreCase(line.name, "transfer-encoding")) {
                            saw_te = true;
                            if (containsToken(line.value, "chunked")) chunked = true;
                        }
                    }
                    if (saw_te and content_length != null) return Error.TransferEncodingConflict;

                    if (status >= 100 and status < 200) {
                        // 101 需要协议切换语义，代理不支持；其余 1xx 为临时响应，跳过。
                        if (status == 101) return Error.SwitchingProtocols;
                        off += head_len + 4;
                        continue;
                    }

                    const no_body = self.is_head or status == 204 or status == 304 or
                        (content_length != null and content_length.? == 0 and !chunked);
                    if (!sink.head(status, lines[0..count], !no_body)) {
                        return .{ .consumed = off, .blocked = true };
                    }
                    self.status = status;
                    off += head_len + 4;
                    if (no_body) {
                        self.mode = .done;
                        sink.end();
                        return .{ .consumed = off };
                    }
                    if (chunked) {
                        self.mode = .chunked_size;
                    } else if (content_length) |n| {
                        self.remaining = n;
                        self.mode = .fixed;
                    } else {
                        self.mode = .until_close;
                    }
                },
                .fixed => {
                    if (self.remaining == 0) {
                        self.mode = .done;
                        sink.end();
                        continue;
                    }
                    const avail = data.len - off;
                    if (avail == 0) return .{ .consumed = off };
                    const n = @min(avail, self.remaining);
                    const accepted = sink.body(data[off .. off + n]);
                    if (accepted > n) return Error.MalformedChunk;
                    off += accepted;
                    self.remaining -= accepted;
                    if (accepted < n) return .{ .consumed = off, .blocked = true };
                    if (self.remaining == 0) {
                        self.mode = .done;
                        sink.end();
                    }
                },
                .chunked_size => {
                    const nl = std.mem.indexOf(u8, data[off..], "\r\n") orelse {
                        if (data.len - off > self.max_head_bytes) return Error.MalformedChunk;
                        return .{ .consumed = off };
                    };
                    const line = data[off .. off + nl];
                    var size_tok = line;
                    if (std.mem.indexOfScalar(u8, line, ';')) |semi| size_tok = line[0..semi];
                    size_tok = std.mem.trim(u8, size_tok, " \t");
                    if (size_tok.len == 0) return Error.MalformedChunk;
                    const size = std.fmt.parseUnsigned(usize, size_tok, 16) catch return Error.MalformedChunk;
                    off += nl + 2;
                    if (size == 0) {
                        self.mode = .chunked_trailers;
                        continue;
                    }
                    self.remaining = size;
                    self.mode = .chunked_data;
                },
                .chunked_data => {
                    if (self.remaining == 0) {
                        self.mode = .chunked_crlf;
                        continue;
                    }
                    const avail = data.len - off;
                    if (avail == 0) return .{ .consumed = off };
                    const n = @min(avail, self.remaining);
                    const accepted = sink.body(data[off .. off + n]);
                    if (accepted > n) return Error.MalformedChunk;
                    off += accepted;
                    self.remaining -= accepted;
                    if (accepted < n) return .{ .consumed = off, .blocked = true };
                    if (self.remaining == 0) self.mode = .chunked_crlf;
                },
                .chunked_crlf => {
                    if (data.len - off < 2) return .{ .consumed = off };
                    if (data[off] != '\r' or data[off + 1] != '\n') return Error.MalformedChunk;
                    off += 2;
                    self.mode = .chunked_size;
                },
                .chunked_trailers => {
                    // 终止块之后可能紧跟 trailer 段，也可能直接是空行。
                    if (data.len - off >= 2 and data[off] == '\r' and data[off + 1] == '\n') {
                        off += 2;
                        self.mode = .done;
                        sink.end();
                        continue;
                    }
                    const end = std.mem.indexOf(u8, data[off..], "\r\n\r\n") orelse {
                        if (data.len - off > self.max_head_bytes) return Error.HeadTooLarge;
                        return .{ .consumed = off };
                    };
                    var lines: [max_header_lines]Line = undefined;
                    const count = try parseHeaderLines(data[off .. off + end], lines[0..]);
                    // 下游写不下时保留 trailer 字节，下轮整段重试（sink 需幂等）。
                    if (count > 0 and !sink.trailers(lines[0..count])) {
                        return .{ .consumed = off, .blocked = true };
                    }
                    off += end + 4;
                    self.mode = .done;
                    sink.end();
                },
                .until_close => {
                    const avail = data.len - off;
                    if (avail == 0) return .{ .consumed = off };
                    const accepted = sink.body(data[off..]);
                    if (accepted > avail) return Error.MalformedChunk;
                    off += accepted;
                    if (accepted < avail) return .{ .consumed = off, .blocked = true };
                    return .{ .consumed = off };
                },
                .done => return .{ .consumed = off },
            }
        }
    }

    /// 上游 EOF：until_close 正常收尾；其余未完成状态视为截断响应。
    pub fn eof(self: *Parser, sink: anytype) Error!void {
        switch (self.mode) {
            .until_close => {
                self.mode = .done;
                sink.end();
            },
            .done => {},
            else => return Error.TruncatedBody,
        }
    }
};

/// 解析一段头字段文本（调用方已剥离状态行/终止空行），返回字段数。
fn parseHeaderLines(block: []const u8, lines: []Line) Error!usize {
    var count: usize = 0;
    var it = std.mem.splitSequence(u8, block, "\r\n");
    while (it.next()) |line| {
        if (line.len == 0) continue;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse return Error.MalformedHeader;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (name.len == 0) return Error.MalformedHeader;
        if (count >= lines.len) return Error.TooManyHeaders;
        lines[count] = .{ .name = name, .value = value };
        count += 1;
    }
    return count;
}

fn containsToken(value: []const u8, token: []const u8) bool {
    var it = std.mem.tokenizeScalar(u8, value, ',');
    while (it.next()) |part| {
        if (std.ascii.eqlIgnoreCase(std.mem.trim(u8, part, " \t"), token)) return true;
    }
    return false;
}

fn parseStatusLine(head: []const u8) Error!u16 {
    const eol = std.mem.indexOf(u8, head, "\r\n") orelse head.len;
    const line = head[0..eol];
    if (!std.mem.startsWith(u8, line, "HTTP/1.")) return Error.MalformedStatusLine;
    const sp = std.mem.indexOfScalar(u8, line, ' ') orelse return Error.MalformedStatusLine;
    if (line.len < sp + 4) return Error.MalformedStatusLine;
    const code = line[sp + 1 .. sp + 4];
    const status = std.fmt.parseUnsigned(u16, code, 10) catch return Error.MalformedStatusLine;
    if (status < 100 or status > 599) return Error.MalformedStatusLine;
    return status;
}

// ============================================================================
// 测试
// ============================================================================

const TestSink = struct {
    body_buf: [256]u8 = undefined,
    body_len: usize = 0,
    head_calls: usize = 0,
    end_calls: usize = 0,
    status: u16 = 0,
    line_count: usize = 0,
    has_body: bool = false,
    /// 单次 body 回调最多接收的字节数（模拟下游窗口不足）。
    accept_cap: usize = std.math.maxInt(usize),
    /// head 回调是否可用（模拟下游发送缓冲满）。
    head_ok: bool = true,
    /// trailers 回调是否可用（模拟下游窗口/缓冲不足）。
    trailers_ok: bool = true,
    trailers_calls: usize = 0,
    trailer_count: usize = 0,
    trailer_buf: [128]u8 = undefined,
    trailer_len: usize = 0,

    pub fn head(self: *TestSink, status: u16, lines: []const Line, has_body: bool) bool {
        self.head_calls += 1;
        self.status = status;
        self.line_count = lines.len;
        self.has_body = has_body;
        return self.head_ok;
    }

    pub fn body(self: *TestSink, data: []const u8) usize {
        const n = @min(@min(data.len, self.accept_cap), self.body_buf.len - self.body_len);
        @memcpy(self.body_buf[self.body_len .. self.body_len + n], data[0..n]);
        self.body_len += n;
        return n;
    }

    pub fn trailers(self: *TestSink, lines: []const Line) bool {
        self.trailers_calls += 1;
        if (!self.trailers_ok) return false;
        self.trailer_count = lines.len;
        for (lines) |line| {
            const need = line.name.len + 2 + line.value.len + 2;
            if (self.trailer_len + need > self.trailer_buf.len) break;
            @memcpy(self.trailer_buf[self.trailer_len..][0..line.name.len], line.name);
            self.trailer_len += line.name.len;
            self.trailer_buf[self.trailer_len] = ':';
            self.trailer_buf[self.trailer_len + 1] = ' ';
            self.trailer_len += 2;
            @memcpy(self.trailer_buf[self.trailer_len..][0..line.value.len], line.value);
            self.trailer_len += line.value.len;
            self.trailer_buf[self.trailer_len] = '\r';
            self.trailer_buf[self.trailer_len + 1] = '\n';
            self.trailer_len += 2;
        }
        return true;
    }

    pub fn end(self: *TestSink) void {
        self.end_calls += 1;
    }

    pub fn collected(self: *const TestSink) []const u8 {
        return self.body_buf[0..self.body_len];
    }

    pub fn collectedTrailers(self: *const TestSink) []const u8 {
        return self.trailer_buf[0..self.trailer_len];
    }
};

test "response_parse: content-length body emits head/body/end once" {
    var parser = Parser.init(4096);
    var sink = TestSink{};
    const input = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello";
    const step = try parser.advance(input, &sink);
    try std.testing.expectEqual(input.len, step.consumed);
    try std.testing.expectEqual(@as(usize, 1), sink.head_calls);
    try std.testing.expectEqual(@as(u16, 200), sink.status);
    try std.testing.expectEqual(@as(usize, 2), sink.line_count);
    try std.testing.expect(sink.has_body);
    try std.testing.expectEqualStrings("hello", sink.collected());
    try std.testing.expectEqual(@as(usize, 1), sink.end_calls);
}

test "response_parse: chunked body decodes sizes and extensions" {
    var parser = Parser.init(4096);
    var sink = TestSink{};
    const input = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4;ext=1\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
    const step = try parser.advance(input, &sink);
    try std.testing.expectEqual(input.len, step.consumed);
    try std.testing.expectEqualStrings("Wikipedia", sink.collected());
    try std.testing.expectEqual(@as(usize, 0), sink.trailers_calls); // 空 trailer 段不产生事件
    try std.testing.expectEqual(@as(usize, 1), sink.end_calls);
}

test "response_parse: chunked trailers are surfaced as an event" {
    var parser = Parser.init(4096);
    var sink = TestSink{};
    const input = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" ++
        "2\r\nok\r\n0\r\nX-Trailer: 1\r\nX-Second: 2\r\n\r\n";
    const step = try parser.advance(input, &sink);
    try std.testing.expectEqual(input.len, step.consumed);
    try std.testing.expectEqualStrings("ok", sink.collected());
    try std.testing.expectEqual(@as(usize, 1), sink.trailers_calls);
    try std.testing.expectEqual(@as(usize, 2), sink.trailer_count);
    try std.testing.expectEqualStrings("X-Trailer: 1\r\nX-Second: 2\r\n", sink.collectedTrailers());
    try std.testing.expectEqual(@as(usize, 1), sink.end_calls);
}

test "response_parse: trailer delivery honours downstream backpressure" {
    var parser = Parser.init(4096);
    var sink = TestSink{ .trailers_ok = false };
    const input = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Trailer: 1\r\n\r\n";
    const step = try parser.advance(input, &sink);
    try std.testing.expect(step.blocked);
    try std.testing.expectEqual(@as(usize, 1), sink.trailers_calls);
    try std.testing.expectEqual(@as(usize, 0), sink.end_calls);
    // 头部与终止块已消费，trailer 段保留待重试。
    const head_len = std.mem.indexOf(u8, input, "\r\n\r\n").? + 4;
    try std.testing.expectEqual(head_len + "0\r\n".len, step.consumed);

    sink.trailers_ok = true;
    const rest = input[step.consumed..];
    const retry = try parser.advance(rest, &sink);
    try std.testing.expectEqual(rest.len, retry.consumed);
    try std.testing.expectEqual(@as(usize, 1), sink.trailer_count);
    try std.testing.expectEqual(@as(usize, 1), sink.end_calls);
}

test "response_parse: until-close body ends only on eof" {
    var parser = Parser.init(4096);
    var sink = TestSink{};
    const head = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n";
    _ = try parser.advance(head, &sink);
    const step = try parser.advance("abc", &sink);
    try std.testing.expectEqual(@as(usize, 3), step.consumed);
    try std.testing.expectEqual(@as(usize, 0), sink.end_calls);
    try parser.eof(&sink);
    try std.testing.expectEqualStrings("abc", sink.collected());
    try std.testing.expectEqual(@as(usize, 1), sink.end_calls);
}

test "response_parse: 204 and HEAD responses carry no body" {
    var parser = Parser.init(4096);
    var sink = TestSink{};
    _ = try parser.advance("HTTP/1.1 204 No Content\r\n\r\n", &sink);
    try std.testing.expect(!sink.has_body);
    try std.testing.expectEqual(@as(usize, 1), sink.end_calls);

    var head_parser = Parser.init(4096);
    head_parser.is_head = true;
    var head_sink = TestSink{};
    const head_input = "HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\n";
    const step = try head_parser.advance(head_input, &head_sink);
    try std.testing.expectEqual(head_input.len, step.consumed);
    try std.testing.expect(!head_sink.has_body);
    try std.testing.expectEqual(@as(usize, 1), head_sink.end_calls);
}

test "response_parse: interim 1xx responses are skipped" {
    var parser = Parser.init(4096);
    var sink = TestSink{};
    const input = "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    const step = try parser.advance(input, &sink);
    try std.testing.expectEqual(input.len, step.consumed);
    try std.testing.expectEqual(@as(usize, 1), sink.head_calls);
    try std.testing.expectEqual(@as(u16, 200), sink.status);
}

test "response_parse: smuggling and malformed framing are rejected" {
    var parser = Parser.init(4096);
    var sink = TestSink{};
    try std.testing.expectError(
        Error.TransferEncodingConflict,
        parser.advance("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\nabc", &sink),
    );

    var p2 = Parser.init(4096);
    try std.testing.expectError(
        Error.ConflictingContentLength,
        p2.advance("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabcd", &sink),
    );

    var p3 = Parser.init(16);
    try std.testing.expectError(
        Error.HeadTooLarge,
        p3.advance("HTTP/1.1 200 OK\r\nX-Long: 0123456789abcdefghijklmnop\r\n\r\n", &sink),
    );

    var p4 = Parser.init(4096);
    try std.testing.expectError(Error.SwitchingProtocols, p4.advance("HTTP/1.1 101 Switching Protocols\r\n\r\n", &sink));
}

test "response_parse: partial head waits, blocked body retries without re-emitting head" {
    var parser = Parser.init(4096);
    var sink = TestSink{};
    const step = try parser.advance("HTTP/1.1 200 OK\r\nContent-Le", &sink);
    try std.testing.expectEqual(@as(usize, 0), step.consumed);
    try std.testing.expectEqual(@as(usize, 0), sink.head_calls);

    // 下游只接受 2 字节：头部先发出，body 卡住后返回 blocked。
    sink.accept_cap = 2;
    const head = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n";
    const first = try parser.advance(head ++ "hello", &sink);
    try std.testing.expect(first.blocked);
    try std.testing.expectEqual(@as(usize, head.len + 2), first.consumed);
    try std.testing.expectEqual(@as(usize, 1), sink.head_calls);

    sink.accept_cap = std.math.maxInt(usize);
    const rest = try parser.advance("llo", &sink);
    try std.testing.expectEqual(@as(usize, 3), rest.consumed);
    try std.testing.expectEqualStrings("hello", sink.collected());
    try std.testing.expectEqual(@as(usize, 1), sink.head_calls);
    try std.testing.expectEqual(@as(usize, 1), sink.end_calls);
}

test "response_parse: truncated bodies surface as errors on eof" {
    var parser = Parser.init(4096);
    var sink = TestSink{};
    _ = try parser.advance("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab", &sink);
    try std.testing.expectError(Error.TruncatedBody, parser.eof(&sink));

    var chunked = Parser.init(4096);
    var chunk_sink = TestSink{};
    _ = try chunked.advance("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWi", &chunk_sink);
    try std.testing.expectError(Error.TruncatedBody, chunked.eof(&chunk_sink));
}

test "response_parse: head refused by downstream keeps bytes unconsumed" {
    var parser = Parser.init(4096);
    var sink = TestSink{ .head_ok = false };
    const input = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    const step = try parser.advance(input, &sink);
    try std.testing.expect(step.blocked);
    try std.testing.expectEqual(@as(usize, 0), step.consumed);
    try std.testing.expectEqual(@as(usize, 0), sink.body_len);

    sink.head_ok = true;
    const retry = try parser.advance(input, &sink);
    try std.testing.expectEqual(input.len, retry.consumed);
    try std.testing.expectEqualStrings("ok", sink.collected());
}
