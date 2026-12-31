//! HTTP/2 上游客户端（H1 ↔ H2 翻译，单流请求/响应）。
// ============================================================================
// 面向反向代理桥的上游侧 codec：下游仍是 HTTP/1.1 字节流，本模块把首个请求
// 头翻译成 H2 HEADERS（流 1），请求体翻译成 DATA 帧；上游响应帧翻译回
// HTTP/1.1 响应字节（无 Content-Length 时用 chunked，末尾补 0 块终止）。
//
// 边界（文档同步）：
// - 每条上游连接只服务一个请求；响应头带 `Connection: close`，下游随后关桥。
// - 不做服务端推送；SETTINGS 通告 ENABLE_PUSH=0。
// - 响应 trailers 仅在有 chunked 时透传；否则丢弃（RFC 7230 无 trailers 语义）。
// - 响应按上游 Content-Length 截断溢出字节，避免多余数据被下游当作下一响应。
// - 请求 chunked trailers 以 trailing HEADERS(END_STREAM) 透传，字段名按 HTTP/2 小写化。
// - 上游 RST_STREAM/GOAWAY 中止时不补 chunked 终止块，保证下游可检测截断。
// - 请求/响应发送窗口按 RFC 7540 增量更新；出向帧不超过对端 SETTINGS_MAX_FRAME_SIZE
//   （未通告时取默认 16384）。
// ============================================================================
const std = @import("std");
const hpack = @import("hpack.zig");
const enc = @import("hpack_encode.zig");

pub const PREFACE = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
pub const max_frame_size: usize = 16384; // allow-hardcoded: RFC 7540 默认帧上限
/// RFC 7540 §6.5.2：SETTINGS_MAX_FRAME_SIZE 合法上限 2^24-1。
pub const max_frame_size_limit: usize = 16777215; // allow-hardcoded: RFC 7540 帧上限
pub const max_header_block: usize = 64 * 1024; // allow-hardcoded: H2 头块容量上限
/// RFC 7540 §6.5.2 默认初始窗口。
pub const initial_window: i64 = 65535; // allow-hardcoded: RFC 7540 初始窗口

/// 上游流控停滞时允许暂存的请求体上限；超过即 fail-closed 断桥。
pub const max_pending_body: usize = 256 * 1024; // allow-hardcoded: 回源流控停滞的请求体上限

/// 通告给上游的单流接收窗口（连接级窗口仍是默认初始窗口，按 DATA 归还）。
const advertised_stream_window: u32 = 1 << 20;

pub const FrameType = struct {
    pub const data: u8 = 0x00;
    pub const headers: u8 = 0x01;
    pub const rst_stream: u8 = 0x03;
    pub const settings: u8 = 0x04;
    pub const push_promise: u8 = 0x05;
    pub const ping: u8 = 0x06;
    pub const goaway: u8 = 0x07;
    pub const window_update: u8 = 0x08;
    pub const continuation: u8 = 0x09;
};

pub const Flag = struct {
    pub const end_stream: u8 = 0x01;
    pub const ack: u8 = 0x01;
    pub const end_headers: u8 = 0x04;
    pub const padded: u8 = 0x08;
    pub const priority: u8 = 0x20;
};

const BodyMode = enum { none, length, chunked, tunnel };
const ChunkPhase = enum { size, data, crlf, trailers, done };

pub const Client = struct {
    allocator: std.mem.Allocator,
    scheme: []const u8,
    default_authority: []const u8,
    decoder: hpack.Decoder,
    arena: std.heap.ArenaAllocator,

    in: std.ArrayListUnmanaged(u8) = .empty,
    in_off: usize = 0,
    out: std.ArrayListUnmanaged(u8) = .empty,
    out_off: usize = 0,
    response: std.ArrayListUnmanaged(u8) = .empty,
    response_off: usize = 0,

    req_head: std.ArrayListUnmanaged(u8) = .empty,
    head_done: bool = false,
    body_mode: BodyMode = .none,
    req_remaining: i64 = 0,
    req_sent_end: bool = false,
    chunk_buf: std.ArrayListUnmanaged(u8) = .empty,
    chunk_pos: usize = 0,
    chunk_phase: ChunkPhase = .size,
    chunk_remaining: usize = 0,

    pending_data: std.ArrayListUnmanaged(u8) = .empty,
    pending_off: usize = 0,
    end_after_data: bool = false,
    /// 请求 trailers 的 HPACK 块：待 body 完全发出后作为 trailing HEADERS(END_STREAM) 发送。
    pending_trailers: std.ArrayListUnmanaged(u8) = .empty,
    trailers_pending: bool = false,
    conn_send_window: i64 = initial_window,
    stream_send_window: i64 = initial_window,
    remote_initial_window: i64 = initial_window,
    /// 对端 SETTINGS_MAX_FRAME_SIZE（RFC 7540 §6.5.2，合法区间 [2^14, 2^24-1]）。
    /// 出向 DATA/HEADERS/CONTINUATION 分帧据此放大，避免固定 16384 浪费对端放宽后的上限。
    peer_max_frame_size: usize = max_frame_size,

    hdr_block: std.ArrayListUnmanaged(u8) = .empty,
    hdr_pending: bool = false,
    hdr_end_stream: bool = false,

    resp_head_sent: bool = false,
    resp_chunked: bool = false,
    resp_no_body: bool = false,
    resp_ended: bool = false,
    resp_is_head: bool = false,
    /// 上游声明的 Content-Length 与已向下游写入的 body 字节数（用于截断/溢出防护）。
    resp_content_length: ?usize = null,
    resp_body_written: usize = 0,
    error_state: bool = false,
    /// RFC 8441：H1 下游 Upgrade: websocket 经 H2/H2C 上游扩展 CONNECT 隧道回源。
    ws: bool = false,
    ws_established: bool = false,
    ws_key_buf: [64]u8 = undefined,
    ws_key_len: usize = 0,

    pub fn init(allocator: std.mem.Allocator, scheme: []const u8, default_authority: []const u8) !Client {
        var self = Client{
            .allocator = allocator,
            .scheme = scheme,
            .default_authority = default_authority,
            .decoder = hpack.Decoder.init(allocator),
            .arena = std.heap.ArenaAllocator.init(allocator),
        };
        errdefer self.deinit();
        try self.out.appendSlice(allocator, PREFACE);
        var settings: [12]u8 = undefined;
        // ENABLE_PUSH(2)=0，INITIAL_WINDOW_SIZE(4)=advertised_stream_window。
        std.mem.writeInt(u16, settings[0..2], 2, .big);
        std.mem.writeInt(u32, settings[2..6], 0, .big);
        std.mem.writeInt(u16, settings[6..8], 4, .big);
        std.mem.writeInt(u32, settings[8..12], advertised_stream_window, .big);
        try writeFrame(&self.out, allocator, FrameType.settings, 0, 0, &settings);
        return self;
    }

    pub fn deinit(self: *Client) void {
        self.decoder.reset();
        self.arena.deinit();
        self.in.deinit(self.allocator);
        self.out.deinit(self.allocator);
        self.response.deinit(self.allocator);
        self.req_head.deinit(self.allocator);
        self.chunk_buf.deinit(self.allocator);
        self.pending_data.deinit(self.allocator);
        self.pending_trailers.deinit(self.allocator);
        self.hdr_block.deinit(self.allocator);
    }

    pub fn pendingOutput(self: *const Client) []const u8 {
        return self.out.items[self.out_off..];
    }

    pub fn consumeOutput(self: *Client, n: usize) void {
        self.out_off += @min(n, self.out.items.len - self.out_off);
        if (self.out_off == self.out.items.len) {
            self.out.clearRetainingCapacity();
            self.out_off = 0;
        }
    }

    pub fn plaintext(self: *const Client) []const u8 {
        return self.response.items[self.response_off..];
    }

    pub fn consumePlaintext(self: *Client, n: usize) void {
        self.response_off += @min(n, self.response.items.len - self.response_off);
        if (self.response_off == self.response.items.len) {
            self.response.clearRetainingCapacity();
            self.response_off = 0;
        }
    }

    pub fn isFinished(self: *const Client) bool {
        return self.resp_ended or self.error_state;
    }

    /// 下游 H1 字节入口：头部未齐先缓存，齐了翻译 HEADERS，后续按 body 模式转发。
    pub fn writeRequest(self: *Client, data: []const u8) !void {
        if (self.error_state or self.req_sent_end) return;
        if (self.head_done) return self.writeRequestBody(data);
        try self.req_head.appendSlice(self.allocator, data);
        const end = std.mem.indexOf(u8, self.req_head.items, "\r\n\r\n") orelse return;
        const head = try self.allocator.dupe(u8, self.req_head.items[0..end]);
        defer self.allocator.free(head);
        const rest = try self.allocator.dupe(u8, self.req_head.items[end + 4 ..]);
        defer self.allocator.free(rest);
        self.req_head.clearRetainingCapacity();
        try self.encodeHead(head);
        self.head_done = true;
        if (rest.len > 0) try self.writeRequestBody(rest);
    }

    fn encodeHead(self: *Client, head: []const u8) !void {
        var lines = std.mem.splitSequence(u8, head, "\r\n");
        const request_line = lines.next() orelse return error.MalformedRequest;
        var rl = std.mem.tokenizeScalar(u8, request_line, ' ');
        const method = rl.next() orelse return error.MalformedRequest;
        var target = rl.next() orelse return error.MalformedRequest;
        self.resp_is_head = std.mem.eql(u8, method, "HEAD");

        var names: [64][]const u8 = undefined;
        var values: [64][]const u8 = undefined;
        // H1 头名大小写不敏感，H2 要求全小写（RFC 9113 §8.2.1）；在此统一小写化，
        // 避免下游 H1 请求的 `Content-Length`/`Accept-Encoding` 触发上游协议错误。
        var name_buf: [64][64]u8 = undefined;
        var count: usize = 0;
        var authority: []const u8 = "";
        var content_length: ?usize = null;
        var chunked = false;
        var want_ws = false;
        var ws_version_seen = false;
        var ws_key_slice: []const u8 = "";
        while (lines.next()) |line| {
            if (line.len == 0) continue;
            const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
            const name = std.mem.trim(u8, line[0..colon], " \t");
            const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
            if (std.ascii.eqlIgnoreCase(name, "host")) {
                authority = value;
                continue;
            }
            if (std.ascii.eqlIgnoreCase(name, "upgrade") and std.ascii.eqlIgnoreCase(value, "websocket")) {
                want_ws = true;
                continue;
            }
            if (std.ascii.eqlIgnoreCase(name, "sec-websocket-key")) {
                ws_key_slice = value;
                continue;
            }
            if (std.ascii.eqlIgnoreCase(name, "sec-websocket-version")) ws_version_seen = true;
            if (std.ascii.eqlIgnoreCase(name, "content-length")) {
                content_length = std.fmt.parseUnsigned(usize, value, 10) catch null;
            } else if (std.ascii.eqlIgnoreCase(name, "transfer-encoding")) {
                chunked = std.mem.indexOf(u8, value, "chunked") != null;
            }
            if (isHopHeader(name)) continue;
            if (!validHeaderName(name) or !validHeaderValue(value)) continue;
            if (count < names.len and name.len <= name_buf[0].len) {
                for (name, 0..) |ch, i| name_buf[count][i] = std.ascii.toLower(ch);
                names[count] = name_buf[count][0..name.len];
                values[count] = value;
                count += 1;
            }
        }
        if (authority.len == 0) authority = self.default_authority;
        if (std.mem.startsWith(u8, target, "http://") or std.mem.startsWith(u8, target, "https://")) {
            const scheme_end = std.mem.indexOf(u8, target, "://").? + 3;
            const slash = std.mem.indexOfScalarPos(u8, target, scheme_end, '/') orelse target.len;
            if (authority.len == 0 or std.mem.eql(u8, authority, self.default_authority)) {
                authority = target[scheme_end..slash];
            }
            target = if (slash < target.len) target[slash..] else "/";
        }

        if (want_ws) {
            if (!std.mem.eql(u8, method, "GET") or target.len == 0 or target[0] != '/' or authority.len == 0) {
                return error.MalformedRequest;
            }
            if (ws_key_slice.len > 0 and ws_key_slice.len <= self.ws_key_buf.len) {
                @memcpy(self.ws_key_buf[0..ws_key_slice.len], ws_key_slice);
                self.ws_key_len = ws_key_slice.len;
            }
            var ws_block: std.ArrayListUnmanaged(u8) = .empty;
            defer ws_block.deinit(self.allocator);
            try enc.appendFieldList(&ws_block, self.allocator, ":method", "CONNECT");
            try enc.appendFieldList(&ws_block, self.allocator, ":protocol", "websocket");
            try enc.appendFieldList(&ws_block, self.allocator, ":scheme", self.scheme);
            try enc.appendFieldList(&ws_block, self.allocator, ":path", target);
            try enc.appendFieldList(&ws_block, self.allocator, ":authority", authority);
            for (0..count) |i| {
                try enc.appendFieldList(&ws_block, self.allocator, names[i], values[i]);
            }
            if (!ws_version_seen) {
                try enc.appendFieldList(&ws_block, self.allocator, "sec-websocket-version", "13");
            }
            try writeHeaderBlock(&self.out, self.allocator, 1, ws_block.items, false, self.peer_max_frame_size);
            self.ws = true;
            self.body_mode = .tunnel;
            self.req_remaining = 0;
            self.req_sent_end = false;
            return;
        }

        var fields: [64]enc.Field = undefined;
        for (0..count) |i| fields[i] = .{ .name = names[i], .value = values[i] };
        var block: std.ArrayListUnmanaged(u8) = .empty;
        defer block.deinit(self.allocator);
        try enc.encodeRequestList(&block, self.allocator, method, self.scheme, target, authority, fields[0..count]);

        self.body_mode = if (chunked)
            .chunked
        else if (content_length) |n| if (n > 0) .length else .none else .none;
        self.req_remaining = if (self.body_mode == .length) @intCast(content_length.?) else 0;
        try writeHeaderBlock(&self.out, self.allocator, 1, block.items, self.body_mode == .none, self.peer_max_frame_size);
        if (self.body_mode == .none) self.req_sent_end = true;
        try self.pumpData();
    }

    pub fn writeRequestBody(self: *Client, data: []const u8) !void {
        if (self.error_state or self.req_sent_end) return;
        switch (self.body_mode) {
            .none => {},
            .length => {
                if (self.req_remaining <= 0) return;
                const take: usize = @min(data.len, @as(usize, @intCast(self.req_remaining)));
                const final = take == self.req_remaining;
                try self.queueData(data[0..take], final);
                self.req_remaining -= @intCast(take);
            },
            .chunked => {
                try self.chunk_buf.appendSlice(self.allocator, data);
                try self.pumpChunked();
            },
            .tunnel => {
                try self.queueData(data, false);
            },
        }
    }

    fn pumpChunked(self: *Client) !void {
        while (true) {
            const buf = self.chunk_buf.items[self.chunk_pos..];
            switch (self.chunk_phase) {
                .size => {
                    const eol = std.mem.indexOf(u8, buf, "\r\n") orelse break;
                    const line = buf[0..eol];
                    const semi = std.mem.indexOfScalar(u8, line, ';') orelse line.len;
                    const size = std.fmt.parseUnsigned(usize, line[0..semi], 16) catch {
                        self.error_state = true;
                        return;
                    };
                    self.chunk_pos += eol + 2;
                    if (size == 0) {
                        self.chunk_phase = .trailers;
                    } else {
                        self.chunk_remaining = size;
                        self.chunk_phase = .data;
                    }
                },
                .data => {
                    if (buf.len == 0) break;
                    const take = @min(buf.len, self.chunk_remaining);
                    try self.queueData(buf[0..take], false);
                    self.chunk_pos += take;
                    self.chunk_remaining -= take;
                    if (self.chunk_remaining == 0) self.chunk_phase = .crlf;
                },
                .crlf => {
                    if (buf.len < 2) break;
                    if (buf[0] != '\r' or buf[1] != '\n') {
                        self.error_state = true;
                        return;
                    }
                    self.chunk_pos += 2;
                    self.chunk_phase = .size;
                },
                .trailers => {
                    var trailer_bytes: []const u8 = "";
                    if (buf.len >= 2 and buf[0] == '\r' and buf[1] == '\n') {
                        self.chunk_pos += 2;
                    } else {
                        const end = std.mem.indexOf(u8, buf, "\r\n\r\n") orelse break;
                        trailer_bytes = buf[0..end];
                        self.chunk_pos += end + 4;
                    }
                    self.chunk_phase = .done;
                    if (trailer_bytes.len == 0) {
                        try self.endRequest();
                    } else {
                        try self.beginTrailers(trailer_bytes);
                    }
                    return;
                },
                .done => break,
            }
        }
        if (self.chunk_pos > 0) {
            const rem = self.chunk_buf.items.len - self.chunk_pos;
            std.mem.copyForwards(u8, self.chunk_buf.items[0..rem], self.chunk_buf.items[self.chunk_pos..]);
            self.chunk_buf.shrinkRetainingCapacity(rem);
            self.chunk_pos = 0;
        }
    }

    fn queueData(self: *Client, data: []const u8, end_stream: bool) !void {
        if (data.len > 0) {
            const queued = self.pending_data.items.len - self.pending_off;
            if (queued + data.len > max_pending_body) {
                self.error_state = true;
                return error.UpstreamBodyBacklog;
            }
            try self.pending_data.appendSlice(self.allocator, data);
        }
        if (end_stream) self.end_after_data = true;
        try self.pumpData();
    }

    fn endRequest(self: *Client) !void {
        if (self.req_sent_end) return;
        try self.queueData("", true);
    }

    /// 解析 H1 chunked 请求的 trailer 块并编码为 HPACK；body 全部发出后由 pumpData 发送。
    fn beginTrailers(self: *Client, block: []const u8) !void {
        self.pending_trailers.clearRetainingCapacity();
        var lower: [256]u8 = undefined;
        var it = std.mem.splitSequence(u8, block, "\r\n");
        while (it.next()) |line| {
            if (line.len == 0) continue;
            const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
            const name = std.mem.trim(u8, line[0..colon], " \t");
            const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
            if (name.len == 0 or name.len > lower.len or name[0] == ':') continue;
            if (isHopHeader(name)) continue;
            if (!validHeaderName(name) or !validHeaderValue(value)) {
                self.error_state = true;
                return;
            }
            // HTTP/2 §8.1.2：字段名必须小写。
            for (name, 0..) |ch, i| lower[i] = std.ascii.toLower(ch);
            try enc.appendFieldList(&self.pending_trailers, self.allocator, lower[0..name.len], value);
        }
        self.trailers_pending = true;
        try self.pumpData();
    }

    fn pumpData(self: *Client) !void {
        if (self.req_sent_end) return;
        while (self.pending_data.items.len > self.pending_off) {
            const window = @min(self.conn_send_window, self.stream_send_window);
            if (window <= 0) return;
            const rem = self.pending_data.items[self.pending_off..];
            const take: usize = @min(rem.len, @as(usize, @intCast(window)));
            const n = @min(take, self.peer_max_frame_size);
            const last = self.end_after_data and n == rem.len;
            try writeFrame(&self.out, self.allocator, FrameType.data, if (last) Flag.end_stream else 0, 1, rem[0..n]);
            self.pending_off += n;
            self.conn_send_window -= @intCast(n);
            self.stream_send_window -= @intCast(n);
            if (last) {
                self.req_sent_end = true;
                self.end_after_data = false;
            }
        }
        if (self.pending_off > 0) {
            self.pending_data.clearRetainingCapacity();
            self.pending_off = 0;
        }
        if (self.end_after_data and !self.req_sent_end) {
            try writeFrame(&self.out, self.allocator, FrameType.data, Flag.end_stream, 1, "");
            self.req_sent_end = true;
            self.end_after_data = false;
        }
        // body 已全部发出：以 trailing HEADERS(END_STREAM) 透传请求 trailers。
        // 走 writeHeaderBlock 以便超过对端 MAX_FRAME_SIZE 时正确拆 CONTINUATION。
        if (self.trailers_pending and !self.req_sent_end and self.pending_off >= self.pending_data.items.len) {
            try writeHeaderBlock(&self.out, self.allocator, 1, self.pending_trailers.items, true, self.peer_max_frame_size);
            self.trailers_pending = false;
            self.pending_trailers.clearRetainingCapacity();
            self.req_sent_end = true;
        }
    }

    /// 上游 H2 字节入口：解析帧，控制帧回写 ACK/窗口更新，响应帧翻译为 H1。
    pub fn feed(self: *Client, data: []const u8) !void {
        if (self.error_state) return;
        try self.in.appendSlice(self.allocator, data);
        while (self.in.items.len - self.in_off >= 9) {
            const head = self.in.items[self.in_off..];
            const len: usize = (@as(usize, head[0]) << 16) | (@as(usize, head[1]) << 8) | head[2];
            if (len > max_frame_size) {
                // 对端违反我们通告的帧上限：按 FRAME_SIZE_ERROR 收敛连接，
                // 避免为一条合法性未知的巨帧无限缓存。
                self.in_off = self.in.items.len;
                try self.failConnection();
                return;
            }
            if (self.in.items.len - self.in_off < 9 + len) break;
            const ftype = head[3];
            const flags = head[4];
            const sid = std.mem.readInt(u32, head[5..9], .big) & 0x7fffffff;
            const payload = self.in.items[self.in_off + 9 .. self.in_off + 9 + len];
            self.in_off += 9 + len;
            try self.handleFrame(ftype, flags, sid, payload);
        }
        if (self.in_off == self.in.items.len) {
            self.in.clearRetainingCapacity();
            self.in_off = 0;
        }
    }

    fn failConnection(self: *Client) !void {
        if (self.error_state) return;
        // 与 abortResponse 一致：响应头已发时以截断（不补终止块）结束。
        try self.abortResponse();
    }

    fn handleFrame(self: *Client, ftype: u8, flags: u8, sid: u32, payload: []const u8) !void {
        switch (ftype) {
            FrameType.data => try self.onData(flags, sid, payload),
            FrameType.headers => try self.onHeaders(flags, sid, payload),
            FrameType.continuation => try self.onContinuation(flags, sid, payload),
            FrameType.settings => try self.onSettings(flags, payload),
            FrameType.ping => if (flags & Flag.ack == 0) {
                try writeFrame(&self.out, self.allocator, FrameType.ping, Flag.ack, 0, payload);
            },
            FrameType.window_update => try self.onWindowUpdate(sid, payload),
            FrameType.rst_stream => if (sid == 1) try self.abortResponse(),
            FrameType.goaway => try self.abortResponse(),
            // 我方通告 ENABLE_PUSH=0（RFC 7540 §6.5.2），合规上游不得推送；若仍收到
            // PUSH_PROMISE，承诺的偶号流数据会被 onData/onHeaders 忽略，连接继续。
            FrameType.push_promise => {},
            else => {},
        }
    }

    fn onSettings(self: *Client, flags: u8, payload: []const u8) !void {
        if (flags & Flag.ack == 0) {
            var pos: usize = 0;
            while (pos + 6 <= payload.len) : (pos += 6) {
                const id = std.mem.readInt(u16, payload[pos..][0..2], .big);
                const value = std.mem.readInt(u32, payload[pos + 2 ..][0..4], .big);
                if (id == 4) {
                    const new_window: i64 = value;
                    self.stream_send_window += new_window - self.remote_initial_window;
                    self.remote_initial_window = new_window;
                }
                if (id == 5 and value >= @as(u32, max_frame_size) and value <= @as(u32, max_frame_size_limit)) {
                    // 对端放宽/收紧出向帧上限；非法值忽略（保守，不因设置项中断连接）。
                    self.peer_max_frame_size = @intCast(value);
                }
            }
            try writeFrame(&self.out, self.allocator, FrameType.settings, Flag.ack, 0, "");
            try self.pumpData();
        }
    }

    fn onWindowUpdate(self: *Client, sid: u32, payload: []const u8) !void {
        if (payload.len < 4) return;
        const inc: i64 = std.mem.readInt(u32, payload[0..4], .big) & 0x7fffffff;
        if (sid == 0) {
            self.conn_send_window += inc;
        } else if (sid == 1) {
            self.stream_send_window += inc;
        }
        try self.pumpData();
    }

    fn onData(self: *Client, flags: u8, sid: u32, payload: []const u8) !void {
        if (sid != 1) return;
        var data = payload;
        if (flags & Flag.padded != 0) {
            if (data.len == 0) return;
            const pad = data[0];
            data = data[1..];
            if (pad > data.len) {
                self.error_state = true;
                return;
            }
            data = data[0 .. data.len - pad];
        }
        // 立刻归还接收窗口（连接级 + 流级），避免大响应被默认 64 KiB 卡住。
        if (payload.len > 0) {
            var inc: [4]u8 = undefined;
            std.mem.writeInt(u32, &inc, @intCast(payload.len), .big);
            try writeFrame(&self.out, self.allocator, FrameType.window_update, 0, 0, &inc);
            try writeFrame(&self.out, self.allocator, FrameType.window_update, 0, 1, &inc);
        }
        try self.onResponseData(data);
        if (flags & Flag.end_stream != 0) try self.finishResponse();
    }

    fn onHeaders(self: *Client, flags: u8, sid: u32, payload: []const u8) !void {
        if (sid != 1) return;
        var block = payload;
        if (flags & Flag.padded != 0) {
            if (block.len == 0) return;
            const pad = block[0];
            block = block[1..];
            if (pad > block.len) {
                self.error_state = true;
                return;
            }
            block = block[0 .. block.len - pad];
        }
        if (flags & Flag.priority != 0) {
            if (block.len < 5) {
                self.error_state = true;
                return;
            }
            block = block[5..];
        }
        if (flags & Flag.end_headers != 0) {
            if (self.hdr_pending) return error.UnexpectedHeaders;
            try self.processHeaders(block, flags & Flag.end_stream != 0);
        } else {
            if (self.hdr_pending) return error.UnexpectedHeaders;
            self.hdr_block.clearRetainingCapacity();
            try self.hdr_block.appendSlice(self.allocator, block);
            self.hdr_pending = true;
            self.hdr_end_stream = flags & Flag.end_stream != 0;
        }
    }

    fn onContinuation(self: *Client, flags: u8, sid: u32, payload: []const u8) !void {
        if (sid != 1 or !self.hdr_pending) return;
        if (self.hdr_block.items.len + payload.len > max_header_block) {
            self.error_state = true;
            return;
        }
        try self.hdr_block.appendSlice(self.allocator, payload);
        if (flags & Flag.end_headers != 0) {
            self.hdr_pending = false;
            const end_stream = self.hdr_end_stream;
            const block = try self.allocator.dupe(u8, self.hdr_block.items);
            defer self.allocator.free(block);
            self.hdr_block.clearRetainingCapacity();
            try self.processHeaders(block, end_stream);
        }
    }

    fn processHeaders(self: *Client, block: []const u8, end_stream: bool) !void {
        self.decoder.beginRequest(self.arena.allocator());
        var headers: [128]hpack.HeaderField = undefined;
        const n = self.decoder.decode(block, &headers) catch {
            self.error_state = true;
            try self.emitBadGateway();
            _ = self.arena.reset(.retain_capacity);
            return;
        };
        defer {
            _ = self.arena.reset(.retain_capacity);
        }

        if (!self.resp_head_sent) {
            var status: u16 = 502;
            for (headers[0..n]) |h| {
                if (std.mem.eql(u8, h.name, ":status")) {
                    status = std.fmt.parseUnsigned(u16, h.value, 10) catch 502;
                }
            }
            if (status >= 100 and status < 200 and !(self.ws and status == 101)) return; // 跳过信息性响应
            if (self.ws and (status == 200 or status == 101)) {
                try self.beginWsResponse(headers[0..n]);
                if (end_stream) try self.finishResponse();
                return;
            }
            try self.beginResponse(status, headers[0..n]);
            if (end_stream) try self.finishResponse();
            return;
        }
        if (self.ws_established) {
            if (end_stream) try self.finishResponse();
            return;
        }
        if (!end_stream) return;
        // 已发响应头：这是 trailers。仅 chunked 响应能透传。
        if (self.resp_chunked and !self.resp_no_body) {
            for (headers[0..n]) |h| {
                if (h.name.len > 0 and h.name[0] == ':') continue;
                if (isHopHeader(h.name)) continue;
                if (!validHeaderName(h.name) or !validHeaderValue(h.value)) {
                    self.error_state = true;
                    try self.finishResponse();
                    return;
                }
            }
            try self.response.appendSlice(self.allocator, "0\r\n");
            for (headers[0..n]) |h| {
                if (h.name.len > 0 and h.name[0] == ':') continue;
                if (isHopHeader(h.name)) continue;
                try appendHeaderLine(&self.response, self.allocator, h.name, h.value);
            }
            try self.response.appendSlice(self.allocator, "\r\n");
            self.resp_ended = true;
        } else {
            try self.finishResponse();
        }
    }

    fn beginResponse(self: *Client, status: u16, headers: []const hpack.HeaderField) !void {
        var has_length = false;
        var cl_value: ?usize = null;
        for (headers) |h| {
            if (h.name.len > 0 and h.name[0] == ':') continue;
            if (isHopHeader(h.name)) continue;
            if (!validHeaderName(h.name) or !validHeaderValue(h.value)) {
                self.error_state = true;
                try self.emitBadGateway();
                return;
            }
            if (std.ascii.eqlIgnoreCase(h.name, "content-length")) {
                // 非法或冲突的 Content-Length：fail-closed，避免把歧义长度透传给下游。
                const parsed = std.fmt.parseUnsigned(usize, h.value, 10) catch {
                    self.error_state = true;
                    try self.emitBadGateway();
                    return;
                };
                if (has_length and cl_value.? != parsed) {
                    self.error_state = true;
                    try self.emitBadGateway();
                    return;
                }
                has_length = true;
                cl_value = parsed;
                self.resp_content_length = parsed;
            }
        }
        self.resp_no_body = status == 204 or status == 304 or self.resp_is_head;
        self.resp_chunked = !self.resp_no_body and !has_length;

        const line = std.fmt.allocPrint(self.allocator, "HTTP/1.1 {d} {s}\r\n", .{ status, reasonPhrase(status) }) catch return error.OutOfMemory;
        defer self.allocator.free(line);
        try self.response.appendSlice(self.allocator, line);
        for (headers) |h| {
            if (h.name.len > 0 and h.name[0] == ':') continue;
            if (isHopHeader(h.name)) continue;
            try appendHeaderLine(&self.response, self.allocator, h.name, h.value);
        }
        if (self.resp_chunked) try self.response.appendSlice(self.allocator, "Transfer-Encoding: chunked\r\n");
        try self.response.appendSlice(self.allocator, "Connection: close\r\n\r\n");
        self.resp_head_sent = true;
    }

    /// RFC 8441 隧道建立：上游 200/101 转为 H1 下游期望的 101 握手响应，
    /// 按原下游 Sec-WebSocket-Key 重算 Sec-WebSocket-Accept，并回带子协议。
    fn beginWsResponse(self: *Client, headers: []const hpack.HeaderField) !void {
        var accept_buf: [32]u8 = undefined;
        var accept_len: usize = 0;
        if (self.ws_key_len > 0) {
            const guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
            var h = std.crypto.hash.Sha1.init(.{});
            h.update(self.ws_key_buf[0..self.ws_key_len]);
            h.update(guid);
            var digest: [20]u8 = undefined;
            h.final(&digest);
            const encoded = std.base64.standard.Encoder.encode(&accept_buf, &digest);
            accept_len = encoded.len;
        }
        try self.response.appendSlice(self.allocator, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n");
        if (accept_len > 0) {
            try self.response.appendSlice(self.allocator, "Sec-WebSocket-Accept: ");
            try self.response.appendSlice(self.allocator, accept_buf[0..accept_len]);
            try self.response.appendSlice(self.allocator, "\r\n");
        }
        for (headers) |h| {
            if (!std.ascii.eqlIgnoreCase(h.name, "sec-websocket-protocol")) continue;
            if (!validHeaderValue(h.value)) continue;
            try appendHeaderLine(&self.response, self.allocator, "sec-websocket-protocol", h.value);
        }
        try self.response.appendSlice(self.allocator, "\r\n");
        self.resp_head_sent = true;
        self.resp_chunked = false;
        self.resp_no_body = false;
        self.ws_established = true;
    }

    fn onResponseData(self: *Client, data: []const u8) !void {
        if (!self.resp_head_sent) {
            self.error_state = true;
            try self.emitBadGateway();
            return;
        }
        if (self.resp_no_body or data.len == 0) return;
        if (self.ws_established) {
            try self.response.appendSlice(self.allocator, data);
            self.resp_body_written += data.len;
            return;
        }
        if (self.resp_chunked) {
            var size_buf: [20]u8 = undefined;
            const size = std.fmt.bufPrint(&size_buf, "{x}\r\n", .{data.len}) catch return error.OutOfMemory;
            try self.response.appendSlice(self.allocator, size);
            try self.response.appendSlice(self.allocator, data);
            try self.response.appendSlice(self.allocator, "\r\n");
        } else {
            // 按上游 Content-Length 截断溢出字节，避免把多余数据当下一响应污染下游。
            var chunk = data;
            if (self.resp_content_length) |want| {
                if (self.resp_body_written >= want) return;
                const remaining = want - self.resp_body_written;
                chunk = data[0..@min(data.len, remaining)];
            }
            try self.response.appendSlice(self.allocator, chunk);
            self.resp_body_written += chunk.len;
        }
    }

    fn finishResponse(self: *Client) !void {
        if (self.resp_ended) return;
        if (!self.resp_head_sent) {
            try self.emitBadGateway();
            return;
        }
        if (self.ws_established) {
            self.resp_ended = true;
            return;
        }
        if (self.resp_chunked and !self.resp_no_body) {
            try self.response.appendSlice(self.allocator, "0\r\n\r\n");
        }
        self.resp_ended = true;
    }

    fn abortResponse(self: *Client) !void {
        if (self.error_state) return;
        self.error_state = true;
        if (self.resp_ended) return;
        if (!self.resp_head_sent) {
            try self.emitBadGateway();
            return;
        }
        // 响应头已发出但上游 RST_STREAM/GOAWAY 中止：不得补 chunked 终止块，
        // 否则下游会把截断响应当作完整响应（静默数据损坏）。直接结束，由
        // 桥接层关闭连接，让下游按 chunked 不完整检测到截断。
        self.resp_ended = true;
    }

    fn emitBadGateway(self: *Client) !void {
        if (self.resp_head_sent or self.resp_ended) return;
        try self.response.appendSlice(self.allocator, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 11\r\nConnection: close\r\n\r\nBad Gateway");
        self.resp_head_sent = true;
        self.resp_ended = true;
    }
};

pub fn writeFrame(out: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator, ftype: u8, flags: u8, sid: u32, payload: []const u8) !void {
    if (payload.len > 0xFFFFFF) return error.FrameTooLarge;
    var head: [9]u8 = undefined;
    head[0] = @intCast((payload.len >> 16) & 0xFF);
    head[1] = @intCast((payload.len >> 8) & 0xFF);
    head[2] = @intCast(payload.len & 0xFF);
    head[3] = ftype;
    head[4] = flags;
    std.mem.writeInt(u32, head[5..9], sid & 0x7fffffff, .big);
    try out.appendSlice(allocator, &head);
    try out.appendSlice(allocator, payload);
}

pub fn writeHeaderBlock(out: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator, sid: u32, block: []const u8, end_stream: bool, max_frame: usize) !void {
    var off: usize = 0;
    var first = true;
    while (off < block.len or first) {
        const n = @min(block.len - off, max_frame);
        const last = off + n == block.len;
        var flags: u8 = 0;
        if (last) flags |= Flag.end_headers;
        if (first and end_stream) flags |= Flag.end_stream;
        try writeFrame(out, allocator, if (first) FrameType.headers else FrameType.continuation, flags, sid, block[off .. off + n]);
        off += n;
        first = false;
    }
}

pub fn validHeaderName(name: []const u8) bool {
    if (name.len == 0) return false;
    for (name) |ch| {
        if (ch <= 0x20 or ch >= 0x7f) return false;
        switch (ch) {
            '(', ')', '<', '>', '@', ',', ';', ':', '\\', '"', '/', '[', ']', '?', '=', '{', '}' => return false,
            else => {},
        }
    }
    return true;
}

pub fn validHeaderValue(value: []const u8) bool {
    for (value) |ch| {
        if (ch == 0 or ch == '\r' or ch == '\n') return false;
    }
    return true;
}

pub fn appendHeaderLine(out: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator, name: []const u8, value: []const u8) !void {
    if (!validHeaderName(name) or !validHeaderValue(value)) return error.InvalidResponseHeader;
    try out.appendSlice(allocator, name);
    try out.appendSlice(allocator, ": ");
    try out.appendSlice(allocator, value);
    try out.appendSlice(allocator, "\r\n");
}

pub fn isHopHeader(name: []const u8) bool {
    const hop = [_][]const u8{
        "connection",          "keep-alive",        "proxy-connection", "proxy-authenticate",
        "proxy-authorization", "transfer-encoding", "upgrade",          "te",
        "trailer",             "expect",            "http2-settings",
    };
    for (hop) |h| {
        if (std.ascii.eqlIgnoreCase(name, h)) return true;
    }
    return false;
}

pub fn reasonPhrase(status: u16) []const u8 {
    return switch (status) {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        else => "OK",
    };
}
