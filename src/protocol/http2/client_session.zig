//! HTTP/2 上游多流客户端会话（连接级复用）。
// ============================================================================
// 与 client.zig（单流、一条上游连接只服务一个请求）的分工：
// - 本模块把一条上游连接建模成最多 max_streams 条并发流的复用器，流 ID 奇数递增；
// - HPACK 解码器（动态表）是连接级状态（RFC 7541 §2.3.2），全程共享一个实例；
// - 每条流各自持有 H1 请求发送进度与 H1 响应字节缓冲，调用方按流拉取；
// - 接收窗口按流延迟归还：只有调用方消费了响应字节才发 WINDOW_UPDATE，
//   下游变慢时上游被流控自然限速（缓冲上限 ≈ 通告的流窗口），不会无界膨胀。
//
// 字节模型（与 client.zig 一致，便于复用 resp_parse 那套 H1 语义解析）：
//   入向：H1 请求字节（含 body）→ HEADERS/DATA；
//   出向：H2 HEADERS/DATA → H1 响应字节（无 Content-Length 时用 chunked，
//        trailers 透传；RST_STREAM/GOAWAY 中止时不补 chunked 终止块）。
// ============================================================================
const std = @import("std");
const hpack = @import("hpack.zig");
const enc = @import("hpack_encode.zig");
const client = @import("client.zig");

/// 单连接并发流槽上限（与下游 h2_max_streams 同量级）。
pub const max_streams: usize = 64;
/// 单条流可暂存 H1 响应字节上限：256 KiB 通告窗口 + 一帧余量。
pub const max_response_bytes: usize = 288 * 1024; // allow-hardcoded: 256KiB 窗口 + 32KiB 余量
/// 通告给上游的单流接收窗口。
const advertised_stream_window: u32 = 262144; // allow-hardcoded: 单流接收窗口 256KiB
/// 消费侧归还窗口的最小增量（与 RFC 7540 默认帧上限同量级）。
const window_ack_threshold: u32 = 16384; // allow-hardcoded: RFC 7540 默认帧上限
/// 连接级窗口归还的批处理阈值。逐帧归还会产生 13 字节小帧：
/// 它与下一次请求的 HEADERS 小帧会被 Nagle/延迟 ACK 串行拖住（实测 ~40ms/请求）。
const conn_window_ack_threshold: u32 = 32768; // allow-hardcoded: 32KiB 批处理阈值
/// 会话初始连接级接收窗口上限（通过一次 WINDOW_UPDATE 提升）。
const conn_window_target: u32 = 1048576; // allow-hardcoded: 1MiB 连接级接收窗口
/// 流关闭后保留的响应缓冲容量上限（超过即释放，避免长连接内存滞留）。
const keep_response_capacity: usize = 32768; // allow-hardcoded: 32KiB 缓冲复用阈值

const max_request_headers: usize = 64;
const max_request_name_len: usize = 96;
const max_response_headers: usize = 128;
/// RFC 7540 §7：CANCEL（下游关闭流时停止上游传输）。
const err_cancel: u32 = 0x7;

const Stream = struct {
    active: bool = false,
    id: u32 = 0,
    /// 调用方绑定数据（worker 侧解释，通常是 H2 代理 Link）。
    user: ?*anyopaque = null,
    /// 完整 H1 请求字节（含 body），所有权随 openStream 成功转移。
    req: []u8 = &.{},
    body_off: usize = 0,
    body_end: usize = 0,
    /// 已写入 DATA 帧的 body 字节数。
    sent: usize = 0,
    sent_end: bool = false,
    /// 请求 trailers 的 HPACK 块（chunked 请求解析所得）：body 发完后作为
    /// trailing HEADERS(END_STREAM) 发送并释放。
    trailers: []u8 = &.{},
    /// RFC 8441 扩展 CONNECT 隧道流（WebSocket over H2）。
    ws: bool = false,
    /// 上游已返回 2xx 隧道建立响应（已向下游输出合成的 H1 101 头）。
    ws_established: bool = false,
    /// 请求方法为 HEAD：响应不得等待 body（RFC 9110 §9.3.2）。
    is_head: bool = false,
    send_window: i64 = client.initial_window,
    /// H1 响应字节（已翻译）与消费进度。
    resp: std.ArrayListUnmanaged(u8) = .empty,
    resp_off: usize = 0,
    resp_head_sent: bool = false,
    resp_chunked: bool = false,
    resp_no_body: bool = false,
    resp_ended: bool = false,
    resp_content_length: ?usize = null,
    resp_body_written: usize = 0,
    /// 已消费但尚未归还的上游接收窗口（按流）。
    rx_unacked: u32 = 0,
    /// 上游中止（RST_STREAM/GOAWAY/协议错误）：缓冲余量按截断语义收尾。
    failed: bool = false,
};

pub const Session = struct {
    allocator: std.mem.Allocator,
    scheme: []const u8,
    authority: []const u8,
    decoder: hpack.Decoder,
    arena: std.heap.ArenaAllocator,

    out: std.ArrayListUnmanaged(u8) = .empty,
    out_off: usize = 0,
    in: std.ArrayListUnmanaged(u8) = .empty,
    in_off: usize = 0,

    /// 跨 HEADERS/CONTINUATION 的头部块聚合（RFC 7540 §6.10：同流且不得插入帧）。
    hdr_block: std.ArrayListUnmanaged(u8) = .empty,
    hdr_sid: u32 = 0,
    hdr_pending: bool = false,
    hdr_end_stream: bool = false,

    streams: [max_streams]Stream = [_]Stream{.{}} ** max_streams,
    next_id: u32 = 1,
    conn_send_window: i64 = client.initial_window,
    /// 连接级已收未归还的 DATA 字节（批量归还，避免每响应一个小帧）。
    conn_rx_unacked: u32 = 0,
    remote_initial_window: i64 = client.initial_window,
    peer_max_frame_size: usize = client.max_frame_size,
    peer_max_concurrent: u32 = @intCast(max_streams),
    goaway_last_id: u32 = 0,
    goaway: bool = false,
    broken: bool = false,

    pub fn init(allocator: std.mem.Allocator, scheme: []const u8, authority: []const u8) !*Session {
        const self = try allocator.create(Session);
        self.* = .{
            .allocator = allocator,
            .scheme = scheme,
            .authority = authority,
            .decoder = hpack.Decoder.init(allocator),
            .arena = std.heap.ArenaAllocator.init(allocator),
        };
        errdefer self.deinit();
        try self.out.appendSlice(allocator, client.PREFACE);
        var settings: [12]u8 = undefined;
        // ENABLE_PUSH(2)=0，INITIAL_WINDOW_SIZE(4)=advertised_stream_window。
        std.mem.writeInt(u16, settings[0..2], 2, .big);
        std.mem.writeInt(u32, settings[2..6], 0, .big);
        std.mem.writeInt(u16, settings[6..8], 4, .big);
        std.mem.writeInt(u32, settings[8..12], advertised_stream_window, .big);
        try client.writeFrame(&self.out, allocator, client.FrameType.settings, 0, 0, &settings);
        // 连接级窗口只能靠 WINDOW_UPDATE 放大：一次放大到 1 MiB，后续按 32 KiB 批量归还。
        var wu: [4]u8 = undefined;
        std.mem.writeInt(u32, &wu, conn_window_target - client.initial_window, .big);
        try client.writeFrame(&self.out, allocator, client.FrameType.window_update, 0, 0, &wu);
        return self;
    }

    pub fn deinit(self: *Session) void {
        for (&self.streams) |*st| {
            if (st.req.len > 0) self.allocator.free(st.req);
            if (st.trailers.len > 0) self.allocator.free(st.trailers);
            st.resp.deinit(self.allocator);
        }
        self.decoder.reset();
        self.arena.deinit();
        self.in.deinit(self.allocator);
        self.out.deinit(self.allocator);
        self.hdr_block.deinit(self.allocator);
        const allocator = self.allocator;
        allocator.destroy(self);
    }

    // ========================================================================
    // 出向字节
    // ========================================================================
    pub fn pendingOutput(self: *const Session) []const u8 {
        return self.out.items[self.out_off..];
    }

    pub fn consumeOutput(self: *Session, n: usize) void {
        self.out_off += @min(n, self.out.items.len - self.out_off);
        if (self.out_off == self.out.items.len) {
            self.out.clearRetainingCapacity();
            self.out_off = 0;
        }
    }

    // ========================================================================
    // 流生命周期
    // ========================================================================
    pub fn canOpenStream(self: *const Session) bool {
        if (self.broken or self.goaway) return false;
        if (self.next_id > 0x7ffffffe) return false;
        return self.freeSlot() != null and self.activeCount() < self.peer_max_concurrent;
    }

    pub fn activeCount(self: *const Session) usize {
        var n: usize = 0;
        for (self.streams) |st| {
            if (st.active) n += 1;
        }
        return n;
    }

    pub fn closing(self: *const Session) bool {
        return self.broken or self.goaway;
    }

    pub fn isBroken(self: *const Session) bool {
        return self.broken;
    }

    /// 打开一条流并把完整 H1 请求字节翻译成 HEADERS/DATA。
    /// 成功时 req 所有权转移给 Session（流关闭时释放）；失败时调用方仍持有 req。
    pub fn openStream(self: *Session, req: []u8, user: ?*anyopaque) !u32 {
        if (self.broken or self.goaway) return error.SessionClosing;
        if (self.next_id > 0x7ffffffe) return error.SessionClosing;
        if (self.activeCount() >= self.peer_max_concurrent) return error.SessionBusy;
        const slot = self.freeSlot() orelse return error.SessionBusy;
        const st = &self.streams[slot];
        const kept = st.resp;
        const id = self.next_id;
        self.next_id += 2;
        st.* = .{ .active = true, .id = id, .user = user, .resp = kept };
        self.encodeHead(st, req) catch |err| {
            st.* = .{ .resp = kept };
            // 请求格式错误（尚未写帧）只拒绝本次请求；其余失败可能已写入半截帧，
            // 连接状态不可信，按连接级失败收敛。
            if (err != error.MalformedRequest) self.markBroken();
            return err;
        };
        st.req = req;
        self.pumpStream(st) catch |err| {
            self.markBroken();
            return err;
        };
        return id;
    }

    /// 打开 RFC 8441 扩展 CONNECT 隧道流（req 为 H1 Upgrade 请求字节，仅解析其
    /// path/authority/握手头）。流保持开启：后续载荷由 sendWsData 发送 DATA 帧。
    pub fn openWsStream(self: *Session, req: []u8, user: ?*anyopaque) !u32 {
        if (self.broken or self.goaway) return error.SessionClosing;
        if (self.next_id > 0x7ffffffe) return error.SessionClosing;
        if (self.activeCount() >= self.peer_max_concurrent) return error.SessionBusy;
        const slot = self.freeSlot() orelse return error.SessionBusy;
        const st = &self.streams[slot];
        const kept = st.resp;
        const id = self.next_id;
        self.next_id += 2;
        st.* = .{ .active = true, .id = id, .user = user, .resp = kept, .ws = true };
        self.encodeWsHead(st, req) catch |err| {
            st.* = .{ .resp = kept };
            if (err != error.MalformedRequest) self.markBroken();
            return err;
        };
        st.req = req;
        st.body_off = req.len;
        st.body_end = req.len;
        st.sent_end = false;
        return id;
    }

    /// 把 H1 WebSocket Upgrade 请求翻译为扩展 CONNECT 头块：
    /// `:method=CONNECT` + `:protocol=websocket` + `:scheme/:path/:authority`，
    /// 保留 sec-websocket-version/protocol 等握手头（丢弃逐跳头与 H1 握手专用头）。
    fn encodeWsHead(self: *Session, st: *Stream, req: []const u8) !void {
        const head_end = std.mem.indexOf(u8, req, "\r\n\r\n") orelse return error.MalformedRequest;
        const head = req[0..head_end];
        var lines = std.mem.splitSequence(u8, head, "\r\n");
        const request_line = lines.next() orelse return error.MalformedRequest;
        var rl = std.mem.tokenizeScalar(u8, request_line, ' ');
        const method = rl.next() orelse return error.MalformedRequest;
        const target = rl.next() orelse return error.MalformedRequest;
        if (!std.mem.eql(u8, method, "GET") or target.len == 0 or target[0] != '/') return error.MalformedRequest;

        var authority: []const u8 = "";
        var names: [max_request_headers][]const u8 = undefined;
        var values: [max_request_headers][]const u8 = undefined;
        var name_buf: [max_request_headers][max_request_name_len]u8 = undefined;
        var count: usize = 0;
        var version_seen = false;
        while (lines.next()) |line| {
            if (line.len == 0) continue;
            const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
            const name = std.mem.trim(u8, line[0..colon], " \t");
            const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
            if (std.ascii.eqlIgnoreCase(name, "host")) {
                authority = value;
                continue;
            }
            if (std.ascii.eqlIgnoreCase(name, "connection") or std.ascii.eqlIgnoreCase(name, "upgrade") or
                std.ascii.eqlIgnoreCase(name, "sec-websocket-key") or std.ascii.eqlIgnoreCase(name, "sec-websocket-accept"))
            {
                continue;
            }
            if (client.isHopHeader(name)) continue;
            if (!client.validHeaderName(name) or !client.validHeaderValue(value)) continue;
            if (std.ascii.eqlIgnoreCase(name, "sec-websocket-version")) version_seen = true;
            if (count < names.len and name.len <= max_request_name_len) {
                for (name, 0..) |ch, i| name_buf[count][i] = std.ascii.toLower(ch);
                names[count] = name_buf[count][0..name.len];
                values[count] = value;
                count += 1;
            }
        }
        if (authority.len == 0) authority = self.authority;
        if (authority.len == 0) return error.MalformedRequest;

        var block: std.ArrayListUnmanaged(u8) = .empty;
        defer block.deinit(self.allocator);
        try enc.appendFieldList(&block, self.allocator, ":method", "CONNECT");
        try enc.appendFieldList(&block, self.allocator, ":protocol", "websocket");
        try enc.appendFieldList(&block, self.allocator, ":scheme", self.scheme);
        try enc.appendFieldList(&block, self.allocator, ":path", target);
        try enc.appendFieldList(&block, self.allocator, ":authority", authority);
        for (0..count) |i| {
            try enc.appendFieldList(&block, self.allocator, names[i], values[i]);
        }
        if (!version_seen) try enc.appendFieldList(&block, self.allocator, "sec-websocket-version", "13");
        try client.writeHeaderBlock(&self.out, self.allocator, st.id, block.items, false, self.peer_max_frame_size);
        st.is_head = false;
    }

    /// WS 隧道上行：把字节编码为 DATA 帧；返回消费字节数（受限流/连接窗口与帧上限）。
    pub fn sendWsData(self: *Session, sid: u32, data: []const u8) !usize {
        if (self.broken or data.len == 0) return 0;
        const st = self.findStream(sid) orelse return 0;
        if (!st.ws or st.sent_end) return 0;
        var consumed: usize = 0;
        while (consumed < data.len) {
            const window = @min(self.conn_send_window, st.send_window);
            if (window <= 0) break;
            const take: usize = @min(data.len - consumed, @min(@as(usize, @intCast(window)), self.peer_max_frame_size));
            try client.writeFrame(&self.out, self.allocator, client.FrameType.data, 0, st.id, data[consumed..][0..take]);
            consumed += take;
            self.conn_send_window -= @intCast(take);
            st.send_window -= @intCast(take);
        }
        return consumed;
    }

    /// WS 隧道下行半关闭：待发字节清空后向上游流发送 END_STREAM。
    pub fn endWsStream(self: *Session, sid: u32) !void {
        const st = self.findStream(sid) orelse return;
        if (!st.ws or st.sent_end) return;
        try client.writeFrame(&self.out, self.allocator, client.FrameType.data, client.Flag.end_stream, st.id, "");
        st.sent_end = true;
    }

    /// 关闭一条流；响应未结束则向上游发 RST_STREAM(CANCEL) 停止无用传输。
    pub fn closeStream(self: *Session, id: u32) void {
        const st = self.findStream(id) orelse return;
        if (!st.resp_ended and !st.failed and !self.broken) {
            self.writeRstStream(id, err_cancel) catch {
                self.markBroken();
            };
        }
        self.releaseStream(st);
    }

    /// 连接断开：全部在途流按中止语义收尾（不再发帧）。
    pub fn abort(self: *Session) void {
        if (self.broken) return;
        self.broken = true;
        for (&self.streams) |*st| {
            if (st.active) self.abortStream(st);
        }
    }

    // ========================================================================
    // 流状态查询 / 响应消费
    // ========================================================================
    pub fn streamAt(self: *const Session, i: usize) ?u32 {
        if (i >= self.streams.len) return null;
        const st = &self.streams[i];
        if (!st.active) return null;
        return st.id;
    }

    pub fn userOf(self: *const Session, id: u32) ?*anyopaque {
        const st = self.findConst(id) orelse return null;
        return st.user;
    }

    pub fn hasStream(self: *const Session, id: u32) bool {
        return self.findConst(id) != null;
    }

    pub fn responseLen(self: *const Session, id: u32) usize {
        const st = self.findConst(id) orelse return 0;
        return st.resp.items.len - st.resp_off;
    }

    pub fn response(self: *const Session, id: u32) []const u8 {
        const st = self.findConst(id) orelse return "";
        return st.resp.items[st.resp_off..];
    }

    /// 上游已发 END_STREAM（H1 终止块已写入响应缓冲）。
    pub fn ended(self: *const Session, id: u32) bool {
        const st = self.findConst(id) orelse return true;
        return st.resp_ended;
    }

    /// 上游中止（RST_STREAM/GOAWAY/协议错误），余量按截断收尾。
    pub fn failed(self: *const Session, id: u32) bool {
        const st = self.findConst(id) orelse return true;
        return st.failed;
    }

    /// 消费响应明文字节：推进进度并按需归还流级接收窗口。
    pub fn consumeResponse(self: *Session, id: u32, n: usize) void {
        const st = self.findStream(id) orelse return;
        const avail = st.resp.items.len - st.resp_off;
        const take = @min(n, avail);
        if (take == 0) return;
        st.resp_off += take;
        if (st.resp_off == st.resp.items.len) {
            st.resp.clearRetainingCapacity();
            st.resp_off = 0;
        }
        st.rx_unacked += @intCast(take);
        const drained = st.resp.items.len == st.resp_off;
        // 流级窗口只在“还会继续收数据”时归还：响应已结束的流不会再收 DATA，
        // 归还没有意义，反而产生 13 字节小帧——它会与下一次请求的 HEADERS 一起
        // 被 Nagle 拖到对端延迟 ACK（~40ms）后才发出。
        const more_coming = !st.resp_ended and !st.failed;
        if (st.rx_unacked >= window_ack_threshold or (more_coming and drained and st.rx_unacked > 0)) {
            const inc = st.rx_unacked;
            st.rx_unacked = 0;
            self.writeWindowUpdate(id, inc) catch {
                self.markBroken();
            };
        }
    }

    // ========================================================================
    // 入向帧
    // ========================================================================
    pub fn feed(self: *Session, data: []const u8) !void {
        if (self.broken) return;
        try self.in.appendSlice(self.allocator, data);
        while (self.in.items.len - self.in_off >= 9) {
            const head = self.in.items[self.in_off..];
            const len: usize = (@as(usize, head[0]) << 16) | (@as(usize, head[1]) << 8) | head[2];
            if (len > client.max_frame_size) {
                // 对端违反我们通告的帧上限：按 FRAME_SIZE_ERROR 收敛连接。
                self.markBroken();
                return;
            }
            if (self.in.items.len - self.in_off < 9 + len) break;
            const ftype = head[3];
            const flags = head[4];
            const sid = std.mem.readInt(u32, head[5..9], .big) & 0x7fffffff;
            const payload = self.in.items[self.in_off + 9 .. self.in_off + 9 + len];
            self.in_off += 9 + len;
            self.handleFrame(ftype, flags, sid, payload) catch |err| {
                self.markBroken();
                return err;
            };
            if (self.broken) return;
        }
        if (self.in_off == self.in.items.len) {
            self.in.clearRetainingCapacity();
            self.in_off = 0;
        }
    }

    fn handleFrame(self: *Session, ftype: u8, flags: u8, sid: u32, payload: []const u8) !void {
        switch (ftype) {
            client.FrameType.data => try self.onData(flags, sid, payload),
            client.FrameType.headers => try self.onHeaders(flags, sid, payload),
            client.FrameType.continuation => try self.onContinuation(flags, sid, payload),
            client.FrameType.settings => try self.onSettings(flags, payload),
            client.FrameType.ping => if (flags & client.Flag.ack == 0) {
                try client.writeFrame(&self.out, self.allocator, client.FrameType.ping, client.Flag.ack, 0, payload);
            },
            client.FrameType.window_update => try self.onWindowUpdate(sid, payload),
            client.FrameType.rst_stream => if (self.findStream(sid)) |st| self.abortStream(st),
            client.FrameType.goaway => self.onGoaway(sid, payload),
            // 我方通告 ENABLE_PUSH=0：合规上游不得推送，收到也直接忽略。
            client.FrameType.push_promise => {},
            else => {},
        }
    }

    fn onSettings(self: *Session, flags: u8, payload: []const u8) !void {
        if (flags & client.Flag.ack != 0) return;
        var pos: usize = 0;
        while (pos + 6 <= payload.len) : (pos += 6) {
            const id = std.mem.readInt(u16, payload[pos..][0..2], .big);
            const value = std.mem.readInt(u32, payload[pos + 2 ..][0..4], .big);
            switch (id) {
                3 => self.peer_max_concurrent = @min(value, @as(u32, @intCast(max_streams))),
                4 => {
                    const new_window: i64 = value;
                    const delta = new_window - self.remote_initial_window;
                    for (&self.streams) |*st| {
                        if (st.active) st.send_window += delta;
                    }
                    self.remote_initial_window = new_window;
                },
                5 => if (value >= @as(u32, client.max_frame_size) and value <= @as(u32, client.max_frame_size_limit)) {
                    self.peer_max_frame_size = @intCast(value);
                },
                else => {},
            }
        }
        try client.writeFrame(&self.out, self.allocator, client.FrameType.settings, client.Flag.ack, 0, "");
        try self.pumpAll();
    }

    fn onWindowUpdate(self: *Session, sid: u32, payload: []const u8) !void {
        if (payload.len < 4) {
            self.markBroken();
            return;
        }
        const inc: i64 = std.mem.readInt(u32, payload[0..4], .big) & 0x7fffffff;
        if (inc == 0) {
            self.markBroken();
            return;
        }
        if (sid == 0) {
            self.conn_send_window += inc;
        } else if (self.findStream(sid)) |st| {
            st.send_window += inc;
        }
        try self.pumpAll();
    }

    fn onGoaway(self: *Session, last_sid: u32, payload: []const u8) void {
        self.goaway = true;
        self.goaway_last_id = if (payload.len >= 8) std.mem.readInt(u32, payload[0..4], .big) & 0x7fffffff else last_sid;
        // 超出 last_stream_id 的流上游不会处理：按中止收尾（下游可重试其他上游）。
        for (&self.streams) |*st| {
            if (st.active and st.id > self.goaway_last_id) self.abortStream(st);
        }
    }

    fn onData(self: *Session, flags: u8, sid: u32, payload: []const u8) !void {
        // 连接级窗口按批归还：逐帧小 WINDOW_UPDATE 会与后续请求小帧互相拖住。
        if (payload.len > 0) {
            self.conn_rx_unacked +|= @intCast(payload.len);
            if (self.conn_rx_unacked >= conn_window_ack_threshold) {
                const inc = self.conn_rx_unacked;
                self.conn_rx_unacked = 0;
                try self.writeWindowUpdate(0, inc);
            }
        }
        const st = self.findStream(sid) orelse return;
        var data = payload;
        if (flags & client.Flag.padded != 0) {
            if (data.len == 0) {
                self.abortStream(st);
                return;
            }
            const pad = data[0];
            data = data[1..];
            if (pad > data.len) {
                self.abortStream(st);
                return;
            }
            data = data[0 .. data.len - pad];
        }
        if (st.resp.items.len - st.resp_off + data.len > max_response_bytes) {
            // 对端超出通告窗口：流级失败收敛，连接继续服务其他流。
            self.abortStream(st);
            return;
        }
        try self.appendResponseData(st, data);
        if (flags & client.Flag.end_stream != 0) try self.finishResponse(st);
    }

    fn onHeaders(self: *Session, flags: u8, sid: u32, payload: []const u8) !void {
        var block = payload;
        if (flags & client.Flag.padded != 0) {
            if (block.len == 0) {
                self.markBroken();
                return;
            }
            const pad = block[0];
            block = block[1..];
            if (pad > block.len) {
                self.markBroken();
                return;
            }
            block = block[0 .. block.len - pad];
        }
        if (flags & client.Flag.priority != 0) {
            if (block.len < 5) {
                self.markBroken();
                return;
            }
            block = block[5..];
        }
        if (self.hdr_pending) {
            self.markBroken();
            return;
        }
        if (flags & client.Flag.end_headers != 0) {
            try self.processHeaders(sid, block, flags & client.Flag.end_stream != 0);
            return;
        }
        self.hdr_block.clearRetainingCapacity();
        try self.hdr_block.appendSlice(self.allocator, block);
        self.hdr_sid = sid;
        self.hdr_pending = true;
        self.hdr_end_stream = flags & client.Flag.end_stream != 0;
    }

    fn onContinuation(self: *Session, flags: u8, sid: u32, payload: []const u8) !void {
        if (!self.hdr_pending or sid != self.hdr_sid) {
            if (!self.hdr_pending) self.markBroken();
            return;
        }
        if (self.hdr_block.items.len + payload.len > client.max_header_block) {
            self.markBroken();
            return;
        }
        try self.hdr_block.appendSlice(self.allocator, payload);
        if (flags & client.Flag.end_headers == 0) return;
        self.hdr_pending = false;
        const end_stream = self.hdr_end_stream;
        const block = try self.allocator.dupe(u8, self.hdr_block.items);
        defer self.allocator.free(block);
        self.hdr_block.clearRetainingCapacity();
        try self.processHeaders(sid, block, end_stream);
    }

    fn processHeaders(self: *Session, sid: u32, block: []const u8, end_stream: bool) !void {
        // 即使目标流已关闭也必须解码：HPACK 动态表是连接级状态，跳块会失步。
        self.decoder.beginRequest(self.arena.allocator());
        var headers: [max_response_headers]hpack.HeaderField = undefined;
        const n = self.decoder.decode(block, &headers) catch {
            _ = self.arena.reset(.retain_capacity);
            self.markBroken();
            return;
        };
        defer {
            _ = self.arena.reset(.retain_capacity);
        }
        const st = self.findStream(sid) orelse return;

        if (!st.resp_head_sent) {
            var status: u16 = 502;
            for (headers[0..n]) |h| {
                if (std.mem.eql(u8, h.name, ":status")) {
                    status = std.fmt.parseUnsigned(u16, h.value, 10) catch 502;
                }
            }
            if (status >= 100 and status < 200 and !(st.ws and status == 101)) return; // 跳过信息性响应
            if (st.ws and (status == 200 or status == 101)) {
                try self.beginWsResponse(st, headers[0..n]);
                if (end_stream) try self.finishResponse(st);
                return;
            }
            try self.beginResponse(st, status, headers[0..n]);
            if (end_stream) try self.finishResponse(st);
            return;
        }
        if (st.ws_established) {
            if (end_stream) try self.finishResponse(st);
            return;
        }
        if (!end_stream) return;
        // 已发响应头：这是 trailers，仅 chunked 响应有 trailers 语义。
        if (st.resp_chunked and !st.resp_no_body) {
            var valid = true;
            for (headers[0..n]) |h| {
                if (h.name.len > 0 and h.name[0] == ':') continue;
                if (client.isHopHeader(h.name)) continue;
                if (!client.validHeaderName(h.name) or !client.validHeaderValue(h.value)) valid = false;
            }
            if (!valid) {
                self.abortStream(st);
                return;
            }
            try st.resp.appendSlice(self.allocator, "0\r\n");
            for (headers[0..n]) |h| {
                if (h.name.len > 0 and h.name[0] == ':') continue;
                if (client.isHopHeader(h.name)) continue;
                try client.appendHeaderLine(&st.resp, self.allocator, h.name, h.value);
            }
            try st.resp.appendSlice(self.allocator, "\r\n");
            st.resp_ended = true;
            return;
        }
        try self.finishResponse(st);
    }

    fn beginResponse(self: *Session, st: *Stream, status: u16, headers: []const hpack.HeaderField) !void {
        var has_length = false;
        var cl_value: ?usize = null;
        for (headers) |h| {
            if (h.name.len > 0 and h.name[0] == ':') continue;
            if (client.isHopHeader(h.name)) continue;
            if (!client.validHeaderName(h.name) or !client.validHeaderValue(h.value)) {
                self.abortStream(st);
                return;
            }
            if (std.ascii.eqlIgnoreCase(h.name, "content-length")) {
                const parsed = std.fmt.parseUnsigned(usize, h.value, 10) catch {
                    self.abortStream(st);
                    return;
                };
                if (has_length and cl_value.? != parsed) {
                    self.abortStream(st);
                    return;
                }
                has_length = true;
                cl_value = parsed;
                st.resp_content_length = parsed;
            }
        }
        st.resp_no_body = status == 204 or status == 304 or st.is_head;
        st.resp_chunked = !st.resp_no_body and !has_length;

        const line = try std.fmt.allocPrint(self.allocator, "HTTP/1.1 {d} {s}\r\n", .{ status, client.reasonPhrase(status) });
        defer self.allocator.free(line);
        try st.resp.appendSlice(self.allocator, line);
        for (headers) |h| {
            if (h.name.len > 0 and h.name[0] == ':') continue;
            if (client.isHopHeader(h.name)) continue;
            try client.appendHeaderLine(&st.resp, self.allocator, h.name, h.value);
        }
        if (st.resp_chunked) try st.resp.appendSlice(self.allocator, "Transfer-Encoding: chunked\r\n");
        try st.resp.appendSlice(self.allocator, "\r\n");
        st.resp_head_sent = true;
    }

    /// WS 隧道建立响应：上游 2xx（或 101）翻译为 H1 101 头交给下游 h2_proxy 的
    /// WS 握手解析；后续 DATA 负载按原始字节透传（不 chunked）。
    fn beginWsResponse(self: *Session, st: *Stream, headers: []const hpack.HeaderField) !void {
        try st.resp.appendSlice(self.allocator, "HTTP/1.1 101 Switching Protocols\r\n");
        for (headers) |h| {
            if (!std.ascii.eqlIgnoreCase(h.name, "sec-websocket-protocol")) continue;
            if (!client.validHeaderValue(h.value)) continue;
            try client.appendHeaderLine(&st.resp, self.allocator, "sec-websocket-protocol", h.value);
        }
        try st.resp.appendSlice(self.allocator, "\r\n");
        st.resp_head_sent = true;
        st.resp_chunked = false;
        st.resp_no_body = false;
        st.ws_established = true;
    }

    fn appendResponseData(self: *Session, st: *Stream, data: []const u8) !void {
        if (!st.resp_head_sent) {
            self.abortStream(st);
            return;
        }
        if (st.resp_no_body or data.len == 0) return;
        if (st.ws_established) {
            try st.resp.appendSlice(self.allocator, data);
            st.resp_body_written += data.len;
            return;
        }
        if (st.resp_chunked) {
            var size_buf: [20]u8 = undefined;
            const size = std.fmt.bufPrint(&size_buf, "{x}\r\n", .{data.len}) catch return error.OutOfMemory;
            try st.resp.appendSlice(self.allocator, size);
            try st.resp.appendSlice(self.allocator, data);
            try st.resp.appendSlice(self.allocator, "\r\n");
            return;
        }
        // 按上游 Content-Length 截断溢出字节，避免多余数据被下游当作下一响应。
        var chunk = data;
        if (st.resp_content_length) |want| {
            if (st.resp_body_written >= want) return;
            const remaining = want - st.resp_body_written;
            chunk = data[0..@min(data.len, remaining)];
        }
        try st.resp.appendSlice(self.allocator, chunk);
        st.resp_body_written += chunk.len;
    }

    fn finishResponse(self: *Session, st: *Stream) !void {
        if (st.resp_ended) return;
        if (!st.resp_head_sent) {
            try self.emitBadGateway(st);
            return;
        }
        if (st.ws_established) {
            st.resp_ended = true;
            return;
        }
        if (st.resp_chunked and !st.resp_no_body) {
            try st.resp.appendSlice(self.allocator, "0\r\n\r\n");
        }
        st.resp_ended = true;
    }

    fn emitBadGateway(self: *Session, st: *Stream) !void {
        if (st.resp_head_sent or st.resp_ended) return;
        try st.resp.appendSlice(self.allocator, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 11\r\n\r\nBad Gateway");
        st.resp_head_sent = true;
        st.resp_ended = true;
    }

    /// 上游中止：未发响应头时给下游一个确定 502；已发头则不补终止块（截断可检测）。
    fn abortStream(self: *Session, st: *Stream) void {
        if (st.failed) return;
        st.failed = true;
        if (st.resp_ended) return;
        if (!st.resp_head_sent) {
            self.emitBadGateway(st) catch {
                st.resp_ended = true;
            };
        }
        st.resp_ended = true;
    }

    /// 连接级失败：后续所有帧不可信，统一按中止语义收尾。
    fn markBroken(self: *Session) void {
        if (self.broken) return;
        self.abort();
    }

    // ========================================================================
    // 请求侧
    // ========================================================================
    fn encodeHead(self: *Session, st: *Stream, req: []u8) !void {
        const head_end = std.mem.indexOf(u8, req, "\r\n\r\n") orelse return error.MalformedRequest;
        const head = req[0..head_end];
        var lines = std.mem.splitSequence(u8, head, "\r\n");
        const request_line = lines.next() orelse return error.MalformedRequest;
        var rl = std.mem.tokenizeScalar(u8, request_line, ' ');
        const method = rl.next() orelse return error.MalformedRequest;
        const target = rl.next() orelse return error.MalformedRequest;
        if (method.len == 0 or target.len == 0 or target[0] != '/') return error.MalformedRequest;

        const body_start = head_end + 4;
        const raw_body_len = req.len - body_start;
        var authority: []const u8 = "";
        var declared: ?usize = null;
        var chunked = false;
        var names: [max_request_headers][]const u8 = undefined;
        var values: [max_request_headers][]const u8 = undefined;
        var name_buf: [max_request_headers][max_request_name_len]u8 = undefined;
        var count: usize = 0;
        while (lines.next()) |line| {
            if (line.len == 0) continue;
            const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
            const name = std.mem.trim(u8, line[0..colon], " \t");
            const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
            if (std.ascii.eqlIgnoreCase(name, "host")) {
                authority = value;
                continue;
            }
            if (std.ascii.eqlIgnoreCase(name, "content-length")) {
                declared = std.fmt.parseUnsigned(usize, value, 10) catch return error.MalformedRequest;
                continue;
            }
            if (std.ascii.eqlIgnoreCase(name, "transfer-encoding")) {
                if (std.mem.indexOf(u8, value, "chunked") != null) chunked = true;
                continue;
            }
            if (client.isHopHeader(name)) continue;
            if (!client.validHeaderName(name) or !client.validHeaderValue(value)) continue;
            if (count >= names.len or name.len > max_request_name_len) continue;
            for (name, 0..) |ch, i| name_buf[count][i] = std.ascii.toLower(ch);
            names[count] = name_buf[count][0..name.len];
            values[count] = value;
            count += 1;
        }
        var body_len = raw_body_len;
        var trailers: []u8 = &.{};
        errdefer if (trailers.len > 0) self.allocator.free(trailers);
        if (chunked) {
            if (declared != null) return error.MalformedRequest;
            const parsed = try self.decodeChunkedRequest(req, body_start);
            body_len = parsed.body_len;
            trailers = parsed.trailers;
        } else if (declared) |n| {
            if (n != body_len) return error.MalformedRequest;
        } else if (body_len > 0) {
            return error.MalformedRequest;
        }
        if (authority.len == 0) authority = self.authority;
        if (authority.len == 0) return error.MalformedRequest;

        var fields: [max_request_headers]enc.Field = undefined;
        for (0..count) |i| fields[i] = .{ .name = names[i], .value = values[i] };
        var block: std.ArrayListUnmanaged(u8) = .empty;
        defer block.deinit(self.allocator);
        try enc.encodeRequestList(&block, self.allocator, method, self.scheme, target, authority, fields[0..count]);

        const end_stream = body_len == 0 and trailers.len == 0;
        try client.writeHeaderBlock(&self.out, self.allocator, st.id, block.items, end_stream, self.peer_max_frame_size);
        st.is_head = std.mem.eql(u8, method, "HEAD");
        st.body_off = body_start;
        st.body_end = body_start + body_len;
        st.trailers = trailers;
        st.sent_end = end_stream;
    }

    /// 解析 H1 chunked 请求体：就地解码 body（写回 req[body_start..]），
    /// 并把 trailer 段编码为 HPACK 块返回（所有权归调用方）。
    fn decodeChunkedRequest(self: *Session, req: []u8, body_start: usize) !struct { body_len: usize, trailers: []u8 } {
        var read: usize = body_start;
        var write: usize = body_start;
        var trailer_block: std.ArrayListUnmanaged(u8) = .empty;
        defer trailer_block.deinit(self.allocator);
        var lower: [max_request_name_len]u8 = undefined;
        while (true) {
            const eol = std.mem.indexOfPos(u8, req, read, "\r\n") orelse return error.MalformedRequest;
            const line = req[read..eol];
            const semi = std.mem.indexOfScalar(u8, line, ';') orelse line.len;
            const size = std.fmt.parseUnsigned(usize, line[0..semi], 16) catch return error.MalformedRequest;
            read = eol + 2;
            if (size == 0) {
                while (true) {
                    const tend = std.mem.indexOfPos(u8, req, read, "\r\n") orelse return error.MalformedRequest;
                    if (tend == read) {
                        read += 2;
                        break;
                    }
                    const tline = req[read..tend];
                    read = tend + 2;
                    const colon = std.mem.indexOfScalar(u8, tline, ':') orelse continue;
                    const name = std.mem.trim(u8, tline[0..colon], " \t");
                    const value = std.mem.trim(u8, tline[colon + 1 ..], " \t");
                    if (name.len == 0 or name[0] == ':' or name.len > lower.len) continue;
                    if (client.isHopHeader(name)) continue;
                    if (!client.validHeaderName(name) or !client.validHeaderValue(value)) return error.MalformedRequest;
                    for (name, 0..) |ch, i| lower[i] = std.ascii.toLower(ch);
                    try enc.appendFieldList(&trailer_block, self.allocator, lower[0..name.len], value);
                }
                break;
            }
            if (read > req.len or size > req.len - read) return error.MalformedRequest;
            const data_end = read + size;
            if (req.len - data_end < 2) return error.MalformedRequest;
            if (req[data_end] != '\r' or req[data_end + 1] != '\n') return error.MalformedRequest;
            if (write != read) std.mem.copyForwards(u8, req[write .. write + size], req[read .. read + size]);
            write += size;
            read = data_end + 2;
        }
        const trailer_slice: []u8 = if (trailer_block.items.len > 0)
            try self.allocator.dupe(u8, trailer_block.items)
        else
            &.{};
        return .{ .body_len = write - body_start, .trailers = trailer_slice };
    }

    fn pumpStream(self: *Session, st: *Stream) !void {
        if (st.sent_end) return;
        const body_len = st.body_end - st.body_off;
        const has_trailers = st.trailers.len > 0;
        while (st.sent < body_len) {
            const window = @min(self.conn_send_window, st.send_window);
            if (window <= 0) return;
            const rem = body_len - st.sent;
            const take: usize = @min(@as(usize, @intCast(window)), @min(rem, self.peer_max_frame_size));
            const last = st.sent + take == body_len and !has_trailers;
            const start = st.body_off + st.sent;
            try client.writeFrame(
                &self.out,
                self.allocator,
                client.FrameType.data,
                if (last) client.Flag.end_stream else 0,
                st.id,
                st.req[start..][0..take],
            );
            st.sent += take;
            self.conn_send_window -= @intCast(take);
            st.send_window -= @intCast(take);
            if (last) st.sent_end = true;
        }
        if (has_trailers and st.sent >= body_len) {
            // body 已全部发完：以 trailing HEADERS(END_STREAM) 透传请求 trailers。
            try client.writeHeaderBlock(&self.out, self.allocator, st.id, st.trailers, true, self.peer_max_frame_size);
            self.allocator.free(st.trailers);
            st.trailers = &.{};
            st.sent_end = true;
        }
    }

    fn pumpAll(self: *Session) !void {
        for (&self.streams) |*st| {
            if (!st.active or st.sent_end) continue;
            try self.pumpStream(st);
            if (self.conn_send_window <= 0) return;
        }
    }

    // ========================================================================
    // 帧输出辅助
    // ========================================================================
    fn writeWindowUpdate(self: *Session, sid: u32, inc: u32) !void {
        if (inc == 0) return;
        var buf: [4]u8 = undefined;
        std.mem.writeInt(u32, &buf, @as(u32, inc) & 0x7fffffff, .big);
        try client.writeFrame(&self.out, self.allocator, client.FrameType.window_update, 0, sid, &buf);
    }

    fn writeRstStream(self: *Session, sid: u32, code: u32) !void {
        var buf: [4]u8 = undefined;
        std.mem.writeInt(u32, &buf, code, .big);
        try client.writeFrame(&self.out, self.allocator, client.FrameType.rst_stream, 0, sid, &buf);
    }

    fn freeSlot(self: *const Session) ?usize {
        for (&self.streams, 0..) |*st, i| {
            if (!st.active) return i;
        }
        return null;
    }

    fn findStream(self: *Session, id: u32) ?*Stream {
        for (&self.streams) |*st| {
            if (st.active and st.id == id) return st;
        }
        return null;
    }

    fn findConst(self: *const Session, id: u32) ?*const Stream {
        for (&self.streams) |*st| {
            if (st.active and st.id == id) return st;
        }
        return null;
    }

    fn releaseStream(self: *Session, st: *Stream) void {
        if (st.req.len > 0) self.allocator.free(st.req);
        if (st.trailers.len > 0) self.allocator.free(st.trailers);
        var kept: std.ArrayListUnmanaged(u8) = .empty;
        if (st.resp.capacity > keep_response_capacity) {
            st.resp.deinit(self.allocator);
        } else {
            st.resp.clearRetainingCapacity();
            kept = st.resp;
        }
        st.* = .{ .resp = kept };
    }
};

// ============================================================================
// 测试
// ============================================================================

const testing = std.testing;

fn appendTestFrame(out: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator, ftype: u8, flags: u8, sid: u32, payload: []const u8) !void {
    var head: [9]u8 = undefined;
    head[0] = @intCast((payload.len >> 16) & 0xFF);
    head[1] = @intCast((payload.len >> 8) & 0xFF);
    head[2] = @intCast(payload.len & 0xFF);
    head[3] = ftype;
    head[4] = flags;
    std.mem.writeInt(u32, head[5..9], sid, .big);
    try out.appendSlice(allocator, &head);
    try out.appendSlice(allocator, payload);
}

fn appendHeadBlock(out: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator, sid: u32, fields: []const [2][]const u8, end_stream: bool) !void {
    var block: std.ArrayListUnmanaged(u8) = .empty;
    defer block.deinit(allocator);
    for (fields) |f| try enc.appendFieldList(&block, allocator, f[0], f[1]);
    var flags: u8 = 0x04; // END_HEADERS
    if (end_stream) flags |= 0x01;
    try appendTestFrame(out, allocator, 0x01, flags, sid, block.items);
}

fn openTestSession() !*Session {
    return Session.init(testing.allocator, "http", "up.test");
}

test "client_session: two concurrent streams translate independently" {
    const sess = try openTestSession();
    defer sess.deinit();
    sess.consumeOutput(sess.pendingOutput().len);

    const sid_a = try sess.openStream(try testing.allocator.dupe(u8, "GET /a HTTP/1.1\r\nHost: up.test\r\n\r\n"), null);
    const sid_b = try sess.openStream(try testing.allocator.dupe(u8, "GET /b HTTP/1.1\r\nHost: up.test\r\n\r\n"), null);
    try testing.expectEqual(@as(u32, 1), sid_a);
    try testing.expectEqual(@as(u32, 3), sid_b);
    try testing.expectEqual(@as(usize, 2), sess.activeCount());
    sess.consumeOutput(sess.pendingOutput().len);

    var in: std.ArrayListUnmanaged(u8) = .empty;
    defer in.deinit(testing.allocator);
    try appendHeadBlock(&in, testing.allocator, sid_b, &[_][2][]const u8{
        .{ ":status", "200" },
        .{ "content-length", "2" },
    }, false);
    try appendTestFrame(&in, testing.allocator, 0x00, 0x01, sid_b, "b1");
    try appendHeadBlock(&in, testing.allocator, sid_a, &[_][2][]const u8{
        .{ ":status", "200" },
        .{ "content-length", "3" },
    }, false);
    try appendTestFrame(&in, testing.allocator, 0x00, 0x01, sid_a, "aaa");
    try sess.feed(in.items);

    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\ncontent-length: 3\r\n\r\naaa", sess.response(sid_a));
    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nb1", sess.response(sid_b));
    try testing.expect(sess.ended(sid_a));
    try testing.expect(sess.ended(sid_b));
    try testing.expect(!sess.failed(sid_a));
}

test "client_session: chunked response forwards trailers as terminating block" {
    const sess = try openTestSession();
    defer sess.deinit();
    sess.consumeOutput(sess.pendingOutput().len);
    const sid = try sess.openStream(try testing.allocator.dupe(u8, "GET / HTTP/1.1\r\nHost: up.test\r\n\r\n"), null);
    sess.consumeOutput(sess.pendingOutput().len);

    var in: std.ArrayListUnmanaged(u8) = .empty;
    defer in.deinit(testing.allocator);
    try appendHeadBlock(&in, testing.allocator, sid, &[_][2][]const u8{.{ ":status", "200" }}, false);
    try appendTestFrame(&in, testing.allocator, 0x00, 0x00, sid, "ok");
    try appendHeadBlock(&in, testing.allocator, sid, &[_][2][]const u8{.{ "x-sum", "1" }}, true);
    try sess.feed(in.items);

    const expect = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\nx-sum: 1\r\n\r\n";
    try testing.expectEqualStrings(expect, sess.response(sid));
    try testing.expect(sess.ended(sid));
}

test "client_session: RST_STREAM aborts only its own stream" {
    const sess = try openTestSession();
    defer sess.deinit();
    sess.consumeOutput(sess.pendingOutput().len);
    const sid_a = try sess.openStream(try testing.allocator.dupe(u8, "GET /a HTTP/1.1\r\nHost: up.test\r\n\r\n"), null);
    const sid_b = try sess.openStream(try testing.allocator.dupe(u8, "GET /b HTTP/1.1\r\nHost: up.test\r\n\r\n"), null);
    sess.consumeOutput(sess.pendingOutput().len);

    var in: std.ArrayListUnmanaged(u8) = .empty;
    defer in.deinit(testing.allocator);
    try appendHeadBlock(&in, testing.allocator, sid_a, &[_][2][]const u8{
        .{ ":status", "200" },
        .{ "content-length", "8" },
    }, false);
    try appendTestFrame(&in, testing.allocator, 0x00, 0x00, sid_a, "ab");
    var rst: [4]u8 = undefined;
    std.mem.writeInt(u32, &rst, 0x8, .big); // CANCEL
    try appendTestFrame(&in, testing.allocator, 0x03, 0, sid_a, &rst);
    try appendHeadBlock(&in, testing.allocator, sid_b, &[_][2][]const u8{
        .{ ":status", "204" },
    }, true);
    try sess.feed(in.items);

    try testing.expect(sess.failed(sid_a));
    try testing.expect(sess.ended(sid_a));
    // 已发头的截断流不得补 chunked 终止块（下游据此检测截断）。
    try testing.expect(std.mem.indexOf(u8, sess.response(sid_a), "0\r\n\r\n") == null);
    try testing.expect(sess.ended(sid_b));
    try testing.expect(!sess.failed(sid_b));
    try testing.expectEqualStrings("HTTP/1.1 204 No Content\r\n\r\n", sess.response(sid_b));
}

test "client_session: GOAWAY stops new streams and aborts higher ids" {
    const sess = try openTestSession();
    defer sess.deinit();
    sess.consumeOutput(sess.pendingOutput().len);
    const sid_a = try sess.openStream(try testing.allocator.dupe(u8, "GET /a HTTP/1.1\r\nHost: up.test\r\n\r\n"), null);
    sess.consumeOutput(sess.pendingOutput().len);

    var goaway: [8]u8 = undefined;
    std.mem.writeInt(u32, goaway[0..4], sid_a, .big);
    std.mem.writeInt(u32, goaway[4..8], 0, .big);
    var in: std.ArrayListUnmanaged(u8) = .empty;
    defer in.deinit(testing.allocator);
    try appendTestFrame(&in, testing.allocator, 0x07, 0, 0, &goaway);
    try sess.feed(in.items);

    try testing.expect(sess.closing());
    try testing.expect(!sess.canOpenStream());
    try testing.expect(!sess.failed(sid_a));
    const req_c = try testing.allocator.dupe(u8, "GET /c HTTP/1.1\r\nHost: up.test\r\n\r\n");
    try testing.expectError(error.SessionClosing, sess.openStream(req_c, null));
    testing.allocator.free(req_c);
}

test "client_session: request body waits for connection window then finishes" {
    const sess = try openTestSession();
    defer sess.deinit();
    sess.consumeOutput(sess.pendingOutput().len);

    const body_len: usize = 70000;
    var req: std.ArrayListUnmanaged(u8) = .empty;
    defer req.deinit(testing.allocator);
    const head = try std.fmt.allocPrint(testing.allocator, "POST /upload HTTP/1.1\r\nHost: up.test\r\nContent-Length: {d}\r\n\r\n", .{body_len});
    defer testing.allocator.free(head);
    try req.appendSlice(testing.allocator, head);
    try req.appendNTimes(testing.allocator, 'x', body_len);
    const sid = try sess.openStream(try req.toOwnedSlice(testing.allocator), null);

    // 默认连接窗口 65535：首轮必须发不完（仍有 body 待发）。
    var sent: usize = 0;
    var saw_end = false;
    var frames = try collectFrames(testing.allocator, sess.pendingOutput(), sid, &sent, &saw_end);
    frames.deinit(testing.allocator);
    try testing.expect(sent <= 65535);
    try testing.expect(!saw_end);
    sess.consumeOutput(sess.pendingOutput().len);

    var wu: [4]u8 = undefined;
    std.mem.writeInt(u32, &wu, 65535, .big);
    var in: std.ArrayListUnmanaged(u8) = .empty;
    defer in.deinit(testing.allocator);
    // 连接级 + 流级窗口都要归还（真实上游两条 WINDOW_UPDATE 都会发）。
    try appendTestFrame(&in, testing.allocator, 0x08, 0, 0, &wu);
    try appendTestFrame(&in, testing.allocator, 0x08, 0, sid, &wu);
    try sess.feed(in.items);

    var sent2: usize = 0;
    var saw_end2 = false;
    var frames2 = try collectFrames(testing.allocator, sess.pendingOutput(), sid, &sent2, &saw_end2);
    frames2.deinit(testing.allocator);
    try testing.expect(saw_end2);
    try testing.expectEqual(body_len, sent + sent2);
}

test "client_session: chunked request trailers forwarded as trailing HEADERS" {
    const sess = try openTestSession();
    defer sess.deinit();
    sess.consumeOutput(sess.pendingOutput().len);

    const req = try testing.allocator.dupe(u8, "POST /rpc HTTP/1.1\r\nHost: up.test\r\nTransfer-Encoding: chunked\r\n\r\n" ++
        "3\r\nabc\r\n0\r\nx-checksum: abc123\r\n\r\n");
    const sid = try sess.openStream(req, null);
    const out = sess.pendingOutput();
    var off: usize = 0;
    var ftypes: [8]u8 = undefined;
    var fflags: [8]u8 = undefined;
    var fpayloads: [8][]const u8 = undefined;
    var k: usize = 0;
    while (off + 9 <= out.len and k < ftypes.len) {
        const len = (@as(usize, out[off]) << 16) | (@as(usize, out[off + 1]) << 8) | out[off + 2];
        if (off + 9 + len > out.len) break;
        const fsid = std.mem.readInt(u32, out[off + 5 ..][0..4], .big) & 0x7fffffff;
        if (fsid == sid) {
            ftypes[k] = out[off + 3];
            fflags[k] = out[off + 4];
            fpayloads[k] = out[off + 9 .. off + 9 + len];
            k += 1;
        }
        off += 9 + len;
    }
    try testing.expectEqual(@as(usize, 3), k);
    try testing.expectEqual(client.FrameType.headers, ftypes[0]);
    try testing.expect(fflags[0] & client.Flag.end_stream == 0);
    try testing.expectEqual(client.FrameType.data, ftypes[1]);
    try testing.expectEqualStrings("abc", fpayloads[1]);
    try testing.expect(fflags[1] & client.Flag.end_stream == 0);
    try testing.expectEqual(client.FrameType.headers, ftypes[2]);
    try testing.expect(fflags[2] & client.Flag.end_stream != 0);
    try testing.expect(fflags[2] & client.Flag.end_headers != 0);

    var decoder = hpack.Decoder.init(testing.allocator);
    defer decoder.reset();
    var fields: [8]hpack.HeaderField = undefined;
    const n = try decoder.decode(fpayloads[2], &fields);
    try testing.expectEqual(@as(usize, 1), n);
    try testing.expectEqualStrings("x-checksum", fields[0].name);
    try testing.expectEqualStrings("abc123", fields[0].value);

    // 空 body + trailers：HEADERS 不置 END_STREAM，随后直接 trailing HEADERS(END_STREAM)。
    sess.consumeOutput(sess.pendingOutput().len);
    const req2 = try testing.allocator.dupe(u8, "POST /rpc2 HTTP/1.1\r\nHost: up.test\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nx-sum: 7\r\n\r\n");
    const sid2 = try sess.openStream(req2, null);
    const out2 = sess.pendingOutput();
    var saw_head = false;
    var saw_trailer = false;
    off = 0;
    while (off + 9 <= out2.len) {
        const len = (@as(usize, out2[off]) << 16) | (@as(usize, out2[off + 1]) << 8) | out2[off + 2];
        if (off + 9 + len > out2.len) break;
        const fsid = std.mem.readInt(u32, out2[off + 5 ..][0..4], .big) & 0x7fffffff;
        if (fsid == sid2 and out2[off + 3] == client.FrameType.headers) {
            if (!saw_head) {
                try testing.expect(out2[off + 4] & client.Flag.end_stream == 0);
                saw_head = true;
            } else {
                try testing.expect(out2[off + 4] & client.Flag.end_stream != 0);
                saw_trailer = true;
            }
        }
        off += 9 + len;
    }
    try testing.expect(saw_head and saw_trailer);
}

test "client_session: extended CONNECT websocket opens tunnel and passes bytes" {
    const sess = try openTestSession();
    defer sess.deinit();
    sess.consumeOutput(sess.pendingOutput().len);

    const req = try testing.allocator.dupe(u8, "GET /chat?room=1 HTTP/1.1\r\nHost: up.test:80\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: client-key\r\nSec-WebSocket-Version: 13\r\nsec-websocket-protocol: echo\r\n\r\n");
    const sid = try sess.openWsStream(req, null);
    const out = sess.pendingOutput();
    try testing.expect(out.len >= 9);
    try testing.expectEqual(client.FrameType.headers, out[3]);
    try testing.expect(out[4] & client.Flag.end_stream == 0);
    const hlen = (@as(usize, out[0]) << 16) | (@as(usize, out[1]) << 8) | out[2];

    var decoder = hpack.Decoder.init(testing.allocator);
    defer decoder.reset();
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    decoder.beginRequest(arena.allocator());
    var fields: [16]hpack.HeaderField = undefined;
    const n = try decoder.decode(out[9 .. 9 + hlen], &fields);
    var saw_method = false;
    var saw_proto = false;
    var saw_path = false;
    var saw_ver = false;
    var saw_sp = false;
    for (fields[0..n]) |f| {
        if (std.mem.eql(u8, f.name, ":method") and std.mem.eql(u8, f.value, "CONNECT")) saw_method = true;
        if (std.mem.eql(u8, f.name, ":protocol") and std.mem.eql(u8, f.value, "websocket")) saw_proto = true;
        if (std.mem.eql(u8, f.name, ":path") and std.mem.eql(u8, f.value, "/chat?room=1")) saw_path = true;
        if (std.mem.eql(u8, f.name, "sec-websocket-version") and std.mem.eql(u8, f.value, "13")) saw_ver = true;
        if (std.mem.eql(u8, f.name, "sec-websocket-protocol") and std.mem.eql(u8, f.value, "echo")) saw_sp = true;
    }
    try testing.expect(saw_method and saw_proto and saw_path and saw_ver and saw_sp);

    // 上行 DATA 与半关闭 END_STREAM。
    sess.consumeOutput(sess.pendingOutput().len);
    try testing.expectEqual(@as(usize, 6), try sess.sendWsData(sid, "PING-0"));
    try sess.endWsStream(sid);
    const out2 = sess.pendingOutput();
    try testing.expectEqual(client.FrameType.data, out2[3]);
    try testing.expect(out2[4] & client.Flag.end_stream == 0);
    const l1 = (@as(usize, out2[0]) << 16) | (@as(usize, out2[1]) << 8) | out2[2];
    const off2 = 9 + l1;
    try testing.expectEqual(client.FrameType.data, out2[off2 + 3]);
    try testing.expect(out2[off2 + 4] & client.Flag.end_stream != 0);

    // 上游 200（扩展 CONNECT 成功）→ 合成 H1 101；DATA 原始透传，不 chunked。
    sess.consumeOutput(sess.pendingOutput().len);
    var in: std.ArrayListUnmanaged(u8) = .empty;
    defer in.deinit(testing.allocator);
    try appendHeadBlock(&in, testing.allocator, sid, &[_][2][]const u8{
        .{ ":status", "200" },
        .{ "sec-websocket-protocol", "echo" },
    }, false);
    try appendTestFrame(&in, testing.allocator, 0x00, 0, sid, "PING-0");
    try appendTestFrame(&in, testing.allocator, 0x00, 0x01, sid, "PING-1");
    try sess.feed(in.items);
    const resp = sess.response(sid);
    try testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 101 Switching Protocols\r\n"));
    try testing.expect(std.mem.indexOf(u8, resp, "sec-websocket-protocol: echo\r\n") != null);
    try testing.expect(std.mem.endsWith(u8, resp, "\r\n\r\nPING-0PING-1"));
    try testing.expect(sess.ended(sid));
}

fn collectFrames(
    allocator: std.mem.Allocator,
    bytes: []const u8,
    sid: u32,
    body_bytes: *usize,
    saw_end: *bool,
) !std.ArrayListUnmanaged(u8) {
    var acc: std.ArrayListUnmanaged(u8) = .empty;
    errdefer acc.deinit(allocator);
    var off: usize = 0;
    while (off + 9 <= bytes.len) {
        const len = (@as(usize, bytes[off]) << 16) | (@as(usize, bytes[off + 1]) << 8) | bytes[off + 2];
        if (off + 9 + len > bytes.len) break;
        const ftype = bytes[off + 3];
        const flags = bytes[off + 4];
        const fsid = std.mem.readInt(u32, bytes[off + 5 ..][0..4], .big) & 0x7fffffff;
        if (ftype == 0x00 and fsid == sid) {
            body_bytes.* += len;
            if (flags & 0x01 != 0) saw_end.* = true;
        }
        try acc.appendSlice(allocator, bytes[off .. off + 9 + len]);
        off += 9 + len;
    }
    return acc;
}

test "client_session: consumed bytes return the per-stream window" {
    const sess = try openTestSession();
    defer sess.deinit();
    sess.consumeOutput(sess.pendingOutput().len);
    const sid = try sess.openStream(try testing.allocator.dupe(u8, "GET /big HTTP/1.1\r\nHost: up.test\r\n\r\n"), null);
    sess.consumeOutput(sess.pendingOutput().len);

    const chunk = "0123456789abcdef"; // 16 字节
    var in: std.ArrayListUnmanaged(u8) = .empty;
    defer in.deinit(testing.allocator);
    try appendHeadBlock(&in, testing.allocator, sid, &[_][2][]const u8{.{ ":status", "200" }}, false);
    var i: usize = 0;
    while (i < 2048) : (i += 1) { // allow-hardcoded: 测试用帧计数
        try appendTestFrame(&in, testing.allocator, 0x00, 0, sid, chunk);
    }
    try sess.feed(in.items);
    const buffered = sess.responseLen(sid);
    try testing.expect(buffered > 16 * 2048);

    // 连接级窗口已即时归还（DATA 到即回），流级窗口只随消费归还。
    sess.consumeOutput(sess.pendingOutput().len);
    sess.consumeResponse(sid, buffered);
    try testing.expectEqual(@as(usize, 0), sess.responseLen(sid));
    const out = sess.pendingOutput();
    var found = false;
    var off: usize = 0;
    while (off + 9 <= out.len) {
        const len = (@as(usize, out[off]) << 16) | (@as(usize, out[off + 1]) << 8) | out[off + 2];
        const ftype = out[off + 3];
        const fsid = std.mem.readInt(u32, out[off + 5 ..][0..4], .big) & 0x7fffffff;
        if (ftype == 0x08 and fsid == sid) found = true;
        off += 9 + len;
    }
    try testing.expect(found);
}
