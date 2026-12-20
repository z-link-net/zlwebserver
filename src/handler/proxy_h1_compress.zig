//! H1 代理透明桥的响应过滤（状态行/头改写 + 可选响应压缩）。
// ============================================================================
// - 仅处理可安全整段缓冲的压缩候选：200 + Content-Length + 无 Transfer-Encoding /
//   Content-Encoding + 可压缩 MIME + 正文 ≤ runtime_compress 单次上限；
// - 其余响应立即回落原始字节透传；HEAD、Range、101/非 200 一律不压缩；
// - 命中 location 的响应头操作时，先改写响应头块再决定压缩/透传（流式响应只
//   缓冲头块，正文边收边转）；无头操作时保持原有行为完全不变。
// ============================================================================
const std = @import("std");
const server_context = @import("../core/server_context.zig");
const runtime_compress = @import("runtime_compress.zig");
const header_ops = @import("header_ops.zig");
const proxy_retry = @import("proxy_retry.zig");

/// 头部 + 正文的总缓冲上限；超出立即回落透传。
pub const max_buffered: usize = runtime_compress.scratch_capacity + (1 << 16);

const HeadInfo = struct {
    status: u16,
    first_eol: usize,
    content_length: ?usize,
    content_type: ?[]const u8,
    has_te: bool,
    has_ce: bool,
};

/// 顶层构造入口（worker 侧使用）。
pub fn create(
    allocator: std.mem.Allocator,
    server_ctx: *const server_context.ServerContext,
    accept_encoding: []const u8,
    has_range: bool,
    is_head: bool,
) ?*State {
    return State.create(allocator, server_ctx, accept_encoding, has_range, is_head);
}

/// 带响应头操作的构造入口（location 命中禁用压缩时也可只做头改写）。
pub fn createWithTransform(
    allocator: std.mem.Allocator,
    server_ctx: *const server_context.ServerContext,
    accept_encoding: []const u8,
    has_range: bool,
    is_head: bool,
    resp_ops: []const header_ops.Op,
    ph: header_ops.PlaceholderCtx,
) ?*State {
    return State.createInternal(allocator, server_ctx, accept_encoding, has_range, is_head, resp_ops, ph);
}

pub const State = struct {
    allocator: std.mem.Allocator,
    server_ctx: *const server_context.ServerContext,
    accept_encoding: []const u8,
    has_range: bool,
    is_head: bool,
    raw: std.ArrayListUnmanaged(u8) = .empty,
    out: std.ArrayListUnmanaged(u8) = .empty,
    head_off: usize = 0,
    passthrough: bool = false,
    done: bool = false,
    /// 响应头操作（空 = 不做头改写，行为与旧实现一致）。
    resp_ops: []const header_ops.Op = &.{},
    ph: header_ops.PlaceholderCtx = .{},
    rewritten_head: ?[]u8 = null,
    /// 响应级重试策略（空策略 = 关闭）；命中状态码时扣住响应并请求 worker 重试。
    retry_policy: proxy_retry.RetryPolicy = .{},
    /// 已判定命中重试状态且尚未被 worker 消费/拒绝。
    retry_requested: bool = false,
    /// worker 已拒绝重试（无下一节点）：后续按正常响应处理。
    retry_declined: bool = false,

    /// 配置响应级重试策略（空策略表示关闭）。
    pub fn setRetryPolicy(self: *State, policy: proxy_retry.RetryPolicy) void {
        self.retry_policy = policy;
    }

    /// 是否已扣住一个应重试的上游响应。
    pub fn retryRequested(self: *const State) bool {
        return self.retry_requested;
    }

    /// 拒绝重试（无下一节点可试）：释放被扣住的响应字节，按正常响应继续处理。
    pub fn declineRetry(self: *State) []const u8 {
        self.retry_requested = false;
        self.retry_declined = true;
        return self.feed(&.{}) catch self.fallback();
    }

    pub fn create(
        allocator: std.mem.Allocator,
        server_ctx: *const server_context.ServerContext,
        accept_encoding: []const u8,
        has_range: bool,
        is_head: bool,
    ) ?*State {
        return State.createInternal(allocator, server_ctx, accept_encoding, has_range, is_head, &.{}, null);
    }

    fn createInternal(
        allocator: std.mem.Allocator,
        server_ctx: *const server_context.ServerContext,
        accept_encoding: []const u8,
        has_range: bool,
        is_head: bool,
        resp_ops: []const header_ops.Op,
        ph_opt: ?header_ops.PlaceholderCtx,
    ) ?*State {
        const st = allocator.create(State) catch return null;
        const ae = allocator.dupe(u8, accept_encoding) catch {
            allocator.destroy(st);
            return null;
        };
        var ph = header_ops.PlaceholderCtx{};
        if (ph_opt) |src| {
            const peer = if (src.peer_ip.len > 0) (allocator.dupe(u8, src.peer_ip) catch return null) else "";
            const host = if (src.host.len > 0) (allocator.dupe(u8, src.host) catch return null) else "";
            const scheme = if (src.scheme.len > 0) (allocator.dupe(u8, src.scheme) catch return null) else "http";
            ph = .{ .peer_ip = peer, .host = host, .scheme = scheme };
        }
        st.* = .{
            .allocator = allocator,
            .server_ctx = server_ctx,
            .accept_encoding = ae,
            .has_range = has_range,
            .is_head = is_head,
            .resp_ops = resp_ops,
            .ph = ph,
        };
        return st;
    }

    /// 消费上游字节；返回需要立即转发给下游的切片（空表示仍在缓冲）。
    pub fn feed(self: *State, data: []const u8) ![]const u8 {
        if (self.retry_requested) return &.{};
        if (self.done) {
            self.out.clearRetainingCapacity();
            return data;
        }
        if (self.passthrough) {
            if (self.raw.items.len > 0) self.raw.clearRetainingCapacity();
            return data;
        }
        try self.raw.appendSlice(self.allocator, data);
        if (self.raw.items.len > max_buffered) return self.fallback();
        while (true) {
            const head_rel = std.mem.indexOf(u8, self.raw.items[self.head_off..], "\r\n\r\n") orelse {
                if (self.raw.items.len > max_buffered) return self.fallback();
                return &.{};
            };
            const head_end = self.head_off + head_rel;
            const info = parseHead(self.raw.items[self.head_off..head_end]) orelse return self.fallback();
            if (info.status >= 100 and info.status < 200 and info.status != 101) {
                // 跳过 1xx 临时响应（101 非临时头，按普通头处理）。
                self.head_off = head_end + 4;
                continue;
            }
            if (!self.retry_declined and !self.retry_policy.isEmpty() and self.retry_policy.matches(info.status)) {
                // 响应头尚未转发下游：扣住响应并交由 worker 决定是否切换下一节点。
                self.retry_requested = true;
                return &.{};
            }
            const body_off = head_end + 4;
            var head_text: []const u8 = self.raw.items[self.head_off..head_end];
            if (self.resp_ops.len > 0) {
                if (self.rewritten_head == null) {
                    self.rewritten_head = header_ops.rewriteHeadLines(
                        self.allocator,
                        head_text,
                        null,
                        self.resp_ops,
                        self.ph,
                        false,
                        false,
                    ) catch return self.fallback();
                }
                head_text = self.rewritten_head.?;
            }
            if (self.is_head or self.has_range or info.status != 200 or info.has_te or info.has_ce or info.status == 101) {
                return self.fallbackWithHead(head_end, body_off, head_text);
            }
            const cl = info.content_length orelse return self.fallbackWithHead(head_end, body_off, head_text);
            if (cl == 0 or cl > runtime_compress.scratch_capacity) return self.fallbackWithHead(head_end, body_off, head_text);
            const mime = info.content_type orelse return self.fallbackWithHead(head_end, body_off, head_text);
            if (!runtime_compress.canCompressResponse(self.server_ctx, self.accept_encoding, mime, cl, false)) {
                return self.fallbackWithHead(head_end, body_off, head_text);
            }
            if (self.raw.items.len < body_off + cl) return &.{};
            const body = self.raw.items[body_off .. body_off + cl];
            const extra = self.raw.items[body_off + cl ..];
            const encoded = runtime_compress.encodeOwned(self.allocator, self.server_ctx, .{
                .accept_encoding = self.accept_encoding,
                .mime = mime,
                .size = cl,
                .has_range = false,
            }, body) orelse return self.fallbackWithHead(head_end, body_off, head_text);
            try self.buildResponse(head_text, info, encoded.coding, encoded.data, extra);
            self.done = true;
            self.passthrough = true;
            return self.out.items;
        }
    }

    fn buildResponse(
        self: *State,
        head: []const u8,
        info: HeadInfo,
        coding: []const u8,
        body: []const u8,
        extra: []const u8,
    ) !void {
        self.out.clearRetainingCapacity();
        try self.out.appendSlice(self.allocator, head[0 .. info.first_eol + 2]);
        var it = std.mem.splitSequence(u8, head[info.first_eol + 2 ..], "\r\n");
        var has_vary = false;
        while (it.next()) |line| {
            if (line.len == 0) continue;
            const colon = std.mem.indexOfScalar(u8, line, ':') orelse {
                try self.out.appendSlice(self.allocator, line);
                try self.out.appendSlice(self.allocator, "\r\n");
                continue;
            };
            const name = std.mem.trim(u8, line[0..colon], " \t");
            if (std.ascii.eqlIgnoreCase(name, "vary")) has_vary = true;
            if (std.ascii.eqlIgnoreCase(name, "content-length") or
                std.ascii.eqlIgnoreCase(name, "content-encoding") or
                std.ascii.eqlIgnoreCase(name, "transfer-encoding"))
            {
                continue;
            }
            try self.out.appendSlice(self.allocator, line);
            try self.out.appendSlice(self.allocator, "\r\n");
        }
        try self.out.appendSlice(self.allocator, "Content-Encoding: ");
        try self.out.appendSlice(self.allocator, coding);
        try self.out.appendSlice(self.allocator, "\r\n");
        if (!has_vary) try self.out.appendSlice(self.allocator, "Vary: Accept-Encoding\r\n");
        try self.out.appendSlice(self.allocator, "Content-Length: ");
        var len_buf: [32]u8 = undefined;
        const len_text = try std.fmt.bufPrint(&len_buf, "{d}\r\n\r\n", .{body.len});
        try self.out.appendSlice(self.allocator, len_text);
        try self.out.appendSlice(self.allocator, body);
        try self.out.appendSlice(self.allocator, extra);
        self.raw.clearRetainingCapacity();
    }

    fn fallback(self: *State) []const u8 {
        self.passthrough = true;
        return self.raw.items;
    }

    /// 头已解析但不可压缩/无需压缩：命中 resp_ops 时先改写头再透传正文。
    fn fallbackWithHead(self: *State, head_end: usize, body_off: usize, head_text: []const u8) []const u8 {
        if (self.resp_ops.len == 0) return self.fallback();
        self.out.clearRetainingCapacity();
        self.out.appendSlice(self.allocator, self.raw.items[0..self.head_off]) catch return self.fallback();
        self.out.appendSlice(self.allocator, head_text) catch return self.fallback();
        self.out.appendSlice(self.allocator, "\r\n\r\n") catch return self.fallback();
        if (body_off <= self.raw.items.len) {
            self.out.appendSlice(self.allocator, self.raw.items[body_off..]) catch return self.fallback();
        }
        _ = head_end;
        self.raw.clearRetainingCapacity();
        self.passthrough = true;
        return self.out.items;
    }

    /// 上游关闭：未完成压缩候选的字节原样（或改写头后）交出，避免静默吞掉响应。
    pub fn finish(self: *State) []const u8 {
        if (self.retry_requested) return &.{};
        if (self.passthrough or self.done or self.raw.items.len == 0) return &.{};
        if (self.resp_ops.len > 0) {
            if (std.mem.indexOf(u8, self.raw.items[self.head_off..], "\r\n\r\n")) |rel| {
                const head_end = self.head_off + rel;
                if (parseHead(self.raw.items[self.head_off..head_end])) |_| {
                    const body_off = head_end + 4;
                    const head_text = if (self.rewritten_head) |rh| rh else blk: {
                        const rewritten = header_ops.rewriteHeadLines(
                            self.allocator,
                            self.raw.items[self.head_off..head_end],
                            null,
                            self.resp_ops,
                            self.ph,
                            false,
                            false,
                        ) catch return self.fallback();
                        self.rewritten_head = rewritten;
                        break :blk rewritten;
                    };
                    return self.fallbackWithHead(head_end, body_off, head_text);
                }
            }
        }
        self.passthrough = true;
        return self.raw.items;
    }
};

fn parseHead(head: []const u8) ?HeadInfo {
    const first_eol = std.mem.indexOf(u8, head, "\r\n") orelse head.len;
    const status_line = head[0..first_eol];
    if (!std.mem.startsWith(u8, status_line, "HTTP/")) return null;
    const sp = std.mem.indexOfScalar(u8, status_line, ' ') orelse return null;
    if (sp + 4 > status_line.len) return null;
    const status = std.fmt.parseUnsigned(u16, status_line[sp + 1 .. sp + 4], 10) catch return null;
    var info = HeadInfo{
        .status = status,
        .first_eol = first_eol,
        .content_length = null,
        .content_type = null,
        .has_te = false,
        .has_ce = false,
    };
    var it = std.mem.splitSequence(u8, head[first_eol + 2 ..], "\r\n");
    while (it.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (std.ascii.eqlIgnoreCase(name, "content-length")) {
            info.content_length = std.fmt.parseUnsigned(usize, value, 10) catch return null;
        } else if (std.ascii.eqlIgnoreCase(name, "content-type")) {
            info.content_type = value;
        } else if (std.ascii.eqlIgnoreCase(name, "transfer-encoding")) {
            info.has_te = true;
        } else if (std.ascii.eqlIgnoreCase(name, "content-encoding")) {
            info.has_ce = true;
        }
    }
    return info;
}

test "proxy_h1_compress: compressible fixed-length response is rewritten" {
    var sc = server_context.ServerContext{};
    sc.runtime_compress_enabled = true;
    sc.runtime_compress_min_bytes = 0;
    sc.runtime_compress_max_bytes = runtime_compress.scratch_capacity;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const st = State.create(arena.allocator(), &sc, "gzip", false, false) orelse return error.TestUnexpectedResult;

    var body: [2048]u8 = undefined;
    @memset(&body, 'a');
    const head = try std.fmt.allocPrint(
        arena.allocator(),
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {d}\r\n\r\n",
        .{body.len},
    );
    try std.testing.expectEqual(@as(usize, 0), (try st.feed(head)).len);
    const out = try st.feed(&body);
    try std.testing.expect(std.mem.startsWith(u8, out, "HTTP/1.1 200 OK\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, out, "Content-Encoding: gzip") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "Content-Length: 2048") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "Vary: Accept-Encoding\r\n") != null);
}

test "proxy_h1_compress: non-compressible response falls back to raw bytes" {
    var sc = server_context.ServerContext{};
    sc.runtime_compress_enabled = true;
    sc.runtime_compress_min_bytes = 0;
    sc.runtime_compress_max_bytes = runtime_compress.scratch_capacity;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const st = State.create(arena.allocator(), &sc, "gzip", false, false) orelse return error.TestUnexpectedResult;
    const raw = "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: 3\r\n\r\nabc";
    try std.testing.expectEqualStrings(raw, try st.feed(raw));
}

test "proxy_h1_compress: HEAD and Range never buffer" {
    var sc = server_context.ServerContext{};
    sc.runtime_compress_enabled = true;
    sc.runtime_compress_min_bytes = 0;
    sc.runtime_compress_max_bytes = runtime_compress.scratch_capacity;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const raw = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nhi";
    const head_only = State.create(arena.allocator(), &sc, "gzip", false, true) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings(raw, try head_only.feed(raw));
    const ranged = State.create(arena.allocator(), &sc, "gzip", true, false) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings(raw, try ranged.feed(raw));
}

test "proxy_h1_compress: finish flushes incomplete response unchanged" {
    var sc = server_context.ServerContext{};
    sc.runtime_compress_enabled = true;
    sc.runtime_compress_min_bytes = 0;
    sc.runtime_compress_max_bytes = runtime_compress.scratch_capacity;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const st = State.create(arena.allocator(), &sc, "gzip", false, false) orelse return error.TestUnexpectedResult;
    const partial = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 100\r\n\r\nhalf";
    try std.testing.expectEqual(@as(usize, 0), (try st.feed(partial)).len);
    try std.testing.expectEqualStrings(partial, st.finish());
}

test "proxy_h1_compress: retry policy holds matching status and decline forwards original" {
    const sc = server_context.ServerContext{};
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const st = State.createInternal(arena.allocator(), &sc, "", false, false, &.{}, null) orelse return error.TestUnexpectedResult;
    st.setRetryPolicy(@import("proxy_retry.zig").parsePolicy("503").?);
    const raw = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 2\r\n\r\nno";
    try std.testing.expectEqual(@as(usize, 0), (try st.feed(raw)).len);
    try std.testing.expect(st.retryRequested());
    const out = st.declineRetry();
    try std.testing.expect(std.mem.startsWith(u8, out, "HTTP/1.1 503 Service Unavailable\r\n"));
    try std.testing.expect(std.mem.endsWith(u8, out, "\r\n\r\nno"));
    // 未命中状态码直接正常透传。
    const st2 = State.createInternal(arena.allocator(), &sc, "", false, false, &.{}, null) orelse return error.TestUnexpectedResult;
    st2.setRetryPolicy(@import("proxy_retry.zig").parsePolicy("502").?);
    const raw200 = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    try std.testing.expectEqualStrings(raw200, try st2.feed(raw200));
}

test "proxy_h1_compress: response header ops rewrite streaming response head" {
    const sc = server_context.ServerContext{};
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const ops = [_]header_ops.Op{
        .{ .kind = .set, .name = "X-Gateway", .value = "zl" },
        .{ .kind = .remove, .name = "Server" },
    };
    const st = State.createInternal(arena.allocator(), &sc, "", false, false, &ops, null) orelse return error.TestUnexpectedResult;
    const raw = "HTTP/1.1 200 OK\r\nServer: upstream\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ntest\r\n0\r\n\r\n";
    const out = (try st.feed(raw))[0..];
    try std.testing.expect(std.mem.startsWith(u8, out, "HTTP/1.1 200 OK\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, out, "Server: upstream") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "X-Gateway: zl\r\n") != null);
    try std.testing.expect(std.mem.endsWith(u8, out, "\r\n\r\n4\r\ntest\r\n0\r\n\r\n"));
}
