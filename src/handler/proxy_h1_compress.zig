//! H1 代理透明桥的响应压缩（上游 H1 响应 → 下游 H1 字节）。
// ============================================================================
// 仅处理可安全整段缓冲的响应：200 + Content-Length + 无 Transfer-Encoding /
// Content-Encoding + 可压缩 MIME + 正文 ≤ runtime_compress 单次上限。
// 其余响应立即回落原始字节透传；HEAD、Range、101/非 200 一律不压缩。
// ============================================================================
const std = @import("std");
const server_context = @import("../core/server_context.zig");
const runtime_compress = @import("runtime_compress.zig");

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

    pub fn create(
        allocator: std.mem.Allocator,
        server_ctx: *const server_context.ServerContext,
        accept_encoding: []const u8,
        has_range: bool,
        is_head: bool,
    ) ?*State {
        const st = allocator.create(State) catch return null;
        st.* = .{
            .allocator = allocator,
            .server_ctx = server_ctx,
            .accept_encoding = allocator.dupe(u8, accept_encoding) catch return null,
            .has_range = has_range,
            .is_head = is_head,
        };
        return st;
    }

    /// 消费上游字节；返回需要立即转发给下游的切片（空表示仍在缓冲）。
    pub fn feed(self: *State, data: []const u8) ![]const u8 {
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
            if (info.status >= 100 and info.status < 200) {
                // 跳过 1xx 临时响应（101 不在可压缩范围，后续正文会回落透传）。
                self.head_off = head_end + 4;
                continue;
            }
            const body_off = head_end + 4;
            if (self.is_head or self.has_range or info.status != 200 or info.has_te or info.has_ce) {
                return self.fallback();
            }
            const cl = info.content_length orelse return self.fallback();
            if (cl == 0 or cl > runtime_compress.scratch_capacity) return self.fallback();
            const mime = info.content_type orelse return self.fallback();
            if (!runtime_compress.canCompressResponse(self.server_ctx, self.accept_encoding, mime, cl, false)) {
                return self.fallback();
            }
            if (self.raw.items.len < body_off + cl) return &.{};
            const body = self.raw.items[body_off .. body_off + cl];
            const extra = self.raw.items[body_off + cl ..];
            const encoded = runtime_compress.encodeOwned(self.allocator, self.server_ctx, .{
                .accept_encoding = self.accept_encoding,
                .mime = mime,
                .size = cl,
                .has_range = false,
            }, body) orelse return self.fallback();
            try self.buildResponse(self.raw.items[self.head_off..head_end], info, encoded.coding, encoded.data, extra);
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

    /// 上游关闭：未完成压缩候选的字节原样交出，避免静默吞掉响应。
    pub fn finish(self: *State) []const u8 {
        if (self.passthrough or self.done or self.raw.items.len == 0) return &.{};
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
