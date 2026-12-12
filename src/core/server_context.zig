//! 进程级服务上下文。
// 热路径只读；配置变更仍要求重启。测试可通过 reset() 或字段覆盖隔离。
const std = @import("std");
const proxy_types = @import("../handler/proxy_types.zig");
const port_defaults = @import("port_defaults.zig");
const file_cache = @import("file_cache.zig");
const zlcore = @import("zlcore");

pub const ProxyState = struct {
    enabled: bool = false,
    prefix_buf: [256]u8 = undefined,
    prefix_len: usize = 0,
    params: proxy_types.ProxyParams = .{},

    pub fn prefix(self: *const ProxyState) []const u8 {
        return self.prefix_buf[0..self.prefix_len];
    }

    pub fn setPrefix(self: *ProxyState, value: []const u8) void {
        const n = @min(value.len, self.prefix_buf.len);
        if (n > 0) {
            @memcpy(self.prefix_buf[0..n], value[0..n]);
            self.prefix_len = n;
        } else {
            self.prefix_len = 0;
        }
    }
};

fn renderInto(buf: []u8, comptime fmt: []const u8, args: anytype) usize {
    const out = std.fmt.bufPrint(buf, fmt, args) catch return 0;
    return out.len;
}

pub const AltSvcState = struct {
    port: u16 = port_defaults.default_https_port,
    rendered: bool = false,
    line_buf: [96]u8 = undefined,
    line_len: usize = 0,
    index_buf: [512]u8 = undefined,
    index_len: usize = 0,
    status_buf: [512]u8 = undefined,
    status_len: usize = 0,
    not_found_buf: [512]u8 = undefined,
    not_found_len: usize = 0,
    h3_buf: [64]u8 = undefined,
    h3_len: usize = 0,

    pub fn setPort(self: *AltSvcState, port: u16) void {
        self.port = port;
        self.rendered = true;
        self.line_len = 0;
        self.h3_len = 0;
        if (port == 0) {
            self.index_len = renderInto(&self.index_buf, "HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nHello Final", .{});
            self.status_len = renderInto(&self.status_buf, "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nUP-AND-OK", .{});
            self.not_found_len = renderInto(&self.not_found_buf, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n", .{});
            return;
        }
        const line_text = std.fmt.bufPrint(&self.line_buf, "Alt-Svc: h3=\":{d}\"; ma=86400; persist=1\r\n", .{port}) catch return;
        self.line_len = line_text.len;
        self.index_len = renderInto(&self.index_buf, "HTTP/1.1 200 OK\r\nContent-Length: 11\r\n{s}\r\nHello Final", .{line_text});
        self.status_len = renderInto(&self.status_buf, "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n{s}\r\nUP-AND-OK", .{line_text});
        self.not_found_len = renderInto(&self.not_found_buf, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n{s}\r\n", .{line_text});
        self.h3_len = renderInto(&self.h3_buf, "h3=\":{d}\"; ma=86400; persist=1", .{port});
    }

    fn ensure(self: *AltSvcState) void {
        if (!self.rendered) self.setPort(self.port);
    }

    pub fn line(self: *AltSvcState) []const u8 {
        self.ensure();
        return self.line_buf[0..self.line_len];
    }

    pub fn indexMsg(self: *AltSvcState) []const u8 {
        self.ensure();
        return self.index_buf[0..self.index_len];
    }

    pub fn statusMsg(self: *AltSvcState) []const u8 {
        self.ensure();
        return self.status_buf[0..self.status_len];
    }

    pub fn notFoundMsg(self: *AltSvcState) []const u8 {
        self.ensure();
        return self.not_found_buf[0..self.not_found_len];
    }

    pub fn h3Value(self: *AltSvcState) []const u8 {
        self.ensure();
        return self.h3_buf[0..self.h3_len];
    }
};

pub const StaticCacheState = struct {
    cache: ?*file_cache.FileCache = null,
    allocator: ?std.mem.Allocator = null,
    owned: bool = false,
};

pub const UpstreamState = struct {
    nodes: [proxy_types.max_upstreams]proxy_types.UpstreamNode = undefined,
    count: usize = 0,
    host_pool: [4096]u8 = undefined,
    host_used: usize = 0,
    rr_cursor: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
};

pub const AccessLogState = struct {
    enabled: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    path_buf: [std.fs.max_path_bytes]u8 = undefined,
    path_len: usize = 0,
    fd: i32 = -1,
    mutex: zlcore.utils.mutex.Mutex = .{},
};

pub const ServerContext = struct {
    static_root_buf: [4096]u8 = undefined,
    static_root_len: usize = 0,
    proxy: ProxyState = .{},
    alt_svc: AltSvcState = .{},
    static_cache: StaticCacheState = .{},
    upstreams: UpstreamState = .{},
    access_log: AccessLogState = .{},
    guard_state: ?*anyopaque = null,
    firewall_state: ?*anyopaque = null,
    /// 指向 TlsEngine；用 anyopaque 避免 core 反向依赖 protocol/tls。
    tls_engine: ?*anyopaque = null,
    /// HTTP/2 运行时 MAX_CONCURRENT_STREAMS（<= 构建期流槽容量）。
    h2_max_streams: u16 = 16,

    pub fn staticRoot(self: *const ServerContext) []const u8 {
        if (self.static_root_len == 0) return "www";
        return self.static_root_buf[0..self.static_root_len];
    }

    pub fn setStaticRoot(self: *ServerContext, root: []const u8) void {
        if (root.len == 0 or root.len > self.static_root_buf.len) return;
        @memcpy(self.static_root_buf[0..root.len], root);
        self.static_root_len = root.len;
    }
};

pub var global: ServerContext = .{};

test "server_context: instances isolate static root and proxy route" {
    var a = ServerContext{};
    var b = ServerContext{};

    a.setStaticRoot("www-a");
    b.setStaticRoot("www-b");
    try std.testing.expectEqualStrings("www-a", a.staticRoot());
    try std.testing.expectEqualStrings("www-b", b.staticRoot());

    a.proxy.enabled = true;
    a.proxy.setPrefix("/api-a");
    try std.testing.expect(a.proxy.enabled);
    try std.testing.expect(!b.proxy.enabled);
    try std.testing.expectEqualStrings("/api-a", a.proxy.prefix());
    try std.testing.expectEqualStrings("", b.proxy.prefix());
}

test "server_context: empty static root falls back to www" {
    const ctx = ServerContext{};
    try std.testing.expectEqualStrings("www", ctx.staticRoot());
}

test "server_context: alt-svc templates are per context" {
    var a = ServerContext{};
    var b = ServerContext{};
    a.alt_svc.setPort(9443);
    b.alt_svc.setPort(0);

    try std.testing.expect(std.mem.indexOf(u8, a.alt_svc.indexMsg(), "h3=\":9443\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, b.alt_svc.indexMsg(), "Alt-Svc:") == null);
    try std.testing.expect(std.mem.indexOf(u8, a.alt_svc.h3Value(), "9443") != null);
    try std.testing.expectEqual(@as(usize, 0), b.alt_svc.h3Value().len);
}
