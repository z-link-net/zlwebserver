//! 统一 HTTP 消息契约层。
// ============================================================================
// 统一 HTTP 消息契约层 (Unified HTTP Message Contract)
// ============================================================================
// 职责边界：
// - 定义协议无关的统一 HttpRequest 与 HttpResponse 抽象
// - 规范线协议适配器 (H1/H2/H3) 与业务层 (Router/Handler) 的零拷贝交互契约
// - 支持 HTTP/1.1 (stream_id = 0) 与 HTTP/2 / HTTP/3 多路复用流标识
// ============================================================================

const std = @import("std");

/// HTTP 请求方法
pub const Method = enum {
    GET,
    POST,
    PUT,
    DELETE,
    HEAD,
    OPTIONS,
    PATCH,
    CONNECT,
    TRACE,

    pub fn asString(self: Method) []const u8 {
        return switch (self) {
            .GET => "GET",
            .POST => "POST",
            .PUT => "PUT",
            .DELETE => "DELETE",
            .HEAD => "HEAD",
            .OPTIONS => "OPTIONS",
            .PATCH => "PATCH",
            .CONNECT => "CONNECT",
            .TRACE => "TRACE",
        };
    }

    pub fn parse(str: []const u8) ?Method {
        if (std.mem.eql(u8, str, "GET")) return .GET;
        if (std.mem.eql(u8, str, "POST")) return .POST;
        if (std.mem.eql(u8, str, "PUT")) return .PUT;
        if (std.mem.eql(u8, str, "DELETE")) return .DELETE;
        if (std.mem.eql(u8, str, "HEAD")) return .HEAD;
        if (std.mem.eql(u8, str, "OPTIONS")) return .OPTIONS;
        if (std.mem.eql(u8, str, "PATCH")) return .PATCH;
        if (std.mem.eql(u8, str, "CONNECT")) return .CONNECT;
        if (std.mem.eql(u8, str, "TRACE")) return .TRACE;
        return null;
    }
};

/// 协议版本
pub const HttpVersion = enum {
    http10,
    http11,
    http2,
    http3,
};

/// 单个 HTTP 头部键值对 (零拷贝切片引用)
pub const HeaderEntry = struct {
    name: []const u8,
    value: []const u8,
};

/// HTTP 头部视图 (提供快速无堆分配的查询与遍历)
pub const HeaderView = struct {
    entries: []const HeaderEntry = &.{},

    /// 大小写无关查找头部值
    pub fn get(self: HeaderView, name: []const u8) ?[]const u8 {
        for (self.entries) |entry| {
            if (std.ascii.eqlIgnoreCase(entry.name, name)) {
                return entry.value;
            }
        }
        return null;
    }

    pub fn count(self: HeaderView) usize {
        return self.entries.len;
    }
};

/// 零拷贝大文件响应载荷引用
pub const FilePayload = struct {
    data: []const u8,
};

/// 统一 HTTP 请求结构 (Protocol-Agnostic Request)
pub const HttpRequest = struct {
    /// 请求方法
    method: Method,
    /// 路径与查询字符串 (e.g. "/index.html" 或 "/api/v1/query?x=1")
    uri: []const u8,
    /// 协议版本
    version: HttpVersion,
    /// 多路复用流 ID：HTTP/1.1 为 0；HTTP/2 和 HTTP/3 为物理流 ID
    stream_id: u32 = 0,
    /// 头部集合
    headers: HeaderView = .{},
    /// 请求体切片
    body: []const u8 = &.{},
    /// 请求尾随头（trailers）。H2 请求的 trailing HEADERS 经此暴露；
    /// H1 请求由代理透传原始字节，不经该字段。
    trailers: []const HeaderEntry = &.{},
    /// H3 下游连接服务端 CID / 请求流 ID（H3 流级代理异步回写响应用）。
    h3_conn_cid: [20]u8 = [_]u8{0} ** 20,
    h3_conn_cid_len: u8 = 0,
    h3_stream_id: i64 = 0,
    /// RFC 9220 扩展 CONNECT(:protocol=websocket)：本请求需走 WebSocket 隧道代理。
    ws: bool = false,
    /// 对端 IPv4 身份（H3 由引擎透传；H2/H1 走各自上下文），供转发头占位符使用。
    peer_ip4: u32 = 0,
    peer_known: bool = false,
    /// 对端 IPv6 身份（H3 由引擎透传；仅 peer_is_v6=true 时有效）。
    peer_ip6: [16]u8 = [_]u8{0} ** 16,
    peer_is_v6: bool = false,
    /// 下游请求 scheme（H3 取 :scheme；空串表示未知）。
    scheme: []const u8 = "",
    /// 是否保活
    keep_alive: bool = true,

    /// 提取请求的纯路径部分（去除查询参数）
    pub fn path(self: *const HttpRequest) []const u8 {
        if (std.mem.indexOfScalar(u8, self.uri, '?')) |q_pos| {
            return self.uri[0..q_pos];
        }
        return self.uri;
    }

    /// 获取 Host / :authority 伪头
    pub fn host(self: *const HttpRequest) ?[]const u8 {
        if (self.headers.get("host")) |h| return h;
        if (self.headers.get(":authority")) |a| return a;
        return null;
    }
};

/// 统一 HTTP 响应结构 (Protocol-Agnostic Response)
pub const HttpResponse = struct {
    /// 状态码 (200, 404, 500 等)
    status: u16 = 200,
    /// 响应头列表
    headers: []const HeaderEntry = &.{},
    /// 内存响应体切片
    body: []const u8 = &.{},
    /// 零拷贝大文件分发载荷
    file_payload: ?FilePayload = null,
    /// body 指向稳定生命周期内存（静态 mmap）：H2 窗口不足时可直接借用，避免整段拷贝
    body_stable: bool = false,
    /// 响应尾随头（trailers）。H2/H3 以 trailing HEADERS(END_STREAM) 发送；
    /// H1 无 HttpResponse 序列化路径（业务响应直接写字节），代理链路的两侧
    /// trailers 由 h2client / response_parse 各自透传。
    trailers: []const HeaderEntry = &.{},
    /// H3 流级代理：响应将由 Worker 异步写回，adapter 不立即编码本响应。
    defer_response: bool = false,
    /// H3 流级代理：本次异步响应属于 RFC 9220 双向字节隧道。
    tunnel: bool = false,

    pub fn statusText(self: HttpResponse) []const u8 {
        return switch (self.status) {
            200 => "OK",
            201 => "Created",
            204 => "No Content",
            206 => "Partial Content",
            301 => "Moved Permanently",
            302 => "Found",
            304 => "Not Modified",
            400 => "Bad Request",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            413 => "Payload Too Large",
            416 => "Range Not Satisfiable",
            500 => "Internal Server Error",
            502 => "Bad Gateway",
            503 => "Service Unavailable",
            504 => "Gateway Timeout",
            else => "Unknown",
        };
    }
};

// ============================================================================
// 单元测试
// ============================================================================

test "http_types: Method parse and asString" {
    try std.testing.expectEqual(Method.GET, Method.parse("GET").?);
    try std.testing.expectEqual(Method.POST, Method.parse("POST").?);
    try std.testing.expect(Method.parse("UNKNOWN") == null);
    try std.testing.expectEqualStrings("GET", Method.GET.asString());
}

test "http_types: HeaderView case-insensitive lookup" {
    const entries = [_]HeaderEntry{
        .{ .name = "Host", .value = "example.com" },
        .{ .name = "Content-Type", .value = "application/json" },
    };
    const view = HeaderView{ .entries = &entries };

    try std.testing.expectEqualStrings("example.com", view.get("host").?);
    try std.testing.expectEqualStrings("example.com", view.get("HOST").?);
    try std.testing.expectEqualStrings("application/json", view.get("content-type").?);
    try std.testing.expect(view.get("non-existent") == null);
}

test "http_types: HttpRequest path extraction and host lookup" {
    const entries = [_]HeaderEntry{
        .{ .name = ":authority", .value = "192.168.2.148:8443" },
    };
    const req = HttpRequest{
        .method = .GET,
        .uri = "/api/v1/status?verbose=1",
        .version = .http2,
        .stream_id = 7,
        .headers = .{ .entries = &entries },
    };

    try std.testing.expectEqualStrings("/api/v1/status", req.path());
    try std.testing.expectEqualStrings("192.168.2.148:8443", req.host().?);
    try std.testing.expectEqual(@as(u32, 7), req.stream_id);
    try std.testing.expectEqual(HttpVersion.http2, req.version);
}

test "http_types: HttpResponse status text" {
    const resp200 = HttpResponse{ .status = 200, .body = "OK" };
    try std.testing.expectEqualStrings("OK", resp200.statusText());

    const resp404 = HttpResponse{ .status = 404 };
    try std.testing.expectEqualStrings("Not Found", resp404.statusText());
}
