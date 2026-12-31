//! Worker 侧 H3/QUIC 上游回源任务（非阻塞、流式响应）：
// ============================================================================
// 将 H1 请求字节解析为 H3 请求，交给 zlquic.http3.upstream_client.Session
// （worker 内按上游节点复用 QUIC 连接，多请求并发流；每轮 service(now_ns) 驱动）；
// Exchange 的响应事件（headers/data 分块/trailers/end/failed）被合成为 H1 响应
// 字节（流式采用 Transfer-Encoding: chunked + trailer 段），按有界待发缓冲交给
// owner：H2 Link（经 link.h3_resp）、H3 Link（h3_proxy.feed）或 H1 下游连接
// （bridgeForward 分块写出，冲完关闭）。上游读取由 Exchange 暂存背压与下游缓冲门控。
// 限制：支持 IPv4/IPv6 上游；合成响应去掉上游 content-length（由 H1 chunked 定界）。
// ============================================================================
const std = @import("std");
const zlcore = @import("zlcore");
const h3_up = zlcore.quic.zlquic.http3.upstream_client;
const h3_client = zlcore.quic.zlquic.http3.client;
const proxy_types = @import("../handler/proxy_types.zig");
const proxy_mod = @import("../handler/proxy.zig");
const proxy_h1_compress = @import("../handler/proxy_h1_compress.zig");
const h2_proxy = @import("h2_proxy.zig");
const h3_proxy = @import("h3_proxy.zig");
const worker_bridge = @import("worker_bridge.zig");
const upstream_tls = @import("upstream_tls.zig");
const time_util = @import("../utils/time.zig");

pub const OwnerKind = enum { h2_link, h3_link, h1_ctx };

pub const SessionTicket = zlcore.quic.zlquic.client_tls.SessionTicket;
/// worker 级 H3 回源会话票据缓存条目上限。
pub const ticket_capacity: usize = 16;
pub const TicketEntry = struct {
    valid: bool = false,
    family: h3_up.AddrFamily = .ipv4,
    ip4: u32 = 0,
    ip6: [16]u8 = [_]u8{0} ** 16,
    port: u16 = 0,
    host_len: u16 = 0,
    host: [128]u8 = undefined,
    ticket: ?SessionTicket = null,
};

fn addrMatches(entry: *const TicketEntry, family: h3_up.AddrFamily, ip4: u32, ip6: [16]u8) bool {
    if (entry.family != family) return false;
    return switch (family) {
        .ipv4 => entry.ip4 == ip4,
        .ipv6 => std.mem.eql(u8, &entry.ip6, &ip6),
    };
}

fn lookupTicket(self: anytype, family: h3_up.AddrFamily, ip4: u32, ip6: [16]u8, port: u16, host: []const u8) ?SessionTicket {
    if (host.len > 128) return null;
    for (&self.h3_tickets) |*entry| {
        if (!entry.valid or !addrMatches(entry, family, ip4, ip6) or entry.port != port or entry.host_len != host.len) continue;
        if (!std.mem.eql(u8, entry.host[0..entry.host_len], host)) continue;
        const t = entry.ticket orelse return null;
        if (t.identity_len == 0 or t.lifetime_sec == 0) return null;
        return t;
    }
    return null;
}

fn storeTicket(self: anytype, family: h3_up.AddrFamily, ip4: u32, ip6: [16]u8, port: u16, host: []const u8, ticket: SessionTicket) void {
    if (host.len > 128) return;
    for (&self.h3_tickets) |*entry| {
        if (entry.valid and addrMatches(entry, family, ip4, ip6) and entry.port == port and entry.host_len == host.len and
            std.mem.eql(u8, entry.host[0..entry.host_len], host))
        {
            entry.ticket = ticket;
            return;
        }
    }
    var slot: ?*TicketEntry = null;
    for (&self.h3_tickets) |*entry| {
        if (!entry.valid) {
            slot = entry;
            break;
        }
    }
    if (slot == null) {
        slot = &self.h3_tickets[self.h3_ticket_next % self.h3_tickets.len];
        self.h3_ticket_next +%= 1;
    }
    const e = slot.?;
    e.* = .{
        .valid = true,
        .family = family,
        .ip4 = ip4,
        .ip6 = ip6,
        .port = port,
        .host_len = @intCast(host.len),
        .ticket = ticket,
    };
    @memcpy(e.host[0..host.len], host);
}

pub const Session = h3_up.Session;
pub const Exchange = h3_up.Exchange;
/// 单 worker H3 回源复用连接上限。
pub const session_capacity: usize = 32;
/// 单会话并发请求流上限。
pub const max_streams_per_session: usize = 16;

/// 单任务待交给 owner 的合成 H1 字节上限。
const task_out_cap: usize = 1 << 16;
/// H2 Link 侧合成响应缓冲上限（超过后暂停拉取 Exchange 事件）。
const h2_link_resp_cap: usize = 1 << 16;
/// 每次 service 最多消费的响应事件数（防单流饿死其他任务）。
const max_events_per_service: usize = 32;

pub const Task = struct {
    allocator: std.mem.Allocator,
    session: ?*Session = null,
    exchange: ?*Exchange = null,
    owner_kind: OwnerKind,
    owner: *anyopaque,
    owner_id: u64 = 0,
    /// 待交给 owner 的合成 H1 响应字节。
    out: std.ArrayListUnmanaged(u8) = .empty,
    out_off: usize = 0,
    headers_sent: bool = false,
    chunked: bool = false,
    zero_sent: bool = false,
    body_allowed: bool = false,
    /// 上游 Exchange 已交付 end/failed 并释放，剩余 out 写完即可回收。
    stream_finished: bool = false,
    /// RFC 9220 扩展 CONNECT WebSocket 隧道任务：响应为 H1 101 握手头 + 原始字节。
    tunnel: bool = false,
    tunnel_open: bool = false,
    ws_accept: [32]u8 = undefined,
    ws_accept_len: usize = 0,
};

const ParsedRequest = struct {
    method: []const u8,
    path: []const u8,
    authority: []const u8,
    ws: bool = false,
    ws_key: []const u8 = "",
    headers: std.ArrayListUnmanaged(h3_client.Header) = .empty,
    body_owned: std.ArrayListUnmanaged(u8) = .empty,
    body: []const u8 = &.{},

    fn deinit(self: *ParsedRequest, allocator: std.mem.Allocator) void {
        self.headers.deinit(allocator);
        self.body_owned.deinit(allocator);
    }
};

fn isDroppedResponseHeader(name: []const u8) bool {
    const dropped = [_][]const u8{
        "host",             "connection",         "keep-alive",
        "proxy-connection", "proxy-authenticate", "proxy-authorization",
        "te",               "trailer",            "transfer-encoding",
        "upgrade",          "content-length",
    };
    for (dropped) |d| {
        if (std.ascii.eqlIgnoreCase(name, d)) return true;
    }
    return false;
}

fn trimAscii(s: []const u8) []const u8 {
    return std.mem.trim(u8, s, " \t");
}

fn parseRequest(allocator: std.mem.Allocator, data: []const u8) !ParsedRequest {
    const head_end = std.mem.indexOf(u8, data, "\r\n\r\n") orelse return error.InvalidRequest;
    const head = data[0..head_end];
    var lines = std.mem.splitSequence(u8, head, "\r\n");
    const req_line = lines.next() orelse return error.InvalidRequest;
    var parts = std.mem.splitScalar(u8, req_line, ' ');
    const method = parts.next() orelse return error.InvalidRequest;
    var target = parts.next() orelse return error.InvalidRequest;
    if (method.len == 0 or target.len == 0) return error.InvalidRequest;
    if (std.mem.startsWith(u8, target, "http://") or std.mem.startsWith(u8, target, "https://")) {
        const scheme_end = std.mem.indexOf(u8, target, "://") orelse 0;
        const rest = target[scheme_end + 3 ..];
        target = if (std.mem.indexOfScalar(u8, rest, '/')) |slash| rest[slash..] else "/";
    }

    var parsed = ParsedRequest{ .method = method, .path = target, .authority = "" };
    errdefer parsed.deinit(allocator);
    var content_length: ?usize = null;
    var chunked = false;
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const name = trimAscii(line[0..colon]);
        const value = trimAscii(line[colon + 1 ..]);
        if (name.len == 0) continue;
        if (std.ascii.eqlIgnoreCase(name, "host")) {
            parsed.authority = value;
            continue;
        }
        if (std.ascii.eqlIgnoreCase(name, "upgrade") and std.ascii.eqlIgnoreCase(value, "websocket")) {
            parsed.ws = true;
            continue;
        }
        if (std.ascii.eqlIgnoreCase(name, "sec-websocket-key")) {
            parsed.ws_key = value;
            continue;
        }
        if (std.ascii.eqlIgnoreCase(name, "sec-websocket-accept")) continue;
        if (std.ascii.eqlIgnoreCase(name, "transfer-encoding")) {
            if (std.ascii.indexOfIgnoreCase(value, "chunked") != null) chunked = true;
            continue;
        }
        if (std.ascii.eqlIgnoreCase(name, "content-length")) {
            content_length = std.fmt.parseUnsigned(usize, value, 10) catch null;
            continue;
        }
        if (isDroppedResponseHeader(name)) continue;
        try parsed.headers.append(allocator, .{ .name = name, .value = value });
    }

    const body_start = head_end + 4;
    if (chunked) {
        var p = body_start;
        while (p < data.len) {
            const line_end = std.mem.indexOfPos(u8, data, p, "\r\n") orelse break;
            const size_line = data[p..line_end];
            const semi = std.mem.indexOfScalar(u8, size_line, ';');
            const hex = trimAscii(if (semi) |s| size_line[0..s] else size_line);
            if (hex.len == 0 or hex.len > 16) return error.InvalidRequest;
            const chunk_len = std.fmt.parseUnsigned(usize, hex, 16) catch return error.InvalidRequest;
            p = line_end + 2;
            if (chunk_len == 0) break;
            if (p > data.len or chunk_len > data.len - p) return error.InvalidRequest;
            const chunk_end = p + chunk_len;
            if (data.len - chunk_end < 2) return error.InvalidRequest;
            if (data[chunk_end] != '\r' or data[chunk_end + 1] != '\n') return error.InvalidRequest;
            try parsed.body_owned.appendSlice(allocator, data[p..chunk_end]);
            p = chunk_end + 2;
        }
        parsed.body = parsed.body_owned.items;
    } else if (content_length) |cl| {
        if (body_start > data.len) return error.InvalidRequest;
        const avail = data.len - body_start;
        const n = @min(cl, avail);
        parsed.body = data[body_start .. body_start + n];
    }
    return parsed;
}

/// 复用同节点空闲会话；无可用会话时在池内创建一条新 QUIC 会话。
fn acquireSession(self: anytype, family: h3_up.AddrFamily, ip4: u32, ip6: [16]u8, node: *proxy_types.UpstreamNode, ca_opt: ?[]const u8, now_ns: u64) ?*Session {
    const cur_gen = self.server_ctx.tablesGeneration();
    for (self.h3_sessions, 0..) |maybe, idx| {
        const s = maybe orelse continue;
        if (self.h3_session_gens[idx] != cur_gen) continue;
        if (s.isClosed()) continue;
        if (s.activeCount() >= max_streams_per_session) continue;
        if (!s.matchesTarget(family, ip4, ip6, node.port, node.host)) continue;
        return s;
    }
    var free_idx: ?usize = null;
    for (self.h3_sessions, 0..) |maybe, idx| {
        if (maybe == null) {
            free_idx = idx;
            break;
        }
    }
    const idx = free_idx orelse return null;
    const cfg = self.server_ctx.proxy;
    const s = Session.initWithTarget(
        self.allocator,
        family,
        ip4,
        ip6,
        node.port,
        node.host,
        cfg.upstream_verify_tls,
        ca_opt,
        upstream_tls.clientAuthFrom(cfg.upstream_client_creds),
        now_ns,
        lookupTicket(self, family, ip4, ip6, node.port, node.host),
    ) catch |err| {
        std.log.warn("Proxy(H3-up): 创建 QUIC 会话失败: {s}", .{@errorName(err)});
        return null;
    };
    self.h3_sessions[idx] = s;
    self.h3_session_gens[idx] = cur_gen;
    self.h3_session_count += 1;
    return s;
}

/// 为 Link/下游连接启动一次 H3 上游请求（成功返回 true，Link 进入 pending 状态由 owner 设置；
/// H1 下游由本模块在响应流式写出后关闭连接）。
pub fn start(
    comptime Net: type,
    self: anytype,
    owner_kind: OwnerKind,
    owner: *anyopaque,
    owner_id: u64,
    h1_request: []const u8,
    node: *proxy_types.UpstreamNode,
    location_idx: u16,
    table_gen: u64,
) bool {
    _ = Net;
    if (self.h3_up_count >= self.h3_up_tasks.len) return false;
    const ip4 = node.resolved_ip.load(.acquire);
    const ip6 = node.resolved_ip6;
    const has_v6 = node.has_ipv6.load(.acquire);
    if (ip4 == 0 and !has_v6) {
        std.log.warn("Proxy(H3-up): 上游 {s}:{d} 无 IP 解析结果", .{ node.host, node.port });
        return false;
    }
    const family: h3_up.AddrFamily = if (ip4 != 0 or !has_v6) .ipv4 else .ipv6;
    var parsed = parseRequest(self.allocator, h1_request) catch |err| {
        std.log.warn("Proxy(H3-up): 解析 H1 请求失败: {s}", .{@errorName(err)});
        return false;
    };
    defer parsed.deinit(self.allocator);

    const cfg = self.server_ctx.proxy;
    const ca_str = cfg.caFile();
    const ca_opt: ?[]const u8 = if (ca_str.len > 0) ca_str else null;
    const timeout_ns: u64 = @intCast(@max(proxy_mod.paramsForLocationGen(self.server_ctx, table_gen, location_idx).connect_timeout_ns, 1));
    const authority = if (parsed.authority.len > 0) parsed.authority else node.host;
    const is_ws = parsed.ws;
    const now_ns = time_util.monotonicNowNs();
    const session = acquireSession(self, family, ip4, ip6, node, ca_opt, now_ns) orelse return false;
    const exchange = session.submit(.{
        .method = if (is_ws) "CONNECT" else parsed.method,
        .path = parsed.path,
        .authority = authority,
        .protocol = if (is_ws) "websocket" else "",
        .headers = parsed.headers.items,
        .body = if (is_ws) &.{} else parsed.body,
    }, timeout_ns, now_ns) catch |err| {
        std.log.warn("Proxy(H3-up): 提交请求失败: {s}", .{@errorName(err)});
        return false;
    };
    const task = self.allocator.create(Task) catch {
        session.releaseExchange(exchange);
        return false;
    };
    task.* = .{
        .allocator = self.allocator,
        .session = session,
        .exchange = exchange,
        .owner_kind = owner_kind,
        .owner = owner,
        .owner_id = owner_id,
        .tunnel = is_ws,
    };
    if (is_ws and parsed.ws_key.len > 0) task.ws_accept_len = computeWsAccept(parsed.ws_key, &task.ws_accept);
    self.h3_up_tasks[self.h3_up_count] = task;
    self.h3_up_count += 1;
    return true;
}

fn releaseTaskExchange(task: *Task) void {
    if (task.exchange) |ex| {
        if (task.session) |s| s.releaseExchange(ex);
        task.exchange = null;
        task.session = null;
    }
}

fn cancelOwner(self: anytype, owner: *anyopaque) void {
    var i: usize = 0;
    while (i < self.h3_up_count) {
        const task = self.h3_up_tasks[i] orelse {
            removeTaskAt(self, i);
            continue;
        };
        if (task.owner != owner) {
            i += 1;
            continue;
        }
        releaseTaskExchange(task);
        task.out.deinit(task.allocator);
        task.allocator.destroy(task);
        removeTaskAt(self, i);
    }
}

/// 下游 Link 回收时取消其挂起的 H3 上游任务，避免悬垂 owner 指针。
pub fn cancelForOwner(self: anytype, owner: *anyopaque) void {
    cancelOwner(self, owner);
}

/// 该 owner 是否有进行中的隧道任务（供 H1 合成下游判断需转发双向字节）。
pub fn ownerIsTunnel(self: anytype, owner: *anyopaque) bool {
    var i: usize = 0;
    while (i < self.h3_up_count) : (i += 1) {
        const task = self.h3_up_tasks[i] orelse continue;
        if (task.owner == owner and task.tunnel) return true;
    }
    return false;
}

/// 下游 WS 隧道上行字节 → H3 上游 Exchange；返回实际接受字节数（0 表示不可接收）。
pub fn queueTunnelDataForOwner(self: anytype, owner: *anyopaque, data: []const u8) usize {
    if (data.len == 0) return 0;
    var i: usize = 0;
    while (i < self.h3_up_count) : (i += 1) {
        const task = self.h3_up_tasks[i] orelse continue;
        if (task.owner != owner or !task.tunnel) continue;
        const sess = task.session orelse return 0;
        const ex = task.exchange orelse return 0;
        sess.queueTunnelData(ex, data) catch return 0;
        return data.len;
    }
    return 0;
}

/// 下游 WS 隧道上行半关闭 → H3 上游请求流 FIN（幂等）。
pub fn queueTunnelEndForOwner(self: anytype, owner: *anyopaque) void {
    var i: usize = 0;
    while (i < self.h3_up_count) : (i += 1) {
        const task = self.h3_up_tasks[i] orelse continue;
        if (task.owner != owner or !task.tunnel) continue;
        const sess = task.session orelse continue;
        const ex = task.exchange orelse continue;
        sess.queueTunnelEnd(ex);
    }
}

fn computeWsAccept(key: []const u8, out: *[32]u8) usize {
    const guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    var h = std.crypto.hash.Sha1.init(.{});
    h.update(key);
    h.update(guid);
    var digest: [20]u8 = undefined;
    h.final(&digest);
    const encoded = std.base64.standard.Encoder.encode(out, &digest);
    return encoded.len;
}

fn removeTaskAt(self: anytype, i: usize) void {
    self.h3_up_count -= 1;
    if (i != self.h3_up_count) self.h3_up_tasks[i] = self.h3_up_tasks[self.h3_up_count];
    self.h3_up_tasks[self.h3_up_count] = null;
}

fn abortTask(self: anytype, i: usize, task: *Task) void {
    releaseTaskExchange(task);
    task.out.deinit(task.allocator);
    task.allocator.destroy(task);
    removeTaskAt(self, i);
}

fn taskPending(task: *const Task) []const u8 {
    return task.out.items[task.out_off..];
}

fn taskConsume(task: *Task, n: usize) void {
    if (n == 0) return;
    const pending_len = task.out.items.len - task.out_off;
    if (n >= pending_len) {
        task.out.clearRetainingCapacity();
        task.out_off = 0;
        return;
    }
    const rem = pending_len - n;
    std.mem.copyForwards(u8, task.out.items[0..rem], task.out.items[task.out_off + n ..]);
    task.out.items.len = rem;
    task.out_off = 0;
}

fn validResponseHeaderName(name: []const u8) bool {
    if (name.len == 0) return false;
    for (name) |ch| {
        const ok = std.ascii.isAlphanumeric(ch) or switch (ch) {
            '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~' => true,
            else => false,
        };
        if (!ok) return false;
    }
    return true;
}

fn validResponseHeaderValue(value: []const u8) bool {
    for (value) |ch| {
        if (ch == 0x7f) return false;
        if (ch < 0x20 and ch != '\t') return false;
    }
    return true;
}

fn appendResponseHeader(task: *Task, name: []const u8, value: []const u8) !void {
    if (name.len == 0 or name[0] == ':') return;
    if (isDroppedResponseHeader(name)) return;
    if (!validResponseHeaderName(name) or !validResponseHeaderValue(value)) return;
    try task.out.appendSlice(task.allocator, name);
    try task.out.appendSlice(task.allocator, ": ");
    try task.out.appendSlice(task.allocator, value);
    try task.out.appendSlice(task.allocator, "\r\n");
}

fn emitH1Headers(task: *Task, status_in: u16, headers: []const h3_client.Header) !void {
    const status = if (status_in == 0) 502 else status_in;
    const is_head = if (task.exchange) |ex| ex.isHead() else false;
    const no_body = is_head or status == 204 or status == 304 or (status >= 100 and status < 200);
    task.chunked = !no_body;
    task.body_allowed = !no_body;
    var line_buf: [64]u8 = undefined;
    const line = try std.fmt.bufPrint(&line_buf, "HTTP/1.1 {d} OK\r\n", .{status});
    try task.out.appendSlice(task.allocator, line);
    for (headers) |h| try appendResponseHeader(task, h.name, h.value);
    const extra: []const u8 = if (task.chunked)
        "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    else
        "Content-Length: 0\r\nConnection: close\r\n\r\n";
    try task.out.appendSlice(task.allocator, extra);
    task.headers_sent = true;
}

fn emitH1Data(task: *Task, chunk: []const u8) !void {
    if (!task.chunked or !task.body_allowed or !task.headers_sent or chunk.len == 0) return;
    var len_buf: [24]u8 = undefined;
    const hex = try std.fmt.bufPrint(&len_buf, "{x}\r\n", .{chunk.len});
    try task.out.appendSlice(task.allocator, hex);
    try task.out.appendSlice(task.allocator, chunk);
    try task.out.appendSlice(task.allocator, "\r\n");
}

fn emitH1Trailers(task: *Task, trailers: []const h3_client.Header) !void {
    if (!task.chunked) return;
    if (!task.zero_sent) {
        try task.out.appendSlice(task.allocator, "0\r\n");
        task.zero_sent = true;
    }
    for (trailers) |h| try appendResponseHeader(task, h.name, h.value);
}

fn emitH1End(task: *Task) !void {
    if (!task.chunked) return;
    if (!task.zero_sent) {
        try task.out.appendSlice(task.allocator, "0\r\n");
        task.zero_sent = true;
    }
    try task.out.appendSlice(task.allocator, "\r\n");
}

/// 忽略 OOM 的追加（错误收敛路径用，避免裸 catch）。
fn appendIgnore(task: *Task, bytes: []const u8) void {
    task.out.appendSlice(task.allocator, bytes) catch |err| {
        std.log.debug("Proxy(H3-up): 追加合成响应失败: {s}", .{@errorName(err)});
    };
}

/// 未写出响应头时回完整错误响应；已写出时用 chunked 终止块收敛（截断）。
fn emitH1Error(task: *Task, status: u16) void {
    if (!task.headers_sent) {
        if (buildSyntheticError(task.allocator, status)) |bytes| {
            defer task.allocator.free(bytes);
            appendIgnore(task, bytes);
        } else |_| {}
        task.headers_sent = true;
        task.chunked = false;
        task.zero_sent = false;
        return;
    }
    if (task.chunked) {
        if (!task.zero_sent) {
            appendIgnore(task, "0\r\n");
            task.zero_sent = true;
        }
        appendIgnore(task, "\r\n");
    }
}

fn buildSyntheticError(allocator: std.mem.Allocator, fail_status: u16) ![]u8 {
    const body = if (fail_status == 504) "Gateway Timeout" else "Bad Gateway";
    var line_buf: [96]u8 = undefined;
    const line = try std.fmt.bufPrint(&line_buf, "HTTP/1.1 {d} ERR\r\nContent-Type: text/plain\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n", .{ fail_status, body.len });
    const out = try allocator.alloc(u8, line.len + body.len);
    @memcpy(out[0..line.len], line);
    @memcpy(out[line.len..], body);
    return out;
}

/// 上游 H3 2xx 扩展 CONNECT 响应 → H1 101 握手头（供 H1/H2/H3 下游隧道复用）。
fn emitTunnelUpgrade(task: *Task, headers: []const h3_client.Header) !void {
    try task.out.appendSlice(task.allocator, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n");
    if (task.ws_accept_len > 0) {
        try task.out.appendSlice(task.allocator, "Sec-WebSocket-Accept: ");
        try task.out.appendSlice(task.allocator, task.ws_accept[0..task.ws_accept_len]);
        try task.out.appendSlice(task.allocator, "\r\n");
    }
    for (headers) |h| {
        if (!std.ascii.eqlIgnoreCase(h.name, "sec-websocket-protocol")) continue;
        if (h.value.len == 0 or h.value.len >= 256) continue;
        var valid = true;
        for (h.value) |ch| {
            if (ch == 0 or ch == '\r' or ch == '\n') {
                valid = false;
                break;
            }
        }
        if (!valid) continue;
        try task.out.appendSlice(task.allocator, "sec-websocket-protocol: ");
        try task.out.appendSlice(task.allocator, h.value);
        try task.out.appendSlice(task.allocator, "\r\n");
    }
    try task.out.appendSlice(task.allocator, "\r\n");
    task.headers_sent = true;
    task.tunnel_open = true;
    task.chunked = false;
    task.body_allowed = true;
}

fn handleEvent(task: *Task, ev: h3_up.ResponseEvent) bool {
    switch (ev) {
        .headers => |resp_in| {
            var resp = resp_in;
            defer resp.deinit(task.allocator);
            if (task.tunnel and resp.status >= 200 and resp.status < 300) {
                emitTunnelUpgrade(task, resp.headers.items) catch return false;
            } else {
                emitH1Headers(task, resp.status, resp.headers.items) catch return false;
            }
        },
        .data => |chunk| {
            defer task.allocator.free(chunk);
            if (task.tunnel and task.tunnel_open) {
                task.out.appendSlice(task.allocator, chunk) catch return false;
            } else {
                emitH1Data(task, chunk) catch return false;
            }
        },
        .trailers => |tr_in| {
            var tr = tr_in;
            defer tr.deinit(task.allocator);
            if (!(task.tunnel and task.tunnel_open)) emitH1Trailers(task, tr.trailers.items) catch return false;
        },
        .end => {
            if (!(task.tunnel and task.tunnel_open)) emitH1End(task) catch return false;
            task.stream_finished = true;
            releaseTaskExchange(task);
        },
        .failed => |err| {
            if (!(task.tunnel and task.tunnel_open)) emitH1Error(task, if (err == error.Timeout) 504 else 502);
            task.stream_finished = true;
            releaseTaskExchange(task);
        },
    }
    return true;
}

fn ownerAccepts(self: anytype, task: *Task) bool {
    switch (task.owner_kind) {
        .h3_link => {
            const link: *h3_proxy.Link = @ptrCast(@alignCast(task.owner));
            return h3_proxy.acceptingInput(link);
        },
        .h2_link => {
            const link: *h2_proxy.Link = @ptrCast(@alignCast(task.owner));
            return (link.h3_resp.items.len - link.h3_resp_off) < h2_link_resp_cap;
        },
        .h1_ctx => {
            _ = self.conn_map.get(task.owner_id) orelse return false;
            return true;
        },
    }
}

/// 将 task.out 交给 owner；返回 false 表示 owner 写入失败/已关闭，任务应回收。
fn pumpTaskOut(comptime Net: type, self: anytype, task: *Task) bool {
    switch (task.owner_kind) {
        .h3_link => {
            const link: *h3_proxy.Link = @ptrCast(@alignCast(task.owner));
            while (taskPending(task).len > 0 and h3_proxy.acceptingInput(link)) {
                const n = @min(taskPending(task).len, 1 << 13);
                h3_proxy.feed(link, taskPending(task)[0..n]);
                if (link.retry_requested) return false;
                taskConsume(task, n);
            }
            if (link.closed) return false;
        },
        .h2_link => {
            const link: *h2_proxy.Link = @ptrCast(@alignCast(task.owner));
            while (taskPending(task).len > 0) {
                const used = link.h3_resp.items.len - link.h3_resp_off;
                if (used >= h2_link_resp_cap) break;
                const room = h2_link_resp_cap - used;
                const n = @min(taskPending(task).len, room);
                link.h3_resp.appendSlice(link.allocator, taskPending(task)[0..n]) catch {
                    link.err_status = h2_proxy.status_bad_gateway;
                    return false;
                };
                taskConsume(task, n);
            }
        },
        .h1_ctx => {
            const dctx = self.conn_map.get(task.owner_id) orelse return false;
            if (@as(*anyopaque, @ptrCast(dctx)) != task.owner) return false;
            dctx.keep_alive = false;
            dctx.state = .Bridged;
            while (taskPending(task).len > 0 and dctx.tx_len < dctx.tx_buffer.len) {
                const room = dctx.tx_buffer.len - dctx.tx_len;
                const n = @min(room, taskPending(task).len);
                const chunk = taskPending(task)[0..n];
                if (dctx.proxy_h1_filter) |ptr| {
                    const st: *proxy_h1_compress.State = @ptrCast(@alignCast(ptr));
                    const out = st.feed(chunk) catch {
                        if (self.conn_map.get(dctx.id) != null) self.closeConnection(dctx.id);
                        return false;
                    };
                    if (st.retryRequested()) {
                        const next_tries: u8 = dctx.proxy_tries +% 1;
                        if (proxy_mod.selectNodeForLocationGen(dctx.server_ctx, dctx.table_gen, dctx.location_idx, next_tries, dctx.proxy_start_idx) != null) {
                            // 拆掉当前 H3 任务并在回收后重连下一节点（避免任务内自回收冲突）。
                            dctx.proxy_h1_filter = null;
                            dctx.proxy_tries = next_tries;
                            dctx.state = .ProxyConnecting;
                            dctx.close_reason = null;
                            dctx.synthetic_upstream = false;
                            dctx.synthetic_tunnel = false;
                            dctx.proxy_node = null;
                            dctx.proxy_retry_pending = true;
                            return false;
                        }
                        const tail = st.declineRetry();
                        if (tail.len > 0) {
                            @import("../handler/proxy_cache.zig").feedCtx(dctx, tail);
                            worker_bridge.bridgeForward(Net, dctx, dctx.id, tail) catch |err| {
                                std.log.warn("Proxy(H3-up/H1): 写下游响应失败 conn={}: {s}", .{ dctx.id, @errorName(err) });
                                if (self.conn_map.get(dctx.id) != null) self.closeConnection(dctx.id);
                                return false;
                            };
                        }
                        taskConsume(task, n);
                        continue;
                    }
                    if (out.len > 0) {
                        @import("../handler/proxy_cache.zig").feedCtx(dctx, out);
                        worker_bridge.bridgeForward(Net, dctx, dctx.id, out) catch |err| {
                            std.log.warn("Proxy(H3-up/H1): 写下游响应失败 conn={}: {s}", .{ dctx.id, @errorName(err) });
                            if (self.conn_map.get(dctx.id) != null) self.closeConnection(dctx.id);
                            return false;
                        };
                    }
                } else {
                    @import("../handler/proxy_cache.zig").feedCtx(dctx, chunk);
                    worker_bridge.bridgeForward(Net, dctx, dctx.id, chunk) catch |err| {
                        std.log.warn("Proxy(H3-up/H1): 写下游响应失败 conn={}: {s}", .{ dctx.id, @errorName(err) });
                        if (self.conn_map.get(dctx.id) != null) self.closeConnection(dctx.id);
                        return false;
                    };
                }
                taskConsume(task, n);
            }
        },
    }
    return true;
}

/// pumpTaskOut 失败后的任务回收：清理 owner 挂起标记，并在 H1 下游重试挂起时重新发起连接。
fn abortPumpFailedTask(comptime Net: type, self: anytype, i: usize, task: *Task) void {
    const owner_kind = task.owner_kind;
    const owner_id = task.owner_id;
    var retry_h3_link: ?*h3_proxy.Link = null;
    if (owner_kind == .h3_link) {
        const link: *h3_proxy.Link = @ptrCast(@alignCast(task.owner));
        link.h3_up_pending = false;
        if (link.retry_requested) retry_h3_link = link;
    } else if (owner_kind == .h2_link) {
        const link: *h2_proxy.Link = @ptrCast(@alignCast(task.owner));
        link.h3_pending = false;
    }
    abortTask(self, i, task);
    if (retry_h3_link) |link| {
        _ = @import("worker_ops_proxy_h3.zig").retryH3LinkOnStatus(Net, self, link);
        return;
    }
    if (owner_kind == .h1_ctx) {
        if (self.conn_map.get(owner_id)) |dctx| {
            if (dctx.proxy_retry_pending) {
                dctx.proxy_retry_pending = false;
                self.startProxyConnect(owner_id, dctx);
            }
        }
    }
}

/// 每轮驱动 H3 上游会话池与任务；返回 true 表示任务已移除。
fn serviceTask(comptime Net: type, self: anytype, i: usize, task: *Task) bool {
    if (task.owner_kind == .h1_ctx) {
        const dctx_opt = self.conn_map.get(task.owner_id);
        const valid = if (dctx_opt) |dctx| task.owner == @as(*anyopaque, @ptrCast(dctx)) else false;
        if (!valid) {
            abortTask(self, i, task);
            return true;
        }
    }
    if (!pumpTaskOut(Net, self, task)) {
        abortPumpFailedTask(Net, self, i, task);
        return true;
    }
    if (!task.stream_finished and task.exchange != null and taskPending(task).len < task_out_cap and ownerAccepts(self, task)) {
        var events: usize = 0;
        while (events < max_events_per_service and taskPending(task).len < task_out_cap and ownerAccepts(self, task)) : (events += 1) {
            const ex = task.exchange orelse break;
            const maybe = ex.nextEvent() catch {
                emitH1Error(task, 502);
                task.stream_finished = true;
                releaseTaskExchange(task);
                break;
            };
            const ev = maybe orelse break;
            if (!handleEvent(task, ev)) {
                if (task.owner_kind == .h3_link) {
                    const link: *h3_proxy.Link = @ptrCast(@alignCast(task.owner));
                    link.h3_up_pending = false;
                } else if (task.owner_kind == .h2_link) {
                    const link: *h2_proxy.Link = @ptrCast(@alignCast(task.owner));
                    link.h3_pending = false;
                }
                abortTask(self, i, task);
                return true;
            }
        }
    }
    if (!pumpTaskOut(Net, self, task)) {
        abortPumpFailedTask(Net, self, i, task);
        return true;
    }
    if (task.stream_finished and taskPending(task).len == 0) {
        switch (task.owner_kind) {
            .h3_link => {
                const link: *h3_proxy.Link = @ptrCast(@alignCast(task.owner));
                link.h3_up_pending = false;
                if (task.tunnel) link.up_eof = true;
                if (!link.ended and !link.failed) {
                    if (h3_proxy.stageEmpty(link)) {
                        h3_proxy.finishEof(link);
                    } else {
                        link.eof_pending = true;
                    }
                }
            },
            .h2_link => {
                const link: *h2_proxy.Link = @ptrCast(@alignCast(task.owner));
                link.h3_pending = false;
                link.created_ns = time_util.nanoTimestamp();
                if (task.tunnel) link.up_eof = true;
            },
            .h1_ctx => {
                const dctx = self.conn_map.get(task.owner_id);
                if (dctx) |d| {
                    if (d.proxy_h1_filter) |ptr| {
                        const st: *proxy_h1_compress.State = @ptrCast(@alignCast(ptr));
                        const tail = st.finish();
                        if (tail.len > 0) {
                            @import("../handler/proxy_cache.zig").feedCtx(d, tail);
                            worker_bridge.bridgeForward(Net, d, d.id, tail) catch |err| {
                                std.log.debug("Proxy(H3-up/H1): 刷出过滤尾字节失败 conn={}: {}", .{ d.id, err });
                            };
                        }
                        d.proxy_h1_filter = null;
                    }
                    if (d.tx_len != 0) return false;
                    const down_id = d.id;
                    abortTask(self, i, task);
                    if (self.conn_map.get(down_id) != null) self.closeConnection(down_id);
                    return true;
                }
            },
        }
        abortTask(self, i, task);
        return true;
    }
    return false;
}

/// 每轮驱动 H3 上游会话池与任务；完成者把合成 H1 响应交给 owner Link / H1 下游。
pub fn service(comptime Net: type, self: anytype, now_ns: u64) void {
    serviceSessions(self, now_ns);
    var i: usize = 0;
    while (i < self.h3_up_count) {
        const task = self.h3_up_tasks[i] orelse {
            removeTaskAt(self, i);
            continue;
        };
        if (serviceTask(Net, self, i, task)) continue;
        i += 1;
    }
}

const testing = std.testing;

test "worker_ops_upstream_h3: H1 upgrade request maps to extended CONNECT tunnel" {
    const alloc = testing.allocator;
    const raw = "GET /ws/chat HTTP/1.1\r\nHost: echo.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: chat\r\n\r\n";
    var parsed = try parseRequest(alloc, raw);
    defer parsed.deinit(alloc);
    try testing.expect(parsed.ws);
    try testing.expectEqualStrings("/ws/chat", parsed.path);
    try testing.expectEqualStrings("echo.test", parsed.authority);
    try testing.expectEqualStrings("dGhlIHNhbXBsZSBub25jZQ==", parsed.ws_key);
    var saw_proto = false;
    var saw_upgrade = false;
    for (parsed.headers.items) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "sec-websocket-protocol")) saw_proto = true;
        if (std.ascii.eqlIgnoreCase(h.name, "upgrade")) saw_upgrade = true;
    }
    try testing.expect(saw_proto);
    try testing.expect(!saw_upgrade);
}

test "worker_ops_upstream_h3: tunnel headers map 2xx to 101 and pass raw data through" {
    const alloc = testing.allocator;
    const task = try alloc.create(Task);
    defer alloc.destroy(task);
    task.* = .{
        .allocator = alloc,
        .owner_kind = .h1_ctx,
        .owner = @ptrFromInt(1),
        .tunnel = true,
    };
    defer task.out.deinit(alloc);
    const accept = computeWsAccept("dGhlIHNhbXBsZSBub25jZQ==", &task.ws_accept);
    task.ws_accept_len = accept;

    var hdrs = std.ArrayListUnmanaged(h3_client.Header).empty;
    try hdrs.append(alloc, .{ .name = "sec-websocket-protocol", .value = "chat" });
    const resp = h3_client.ClientResponse{ .status = 200, .headers = hdrs };
    try testing.expect(handleEvent(task, .{ .headers = resp }));

    const head = task.out.items;
    try testing.expect(std.mem.startsWith(u8, head, "HTTP/1.1 101 Switching Protocols\r\n"));
    try testing.expect(std.mem.indexOf(u8, head, "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n") != null);
    try testing.expect(std.mem.indexOf(u8, head, "sec-websocket-protocol: chat\r\n") != null);
    try testing.expect(std.mem.endsWith(u8, head, "\r\n\r\n"));
    try testing.expect(task.tunnel_open);

    const chunk = try alloc.dupe(u8, "BIN-0");
    try testing.expect(handleEvent(task, .{ .data = chunk }));
    try testing.expect(std.mem.endsWith(u8, task.out.items, "BIN-0"));
    const before_end = task.out.items.len;
    try testing.expect(handleEvent(task, .end));
    try testing.expect(task.stream_finished);
    // 隧道结束不得追加 chunked 终止块。
    try testing.expectEqual(before_end, task.out.items.len);
}

test "worker_ops_upstream_h3: non-2xx tunnel response falls back to normal H1 response" {
    const alloc = testing.allocator;
    const task = try alloc.create(Task);
    defer alloc.destroy(task);
    task.* = .{
        .allocator = alloc,
        .owner_kind = .h3_link,
        .owner = @ptrFromInt(2),
        .tunnel = true,
    };
    defer task.out.deinit(alloc);
    var hdrs = std.ArrayListUnmanaged(h3_client.Header).empty;
    try hdrs.append(alloc, .{ .name = "content-type", .value = "text/plain" });
    const resp = h3_client.ClientResponse{ .status = 403, .headers = hdrs };
    try testing.expect(handleEvent(task, .{ .headers = resp }));
    try testing.expect(std.mem.startsWith(u8, task.out.items, "HTTP/1.1 403 OK\r\n"));
    try testing.expect(!task.tunnel_open);
    try testing.expect(task.chunked);
}

fn serviceSessions(self: anytype, now_ns: u64) void {
    const idle_ns: u64 = @intCast(@max(proxy_mod.paramsFor(self.server_ctx).bridge_idle_ns, 1));
    var i: usize = 0;
    while (i < self.h3_sessions.len) : (i += 1) {
        const s = self.h3_sessions[i] orelse continue;
        s.service(now_ns);
        if (s.pollTicket()) |ticket| {
            storeTicket(self, s.remote_family, s.remote_ip4, s.remote_ip6, s.remote_port, s.server_name, ticket);
        }
        const stale_gen = self.h3_session_gens[i] != self.server_ctx.tablesGeneration();
        const idle_expired = if (s.activeCount() == 0) blk: {
            if (stale_gen) break :blk true;
            const since = s.idleSince() orelse break :blk false;
            break :blk now_ns >= since and now_ns - since >= idle_ns;
        } else false;
        if ((s.isClosed() and s.activeCount() == 0) or idle_expired) {
            s.destroy();
            self.h3_sessions[i] = null;
            self.h3_session_gens[i] = 0;
            if (self.h3_session_count > 0) self.h3_session_count -= 1;
        }
    }
}

test "h3 upstream: worker ticket cache matches ip/port/host and evicts oldest" {
    const Fake = struct {
        h3_tickets: [ticket_capacity]TicketEntry = [_]TicketEntry{.{}} ** ticket_capacity,
        h3_ticket_next: usize = 0,
    };
    var fake = Fake{};
    var ticket = SessionTicket{ .identity_len = 3, .lifetime_sec = 3600 };
    ticket.identity[0..3].* = .{ 'a', 'b', 'c' };
    storeTicket(&fake, .ipv4, 0x7f000001, [_]u8{0} ** 16, 443, "a.test", ticket);
    try testing.expect(lookupTicket(&fake, .ipv4, 0x7f000001, [_]u8{0} ** 16, 443, "a.test") != null);
    try testing.expect(lookupTicket(&fake, .ipv4, 0x7f000001, [_]u8{0} ** 16, 443, "b.test") == null);
    try testing.expect(lookupTicket(&fake, .ipv4, 0x7f000002, [_]u8{0} ** 16, 443, "a.test") == null);
    try testing.expect(lookupTicket(&fake, .ipv4, 0x7f000001, [_]u8{0} ** 16, 8443, "a.test") == null);

    var i: usize = 0;
    while (i < ticket_capacity) : (i += 1) {
        var hbuf: [32]u8 = undefined;
        const host = try std.fmt.bufPrint(&hbuf, "h{d}.test", .{i});
        storeTicket(&fake, .ipv4, 0x7f000001, [_]u8{0} ** 16, @intCast(1000 + i), host, ticket);
    }
    // 超过容量后覆盖最旧条目。
    storeTicket(&fake, .ipv4, 0x7f000001, [_]u8{0} ** 16, 9999, "overflow.test", ticket);
    try testing.expect(lookupTicket(&fake, .ipv4, 0x7f000001, [_]u8{0} ** 16, 9999, "overflow.test") != null);
}
