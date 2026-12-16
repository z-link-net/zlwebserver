//! 回源连接编解码（代理桥上游侧）：TLS H1、TLS H2、明文 H2。
// ============================================================================
// 每个上游连接持有独立 `tls_client_async.Client` 和/或 H2 客户端翻译器：
// - tls_h1：下游 H1 字节加密直传（历史行为）；
// - tls_h2：下游 H1 ↔ 上游 H2 翻译，翻译后的 H2 帧再经 TLS 加密；
// - plain_h2：h2c 明文上游，同样做 H1 ↔ H2 翻译，但不加密。
// Worker 在桥接态仍只看到 feed/queue/plaintext/output 四个字节入口，
// 协议翻译完全封装在 Handle 内。指针挂在 RequestContext.upstream_tls，
// 关闭时统一释放。
// ============================================================================
const std = @import("std");
const ctx_mod = @import("../pipeline/context.zig");
const h2client = @import("../protocol/http2/client.zig");
const tls_async = @import("zlcore").impl.tls_client_async;

const Mode = enum { tls_h1, tls_h2, plain_h2, tls_h2_session };

/// 回源 mTLS 凭据所有者：证书凭据 + Certificate 消息体 + 绑定签名回调的 ClientAuth。
/// 由启动期构建并持有至进程退出；`auth.sign_ctx` 与 `cert_chain` 均指向本结构内稳定存储。
pub const UpstreamClientCreds = struct {
    creds: tls_async.CertificateCredentials,
    body: []u8,
    auth: tls_async.ClientAuth,
};

pub fn loadClientCreds(allocator: std.mem.Allocator, cert_path: []const u8, key_path: []const u8) !*UpstreamClientCreds {
    const box = try allocator.create(UpstreamClientCreds);
    errdefer allocator.destroy(box);
    var creds = try tls_async.CertificateCredentials.loadFromFiles(allocator, cert_path, key_path);
    errdefer creds.deinit();
    const body = try creds.buildClientCertificateBody(allocator);
    errdefer allocator.free(body);
    box.* = .{ .creds = creds, .body = body, .auth = undefined };
    // 签名回调需指向 box 内的凭据（堆地址稳定），而不能指向局部变量。
    box.auth = box.creds.clientAuth(body);
    return box;
}

pub fn deinitClientCreds(raw: ?*anyopaque, allocator: std.mem.Allocator) void {
    const box: *UpstreamClientCreds = @ptrCast(@alignCast(raw orelse return));
    box.creds.deinit();
    allocator.free(box.body);
    allocator.destroy(box);
}

pub fn clientAuthFrom(raw: ?*anyopaque) ?tls_async.ClientAuth {
    const box: *UpstreamClientCreds = @ptrCast(@alignCast(raw orelse return null));
    return box.auth;
}

const Handle = struct {
    allocator: std.mem.Allocator,
    mode: Mode,
    tls: ?tls_async.Client = null,
    h2: ?h2client.Client = null,

    fn deinit(self: *Handle) void {
        if (self.tls) |*c| c.deinit();
        if (self.h2) |*c| c.deinit();
    }
};

pub fn attach(
    allocator: std.mem.Allocator,
    ctx: *ctx_mod.RequestContext,
    host: []const u8,
    initial_request: []const u8,
    verify_tls: bool,
    ca_file: []const u8,
    trust: ?*const tls_async.TrustStore,
    client_auth: ?tls_async.ClientAuth,
    tls_enabled: bool,
    h2_enabled: bool,
) !void {
    const handle = try allocator.create(Handle);
    errdefer allocator.destroy(handle);
    if (!tls_enabled and !h2_enabled) return error.UnsupportedUpstreamMode;
    const mode: Mode = if (!tls_enabled) .plain_h2 else if (h2_enabled) .tls_h2 else .tls_h1;
    handle.* = .{ .allocator = allocator, .mode = mode };
    errdefer handle.deinit();

    if (mode != .tls_h1) {
        handle.h2 = try h2client.Client.init(allocator, if (tls_enabled) "https" else "http", host);
        try handle.h2.?.writeRequest(initial_request);
    }

    if (tls_enabled) {
        const io = std.Io.Threaded.global_single_threaded.io();
        handle.tls = try tls_async.Client.init(allocator, io, .{
            .server_name = host,
            .alpn = if (mode == .tls_h2) "h2" else "http/1.1",
            .ca_file = if (ca_file.len > 0) ca_file else null,
            .verify_tls = verify_tls,
            .trust = trust,
            .client_auth = client_auth,
        });
        if (mode == .tls_h2) {
            // H2 必须真正协商到 h2；否则按 H1 发送帧会被上游误判。
            handle.tls.?.tls.require_alpn = true;
            const h2_initial = handle.h2.?.pendingOutput();
            try handle.tls.?.start(host, h2_initial);
            handle.h2.?.consumeOutput(h2_initial.len);
        } else {
            try handle.tls.?.start(host, initial_request);
        }
    }
    ctx.upstream_tls = handle;
    ctx.upstream_tls_deinit = deinitHandle;
}

/// 池化 H2 会话的 TLS 传输层：ALPN 只协商 h2，应用层字节由调用方（H2 会话）
/// 自己成帧，本 Handle 只负责加解密与收发缓冲（handle.h2 为空）。
pub fn attachSession(
    allocator: std.mem.Allocator,
    ctx: *ctx_mod.RequestContext,
    host: []const u8,
    initial: []const u8,
    verify_tls: bool,
    ca_file: []const u8,
    trust: ?*const tls_async.TrustStore,
    client_auth: ?tls_async.ClientAuth,
) !void {
    const handle = try allocator.create(Handle);
    errdefer allocator.destroy(handle);
    handle.* = .{ .allocator = allocator, .mode = .tls_h2_session };
    errdefer handle.deinit();
    const io = std.Io.Threaded.global_single_threaded.io();
    handle.tls = try tls_async.Client.init(allocator, io, .{
        .server_name = host,
        .alpn = "h2",
        .ca_file = if (ca_file.len > 0) ca_file else null,
        .verify_tls = verify_tls,
        .trust = trust,
        .client_auth = client_auth,
    });
    // 必须真正协商到 h2：回落到 http/1.1 会让后续帧被上游误判。
    handle.tls.?.tls.require_alpn = true;
    try handle.tls.?.start(host, initial);
    ctx.upstream_tls = handle;
    ctx.upstream_tls_deinit = deinitHandle;
}

fn deinitHandle(raw: ?*anyopaque, _: std.mem.Allocator) void {
    const handle: *Handle = @ptrCast(@alignCast(raw orelse return));
    const allocator = handle.allocator;
    handle.deinit();
    allocator.destroy(handle);
}

pub fn trustFrom(raw: ?*anyopaque) ?*const tls_async.TrustStore {
    return @ptrCast(@alignCast(raw orelse return null));
}

fn handleFor(ctx: *ctx_mod.RequestContext) ?*Handle {
    const raw = ctx.upstream_tls orelse return null;
    return @ptrCast(@alignCast(raw));
}

/// H2 翻译器新产生的帧：TLS 模式下立刻交给 TLS 客户端排队加密，
/// 明文模式下留在 H2 客户端输出缓冲由 output() 取出。
fn pumpH2(handle: *Handle) !void {
    const c = if (handle.h2) |*v| v else return;
    const out = c.pendingOutput();
    if (out.len == 0) return;
    if (handle.tls) |*tls| {
        try tls.queueApp(out);
        c.consumeOutput(out.len);
    }
}

pub fn feed(ctx: *ctx_mod.RequestContext, data: []const u8) !void {
    const handle = handleFor(ctx) orelse return error.NotTlsUpstream;
    if (handle.mode == .plain_h2) {
        try handle.h2.?.feed(data);
        return;
    }
    try handle.tls.?.feed(data);
    try handle.tls.?.pump();
    const h2 = if (handle.h2) |*v| v else return;
    while (true) {
        const pt = handle.tls.?.plaintext();
        if (pt.len == 0) break;
        try h2.feed(pt);
        handle.tls.?.consumePlaintext(pt.len);
        try pumpH2(handle);
    }
}

pub fn queue(ctx: *ctx_mod.RequestContext, data: []const u8) !void {
    const handle = handleFor(ctx) orelse return error.NotTlsUpstream;
    if (handle.h2) |*c| {
        try c.writeRequest(data);
        try pumpH2(handle);
        return;
    }
    try handle.tls.?.queueApp(data);
}

pub fn output(ctx: *ctx_mod.RequestContext) []const u8 {
    const handle = handleFor(ctx) orelse return "";
    if (handle.tls) |*c| return c.pendingOutput();
    return handle.h2.?.pendingOutput();
}

pub fn consumeOutput(ctx: *ctx_mod.RequestContext, n: usize) void {
    const handle = handleFor(ctx) orelse return;
    if (handle.tls) |*c| return c.consumeOutput(n);
    if (handle.h2) |*c| c.consumeOutput(n);
}

pub fn plaintext(ctx: *ctx_mod.RequestContext) []const u8 {
    const handle = handleFor(ctx) orelse return "";
    if (handle.h2) |*c| return c.plaintext();
    return handle.tls.?.plaintext();
}

pub fn consumePlaintext(ctx: *ctx_mod.RequestContext, n: usize) void {
    const handle = handleFor(ctx) orelse return;
    if (handle.h2) |*c| return c.consumePlaintext(n);
    handle.tls.?.consumePlaintext(n);
}

/// H2/H2C 上游的 WS 隧道是否已结束（上游 END_STREAM 或连接错误），
/// 用于把上游关闭传播为 H1 下游连接的关闭。
pub fn wsTunnelEnded(ctx: *ctx_mod.RequestContext) bool {
    const handle = handleFor(ctx) orelse return false;
    const c = if (handle.h2) |*v| v else return false;
    return c.ws and c.ws_established and c.isFinished();
}

test "upstream_tls: wrapper handshake, request encryption, response decryption" {
    const testing = std.testing;
    const handshake = @import("zlcore").impl.tls_handshake;
    const tls_record = @import("zlcore").impl.tls_record;
    const blocking = @import("zlcore").impl.tls_client;

    var rx: [64]u8 = undefined;
    var tx: [64]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 50,
        .arena = std.heap.ArenaAllocator.init(testing.allocator),
        .rx_buffer = &rx,
        .tx_buffer = &tx,
    };
    defer ctx.deinit();

    const request = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
    try attach(testing.allocator, &ctx, "localhost", request, false, "", null, null, true, false);
    const ch = output(&ctx);
    try testing.expect(ch.len > 5 and ch[0] == 0x16);

    var server_keys = handshake.HandshakeKeys{};
    try handshake.processClientHello(&server_keys, ch[5..]);
    var flight: [blocking.MAX_HANDSHAKE]u8 = undefined;
    const flight_len = try handshake.buildServerHelloResponse(&server_keys, &flight);
    consumeOutput(&ctx, ch.len);

    try feed(&ctx, flight[0..flight_len]);
    const out = output(&ctx);
    const fin = try handshake.verifyClientFinished(&server_keys, out);
    var dec: [256]u8 = undefined;
    const req = try tls_record.decryptTls13Record(
        blocking.tls_suite,
        &server_keys.app_rx_key,
        &server_keys.app_rx_iv,
        0,
        out[fin..],
        &dec,
    );
    try testing.expectEqualStrings(request, req.plaintext);

    var resp: [256]u8 = undefined;
    const resp_len = try tls_record.encryptTls13Record(
        blocking.tls_suite,
        &server_keys.app_tx_key,
        &server_keys.app_tx_iv,
        0,
        0x17,
        "HTTP/1.1 204 No Content\r\n\r\n",
        &resp,
    );
    try feed(&ctx, resp[0..resp_len]);
    const pt = plaintext(&ctx);
    try testing.expectEqualStrings("HTTP/1.1 204 No Content\r\n\r\n", pt);
    consumePlaintext(&ctx, pt.len);
    try testing.expectEqual(@as(usize, 0), plaintext(&ctx).len);
}

test "upstream_tls: plain h2c upstream translates both directions" {
    const testing = std.testing;
    const enc = @import("../protocol/http2/hpack_encode.zig");

    var rx: [64]u8 = undefined;
    var tx: [64]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 51,
        .arena = std.heap.ArenaAllocator.init(testing.allocator),
        .rx_buffer = &rx,
        .tx_buffer = &tx,
    };
    defer ctx.deinit();

    try attach(testing.allocator, &ctx, "plain.test", "GET /h2 HTTP/1.1\r\nHost: plain.test\r\n\r\n", false, "", null, null, false, true);
    const out = output(&ctx);
    try testing.expect(std.mem.startsWith(u8, out, h2client.PREFACE));
    try testing.expect(std.mem.indexOf(u8, out, "\x00\x00\x00\x04") != null);

    var block: std.ArrayListUnmanaged(u8) = .empty;
    defer block.deinit(testing.allocator);
    try enc.appendFieldList(&block, testing.allocator, ":status", "200");
    try enc.appendFieldList(&block, testing.allocator, "content-length", "2");

    var stream: std.ArrayListUnmanaged(u8) = .empty;
    defer stream.deinit(testing.allocator);
    try appendTestFrame(&stream, 0x04, 0, 0, "");
    try appendTestFrame(&stream, 0x01, 0x04, 1, block.items);
    try appendTestFrame(&stream, 0x00, 0x01, 1, "ok");
    try feed(&ctx, stream.items);

    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\ncontent-length: 2\r\nConnection: close\r\n\r\nok", plaintext(&ctx));

    // 上游 SETTINGS / DATA 的 ACK 与窗口更新回到 output()。
    const ctl = output(&ctx);
    try testing.expect(ctl.len > 9);
}

fn appendTestFrame(out: *std.ArrayListUnmanaged(u8), ftype: u8, flags: u8, sid: u32, payload: []const u8) !void {
    const allocator = std.testing.allocator;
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
