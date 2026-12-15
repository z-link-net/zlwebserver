//! TLS 回源连接（代理桥上游侧）。
// ============================================================================
// 每个 TLS 上游连接持有独立 `tls_client_async.Client`；Worker 在桥接态把
// 下游字节加密后写入上游，把上游密文解密后转发下游。握手期数据进入 pending，
// 握手完成后按序加密。指针挂在 RequestContext.upstream_tls，关闭时统一释放。
// ============================================================================
const std = @import("std");
const ctx_mod = @import("../pipeline/context.zig");
const tls_async = @import("zlcore").impl.tls_client_async;

const Handle = struct {
    allocator: std.mem.Allocator,
    client: tls_async.Client,
};

pub fn attach(
    allocator: std.mem.Allocator,
    ctx: *ctx_mod.RequestContext,
    host: []const u8,
    initial_request: []const u8,
    verify_tls: bool,
    ca_file: []const u8,
) !void {
    const handle = try allocator.create(Handle);
    errdefer allocator.destroy(handle);
    const io = std.Io.Threaded.global_single_threaded.io();
    handle.* = .{
        .allocator = allocator,
        .client = try tls_async.Client.init(allocator, io, .{
            .server_name = host,
            .alpn = "http/1.1",
            .ca_file = if (ca_file.len > 0) ca_file else null,
            .verify_tls = verify_tls,
        }),
    };
    errdefer handle.client.deinit();
    try handle.client.start(host, initial_request);
    ctx.upstream_tls = handle;
    ctx.upstream_tls_deinit = deinitHandle;
}

fn deinitHandle(raw: ?*anyopaque, _: std.mem.Allocator) void {
    const handle: *Handle = @ptrCast(@alignCast(raw orelse return));
    const allocator = handle.allocator;
    handle.client.deinit();
    allocator.destroy(handle);
}

fn handleFor(ctx: *ctx_mod.RequestContext) ?*Handle {
    const raw = ctx.upstream_tls orelse return null;
    return @ptrCast(@alignCast(raw));
}

pub fn feed(ctx: *ctx_mod.RequestContext, data: []const u8) !void {
    const handle = handleFor(ctx) orelse return error.NotTlsUpstream;
    try handle.client.feed(data);
    try handle.client.pump();
}

pub fn queue(ctx: *ctx_mod.RequestContext, data: []const u8) !void {
    const handle = handleFor(ctx) orelse return error.NotTlsUpstream;
    try handle.client.queueApp(data);
}

pub fn output(ctx: *ctx_mod.RequestContext) []const u8 {
    const handle = handleFor(ctx) orelse return "";
    return handle.client.pendingOutput();
}

pub fn consumeOutput(ctx: *ctx_mod.RequestContext, n: usize) void {
    const handle = handleFor(ctx) orelse return;
    handle.client.consumeOutput(n);
}

pub fn plaintext(ctx: *ctx_mod.RequestContext) []const u8 {
    const handle = handleFor(ctx) orelse return "";
    return handle.client.plaintext();
}

pub fn consumePlaintext(ctx: *ctx_mod.RequestContext, n: usize) void {
    const handle = handleFor(ctx) orelse return;
    handle.client.consumePlaintext(n);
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
    try attach(testing.allocator, &ctx, "localhost", request, false, "");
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
