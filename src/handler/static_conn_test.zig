//! 静态条件请求 / Range / 方法语义的处理器级回归测试（P0）。
const std = @import("std");
const ctx_mod = @import("../pipeline/context.zig");
const server_context = @import("../core/server_context.zig");
const http_types = @import("../core/http_types.zig");
const router_gen = @import("../router/router_gen.zig");
const static_mod = @import("static.zig");
const static_meta = @import("static_meta.zig");
const range_response = @import("range_response.zig");
const redirects_mod = @import("redirects.zig");
const response_headers_mod = @import("response_headers.zig");
const rewrites_mod = @import("rewrites.zig");
const sites_mod = @import("sites.zig");

const StaticHandler = static_mod.StaticHandler;

/// 建一个绑定独立 ServerContext 的请求上下文。
fn makeCtx(sc: *server_context.ServerContext, arena: *std.heap.ArenaAllocator, rx: []u8, tx: []u8) ctx_mod.RequestContext {
    return .{
        .id = 1,
        .arena = arena.*,
        .rx_buffer = rx,
        .tx_buffer = tx,
        .server_ctx = sc,
    };
}

fn headerHas(ctx: *ctx_mod.RequestContext, needle: []const u8) bool {
    return std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], needle) != null;
}

test "static_conn: If-None-Match hit returns 304 with no body" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "f.txt", .data = "hello world" });
    var root_buf: [160]u8 = undefined;
    const root = try std.fmt.bufPrint(&root_buf, ".zig-cache/tmp/{s}", .{tmp.sub_path});

    const sc = try a.create(server_context.ServerContext);
    sc.* = .{};
    defer a.destroy(sc);
    static_mod.initFileCacheFor(sc, a);
    defer static_mod.deinitFileCacheFor(sc);

    const meta = StaticHandler.getFileMetaFor(sc, root, "/f.txt").?;
    var etag_buf: [64]u8 = undefined;
    const etag = static_meta.makeEtag(meta.mtime, meta.size, &etag_buf);

    var arena = std.heap.ArenaAllocator.init(a);
    var rx_buf: [64]u8 = undefined;
    var tx_buf: [1024]u8 = undefined;
    var ctx = makeCtx(sc, &arena, rx_buf[0..], tx_buf[0..]);
    defer ctx.deinit();
    ctx.path = "/f.txt";
    ctx.if_none_match = etag;

    StaticHandler.handle(&ctx, root);
    try std.testing.expect(headerHas(&ctx, "304 Not Modified"));
    try std.testing.expect(headerHas(&ctx, "ETag:"));
    try std.testing.expect(!headerHas(&ctx, "Content-Length:"));
    try std.testing.expectEqual(@as(usize, 0), ctx.tx_file_data.len);
}

test "static_conn: small file is inlined into tx_buffer (single send)" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "s.txt", .data = "hi" });
    var root_buf: [160]u8 = undefined;
    const root = try std.fmt.bufPrint(&root_buf, ".zig-cache/tmp/{s}", .{tmp.sub_path});

    const sc = try a.create(server_context.ServerContext);
    sc.* = .{};
    defer a.destroy(sc);
    static_mod.initFileCacheFor(sc, a);
    defer static_mod.deinitFileCacheFor(sc);

    var arena = std.heap.ArenaAllocator.init(a);
    var rx_buf: [64]u8 = undefined;
    var tx_buf: [4096]u8 = undefined;
    var ctx = makeCtx(sc, &arena, rx_buf[0..], tx_buf[0..]);
    defer ctx.deinit();
    ctx.path = "/s.txt";

    StaticHandler.handle(&ctx, root);
    try std.testing.expect(headerHas(&ctx, "200 OK"));
    try std.testing.expectEqual(@as(usize, 0), ctx.tx_file_data.len);
    const split = std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "\r\n\r\n").?;
    try std.testing.expectEqualStrings("hi", ctx.tx_buffer[split + 4 .. ctx.tx_len]);
}

test "static_conn: satisfiable Range returns 206 with sliced body" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "r.txt", .data = "hello world" });
    var root_buf: [160]u8 = undefined;
    const root = try std.fmt.bufPrint(&root_buf, ".zig-cache/tmp/{s}", .{tmp.sub_path});

    const sc = try a.create(server_context.ServerContext);
    sc.* = .{};
    defer a.destroy(sc);
    static_mod.initFileCacheFor(sc, a);
    defer static_mod.deinitFileCacheFor(sc);

    var arena = std.heap.ArenaAllocator.init(a);
    var rx_buf: [64]u8 = undefined;
    var tx_buf: [1024]u8 = undefined;
    var ctx = makeCtx(sc, &arena, rx_buf[0..], tx_buf[0..]);
    defer ctx.deinit();
    ctx.path = "/r.txt";
    ctx.range = "bytes=2-5";

    StaticHandler.handle(&ctx, root);
    try std.testing.expect(headerHas(&ctx, "206 Partial Content"));
    try std.testing.expect(headerHas(&ctx, "Content-Range: bytes 2-5/11"));
    try std.testing.expect(headerHas(&ctx, "Content-Length: 4"));
    try std.testing.expect(headerHas(&ctx, "Server: zlwebserver"));
    try std.testing.expect(headerHas(&ctx, "Vary: Accept-Encoding"));
    try std.testing.expect(headerHas(&ctx, "Last-Modified:"));
    try std.testing.expectEqualStrings("llo ", ctx.tx_file_data[ctx.tx_file_off..]);
}

test "static_conn: out-of-range returns 416" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "o.txt", .data = "hello world" });
    var root_buf: [160]u8 = undefined;
    const root = try std.fmt.bufPrint(&root_buf, ".zig-cache/tmp/{s}", .{tmp.sub_path});

    const sc = try a.create(server_context.ServerContext);
    sc.* = .{};
    defer a.destroy(sc);
    static_mod.initFileCacheFor(sc, a);
    defer static_mod.deinitFileCacheFor(sc);

    var arena = std.heap.ArenaAllocator.init(a);
    var rx_buf: [64]u8 = undefined;
    var tx_buf: [1024]u8 = undefined;
    var ctx = makeCtx(sc, &arena, rx_buf[0..], tx_buf[0..]);
    defer ctx.deinit();
    ctx.path = "/o.txt";
    ctx.range = "bytes=100-";

    StaticHandler.handle(&ctx, root);
    try std.testing.expect(headerHas(&ctx, "416 Range Not Satisfiable"));
    try std.testing.expect(headerHas(&ctx, "Content-Range: bytes */11"));
    try std.testing.expectEqual(@as(usize, 0), ctx.tx_file_data.len);
}

test "static_conn: non-GET/HEAD static request returns 405" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "m.txt", .data = "x" });
    var root_buf: [160]u8 = undefined;
    const root = try std.fmt.bufPrint(&root_buf, ".zig-cache/tmp/{s}", .{tmp.sub_path});

    const sc = try a.create(server_context.ServerContext);
    sc.* = .{};
    defer a.destroy(sc);

    var arena = std.heap.ArenaAllocator.init(a);
    var rx_buf: [64]u8 = undefined;
    var tx_buf: [512]u8 = undefined;
    var ctx = makeCtx(sc, &arena, rx_buf[0..], tx_buf[0..]);
    defer ctx.deinit();
    ctx.path = "/m.txt";
    ctx.method = "POST";

    StaticHandler.handle(&ctx, root);
    try std.testing.expect(headerHas(&ctx, "405 Method Not Allowed"));
    try std.testing.expect(headerHas(&ctx, "Allow: GET, HEAD, OPTIONS"));
}

test "static_conn: OPTIONS static request returns Allow" {
    const sc = try std.testing.allocator.create(server_context.ServerContext);
    sc.* = .{};
    defer std.testing.allocator.destroy(sc);

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx_buf: [64]u8 = undefined;
    var tx_buf: [512]u8 = undefined;
    var ctx = makeCtx(sc, &arena, rx_buf[0..], tx_buf[0..]);
    defer ctx.deinit();
    ctx.path = "/anything";
    ctx.method = "OPTIONS";

    StaticHandler.handle(&ctx, "www");
    try std.testing.expect(headerHas(&ctx, "204 No Content"));
    try std.testing.expect(headerHas(&ctx, "Allow: GET, HEAD, OPTIONS"));
}

test "static_conn: unified H2/H3 path honours 304 and method semantics" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "u.txt", .data = "unified body" });
    var root_buf: [160]u8 = undefined;
    const root = try std.fmt.bufPrint(&root_buf, ".zig-cache/tmp/{s}", .{tmp.sub_path});

    const sc = try a.create(server_context.ServerContext);
    sc.* = .{};
    sc.setStaticRoot(root);
    defer a.destroy(sc);
    static_mod.initFileCacheFor(sc, a);
    defer static_mod.deinitFileCacheFor(sc);

    const meta = StaticHandler.getFileMetaFor(sc, root, "/u.txt").?;
    var etag_buf: [64]u8 = undefined;
    const etag = static_meta.makeEtag(meta.mtime, meta.size, &etag_buf);

    const entries = [_]http_types.HeaderEntry{.{ .name = "if-none-match", .value = etag }};
    var req = http_types.HttpRequest{
        .method = .GET,
        .uri = "/u.txt",
        .version = .http2,
        .headers = .{ .entries = &entries },
    };
    var res = http_types.HttpResponse{};
    router_gen.dispatchUnifiedFor(sc, &req, &res);
    try std.testing.expectEqual(@as(u16, 304), res.status);
    try std.testing.expectEqual(@as(usize, 0), res.body.len);
    try std.testing.expect(hasHeader(res.headers, "etag"));
    try std.testing.expect(hasHeader(res.headers, "last-modified"));

    req.headers = .{};
    var res200 = http_types.HttpResponse{};
    router_gen.dispatchUnifiedFor(sc, &req, &res200);
    try std.testing.expectEqual(@as(u16, 200), res200.status);
    try std.testing.expectEqualStrings("unified body", res200.body);
    try std.testing.expect(hasHeader(res200.headers, "content-type"));
    try std.testing.expect(hasHeader(res200.headers, "alt-svc"));

    req.method = .POST;
    var res405 = http_types.HttpResponse{};
    router_gen.dispatchUnifiedFor(sc, &req, &res405);
    try std.testing.expectEqual(@as(u16, 405), res405.status);
    try std.testing.expect(hasHeader(res405.headers, "allow"));

    req.method = .OPTIONS;
    var res204 = http_types.HttpResponse{};
    router_gen.dispatchUnifiedFor(sc, &req, &res204);
    try std.testing.expectEqual(@as(u16, 204), res204.status);
    try std.testing.expect(hasHeader(res204.headers, "allow"));
}

test "static_conn: H1 static handler serves multipart/byteranges" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "multi.txt", .data = "0123456789" });
    var root_buf: [160]u8 = undefined;
    const root = try std.fmt.bufPrint(&root_buf, ".zig-cache/tmp/{s}", .{tmp.sub_path});

    const sc = try a.create(server_context.ServerContext);
    sc.* = .{};
    defer a.destroy(sc);
    static_mod.initFileCacheFor(sc, a);
    defer static_mod.deinitFileCacheFor(sc);

    var arena = std.heap.ArenaAllocator.init(a);
    var rx_buf: [64]u8 = undefined;
    var tx_buf: [1024]u8 = undefined;
    var ctx = makeCtx(sc, &arena, rx_buf[0..], tx_buf[0..]);
    defer ctx.deinit();
    ctx.path = "/multi.txt";
    ctx.method = "GET";
    ctx.range = "bytes=0-1,4-5";

    StaticHandler.handle(&ctx, root);
    try std.testing.expect(headerHas(&ctx, "206 Partial Content"));
    try std.testing.expect(headerHas(&ctx, "Content-Type: multipart/byteranges; boundary=zlinkrange"));
    try std.testing.expect(std.mem.startsWith(u8, ctx.tx_file_data, "--zlinkrange\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, ctx.tx_file_data, "Content-Range: bytes 0-1/10\r\n\r\n01\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, ctx.tx_file_data, "Content-Range: bytes 4-5/10\r\n\r\n45\r\n") != null);
}

test "static_conn: unified path supports multi-range static responses" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "multi.txt", .data = "0123456789" });
    var root_buf: [160]u8 = undefined;
    const root = try std.fmt.bufPrint(&root_buf, ".zig-cache/tmp/{s}", .{tmp.sub_path});

    const sc = try a.create(server_context.ServerContext);
    sc.* = .{};
    sc.setStaticRoot(root);
    defer a.destroy(sc);
    static_mod.initFileCacheFor(sc, a);
    defer static_mod.deinitFileCacheFor(sc);

    const entries = [_]http_types.HeaderEntry{.{ .name = "range", .value = "bytes=0-1,4-5" }};
    const req = http_types.HttpRequest{
        .method = .GET,
        .uri = "/multi.txt",
        .version = .http2,
        .headers = .{ .entries = &entries },
    };
    var res = http_types.HttpResponse{};
    router_gen.dispatchUnifiedFor(sc, &req, &res);
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    range_response.applyAlloc(arena.allocator(), &req, &res);
    try std.testing.expectEqual(@as(u16, 206), res.status);
    try std.testing.expect(std.mem.startsWith(u8, res.body, "--zlinkrange\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, res.body, "Content-Range: bytes 0-1/10\r\n\r\n01\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, res.body, "Content-Range: bytes 4-5/10\r\n\r\n45\r\n") != null);
}

fn hasHeader(entries: []const http_types.HeaderEntry, name: []const u8) bool {
    for (entries) |e| {
        if (std.ascii.eqlIgnoreCase(e.name, name)) return true;
    }
    return false;
}

test "static_conn: unified path supports 206 and 416 Range for H2/H3" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "q.txt", .data = "0123456789" });
    var root_buf: [160]u8 = undefined;
    const root = try std.fmt.bufPrint(&root_buf, ".zig-cache/tmp/{s}", .{tmp.sub_path});

    const sc = try a.create(server_context.ServerContext);
    sc.* = .{};
    sc.setStaticRoot(root);
    defer a.destroy(sc);
    static_mod.initFileCacheFor(sc, a);
    defer static_mod.deinitFileCacheFor(sc);

    const range_entries = [_]http_types.HeaderEntry{.{ .name = "range", .value = "bytes=2-5" }};
    var req = http_types.HttpRequest{
        .method = .GET,
        .uri = "/q.txt",
        .version = .http3,
        .headers = .{ .entries = &range_entries },
    };
    var res = http_types.HttpResponse{};
    router_gen.dispatchUnifiedFor(sc, &req, &res);
    try std.testing.expectEqual(@as(u16, 206), res.status);
    try std.testing.expectEqualStrings("2345", res.body);
    try std.testing.expectEqualStrings("bytes 2-5/10", headerValue(res.headers, "content-range").?);
    try std.testing.expectEqualStrings("4", headerValue(res.headers, "content-length").?);

    const bad_entries = [_]http_types.HeaderEntry{.{ .name = "range", .value = "bytes=50-" }};
    req.headers = .{ .entries = &bad_entries };
    var res416 = http_types.HttpResponse{};
    router_gen.dispatchUnifiedFor(sc, &req, &res416);
    try std.testing.expectEqual(@as(u16, 416), res416.status);
    try std.testing.expectEqual(@as(usize, 0), res416.body.len);
    try std.testing.expectEqualStrings("bytes */10", headerValue(res416.headers, "content-range").?);
}

fn headerValue(entries: []const http_types.HeaderEntry, name: []const u8) ?[]const u8 {
    for (entries) |e| {
        if (std.ascii.eqlIgnoreCase(e.name, name)) return e.value;
    }
    return null;
}

test "static_conn: precompressed gzip sidecar served when accepted (H1)" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "app.js", .data = "RAWJS" });
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "app.js.gz", .data = "GZDATA" });
    var root_buf: [160]u8 = undefined;
    const root = try std.fmt.bufPrint(&root_buf, ".zig-cache/tmp/{s}", .{tmp.sub_path});

    const sc = try a.create(server_context.ServerContext);
    sc.* = .{};
    defer a.destroy(sc);
    static_mod.initFileCacheFor(sc, a);
    defer static_mod.deinitFileCacheFor(sc);

    var arena = std.heap.ArenaAllocator.init(a);
    var rx_buf: [64]u8 = undefined;
    var tx_buf: [4096]u8 = undefined;
    var ctx = makeCtx(sc, &arena, rx_buf[0..], tx_buf[0..]);
    defer ctx.deinit();
    ctx.path = "/app.js";
    ctx.accept_encoding = "gzip, deflate";

    StaticHandler.handle(&ctx, root);
    try std.testing.expect(headerHas(&ctx, "Content-Encoding: gzip"));
    try std.testing.expect(headerHas(&ctx, "Content-Type: application/javascript"));
    try std.testing.expect(headerHas(&ctx, "Content-Length: 6"));
    try std.testing.expect(headerHas(&ctx, "Vary: Accept-Encoding"));
    const split = std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "\r\n\r\n").?;
    if (ctx.tx_file_data.len != 0) {
        try std.testing.expectEqualStrings("GZDATA", ctx.tx_file_data[ctx.tx_file_off..]);
    } else {
        try std.testing.expectEqualStrings("GZDATA", ctx.tx_buffer[split + 4 .. ctx.tx_len]);
    }
}

test "static_conn: identity served when gzip not accepted (H1)" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "app.js", .data = "RAWJS" });
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "app.js.gz", .data = "GZDATA" });
    var root_buf: [160]u8 = undefined;
    const root = try std.fmt.bufPrint(&root_buf, ".zig-cache/tmp/{s}", .{tmp.sub_path});

    const sc = try a.create(server_context.ServerContext);
    sc.* = .{};
    defer a.destroy(sc);
    static_mod.initFileCacheFor(sc, a);
    defer static_mod.deinitFileCacheFor(sc);

    var arena = std.heap.ArenaAllocator.init(a);
    var rx_buf: [64]u8 = undefined;
    var tx_buf: [4096]u8 = undefined;
    var ctx = makeCtx(sc, &arena, rx_buf[0..], tx_buf[0..]);
    defer ctx.deinit();
    ctx.path = "/app.js";

    StaticHandler.handle(&ctx, root);
    try std.testing.expect(!headerHas(&ctx, "Content-Encoding:"));
    const split = std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "\r\n\r\n").?;
    const body = if (ctx.tx_file_data.len != 0) ctx.tx_file_data[ctx.tx_file_off..] else ctx.tx_buffer[split + 4 .. ctx.tx_len];
    try std.testing.expectEqualStrings("RAWJS", body);
}

test "static_conn: unified path negotiates gzip sidecar (H2/H3)" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "u.js", .data = "RAWJS" });
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "u.js.gz", .data = "GZDATA" });
    var root_buf: [160]u8 = undefined;
    const root = try std.fmt.bufPrint(&root_buf, ".zig-cache/tmp/{s}", .{tmp.sub_path});

    const sc = try a.create(server_context.ServerContext);
    sc.* = .{};
    sc.setStaticRoot(root);
    defer a.destroy(sc);
    static_mod.initFileCacheFor(sc, a);
    defer static_mod.deinitFileCacheFor(sc);

    const entries = [_]http_types.HeaderEntry{.{ .name = "accept-encoding", .value = "gzip" }};
    var req = http_types.HttpRequest{
        .method = .GET,
        .uri = "/u.js",
        .version = .http3,
        .headers = .{ .entries = &entries },
    };
    var res = http_types.HttpResponse{};
    router_gen.dispatchUnifiedFor(sc, &req, &res);
    try std.testing.expectEqual(@as(u16, 200), res.status);
    try std.testing.expectEqualStrings("GZDATA", res.body);
    try std.testing.expectEqualStrings("gzip", headerValue(res.headers, "content-encoding").?);
    try std.testing.expectEqualStrings("application/javascript", headerValue(res.headers, "content-type").?);
    try std.testing.expectEqualStrings("6", headerValue(res.headers, "content-length").?);
}

/// 用 std 解压器校验 gzip 实体，断言与原文一致。
fn expectGunzip(plain: []const u8, encoded: []const u8) !void {
    var reader: std.Io.Reader = .fixed(encoded);
    var window: [std.compress.flate.max_window_len]u8 = undefined;
    var d = std.compress.flate.Decompress.init(&reader, .gzip, &window);
    var out: [8192]u8 = undefined;
    const n = try d.reader.readSliceShort(&out);
    try std.testing.expectEqualStrings(plain, out[0..n]);
}

test "static_conn: runtime gzip compresses sidecar-less asset (H1)" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const payload = "console.log('runtime gzip');\n" ** 64;
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "rt.js", .data = payload });
    var root_buf: [160]u8 = undefined;
    const root = try std.fmt.bufPrint(&root_buf, ".zig-cache/tmp/{s}", .{tmp.sub_path});

    const sc = try a.create(server_context.ServerContext);
    sc.* = .{};
    sc.runtime_compress_enabled = true;
    sc.runtime_compress_min_bytes = 1;
    defer a.destroy(sc);
    static_mod.initFileCacheFor(sc, a);
    defer static_mod.deinitFileCacheFor(sc);

    var arena = std.heap.ArenaAllocator.init(a);
    var rx_buf: [64]u8 = undefined;
    var tx_buf: [4096]u8 = undefined;
    var ctx = makeCtx(sc, &arena, rx_buf[0..], tx_buf[0..]);
    defer ctx.deinit();
    ctx.path = "/rt.js";
    ctx.accept_encoding = "gzip, deflate";

    StaticHandler.handle(&ctx, root);
    try std.testing.expect(headerHas(&ctx, "Content-Encoding: gzip"));
    try std.testing.expect(headerHas(&ctx, "Vary: Accept-Encoding"));
    const split = std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "\r\n\r\n").?;
    const body = if (ctx.tx_file_data.len != 0) ctx.tx_file_data[ctx.tx_file_off..] else ctx.tx_buffer[split + 4 .. ctx.tx_len];
    try std.testing.expect(body.len < payload.len);
    try expectGunzip(payload, body);
}

test "static_conn: runtime compression skipped when client accepts no supported coding (H1)" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const payload = "console.log('runtime gzip');\n" ** 64;
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "rt2.js", .data = payload });
    var root_buf: [160]u8 = undefined;
    const root = try std.fmt.bufPrint(&root_buf, ".zig-cache/tmp/{s}", .{tmp.sub_path});

    const sc = try a.create(server_context.ServerContext);
    sc.* = .{};
    sc.runtime_compress_enabled = true;
    sc.runtime_compress_min_bytes = 1;
    defer a.destroy(sc);
    static_mod.initFileCacheFor(sc, a);
    defer static_mod.deinitFileCacheFor(sc);

    var arena = std.heap.ArenaAllocator.init(a);
    var rx_buf: [64]u8 = undefined;
    var tx_buf: [4096]u8 = undefined;
    var ctx = makeCtx(sc, &arena, rx_buf[0..], tx_buf[0..]);
    defer ctx.deinit();
    ctx.path = "/rt2.js";
    ctx.accept_encoding = "deflate";

    StaticHandler.handle(&ctx, root);
    try std.testing.expect(!headerHas(&ctx, "Content-Encoding:"));
    const split = std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "\r\n\r\n").?;
    const body = if (ctx.tx_file_data.len != 0) ctx.tx_file_data[ctx.tx_file_off..] else ctx.tx_buffer[split + 4 .. ctx.tx_len];
    try std.testing.expectEqualStrings(payload, body);
}

test "static_conn: unified path runtime gzip marks body not stable (H2/H3)" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const payload = "body { color: #333; }\n" ** 96;
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "rt.css", .data = payload });
    var root_buf: [160]u8 = undefined;
    const root = try std.fmt.bufPrint(&root_buf, ".zig-cache/tmp/{s}", .{tmp.sub_path});

    const sc = try a.create(server_context.ServerContext);
    sc.* = .{};
    sc.setStaticRoot(root);
    sc.runtime_compress_enabled = true;
    sc.runtime_compress_min_bytes = 1;
    defer a.destroy(sc);
    static_mod.initFileCacheFor(sc, a);
    defer static_mod.deinitFileCacheFor(sc);

    const entries = [_]http_types.HeaderEntry{.{ .name = "accept-encoding", .value = "gzip" }};
    var req = http_types.HttpRequest{
        .method = .GET,
        .uri = "/rt.css",
        .version = .http2,
        .headers = .{ .entries = &entries },
    };
    var res = http_types.HttpResponse{};
    router_gen.dispatchUnifiedFor(sc, &req, &res);
    try std.testing.expectEqual(@as(u16, 200), res.status);
    try std.testing.expect(!res.body_stable);
    try std.testing.expectEqualStrings("gzip", headerValue(res.headers, "content-encoding").?);
    try std.testing.expect(res.body.len < payload.len);
    try expectGunzip(payload, res.body);

    // 304 走同一套编码协商：压缩表示的 ETag 与 identity 不同，不应误命中。
    const meta = StaticHandler.getFileMetaFor(sc, root, "/rt.css").?;
    var etag_buf: [64]u8 = undefined;
    const etag = static_meta.makeEtag(meta.mtime, meta.size, &etag_buf);
    const cond = [_]http_types.HeaderEntry{
        .{ .name = "accept-encoding", .value = "gzip" },
        .{ .name = "if-none-match", .value = etag },
    };
    req.headers = .{ .entries = &cond };
    var res_if = http_types.HttpResponse{};
    router_gen.dispatchUnifiedFor(sc, &req, &res_if);
    try std.testing.expectEqual(@as(u16, 200), res_if.status);
}

test "static_conn: unified path serves configured redirect with location" {
    const a = std.testing.allocator;
    const sc = try a.create(server_context.ServerContext);
    sc.* = .{};
    defer a.destroy(sc);
    redirects_mod.resetForTestFor(sc);
    try std.testing.expect(redirects_mod.addFor(sc, "/old", "/new", 301));

    var req = http_types.HttpRequest{ .method = .GET, .uri = "/old/deep", .version = .http2 };
    var res = http_types.HttpResponse{};
    router_gen.dispatchUnifiedFor(sc, &req, &res);
    try std.testing.expectEqual(@as(u16, 301), res.status);
    try std.testing.expectEqual(@as(usize, 0), res.body.len);
    try std.testing.expectEqualStrings("/new/deep", headerValue(res.headers, "location").?);
}

test "static_conn: configured response headers injected for static (H1)" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "h.txt", .data = "hi" });
    var root_buf: [160]u8 = undefined;
    const root = try std.fmt.bufPrint(&root_buf, ".zig-cache/tmp/{s}", .{tmp.sub_path});

    const sc = try a.create(server_context.ServerContext);
    sc.* = .{};
    defer a.destroy(sc);
    static_mod.initFileCacheFor(sc, a);
    defer static_mod.deinitFileCacheFor(sc);
    response_headers_mod.resetForTestFor(sc);
    try std.testing.expect(response_headers_mod.addFor(sc, "", "X-Frame-Options", "DENY"));

    var arena = std.heap.ArenaAllocator.init(a);
    var rx_buf: [64]u8 = undefined;
    var tx_buf: [4096]u8 = undefined;
    var ctx = makeCtx(sc, &arena, rx_buf[0..], tx_buf[0..]);
    defer ctx.deinit();
    ctx.path = "/h.txt";

    StaticHandler.handle(&ctx, root);
    try std.testing.expect(headerHas(&ctx, "X-Frame-Options: DENY"));
}

test "static_conn: configured response headers injected on unified path" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "h2.txt", .data = "hi" });
    var root_buf: [160]u8 = undefined;
    const root = try std.fmt.bufPrint(&root_buf, ".zig-cache/tmp/{s}", .{tmp.sub_path});

    const sc = try a.create(server_context.ServerContext);
    sc.* = .{};
    sc.setStaticRoot(root);
    defer a.destroy(sc);
    static_mod.initFileCacheFor(sc, a);
    defer static_mod.deinitFileCacheFor(sc);
    response_headers_mod.resetForTestFor(sc);
    try std.testing.expect(response_headers_mod.addFor(sc, "", "X-Test", "1"));

    var req = http_types.HttpRequest{ .method = .GET, .uri = "/h2.txt", .version = .http2 };
    var res = http_types.HttpResponse{};
    router_gen.dispatchUnifiedFor(sc, &req, &res);
    try std.testing.expectEqualStrings("1", headerValue(res.headers, "x-test").?);
}

test "static_conn: unified path applies rewrite before static lookup" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "y.txt", .data = "REWRITTEN" });
    var root_buf: [160]u8 = undefined;
    const root = try std.fmt.bufPrint(&root_buf, ".zig-cache/tmp/{s}", .{tmp.sub_path});

    const sc = try a.create(server_context.ServerContext);
    sc.* = .{};
    sc.setStaticRoot(root);
    defer a.destroy(sc);
    static_mod.initFileCacheFor(sc, a);
    defer static_mod.deinitFileCacheFor(sc);
    rewrites_mod.resetForTestFor(sc);
    try std.testing.expect(rewrites_mod.addFor(sc, "/assets/x.txt", "/y.txt"));

    var req = http_types.HttpRequest{ .method = .GET, .uri = "/assets/x.txt", .version = .http2 };
    var res = http_types.HttpResponse{};
    router_gen.dispatchUnifiedFor(sc, &req, &res);
    try std.testing.expectEqual(@as(u16, 200), res.status);
    try std.testing.expectEqualStrings("REWRITTEN", res.body);
}

test "static_conn: unified path selects static root by Host" {
    const a = std.testing.allocator;
    var def = std.testing.tmpDir(.{});
    defer def.cleanup();
    try def.dir.writeFile(std.testing.io, .{ .sub_path = "s.txt", .data = "DEFAULT" });
    var site = std.testing.tmpDir(.{});
    defer site.cleanup();
    try site.dir.writeFile(std.testing.io, .{ .sub_path = "s.txt", .data = "SITE" });

    var def_buf: [160]u8 = undefined;
    const def_root = try std.fmt.bufPrint(&def_buf, ".zig-cache/tmp/{s}", .{def.sub_path});
    var site_buf: [160]u8 = undefined;
    const site_root = try std.fmt.bufPrint(&site_buf, ".zig-cache/tmp/{s}", .{site.sub_path});

    const sc = try a.create(server_context.ServerContext);
    sc.* = .{};
    sc.setStaticRoot(def_root);
    defer a.destroy(sc);
    static_mod.initFileCacheFor(sc, a);
    defer static_mod.deinitFileCacheFor(sc);
    sites_mod.resetForTestFor(sc);
    try std.testing.expect(sites_mod.addFor(sc, "site.example", site_root, ""));

    const auth = [_]http_types.HeaderEntry{.{ .name = ":authority", .value = "site.example:443" }};
    var req = http_types.HttpRequest{ .method = .GET, .uri = "/s.txt", .version = .http2, .headers = .{ .entries = &auth } };
    var res = http_types.HttpResponse{};
    router_gen.dispatchUnifiedFor(sc, &req, &res);
    try std.testing.expectEqual(@as(u16, 200), res.status);
    try std.testing.expectEqualStrings("SITE", res.body);

    // 其他 Host → 默认根目录
    const other = [_]http_types.HeaderEntry{.{ .name = ":authority", .value = "other.example" }};
    req.headers = .{ .entries = &other };
    var res2 = http_types.HttpResponse{};
    router_gen.dispatchUnifiedFor(sc, &req, &res2);
    try std.testing.expectEqualStrings("DEFAULT", res2.body);
}
