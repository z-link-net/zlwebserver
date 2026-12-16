//! 运行期静态资源压缩（预压缩 sidecar 未命中时的兜底）。
// ============================================================================
// 运行期压缩（Runtime Compression）
//
// `static_encoding.zig` 只负责预压缩 sidecar 协商；本模块在 sidecar 缺失、客户端
// 接受 br/zstd/gzip 且实体大小/类型在阈值区间内时现场编码。
//
// 设计要点：
// - 支持 br / zstd / gzip 三种内容编码：客户端同时接受多种时按 br → zstd → gzip
//   选择；br 通过 libbrotlienc.so.1、zstd 通过 libzstd.so.1 动态加载调用（仅链接
//   libc 的 dlopen/dlsym），gzip 用 std.compress.flate；动态库缺失时对应编码自动
//   跳过，客户端只接受缺失编码时回落 identity；
// - 每线程复用 gzip 压缩器状态（约 224 KiB）、64 KiB 窗口与输出缓冲；br/zstd 直接
//   写入输出缓冲（库内部分配临时上下文）；
// - 每线程保留 4 槽有界 LRU 压缩结果缓存（键：文件映射地址 + 大小 + mtime + 编码），
//   同一文件不同编码分别缓存，重复请求/多协议命中直接复用压缩字节，文件更新
//   （mtime 变化）自动失效；
// - 压缩后不小于原文则放弃（返回 null），调用方回落 identity；
// - 生命周期分两种：H1 落 ctx.arena（encodeOwned，随请求释放）；H2/H3 落线程本地
//   缓冲（encodeShared），配合 resp.body_stable=false 由协议层当次拷贝。
// ============================================================================
const std = @import("std");
const server_context = @import("../core/server_context.zig");
const static_encoding = @import("static_encoding.zig");

/// 运行期压缩支持的内容编码（按名字用于 Content-Encoding 与缓存键）。
pub const Coding = enum {
    gzip,
    br,
    zstd,

    pub fn name(self: Coding) []const u8 {
        return switch (self) {
            .gzip => "gzip",
            .br => "br",
            .zstd => "zstd",
        };
    }
};

/// 编码结果：压缩字节 + 实际选中的 Content-Encoding 名。
pub const Encoded = struct {
    data: []const u8,
    coding: []const u8,
};

/// 单次运行期压缩的实体字节上限，同时是每线程输出缓冲容量。
pub const scratch_capacity: usize = 1 << 18;

/// 缓存键：静态文件映射身份。mtime 变化（文件更新）即失效。
pub const Key = struct {
    ptr: usize,
    size: usize,
    mtime: i128,
};

/// 压缩候选（协议无关，H1/H2/H3 共用）。
pub const Candidate = struct {
    accept_encoding: []const u8,
    /// 原始资源 MIME（按请求路径判定，不受编码变体影响）。
    mime: []const u8,
    /// 待压缩实体字节数。
    size: usize,
    /// 请求带 Range：Range 作用于所选表示，运行期压缩与区间语义冲突，直接跳过。
    has_range: bool,
    /// 缓存键（空表示不缓存，仅测试/无稳定映射来源的调用方使用）。
    key: ?Key = null,
};

/// 每线程有界 LRU 缓存容量（4 槽 × 单实体 ≤ 256 KiB，最坏 1 MiB/线程）。
const cache_entries: usize = 4;

const CacheEntry = struct {
    valid: bool = false,
    ptr: usize = 0,
    size: usize = 0,
    mtime: i128 = 0,
    coding: Coding = .gzip,
    data: []u8 = &.{},
    stamp: u64 = 0,
};

/// 动态加载的编码器函数类型（ABI 见 zstd.h / brotli encode.h）。
const BrotliCompressFn = *const fn (c_int, c_int, c_int, usize, [*]const u8, *usize, [*]u8) callconv(.c) c_int;
const ZstdCompressFn = *const fn ([*]u8, usize, [*]const u8, usize, c_int) callconv(.c) usize;
const ZstdIsErrorFn = *const fn (usize) callconv(.c) c_uint;
/// 仅单测校验用的 brotli 解码器签名。
const BrotliDecodeFn = *const fn (usize, [*]const u8, *usize, [*]u8) callconv(.c) c_int;

const CodecFns = struct {
    br_compress: ?BrotliCompressFn = null,
    zstd_compress: ?ZstdCompressFn = null,
    zstd_is_error: ?ZstdIsErrorFn = null,
};

/// 运行期动态加载编码器；任一动态库缺失只禁用对应编码，不影响 gzip。
fn loadCodecs() CodecFns {
    var fns: CodecFns = .{};
    if (std.c.dlopen("libbrotlienc.so.1", .{ .NOW = true })) |h| {
        if (std.c.dlsym(h, "BrotliEncoderCompress")) |sym| {
            fns.br_compress = @ptrCast(sym);
        }
    }
    if (std.c.dlopen("libzstd.so.1", .{ .NOW = true })) |h| {
        if (std.c.dlsym(h, "ZSTD_compress")) |sym| fns.zstd_compress = @ptrCast(sym);
        if (std.c.dlsym(h, "ZSTD_isError")) |sym| fns.zstd_is_error = @ptrCast(sym);
    }
    // 缺少 isError 时无法区分失败码，整体禁用 zstd 编码。
    if (fns.zstd_compress == null or fns.zstd_is_error == null) {
        fns.zstd_compress = null;
        fns.zstd_is_error = null;
    }
    return fns;
}

/// 压缩器 + 窗口 + 输出缓冲 + 压缩结果缓存（每线程一份，首次使用时分配）。
const ThreadState = struct {
    compressor: *std.compress.flate.Compress,
    window: [std.compress.flate.max_window_len]u8,
    out: [scratch_capacity]u8,
    codecs: CodecFns,
    cache: [cache_entries]CacheEntry = [_]CacheEntry{.{}} ** cache_entries,
    stamp: u64 = 0,
};

threadlocal var tls_state: ?*ThreadState = null;

/// 取（或首次创建）本线程压缩状态；分配失败返回 null（调用方回落 identity）。
fn threadState() ?*ThreadState {
    if (tls_state) |st| return st;
    const alloc = std.heap.page_allocator;
    const st = alloc.create(ThreadState) catch return null;
    const compressor = alloc.create(std.compress.flate.Compress) catch {
        alloc.destroy(st);
        return null;
    };
    st.* = .{ .compressor = compressor, .window = undefined, .out = undefined, .codecs = loadCodecs() };
    tls_state = st;
    return st;
}

fn cacheMatches(e: *const CacheEntry, k: Key, coding: Coding) bool {
    return e.valid and e.coding == coding and e.ptr == k.ptr and e.size == k.size and e.mtime == k.mtime;
}

/// 命中缓存则返回条目并刷新 LRU 时间戳。
fn cacheGet(st: *ThreadState, key: ?Key, coding: Coding) ?*CacheEntry {
    const k = key orelse return null;
    for (&st.cache) |*e| {
        if (!cacheMatches(e, k, coding)) continue;
        st.stamp += 1;
        e.stamp = st.stamp;
        return e;
    }
    return null;
}

/// 写入缓存（覆盖同键同编码条目；满则淘汰最久未用槽）。分配失败静默跳过。
fn cachePut(st: *ThreadState, key: ?Key, coding: Coding, data: []const u8) void {
    const k = key orelse return;
    if (data.len == 0) return;
    var target: ?*CacheEntry = null;
    for (&st.cache) |*e| {
        if (cacheMatches(e, k, coding)) {
            target = e;
            break;
        }
    }
    if (target == null) {
        for (&st.cache) |*e| {
            if (!e.valid) {
                target = e;
                break;
            }
        }
    }
    if (target == null) {
        var oldest: *CacheEntry = &st.cache[0];
        for (&st.cache) |*e| {
            if (e.stamp < oldest.stamp) oldest = e;
        }
        target = oldest;
    }
    const entry = target.?;
    if (entry.valid and entry.data.len > 0) std.heap.page_allocator.free(entry.data);
    const copy = std.heap.page_allocator.dupe(u8, data) catch {
        entry.* = .{};
        return;
    };
    st.stamp += 1;
    entry.* = .{
        .valid = true,
        .ptr = k.ptr,
        .size = k.size,
        .mtime = k.mtime,
        .coding = coding,
        .data = copy,
        .stamp = st.stamp,
    };
}

/// 运行期编码优先级：br > zstd > gzip（不可用的编码跳过）。
const runtime_preference = [_]Coding{ .br, .zstd, .gzip };

fn codingAvailable(st: *const ThreadState, coding: Coding) bool {
    return switch (coding) {
        .gzip => true,
        .br => st.codecs.br_compress != null,
        .zstd => st.codecs.zstd_compress != null,
    };
}

/// 在客户端可接受且编码器可用的编码里挑一个。
fn selectCoding(st: *const ThreadState, accept_encoding: []const u8) ?Coding {
    for (runtime_preference) |coding| {
        if (!codingAvailable(st, coding)) continue;
        if (static_encoding.accepts(accept_encoding, coding.name())) return coding;
    }
    return null;
}

/// 是否具备运行期压缩资格：开关、Range、大小区间与 MIME 白名单。
/// HEAD 不单独排除：与 GET 保持同一表示的 Content-Length/ETag，正文由协议层丢弃。
fn eligible(server_ctx: *const server_context.ServerContext, c: Candidate) bool {
    if (!server_ctx.runtime_compress_enabled) return false;
    if (c.has_range) return false;
    if (c.size < server_ctx.runtime_compress_min_bytes) return false;
    if (c.size > server_ctx.runtime_compress_max_bytes) return false;
    return compressibleMime(c.mime);
}

/// 至少有一种可用编码被客户端接受。
fn accepts(server_ctx: *const server_context.ServerContext, c: Candidate) bool {
    if (!eligible(server_ctx, c)) return false;
    const st = threadState() orelse return false;
    return selectCoding(st, c.accept_encoding) != null;
}

/// 供代理响应压缩预判使用：返回是否具备运行期压缩资格（编码器可用 + MIME/大小/开关）。
pub fn canCompressResponse(
    server_ctx: *const server_context.ServerContext,
    accept_encoding: []const u8,
    mime: []const u8,
    size: usize,
    has_range: bool,
) bool {
    if (size > scratch_capacity) return false;
    const semi = std.mem.indexOfScalar(u8, mime, ';');
    const m = if (semi) |i| std.mem.trim(u8, mime[0..i], " \t") else mime;
    return accepts(server_ctx, .{ .accept_encoding = accept_encoding, .mime = m, .size = size, .has_range = has_range, .key = null });
}

/// 可压缩 MIME 白名单：文本类与结构化文本；woff/woff2 等已压缩格式排除。
fn compressibleMime(mime: []const u8) bool {
    if (std.mem.startsWith(u8, mime, "text/")) return true;
    if (std.mem.startsWith(u8, mime, "font/")) return !std.mem.startsWith(u8, mime, "font/woff");
    const exact = [_][]const u8{
        "application/javascript",
        "application/json",
        "application/xml",
        "application/wasm",
        "image/svg+xml",
    };
    for (exact) |m| {
        if (std.mem.eql(u8, mime, m)) return true;
    }
    return false;
}

/// 输出上限（覆盖 gzip/zstd/brotli 的最坏展开 + 容器头尾 + 存储块开销）。
fn compressBound(n: usize) usize {
    return n + n / 8 + 96;
}

const brotli_quality: c_int = 5; // 均衡压缩率与 CPU
const brotli_lgwin: c_int = 22; // 默认窗口 4 MiB
const brotli_mode_generic: c_int = 0;
const zstd_level: c_int = 3;

/// 用指定编码把 data 写入 out，返回写入字节数；输出不小于原文或写溢出返回 null。
fn encodeInto(st: *ThreadState, out: []u8, data: []const u8, coding: Coding) ?usize {
    if (out.len == 0 or data.len == 0) return null;
    switch (coding) {
        .gzip => {
            var w: std.Io.Writer = .fixed(out);
            // init 重置整份压缩状态（历史窗口/令牌/位流），复用同一块堆内存。
            st.compressor.* = std.compress.flate.Compress.init(&w, &st.window, .gzip, .default) catch return null;
            st.compressor.writer.writeAll(data) catch return null;
            st.compressor.finish() catch return null;
            const produced = w.buffered();
            if (produced.len == 0 or produced.len >= data.len) return null;
            return produced.len;
        },
        .br => {
            const f = st.codecs.br_compress orelse return null;
            var out_size: usize = out.len;
            const ok = f(brotli_quality, brotli_lgwin, brotli_mode_generic, data.len, data.ptr, &out_size, out.ptr);
            if (ok == 0 or out_size == 0 or out_size >= data.len) return null;
            return out_size;
        },
        .zstd => {
            const f = st.codecs.zstd_compress orelse return null;
            const is_err = st.codecs.zstd_is_error orelse return null;
            const n = f(out.ptr, out.len, data.ptr, data.len, zstd_level);
            if (n == 0 or is_err(n) != 0 or n >= data.len) return null;
            return n;
        },
    }
}

/// H2/H3：输出落线程本地缓冲。调用方必须置 body_stable=false，由协议层当次拷贝。
pub fn encodeShared(server_ctx: *const server_context.ServerContext, c: Candidate, data: []const u8) ?Encoded {
    if (data.len == 0 or data.len > scratch_capacity) return null;
    if (!eligible(server_ctx, c)) return null;
    const st = threadState() orelse return null;
    const coding = selectCoding(st, c.accept_encoding) orelse return null;
    if (cacheGet(st, c.key, coding)) |e| {
        if (e.data.len > st.out.len) return null;
        @memcpy(st.out[0..e.data.len], e.data);
        return .{ .data = st.out[0..e.data.len], .coding = coding.name() };
    }
    const n = encodeInto(st, st.out[0..], data, coding) orelse return null;
    cachePut(st, c.key, coding, st.out[0..n]);
    return .{ .data = st.out[0..n], .coding = coding.name() };
}

/// H1：输出落调用方分配器（请求 arena），随请求上下文释放。
pub fn encodeOwned(
    allocator: std.mem.Allocator,
    server_ctx: *const server_context.ServerContext,
    c: Candidate,
    data: []const u8,
) ?Encoded {
    if (data.len == 0 or data.len > scratch_capacity) return null;
    if (!eligible(server_ctx, c)) return null;
    const st = threadState() orelse return null;
    const coding = selectCoding(st, c.accept_encoding) orelse return null;
    if (cacheGet(st, c.key, coding)) |e| {
        const copy = allocator.alloc(u8, e.data.len) catch return null;
        @memcpy(copy, e.data);
        return .{ .data = copy, .coding = coding.name() };
    }
    const buf = allocator.alloc(u8, compressBound(data.len)) catch return null;
    const n = encodeInto(st, buf, data, coding) orelse {
        allocator.free(buf);
        return null;
    };
    cachePut(st, c.key, coding, buf[0..n]);
    return .{ .data = buf[0..n], .coding = coding.name() };
}

// ============================================================================
// 单元测试
// ============================================================================

const testing = std.testing;

fn gzipRoundTrip(allocator: std.mem.Allocator, plain: []const u8, encoded: []const u8) !void {
    var reader: std.Io.Reader = .fixed(encoded);
    var window: [std.compress.flate.max_window_len]u8 = undefined;
    var d = std.compress.flate.Decompress.init(&reader, .gzip, &window);
    const out = try allocator.alloc(u8, plain.len + 1);
    defer allocator.free(out);
    const n = try d.reader.readSliceShort(out);
    try testing.expectEqual(plain.len, n);
    try testing.expectEqualSlices(u8, plain, out[0..n]);
}

fn zstdRoundTrip(allocator: std.mem.Allocator, plain: []const u8, encoded: []const u8) !void {
    var out = std.Io.Writer.Allocating.init(allocator);
    defer out.deinit();
    var in: std.Io.Reader = .fixed(encoded);
    var d: std.compress.zstd.Decompress = .init(&in, &.{}, .{});
    _ = try d.reader.streamRemaining(&out.writer);
    const got = try out.toOwnedSlice();
    defer allocator.free(got);
    try testing.expectEqualSlices(u8, plain, got);
}

fn brotliDecodeFn() ?BrotliDecodeFn {
    const h = std.c.dlopen("libbrotlidec.so.1", .{ .NOW = true }) orelse return null;
    const sym = std.c.dlsym(h, "BrotliDecoderDecompress") orelse return null;
    return @ptrCast(sym);
}

fn brotliRoundTrip(allocator: std.mem.Allocator, plain: []const u8, encoded: []const u8) !void {
    const f = brotliDecodeFn() orelse return; // 环境无解码库时跳过正文校验
    const out = try allocator.alloc(u8, plain.len + 1);
    defer allocator.free(out);
    var out_size: usize = out.len;
    const res = f(encoded.len, encoded.ptr, &out_size, out.ptr);
    try testing.expectEqual(@as(c_int, 1), res);
    try testing.expectEqual(plain.len, out_size);
    try testing.expectEqualSlices(u8, plain, out[0..out_size]);
}

test "runtime_compress: gzip round-trip keeps payload intact" {
    var sc = server_context.ServerContext{};
    sc.runtime_compress_enabled = true;
    sc.runtime_compress_min_bytes = 1;
    sc.runtime_compress_max_bytes = scratch_capacity;

    const plain = "runtime gzip payload: 0123456789 abcdefghij\n" ** 32;
    const encoded = encodeShared(&sc, .{
        .accept_encoding = "gzip, deflate",
        .mime = "text/plain; charset=utf-8",
        .size = plain.len,
        .has_range = false,
    }, plain);
    try testing.expect(encoded != null);
    const got = encoded orelse return;
    try testing.expectEqualStrings("gzip", got.coding);
    try testing.expect(got.data.len < plain.len);
    try gzipRoundTrip(testing.allocator, plain, got.data);
}

test "runtime_compress: selects br, zstd or gzip per Accept-Encoding" {
    var sc = server_context.ServerContext{};
    sc.runtime_compress_enabled = true;
    sc.runtime_compress_min_bytes = 1;
    sc.runtime_compress_max_bytes = scratch_capacity;

    const plain = "runtime compression payload: 0123456789 abcdefghij\n" ** 32;
    const st = threadState() orelse return error.TestUnexpectedResult;

    if (st.codecs.br_compress != null) {
        const got_br = encodeShared(&sc, .{
            .accept_encoding = "br",
            .mime = "text/plain",
            .size = plain.len,
            .has_range = false,
        }, plain) orelse return error.TestUnexpectedResult;
        try testing.expectEqualStrings("br", got_br.coding);
        try testing.expect(got_br.data.len < plain.len);
        try brotliRoundTrip(testing.allocator, plain, got_br.data);

        // 同时接受三种编码时优先 br。
        const pref = encodeShared(&sc, .{
            .accept_encoding = "gzip, zstd, br",
            .mime = "text/plain",
            .size = plain.len,
            .has_range = false,
        }, plain) orelse return error.TestUnexpectedResult;
        try testing.expectEqualStrings("br", pref.coding);
    }

    if (st.codecs.zstd_compress != null) {
        const got_zstd = encodeShared(&sc, .{
            .accept_encoding = "zstd",
            .mime = "text/plain",
            .size = plain.len,
            .has_range = false,
        }, plain) orelse return error.TestUnexpectedResult;
        try testing.expectEqualStrings("zstd", got_zstd.coding);
        try testing.expect(got_zstd.data.len < plain.len);
        try zstdRoundTrip(testing.allocator, plain, got_zstd.data);
    }

    const got_gzip = encodeShared(&sc, .{
        .accept_encoding = "gzip",
        .mime = "text/plain",
        .size = plain.len,
        .has_range = false,
    }, plain) orelse return error.TestUnexpectedResult;
    try testing.expectEqualStrings("gzip", got_gzip.coding);
    try gzipRoundTrip(testing.allocator, plain, got_gzip.data);
}

test "runtime_compress: accepts honours switch, range and thresholds" {
    var sc = server_context.ServerContext{};
    const base: Candidate = .{
        .accept_encoding = "gzip",
        .mime = "text/html",
        .size = 2048, // allow-hardcoded: 测试阈值
        .has_range = false,
    };
    try testing.expect(!accepts(&sc, base));
    sc.runtime_compress_enabled = true;
    sc.runtime_compress_min_bytes = 1024; // allow-hardcoded: 测试阈值
    sc.runtime_compress_max_bytes = 4096; // allow-hardcoded: 测试阈值
    try testing.expect(accepts(&sc, base));
    try testing.expect(!accepts(&sc, .{ .accept_encoding = "gzip", .mime = "text/html", .size = 512, .has_range = false }));
    try testing.expect(!accepts(&sc, .{ .accept_encoding = "gzip", .mime = "text/html", .size = 8192, .has_range = false }));
    try testing.expect(!accepts(&sc, .{ .accept_encoding = "gzip", .mime = "text/html", .size = 2048, .has_range = true }));
    try testing.expect(!accepts(&sc, .{ .accept_encoding = "deflate", .mime = "text/html", .size = 2048, .has_range = false }));
    try testing.expect(!accepts(&sc, .{ .accept_encoding = "gzip;q=0", .mime = "text/html", .size = 2048, .has_range = false }));
    try testing.expect(!accepts(&sc, .{ .accept_encoding = "gzip", .mime = "image/png", .size = 2048, .has_range = false }));
}

test "runtime_compress: mime whitelist excludes already compressed types" {
    try testing.expect(compressibleMime("text/css"));
    try testing.expect(compressibleMime("application/javascript"));
    try testing.expect(compressibleMime("application/json"));
    try testing.expect(compressibleMime("image/svg+xml"));
    try testing.expect(compressibleMime("application/wasm"));
    try testing.expect(compressibleMime("font/ttf"));
    try testing.expect(!compressibleMime("font/woff2"));
    try testing.expect(!compressibleMime("image/png"));
    try testing.expect(!compressibleMime("video/mp4"));
    try testing.expect(!compressibleMime("application/octet-stream"));
}

test "runtime_compress: incompressible payload falls back to identity" {
    var sc = server_context.ServerContext{};
    sc.runtime_compress_enabled = true;
    sc.runtime_compress_min_bytes = 1;
    sc.runtime_compress_max_bytes = scratch_capacity;
    var buf: [64]u8 = undefined;
    var prng: std.Random.DefaultPrng = .init(1234); // allow-hardcoded: 测试固定种子
    prng.random().bytes(&buf);
    const got = encodeShared(&sc, .{
        .accept_encoding = "gzip",
        .mime = "text/plain",
        .size = buf.len,
        .has_range = false,
    }, &buf);
    try testing.expect(got == null);
}

test "runtime_compress: caches per-file result and invalidates on mtime change" {
    var sc = server_context.ServerContext{};
    sc.runtime_compress_enabled = true;
    sc.runtime_compress_min_bytes = 1;
    sc.runtime_compress_max_bytes = scratch_capacity;

    const first = "alpha compression payload line\n" ** 32;
    const second = "bravo compression payload line\n" ** 32;
    var src: [first.len]u8 = undefined;
    @memcpy(src[0..], first);
    var cand: Candidate = .{
        .accept_encoding = "gzip",
        .mime = "text/plain",
        .size = src.len,
        .has_range = false,
        .key = .{ .ptr = @intFromPtr(&src), .size = src.len, .mtime = 111 },
    };

    const hit1 = encodeShared(&sc, cand, &src) orelse return error.TestUnexpectedResult;
    const cached = try testing.allocator.dupe(u8, hit1.data);
    defer testing.allocator.free(cached);
    try gzipRoundTrip(testing.allocator, first, cached);

    // 改写源数据但键不变（同地址/大小/mtime）：命中缓存，返回旧压缩字节。
    @memcpy(src[0..], second);
    const hit2 = encodeShared(&sc, cand, &src) orelse return error.TestUnexpectedResult;
    try testing.expectEqualSlices(u8, cached, hit2.data);

    // mtime 变化：缓存失效，重新编码新内容。
    cand.key = .{ .ptr = @intFromPtr(&src), .size = src.len, .mtime = 112 };
    const hit3 = encodeShared(&sc, cand, &src) orelse return error.TestUnexpectedResult;
    try gzipRoundTrip(testing.allocator, second, hit3.data);

    // H1 owned 路径同样命中缓存（键仍指向 mtime=112 的第二份内容）。
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    @memcpy(src[0..], first);
    const owned = encodeOwned(arena.allocator(), &sc, cand, &src) orelse return error.TestUnexpectedResult;
    try gzipRoundTrip(testing.allocator, second, owned.data);
}

test "runtime_compress: owned encoding lands in caller allocator" {
    var sc = server_context.ServerContext{};
    sc.runtime_compress_enabled = true;
    sc.runtime_compress_min_bytes = 1;
    sc.runtime_compress_max_bytes = scratch_capacity;
    const plain = "body { color: #333; }\n" ** 64;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const encoded = encodeOwned(arena.allocator(), &sc, .{
        .accept_encoding = "gzip",
        .mime = "text/css",
        .size = plain.len,
        .has_range = false,
    }, plain);
    try testing.expect(encoded != null);
    const got = encoded orelse return;
    try testing.expectEqualStrings("gzip", got.coding);
    try testing.expect(got.data.len < plain.len);
    try gzipRoundTrip(testing.allocator, plain, got.data);
}
