//! 静态文件处理器。
// ============================================================================
// 静态文件处理器 (Static File Handler)
// B 层处理器：高效静态文件分发，含 HTTP 头部缓存
//
// 功能说明：
// - 基于文件缓存（MMap）的高效静态文件分发
// - 线程本地 HTTP 响应头部缓存（LRU 4 槽），避免重复构造
// - 支持 Keep-Alive 和 Connection: close 两种响应头部
// - 自动生成 ETag（基于 mtime 和 size）和 Cache-Control 头部
// - MIME 类型自动识别（html/css/js/octet-stream）
// - 预压缩 sidecar 协商与运行期 br/zstd/gzip 兜底（runtime_compress.zig）
// - 404/500 错误响应
//
// 工作流程：
// 1. handle 接收请求路径，拼接根目录得到完整文件路径
// 2. 优先从 FileCache 获取 MMap 映射的文件数据
// 3. 缓存未命中则回退到手动文件打开
// 4. sendResponse 构造 HTTP 响应头部并设置 tx_file_data 用于零拷贝发送
// 5. sendResponse 使用线程本地缓存来缓存已构造的 HTTP 头部
// ============================================================================
const std = @import("std");
const ctx_mod = @import("../pipeline/context.zig");
const http_error = @import("../core/http_error.zig");
const cache_mod = @import("static_cache.zig");
const server_context = @import("../core/server_context.zig");
const static_meta = @import("static_meta.zig");
const http_types = @import("../core/http_types.zig");
const range_response = @import("range_response.zig");
const static_fs = @import("static_fs.zig");
const response_headers = @import("response_headers.zig");
const runtime_compress = @import("runtime_compress.zig");
const build_options = @import("build_options");

/// 小文件内联到 tx 缓冲的阈值（-Dstatic-inline-max-bytes）：命中时头部与正文
/// 一次性写入 tx_buffer，避免为小静态资源多一次 send/sendfile 系统调用。
const inline_max_bytes = build_options.static_inline_max_bytes;
/// 静态资源允许的方法集（H1 与统一路径共用，避免多处字面量漂移）。
pub const allow_methods = "GET, HEAD, OPTIONS";
/// 根目录 + 相对路径拼接缓冲大小（-Dstatic-path-max，编译期定长）。
const static_path_buf_size = build_options.static_path_max;

/// 静态根目录启动快照。默认 "www"；由 main 在启动时依据配置调用
/// setStaticRoot 覆盖一次，实际存储在 server_context 的固定缓冲中。
/// 动态探测静态根目录（兼容子目录运行与工作区根目录测试）
pub fn detectStaticRoot() []const u8 {
    const rc = std.os.linux.access("www/index.html", 0);
    if (std.os.linux.errno(rc) == .SUCCESS) return "www";
    const rc2 = std.os.linux.access("zlwebserver/www/index.html", 0);
    if (std.os.linux.errno(rc2) == .SUCCESS) return "zlwebserver/www";
    return "www";
}

/// 设置静态根目录（启动期调用；空串或超长则保持原值）。
pub fn setStaticRoot(root: []const u8) void {
    server_context.global.setStaticRoot(root);
}

/// 当前生效的静态根目录。
pub fn staticRoot() []const u8 {
    const root = server_context.global.staticRoot();
    if (std.mem.eql(u8, root, "www")) {
        const rc = std.os.linux.access("www/index.html", 0);
        if (std.os.linux.errno(rc) == .SUCCESS) return "www";
        return detectStaticRoot();
    }
    return root;
}

/// HTTP 响应全量缓存条目已移除（P0）：动态 Date/Last-Modified 与条件请求、
/// Range 使「按文件缓存整段响应」不再安全/正确，改为每请求构造头部；
/// 文件数据仍由 FileCache（mmap）承担，正文零拷贝路径不变。
pub const StaticHandler = struct {
    /// 静态文件请求处理器入口
    /// 拼接根目录和请求路径，从缓存或文件系统加载文件并发送响应
    pub fn handle(ctx: *ctx_mod.RequestContext, root: []const u8) void {
        // 方法语义（P0 / RFC 9110）：OPTIONS 回 Allow；静态仅支持 GET/HEAD。
        // method 为空时按 GET 处理（直接调用本函数的旧测试/内部路径）。
        if (std.mem.eql(u8, ctx.method, "OPTIONS")) {
            sendAllowOptions(ctx);
            return;
        }
        const is_get = ctx.method.len == 0 or std.mem.eql(u8, ctx.method, "GET");
        const is_head = std.mem.eql(u8, ctx.method, "HEAD");
        if (!is_get and !is_head) {
            sendMethodNotAllowed(ctx);
            return;
        }

        var path_buf: [static_path_buf_size:0]u8 = undefined;
        // 解析器保留完整 request-target（含 ?query），拼接文件路径前剥离查询串；
        // 不影响路由 hash（显式路由仍按原始 ctx.path 匹配）。
        const raw_path = if (std.mem.indexOfScalar(u8, ctx.path, '?')) |q| ctx.path[0..q] else ctx.path;
        var clean_path = if (raw_path.len > 0 and raw_path[0] == '/') raw_path[1..] else raw_path;

        if (clean_path.len == 0 or clean_path[clean_path.len - 1] == '/') {
            clean_path = "index.html";
        }

        // P1-fix: 路径遍历防护。拒绝任何包含 ".." 目录段或嵌入 NUL 的请求路径，
        // 阻断如 GET /../../etc/passwd 越出 root 读取任意文件。
        if (!static_fs.isSafeRelPath(clean_path)) {
            sendError(ctx, 404);
            return;
        }

        var root_zbuf: [static_path_buf_size:0]u8 = undefined;
        const root_z = std.fmt.bufPrintZ(&root_zbuf, "{s}", .{root}) catch {
            sendError(ctx, 500);
            return;
        };
        // P1-fix: 「逐级 openat + O_NOFOLLOW」校验整条路径无软链（含中间目录段）。
        // P1 压缩：若客户端接受且存在预压缩 sidecar（.gz/.br/.zst），改选该变体；
        // 返回 fd 即已验证的常规文件句柄，缓存查询与降级读取共用（消除 TOCTOU）。
        var var_rel_buf: [static_path_buf_size]u8 = undefined;
        const variant = static_fs.resolve(root_z, clean_path, ctx.accept_encoding, &var_rel_buf) orelse {
            sendError(ctx, 404);
            return;
        };
        const opened = variant.opened;
        const safe_fd = opened.fd;
        var fd_owned = true;
        defer {
            if (fd_owned) _ = std.os.linux.close(safe_fd);
        }

        // 缓存键必须区分编码变体（原文件与 .gz 同 mtime/size 时不得串用）。
        const target_file = std.fmt.bufPrintZ(&path_buf, "{s}/{s}", .{ root, variant.rel }) catch {
            sendError(ctx, 500);
            return;
        };

        // 【核心优化】：优先尝试从缓存获取 (MMap)；用同一 openat 校验过的 fd/statx
        // 做 inode+mtime+ctime 复核，文件更新时自动换新映射，无需重启。
        if (cache_mod.cacheFor(ctx.server_ctx)) |cache| {
            if (cache.getOrLoadFromFd(target_file, safe_fd, opened.stx)) |cf| {
                // 头部的 MIME 依据原始请求路径，正文来自所选编码变体。
                const body = maybeCompress(ctx, clean_path, cf.data[0..cf.size], cf.mtime, variant.coding);
                const compressed = body.data.ptr != cf.data.ptr;
                sendResponse(ctx, clean_path, body.data, body.data.len, cf.mtime, body.coding);
                // 明文 h1 大文件：保留已按 openat+O_NOFOLLOW 验证的 fd，发送阶段用
                // sendfile(2) 代替 mmap 拷贝；fd 由 ctx 在响应完成/重置时关闭。
                // 运行期压缩后正文在 arena 中，与文件偏移无对应关系，必须走普通 send。
                if (!compressed and ctx.isPosix() and !ctx.is_tls and ctx.tx_file_data.len > 0 and ctx.tx_file_data.ptr == cf.data.ptr) {
                    ctx.tx_file_fd = safe_fd;
                    fd_owned = false;
                }
                return;
            } else |_| {}
        }

        // 降级逻辑：直接复用上方按无软链方式打开并验证为常规文件的 fd
        // （不再二次 open：检查与使用作用于同一对象，TOCTOU 窗口消除）
        const fd: i32 = safe_fd;

        const end_off = std.os.linux.lseek(fd, 0, 2); // SEEK_END
        if (std.os.linux.errno(end_off) != .SUCCESS) {
            sendError(ctx, 500);
            return;
        }
        _ = std.os.linux.lseek(fd, 0, 0); // SEEK_SET
        const file_size: usize = @intCast(end_off);

        const data = ctx.arena.allocator().alloc(u8, file_size) catch {
            sendError(ctx, 500);
            return;
        };
        var read_len: usize = 0;
        while (read_len < file_size) {
            const n = std.os.linux.read(fd, data[read_len..].ptr, file_size - read_len);
            if (std.os.linux.errno(n) != .SUCCESS) {
                sendError(ctx, 500);
                return;
            }
            if (n == 0) break;
            read_len += @intCast(n);
        }
        const st_mtime: i128 = @as(i128, opened.stx.mtime.sec) * std.time.ns_per_s + opened.stx.mtime.nsec;
        const body = maybeCompress(ctx, clean_path, data[0..read_len], st_mtime, variant.coding);
        sendResponse(ctx, clean_path, body.data, body.data.len, st_mtime, body.coding);
    }

    /// 运行期压缩（sidecar 未命中时的兜底）。
    /// 返回实体与内容编码：压缩命中时实体改写为 arena 中的压缩字节，长度同时
    /// 参与 Content-Length 与 ETag（故压缩表示与 identity 表示的 ETag 不同）。
    const Body = struct { data: []const u8, coding: []const u8 };

    fn maybeCompress(ctx: *ctx_mod.RequestContext, path: []const u8, data: []const u8, mtime: i128, coding_in: []const u8) Body {
        if (coding_in.len != 0) return .{ .data = data, .coding = coding_in };
        const got = runtime_compress.encodeOwned(ctx.arena.allocator(), ctx.server_ctx, .{
            .accept_encoding = ctx.accept_encoding,
            .mime = getMimeType(path),
            .size = data.len,
            .has_range = ctx.range.len != 0,
            .key = .{ .ptr = @intFromPtr(data.ptr), .size = data.len, .mtime = mtime },
        }, data) orelse return .{ .data = data, .coding = coding_in };
        return .{ .data = got.data, .coding = got.coding };
    }

    /// 获取静态文件内容（用于统一路由如 HTTP/2、HTTP/3 分发）。
    pub fn getFileData(root: []const u8, req_path: []const u8) ?[]const u8 {
        return getFileDataFor(&server_context.global, root, req_path);
    }

    /// 静态文件元数据（供 H2/H3 统一路由做条件请求判定）。
    pub const FileMeta = struct { data: []const u8, size: usize, mtime: i128 };

    pub fn getFileDataFor(server_ctx: *server_context.ServerContext, root: []const u8, req_path: []const u8) ?[]const u8 {
        const meta = getFileMetaFor(server_ctx, root, req_path) orelse return null;
        return meta.data[0..meta.size];
    }

    pub const FileVariant = struct { meta: FileMeta, coding: []const u8 };

    pub fn getFileMetaFor(server_ctx: *server_context.ServerContext, root: []const u8, req_path: []const u8) ?FileMeta {
        return (getFileMetaVariantFor(server_ctx, root, req_path, "") orelse return null).meta;
    }

    pub fn getFileMetaVariantFor(server_ctx: *server_context.ServerContext, root: []const u8, req_path: []const u8, accept_encoding: []const u8) ?FileVariant {
        const raw_path = if (std.mem.indexOfScalar(u8, req_path, '?')) |q| req_path[0..q] else req_path;
        var clean_path = if (raw_path.len > 0 and raw_path[0] == '/') raw_path[1..] else raw_path;
        if (clean_path.len == 0 or clean_path[clean_path.len - 1] == '/') {
            clean_path = "index.html";
        }
        if (!static_fs.isSafeRelPath(clean_path)) return null;

        var root_zbuf: [static_path_buf_size:0]u8 = undefined;
        const root_z = std.fmt.bufPrintZ(&root_zbuf, "{s}", .{root}) catch return null;
        var rel_buf: [static_path_buf_size]u8 = undefined;
        const variant = static_fs.resolve(root_z, clean_path, accept_encoding, &rel_buf) orelse return null;
        const safe_fd = variant.opened.fd;
        defer _ = std.os.linux.close(safe_fd);

        var path_buf: [static_path_buf_size:0]u8 = undefined;
        const target_file = std.fmt.bufPrintZ(&path_buf, "{s}/{s}", .{ root, variant.rel }) catch return null;

        cache_mod.ensureFileCacheFor(server_ctx);
        if (cache_mod.cacheFor(server_ctx)) |cache| {
            if (cache.getOrLoadFromFd(target_file, safe_fd, variant.opened.stx)) |cf| {
                return .{ .meta = .{ .data = cf.data, .size = cf.size, .mtime = cf.mtime }, .coding = variant.coding };
            } else |_| {}
        }

        return null;
    }

    /// 定长栈缓冲头部写入辅助（无分配）。
    const HdrBuf = struct {
        buf: []u8,
        off: usize = 0,

        fn put(self: *HdrBuf, comptime fmt: []const u8, args: anytype) bool {
            const w = std.fmt.bufPrint(self.buf[self.off..], fmt, args) catch return false;
            self.off += w.len;
            return true;
        }
    };

    const StatusOpts = struct {
        status: u16,
        date: []const u8,
        etag: []const u8,
        last_modified: []const u8,
        max_age: u32,
        keep_alive: bool,
        server_ctx: *server_context.ServerContext,
        match_path: []const u8,
        content_range: []const u8 = "",
        content_encoding: []const u8 = "",
    };

    const FullOpts = struct {
        status: u16,
        path: []const u8,
        date: []const u8,
        etag: []const u8,
        last_modified: []const u8,
        max_age: u32,
        content_length: usize,
        keep_alive: bool,
        server_ctx: *server_context.ServerContext,
        match_path: []const u8,
        content_range: []const u8 = "",
        content_encoding: []const u8 = "",
        content_type: []const u8 = "",
    };

    fn nowSecs() i64 {
        var ts: std.os.linux.timespec = undefined;
        _ = std.os.linux.clock_gettime(.REALTIME, &ts);
        return ts.sec;
    }

    /// 条件请求命中：If-None-Match 优先，其次 If-Modified-Since（RFC 9110 §13.1）。
    fn conditionalHit(ctx: *ctx_mod.RequestContext, etag: []const u8, mtime_secs: i64) bool {
        if (ctx.if_none_match.len != 0) return static_meta.ifNoneMatchMatches(ctx.if_none_match, etag);
        if (ctx.if_modified_since.len != 0) {
            if (static_meta.parseHttpDate(ctx.if_modified_since)) |ims| {
                return static_meta.notModifiedSince(static_meta.partsFromEpoch(mtime_secs), ims);
            }
        }
        return false;
    }

    fn putCommonHeaders(h: *HdrBuf, date: []const u8, etag: []const u8, last_modified: []const u8, max_age: u32) bool {
        if (!h.put("Date: {s}\r\n", .{date})) return false;
        if (!h.put("Server: zlwebserver\r\n", .{})) return false;
        if (!h.put("ETag: {s}\r\n", .{etag})) return false;
        if (!h.put("Last-Modified: {s}\r\n", .{last_modified})) return false;
        if (!h.put("Cache-Control: public, max-age={d}\r\n", .{max_age})) return false;
        if (!h.put("Accept-Ranges: bytes\r\n", .{})) return false;
        return true;
    }

    /// 无正文状态响应（304 / 416）。
    /// 追加 [[headers]] 中匹配该请求路径的静态响应头（仅静态响应）。
    fn appendMatchedHeaders(h: *HdrBuf, server_ctx: *server_context.ServerContext, match_path: []const u8) bool {
        for (response_headers.rulesFor(server_ctx)) |r| {
            if (!response_headers.pathMatches(match_path, r.match)) continue;
            if (!h.put("{s}: {s}\r\n", .{ r.name, r.value })) return false;
        }
        return true;
    }

    fn writeStatusHeaders(ctx: *ctx_mod.RequestContext, opts: StatusOpts) void {
        var hbuf: [1024]u8 = undefined; // allow-hardcoded: 静态头含 [[headers]] 注入上限
        var h = HdrBuf{ .buf = &hbuf };
        const reason: []const u8 = if (opts.status == 304) "Not Modified" else "Range Not Satisfiable";
        const ok = h.put("HTTP/1.1 {d} {s}\r\n", .{ opts.status, reason }) and
            putCommonHeaders(&h, opts.date, opts.etag, opts.last_modified, opts.max_age) and
            (if (opts.content_encoding.len != 0) h.put("Content-Encoding: {s}\r\n", .{opts.content_encoding}) else true) and
            (if (opts.status == 416) h.put("Content-Range: {s}\r\nContent-Length: 0\r\n", .{opts.content_range}) else true) and
            h.put("Vary: Accept-Encoding\r\n", .{}) and
            appendMatchedHeaders(&h, opts.server_ctx, opts.match_path) and
            h.put("Connection: {s}\r\n\r\n", .{if (opts.keep_alive) "keep-alive" else "close"});
        if (!ok or h.off > ctx.tx_buffer.len) {
            sendError(ctx, 500);
            return;
        }
        @memcpy(ctx.tx_buffer[0..h.off], hbuf[0..h.off]);
        ctx.tx_len = h.off;
        ctx.tx_file_data = "";
        ctx.tx_file_off = 0;
    }

    fn writeFullHeader(h: *HdrBuf, opts: FullOpts) bool {
        const reason: []const u8 = if (opts.status == 206) "Partial Content" else "OK";
        if (!h.put("HTTP/1.1 {d} {s}\r\n", .{ opts.status, reason })) return false;
        if (!putCommonHeaders(h, opts.date, opts.etag, opts.last_modified, opts.max_age)) return false;
        if (!h.put("Content-Type: {s}\r\n", .{if (opts.content_type.len != 0) opts.content_type else getMimeType(opts.path)})) return false;
        if (!h.put("Content-Length: {d}\r\n", .{opts.content_length})) return false;
        if (opts.content_encoding.len != 0 and !h.put("Content-Encoding: {s}\r\n", .{opts.content_encoding})) return false;
        if (opts.content_range.len != 0 and !h.put("Content-Range: {s}\r\n", .{opts.content_range})) return false;
        if (!h.put("Vary: Accept-Encoding\r\n", .{})) return false;
        if (!appendMatchedHeaders(h, opts.server_ctx, opts.match_path)) return false;
        if (!h.put("Connection: {s}\r\n\r\n", .{if (opts.keep_alive) "keep-alive" else "close"})) return false;
        return true;
    }

    /// 构造并写出静态响应（含条件请求 304 与单段 Range 206/416）。
    fn sendResponse(ctx: *ctx_mod.RequestContext, path: []const u8, data: []const u8, size: usize, mtime: i128, content_encoding: []const u8) void {
        var date_buf: [29]u8 = undefined;
        const date = static_meta.formatHttpDateCached(nowSecs(), &date_buf);
        const mtime_secs: i64 = @intCast(@divFloor(mtime, std.time.ns_per_s));
        var lm_buf: [29]u8 = undefined;
        const last_modified = static_meta.formatHttpDate(mtime_secs, &lm_buf);
        var etag_buf: [64]u8 = undefined;
        const etag = static_meta.makeEtag(mtime, size, &etag_buf);
        const max_age = ctx.server_ctx.staticCacheMaxAgeSecs();

        if (conditionalHit(ctx, etag, mtime_secs)) {
            writeStatusHeaders(ctx, .{ .status = 304, .date = date, .etag = etag, .last_modified = last_modified, .max_age = max_age, .keep_alive = ctx.keep_alive, .server_ctx = ctx.server_ctx, .match_path = ctx.path, .content_encoding = content_encoding });
            return;
        }

        // 多段 Range：复用统一 range_response 生成 multipart，正文分配在请求 arena。
        if (ctx.range.len != 0 and content_encoding.len == 0 and std.mem.indexOfScalar(u8, ctx.range, ',') != null) {
            var ct_entries = [_]http_types.HeaderEntry{.{ .name = "content-type", .value = getMimeType(path) }};
            var mresp = http_types.HttpResponse{
                .status = 200,
                .body = data[0..size],
                .headers = &ct_entries,
            };
            range_response.applyRangeValueAlloc(ctx.arena.allocator(), ctx.range, &mresp);
            if (mresp.status == 206) {
                var multipart_ct: ?[]const u8 = null;
                for (mresp.headers) |h| {
                    if (std.ascii.eqlIgnoreCase(h.name, "content-type") and std.mem.startsWith(u8, h.value, "multipart/byteranges")) {
                        multipart_ct = h.value;
                    }
                }
                if (multipart_ct) |ct| {
                    var hbuf2: [1024]u8 = undefined; // allow-hardcoded: 静态头含 [[headers]] 注入上限
                    var h2 = HdrBuf{ .buf = &hbuf2 };
                    if (writeFullHeader(&h2, .{
                        .status = 206,
                        .path = path,
                        .date = date,
                        .etag = etag,
                        .last_modified = last_modified,
                        .max_age = max_age,
                        .content_length = mresp.body.len,
                        .keep_alive = ctx.keep_alive,
                        .server_ctx = ctx.server_ctx,
                        .match_path = ctx.path,
                        .content_encoding = content_encoding,
                        .content_type = ct,
                    }) and h2.off <= ctx.tx_buffer.len) {
                        @memcpy(ctx.tx_buffer[0..h2.off], hbuf2[0..h2.off]);
                        ctx.tx_len = h2.off;
                        ctx.tx_off = 0;
                        ctx.tx_file_data = if (ctx.isHead()) "" else mresp.body;
                        ctx.tx_file_off = 0;
                        ctx.tx_file_fd = -1;
                        return;
                    }
                }
            } else if (mresp.status == 416) {
                var cr: []const u8 = "";
                for (mresp.headers) |h| {
                    if (std.ascii.eqlIgnoreCase(h.name, "content-range")) cr = h.value;
                }
                writeStatusHeaders(ctx, .{
                    .status = 416,
                    .date = date,
                    .etag = etag,
                    .last_modified = last_modified,
                    .max_age = max_age,
                    .keep_alive = ctx.keep_alive,
                    .server_ctx = ctx.server_ctx,
                    .match_path = ctx.path,
                    .content_range = cr,
                    .content_encoding = content_encoding,
                });
                return;
            }
        }

        var body_start: usize = 0;
        var body_end: usize = size;
        var status: u16 = 200;
        var cr_buf: [96]u8 = undefined;
        var content_range: []const u8 = "";
        if (ctx.range.len != 0) {
            switch (static_meta.parseRange(ctx.range, size)) {
                .none => {},
                .unsatisfiable => {
                    const cr = std.fmt.bufPrint(&cr_buf, "bytes */{d}", .{size}) catch "";
                    writeStatusHeaders(ctx, .{ .status = 416, .date = date, .etag = etag, .last_modified = last_modified, .max_age = max_age, .keep_alive = ctx.keep_alive, .server_ctx = ctx.server_ctx, .match_path = ctx.path, .content_range = cr, .content_encoding = content_encoding });
                    return;
                },
                .satisfiable => |r| {
                    status = 206;
                    body_start = r.start;
                    body_end = r.end_exclusive;
                    content_range = std.fmt.bufPrint(&cr_buf, "bytes {d}-{d}/{d}", .{ r.start, r.end_exclusive - 1, size }) catch "";
                },
            }
        }

        const body_len = body_end - body_start;
        var hbuf: [1024]u8 = undefined; // allow-hardcoded: 静态头含 [[headers]] 注入上限
        var h = HdrBuf{ .buf = &hbuf };
        if (!writeFullHeader(&h, .{
            .status = status,
            .path = path,
            .date = date,
            .etag = etag,
            .last_modified = last_modified,
            .max_age = max_age,
            .content_length = body_len,
            .keep_alive = ctx.keep_alive,
            .server_ctx = ctx.server_ctx,
            .match_path = ctx.path,
            .content_range = content_range,
            .content_encoding = content_encoding,
        }) or h.off > ctx.tx_buffer.len) {
            sendError(ctx, 500);
            return;
        }
        @memcpy(ctx.tx_buffer[0..h.off], hbuf[0..h.off]);
        ctx.tx_len = h.off;
        // 小文件内联：头部 + 正文一次写入 tx_buffer，单次 send 完成（避免小资源
        // 多一次 send/sendfile）。Range/条件请求已在上面提前返回，此处仅 200。
        const inline_limit = @min(inline_max_bytes, ctx.tx_buffer.len);
        if (status == 200 and body_len > 0 and !ctx.isHead() and h.off + body_len <= inline_limit) {
            @memcpy(ctx.tx_buffer[h.off .. h.off + body_len], data[body_start..body_end]);
            ctx.tx_len = h.off + body_len;
            ctx.tx_file_data = "";
            ctx.tx_file_off = 0;
            return;
        }
        // 正文仅保留到 body_end 的前缀，发送起点由 tx_file_off 决定；与 sendfile 的
        // 「文件偏移 + 剩余长度=len-off」语义一致（range 无需额外 fd 偏移参数）。
        if (body_len > 0) {
            ctx.tx_file_data = data[0..body_end];
            ctx.tx_file_off = body_start;
        } else {
            ctx.tx_file_data = "";
            ctx.tx_file_off = 0;
        }
    }

    /// OPTIONS：返回 Allow（GET/HEAD/OPTIONS）。
    pub fn sendAllowOptions(ctx: *ctx_mod.RequestContext) void {
        var date_buf: [29]u8 = undefined;
        const date = static_meta.formatHttpDateCached(nowSecs(), &date_buf);
        var buf: [256]u8 = undefined;
        const text = std.fmt.bufPrint(&buf, "HTTP/1.1 204 No Content\r\n" ++
            "Date: {s}\r\nServer: zlwebserver\r\nAllow: {s}\r\n" ++
            "Connection: {s}\r\n\r\n", .{ date, allow_methods, if (ctx.keep_alive) "keep-alive" else "close" }) catch {
            sendError(ctx, 500);
            return;
        };
        if (text.len > ctx.tx_buffer.len) {
            sendError(ctx, 500);
            return;
        }
        @memcpy(ctx.tx_buffer[0..text.len], text);
        ctx.tx_len = text.len;
    }

    /// 静态资源非 GET/HEAD/OPTIONS：405 + Allow。
    fn sendMethodNotAllowed(ctx: *ctx_mod.RequestContext) void {
        var date_buf: [29]u8 = undefined;
        const date = static_meta.formatHttpDateCached(nowSecs(), &date_buf);
        var buf: [256]u8 = undefined;
        const text = std.fmt.bufPrint(&buf, "HTTP/1.1 405 Method Not Allowed\r\n" ++
            "Date: {s}\r\nServer: zlwebserver\r\nAllow: {s}\r\n" ++
            "Content-Length: 0\r\nConnection: {s}\r\n\r\n", .{ date, allow_methods, if (ctx.keep_alive) "keep-alive" else "close" }) catch {
            sendError(ctx, 500);
            return;
        };
        if (text.len > ctx.tx_buffer.len) {
            sendError(ctx, 500);
            return;
        }
        @memcpy(ctx.tx_buffer[0..text.len], text);
        ctx.tx_len = text.len;
    }

    // 文件系统安全打开与路径校验已内聚拆至 static_fs.zig（P1 压缩）；此处保留别名，
    // 兼容既有 StaticHandler.openNoSymlink(...) 调用与回归测试。
    pub const OpenedFile = static_fs.OpenedFile;
    pub const openNoSymlink = static_fs.openNoSymlink;
    pub const isSafeRelPath = static_fs.isSafeRelPath;

    fn sendError(ctx: *ctx_mod.RequestContext, code: u16) void {
        _ = http_error.write(ctx, .{ .status = if (code == 404) 404 else 500 });
    }

    /// 根据文件扩展名获取 MIME 类型
    /// 常见静态资源 MIME 映射；未知扩展名回退 application/octet-stream。
    pub fn getMimeType(path: []const u8) []const u8 {
        const ext = std.fs.path.extension(path);
        const Entry = struct { ext: []const u8, mime: []const u8 };
        const table = [_]Entry{
            .{ .ext = ".html", .mime = "text/html" },
            .{ .ext = ".htm", .mime = "text/html" },
            .{ .ext = ".css", .mime = "text/css" },
            .{ .ext = ".js", .mime = "application/javascript" },
            .{ .ext = ".mjs", .mime = "application/javascript" },
            .{ .ext = ".json", .mime = "application/json" },
            .{ .ext = ".map", .mime = "application/json" },
            .{ .ext = ".xml", .mime = "application/xml" },
            .{ .ext = ".txt", .mime = "text/plain; charset=utf-8" },
            .{ .ext = ".svg", .mime = "image/svg+xml" },
            .{ .ext = ".png", .mime = "image/png" },
            .{ .ext = ".jpg", .mime = "image/jpeg" },
            .{ .ext = ".jpeg", .mime = "image/jpeg" },
            .{ .ext = ".gif", .mime = "image/gif" },
            .{ .ext = ".webp", .mime = "image/webp" },
            .{ .ext = ".ico", .mime = "image/x-icon" },
            .{ .ext = ".woff", .mime = "font/woff" },
            .{ .ext = ".woff2", .mime = "font/woff2" },
            .{ .ext = ".ttf", .mime = "font/ttf" },
            .{ .ext = ".wasm", .mime = "application/wasm" },
            .{ .ext = ".pdf", .mime = "application/pdf" },
            .{ .ext = ".mp4", .mime = "video/mp4" },
            .{ .ext = ".webm", .mime = "video/webm" },
        };
        for (table) |entry| {
            if (std.mem.eql(u8, ext, entry.ext)) return entry.mime;
        }
        return "application/octet-stream";
    }
};

test "static: StaticHandler MIME types" {
    try std.testing.expectEqualStrings("text/html", StaticHandler.getMimeType("index.html"));
    try std.testing.expectEqualStrings("text/css", StaticHandler.getMimeType("assets/style.css"));
    try std.testing.expectEqualStrings("application/javascript", StaticHandler.getMimeType("main.js"));
    try std.testing.expectEqualStrings("application/json", StaticHandler.getMimeType("data.json"));
    try std.testing.expectEqualStrings("image/svg+xml", StaticHandler.getMimeType("logo.svg"));
    try std.testing.expectEqualStrings("font/woff2", StaticHandler.getMimeType("font.woff2"));
    try std.testing.expectEqualStrings("application/octet-stream", StaticHandler.getMimeType("data.bin"));
}

test "static: large file arms sendfile fd for posix plaintext h1" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const payload = [_]u8{'x'} ** 8192;
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "big.bin", .data = &payload });
    var root_buf: [160]u8 = undefined;
    const root = try std.fmt.bufPrint(&root_buf, ".zig-cache/tmp/{s}", .{tmp.sub_path});

    const sc = try a.create(server_context.ServerContext);
    sc.* = .{};
    defer a.destroy(sc);
    initFileCacheFor(sc, a);
    defer deinitFileCacheFor(sc);

    const arena = std.heap.ArenaAllocator.init(a);
    var rx_buf: [256]u8 = undefined;
    var tx_buf: [4096]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 3,
        .arena = arena,
        .rx_buffer = rx_buf[0..],
        .tx_buffer = tx_buf[0..],
        .server_ctx = sc,
        .backend = .posix,
    };
    defer ctx.deinit();
    ctx.path = "/big.bin";

    StaticHandler.handle(&ctx, root);
    try std.testing.expect(ctx.tx_file_fd >= 0);
    try std.testing.expectEqual(@as(usize, 8192), ctx.tx_file_data.len);
    try std.testing.expect(std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "Content-Length: 8192") != null);
    ctx.closeTxFile();
    try std.testing.expectEqual(@as(i32, -1), ctx.tx_file_fd);
}

test "static: Cache-Control max-age follows server context" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "tiny.css", .data = "body{}" });
    var root_buf: [160]u8 = undefined;
    const root = try std.fmt.bufPrint(&root_buf, ".zig-cache/tmp/{s}", .{tmp.sub_path});

    const sc = try a.create(server_context.ServerContext);
    sc.* = .{};
    sc.setStaticCacheMaxAgeSecs(600);
    defer a.destroy(sc);

    var rx_buf: [256]u8 = undefined;
    var tx_buf: [4096]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 4,
        .arena = std.heap.ArenaAllocator.init(a),
        .rx_buffer = rx_buf[0..],
        .tx_buffer = tx_buf[0..],
        .server_ctx = sc,
    };
    defer ctx.deinit();
    ctx.path = "/tiny.css";

    StaticHandler.handle(&ctx, root);
    try std.testing.expect(std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "Cache-Control: public, max-age=600") != null);
}

test "static: StaticHandler 404 on nonexistent file" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var rx_buf: [256]u8 = undefined;
    var tx_buf: [1024]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 1,
        .arena = arena,
        .rx_buffer = rx_buf[0..],
        .tx_buffer = tx_buf[0..],
    };
    ctx.path = "/not_found_file.txt";

    StaticHandler.handle(&ctx, "www");
    try std.testing.expect(ctx.tx_len > 0);
    try std.testing.expect(std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "404 Not Found") != null);
}

test "static: StaticHandler blocks path traversal (P1-1 regression)" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var rx_buf: [256]u8 = undefined;
    var tx_buf: [4096]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 10,
        .arena = arena,
        .rx_buffer = rx_buf[0..],
        .tx_buffer = tx_buf[0..],
    };
    // 越界读取 /etc/passwd 的尝试必须在拼接 root 前被拒绝（返回 404，绝不泄露文件内容）
    ctx.path = "/../../../../etc/passwd";
    StaticHandler.handle(&ctx, "www");
    try std.testing.expect(std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "404 Not Found") != null);
    try std.testing.expect(std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "root:") == null);
}

test "static: StaticHandler serves existing www index.html" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx_buf: [256]u8 = undefined;
    var tx_buf: [4096]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 2,
        .arena = arena,
        .rx_buffer = rx_buf[0..],
        .tx_buffer = tx_buf[0..],
    };
    defer ctx.deinit();
    ctx.path = "/index.html";

    StaticHandler.handle(&ctx, detectStaticRoot());
    try std.testing.expect(ctx.tx_len > 0);
    try std.testing.expect(std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "200 OK") != null);
    // 小文件命中内联：正文与头部同处 tx_buffer；否则经 tx_file_data 流式发送。
    const in_buffer = std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "ZLWebServer") != null;
    const in_file = std.mem.indexOf(u8, ctx.tx_file_data, "ZLWebServer") != null;
    try std.testing.expect(in_buffer or in_file);
}

// FileCache 初始化/预热实现见 static_cache.zig；此处保留同名 API 转发。
pub const ensureFileCache = cache_mod.ensureFileCache;
pub const ensureFileCacheFor = cache_mod.ensureFileCacheFor;
pub const initFileCache = cache_mod.initFileCache;
pub const initFileCacheFor = cache_mod.initFileCacheFor;
pub const deinitFileCache = cache_mod.deinitFileCache;
pub const deinitFileCacheFor = cache_mod.deinitFileCacheFor;

/// 将静态根目录下文件全部预热进 FileCache（mmap 拉暖），返回预热文件数。
pub fn preloadRoot() usize {
    return cache_mod.preloadTree(staticRoot());
}

pub fn preloadRootFor(server_ctx: *server_context.ServerContext) usize {
    return cache_mod.preloadTreeFor(server_ctx, server_ctx.staticRoot());
}

// ============================================================================
// 2026-10-27 openNoSymlink 路径安全回归测试
// ============================================================================

/// 测试辅助：把 allocPrintSentinel 的 []u8 堆缓冲指针转为 [*:0]const u8
/// （缓冲尾部已由 sentinel 参数写入 0，转换安全）。
fn stz(s: []const u8) [*:0]const u8 {
    return @ptrCast(s);
}

fn st_ok(ok: bool) void {
    if (!ok) @panic("setup failed");
}

fn st_mkDir(p: [*:0]const u8) void {
    const e: isize = @bitCast(std.os.linux.mkdir(p, 0o755));
    st_ok(e == 0 or e == -@as(isize, @intFromEnum(std.os.linux.E.EXIST)));
}

var g_static_sec_seq: u32 = 0;

fn st_tmp_base(al: std.mem.Allocator, tag: []const u8) ![]u8 {
    g_static_sec_seq += 1;
    // 纳入 pid：避免同机多次测试运行因 /tmp 残留目录使 symlink 撞 EEXIST
    return std.fmt.allocPrint(al, "/tmp/zlw_f19_{s}_{d}_{d}", .{ tag, std.os.linux.getpid(), g_static_sec_seq }); // allow-hardcoded: 单元测试临时目录
}

test "static: openNoSymlink rejects intermediate directory symlink" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const al = arena.allocator();
    const base = try st_tmp_base(al, "mid");
    st_mkDir(stz(base));
    const root = try std.fmt.allocPrintSentinel(al, "{s}/root", .{base}, 0);
    const outside = try std.fmt.allocPrintSentinel(al, "{s}/outside", .{base}, 0);
    const secret = try std.fmt.allocPrintSentinel(al, "{s}/outside/secret.txt", .{base}, 0);
    st_mkDir(stz(root));
    st_mkDir(stz(outside));
    const ffd = std.os.linux.open(stz(secret), .{ .ACCMODE = .WRONLY, .CREAT = true }, 0o644);
    st_ok(std.os.linux.errno(ffd) == .SUCCESS);
    const wn = std.os.linux.write(@intCast(ffd), "s3cr3t", 6);
    st_ok(std.os.linux.errno(wn) == .SUCCESS);
    _ = std.os.linux.close(@intCast(ffd));
    const assets = try std.fmt.allocPrintSentinel(al, "{s}/root/assets", .{base}, 0);
    st_ok(std.os.linux.errno(std.os.linux.symlink(stz(outside), stz(assets))) == .SUCCESS);

    // www/assets -> outside 中间软链：GET /assets/secret.txt 必须拒绝
    try std.testing.expect(StaticHandler.openNoSymlink(stz(root), "assets/secret.txt") == null);
    // 正常文件仍可打开
    const good = try std.fmt.allocPrintSentinel(al, "{s}/root/plain.txt", .{base}, 0);
    const gfd = std.os.linux.open(stz(good), .{ .ACCMODE = .WRONLY, .CREAT = true }, 0o644);
    st_ok(std.os.linux.errno(gfd) == .SUCCESS);
    _ = std.os.linux.close(@intCast(gfd));
    if (StaticHandler.openNoSymlink(stz(root), "plain.txt")) |opened| {
        _ = std.os.linux.close(opened.fd);
    } else return error.regularFileShouldOpen;
}

test "static: openNoSymlink rejects final symlink and directories" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const al = arena.allocator();
    const base = try st_tmp_base(al, "fin");
    st_mkDir(stz(base));
    const root = try std.fmt.allocPrintSentinel(al, "{s}/root", .{base}, 0);
    const outdir = try std.fmt.allocPrintSentinel(al, "{s}/outside", .{base}, 0);
    const target = try std.fmt.allocPrintSentinel(al, "{s}/outside/passwd", .{base}, 0);
    st_mkDir(stz(root));
    st_mkDir(stz(outdir));
    const tfd = std.os.linux.open(stz(target), .{ .ACCMODE = .WRONLY, .CREAT = true }, 0o644);
    st_ok(std.os.linux.errno(tfd) == .SUCCESS);
    _ = std.os.linux.close(@intCast(tfd));
    const link = try std.fmt.allocPrintSentinel(al, "{s}/root/passwd", .{base}, 0);
    st_ok(std.os.linux.errno(std.os.linux.symlink(stz(target), stz(link))) == .SUCCESS);

    // 末组件软链 → 拒绝（沿用旧行为）
    try std.testing.expect(StaticHandler.openNoSymlink(stz(root), "passwd") == null);
    // 末段是目录 → 拒绝（S_ISREG 不成立）
    const subdir = try std.fmt.allocPrintSentinel(al, "{s}/root/sub", .{base}, 0);
    st_mkDir(stz(subdir));
    try std.testing.expect(StaticHandler.openNoSymlink(stz(root), "sub") == null);
    try std.testing.expect(StaticHandler.openNoSymlink(stz(root), "sub/") == null);
}
