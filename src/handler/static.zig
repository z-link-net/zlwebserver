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

/// HTTP 响应全量缓存条目
/// 缓存已构造的静态响应（含头部及小文件 Body），实现零格式化、单批次完整发送
const CacheEntry = struct {
    /// 文件路径长度
    path_len: usize = 0,
    /// 文件路径（用作缓存键）
    path: [256]u8 = undefined,
    /// 文件大小
    size: usize = 0,
    /// 文件修改时间
    mtime: i128 = 0,
    /// 是否已将 Body 内联（总长 <= 4096 字节）
    inlined: bool = false,
    /// Keep-Alive 完整响应长度
    keep_alive_len: usize = 0,
    /// Keep-Alive 完整响应缓冲区 (头部 + 内联 Body)
    keep_alive_resp: [4096]u8 = undefined,
    /// Close 完整响应长度
    close_len: usize = 0,
    /// Close 完整响应缓冲区 (头部 + 内联 Body)
    close_resp: [4096]u8 = undefined,
};

/// 线程本地 HTTP 头部缓存（4 槽，简单 LRU 替换）
threadlocal var g_static_header_cache: [4]CacheEntry = [_]CacheEntry{.{}} ** 4;
/// 下一个缓存槽位索引（简单轮转替换策略）
threadlocal var next_cache_idx: usize = 0;

pub const StaticHandler = struct {
    /// 静态文件请求处理器入口
    /// 拼接根目录和请求路径，从缓存或文件系统加载文件并发送响应
    pub fn handle(ctx: *ctx_mod.RequestContext, root: []const u8) void {
        var path_buf: [512:0]u8 = undefined;
        // 解析器保留完整 request-target（含 ?query），拼接文件路径前剥离查询串；
        // 不影响路由 hash（显式路由仍按原始 ctx.path 匹配）。
        const raw_path = if (std.mem.indexOfScalar(u8, ctx.path, '?')) |q| ctx.path[0..q] else ctx.path;
        var clean_path = if (raw_path.len > 0 and raw_path[0] == '/') raw_path[1..] else raw_path;

        if (clean_path.len == 0 or clean_path[clean_path.len - 1] == '/') {
            clean_path = "index.html";
        }

        // P1-fix: 路径遍历防护。拒绝任何包含 ".." 目录段或嵌入 NUL 的请求路径，
        // 阻断如 GET /../../etc/passwd 越出 root 读取任意文件。
        if (!isSafeRelPath(clean_path)) {
            sendError(ctx, 404);
            return;
        }

        const target_file = std.fmt.bufPrintZ(&path_buf, "{s}/{s}", .{ root, clean_path }) catch {
            sendError(ctx, 500);
            return;
        };

        // P1-fix: 「逐级 openat + O_NOFOLLOW」校验整条路径无软链（含中间目录段），
        // 取代旧的「仅探测末组件 readlink」方案（www/assets -> /etc 这类中间目录软链
        // 此前可绕过）。返回的 fd 即已验证的常规文件句柄，缓存查询与降级读取共用，
        // 同时消除降级分支「按路径二次 open」的 check-to-open TOCTOU。
        var root_zbuf: [512:0]u8 = undefined;
        const root_z = std.fmt.bufPrintZ(&root_zbuf, "{s}", .{root}) catch {
            sendError(ctx, 500);
            return;
        };
        const opened = openNoSymlink(root_z, clean_path) orelse {
            sendError(ctx, 404);
            return;
        };
        const safe_fd = opened.fd;
        var fd_owned = true;
        defer {
            if (fd_owned) _ = std.os.linux.close(safe_fd);
        }

        // 【核心优化】：优先尝试从缓存获取 (MMap)；用同一 openat 校验过的 fd/statx
        // 做 inode+mtime+ctime 复核，文件更新时自动换新映射，无需重启。
        if (cache_mod.cacheFor(ctx.server_ctx)) |cache| {
            if (cache.getOrLoadFromFd(target_file, safe_fd, opened.stx)) |cf| {
                sendResponse(ctx, target_file, cf.data, cf.size, cf.mtime);
                // 明文 h1 大文件：保留已按 openat+O_NOFOLLOW 验证的 fd，发送阶段用
                // sendfile(2) 代替 mmap 拷贝；fd 由 ctx 在响应完成/重置时关闭。
                if (ctx.isPosix() and !ctx.is_tls and ctx.tx_file_data.len > 0) {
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
        sendResponse(ctx, target_file, data[0..read_len], read_len, 0);
    }

    /// 获取静态文件内容（用于统一路由如 HTTP/2、HTTP/3 分发）。
    pub fn getFileData(root: []const u8, req_path: []const u8) ?[]const u8 {
        return getFileDataFor(&server_context.global, root, req_path);
    }

    pub fn getFileDataFor(server_ctx: *server_context.ServerContext, root: []const u8, req_path: []const u8) ?[]const u8 {
        const raw_path = if (std.mem.indexOfScalar(u8, req_path, '?')) |q| req_path[0..q] else req_path;
        var clean_path = if (raw_path.len > 0 and raw_path[0] == '/') raw_path[1..] else raw_path;
        if (clean_path.len == 0 or clean_path[clean_path.len - 1] == '/') {
            clean_path = "index.html";
        }
        if (!isSafeRelPath(clean_path)) return null;

        var path_buf: [512:0]u8 = undefined;
        const target_file = std.fmt.bufPrintZ(&path_buf, "{s}/{s}", .{ root, clean_path }) catch return null;

        var root_zbuf: [512:0]u8 = undefined;
        const root_z = std.fmt.bufPrintZ(&root_zbuf, "{s}", .{root}) catch return null;
        const opened = openNoSymlink(root_z, clean_path) orelse return null;
        const safe_fd = opened.fd;
        defer _ = std.os.linux.close(safe_fd);

        cache_mod.ensureFileCacheFor(server_ctx);
        if (cache_mod.cacheFor(server_ctx)) |cache| {
            if (cache.getOrLoadFromFd(target_file, safe_fd, opened.stx)) |cf| {
                return cf.data[0..cf.size];
            } else |_| {}
        }

        return null;
    }

    fn sendResponse(ctx: *ctx_mod.RequestContext, path: []const u8, data: []const u8, size: usize, mtime: i128) void {
        if (tryServeCached(ctx, path, data, size, mtime)) return;

        var etag_buf: [64]u8 = undefined;
        var ka_buf: [512]u8 = undefined;
        var cl_buf: [512]u8 = undefined;
        const headers = buildStaticHeaders(path, size, mtime, &etag_buf, &ka_buf, &cl_buf);
        if (storeAndMaybeServeCached(ctx, path, data, size, mtime, headers)) return;

        const header = if (ctx.keep_alive) headers.keep_alive else headers.close;
        // Fail-Closed：头部构造失败或超出 tx 容量时明确回 500，而非静默/越界
        if (header.len == 0 or header.len > ctx.tx_buffer.len) {
            sendError(ctx, 500);
            return;
        }
        @memcpy(ctx.tx_buffer[0..header.len], header);
        ctx.tx_len = header.len;
        ctx.tx_file_data = data[0..size];
        ctx.tx_file_off = 0;
    }

    const StaticHeaders = struct {
        keep_alive: []const u8,
        close: []const u8,
        can_inline: bool,
    };

    /// 从线程本地静态头缓存尝试直接应答；完成填充返回 true。
    fn tryServeCached(ctx: *ctx_mod.RequestContext, path: []const u8, data: []const u8, size: usize, mtime: i128) bool {
        if (path.len > 256) return false;
        for (&g_static_header_cache) |*entry| {
            if (entry.path_len == path.len and
                entry.size == size and
                entry.mtime == mtime and
                std.mem.eql(u8, entry.path[0..entry.path_len], path))
            {
                if (entry.inlined) {
                    const total = if (ctx.keep_alive) entry.keep_alive_len else entry.close_len;
                    const resp = if (ctx.keep_alive) entry.keep_alive_resp[0..total] else entry.close_resp[0..total];
                    // 健壮性：tx 容量不足以容纳「头部+内联 Body」整体时，放弃快路径，
                    // 落到下方「头部 + tx_file_data 流式」构造，杜绝越界 memcpy panic。
                    if (total <= ctx.tx_buffer.len) {
                        @memcpy(ctx.tx_buffer[0..total], resp);
                        ctx.tx_len = total;
                        ctx.tx_file_data = "";
                        ctx.tx_file_off = 0;
                        return true;
                    }
                } else {
                    const hdr_len = if (ctx.keep_alive) entry.keep_alive_len else entry.close_len;
                    const hdr = if (ctx.keep_alive) entry.keep_alive_resp[0..hdr_len] else entry.close_resp[0..hdr_len];
                    if (hdr_len <= ctx.tx_buffer.len) {
                        @memcpy(ctx.tx_buffer[0..hdr_len], hdr);
                        ctx.tx_len = hdr_len;
                        ctx.tx_file_data = data[0..size];
                        ctx.tx_file_off = 0;
                        return true;
                    }
                }
            }
        }
        return false;
    }

    /// 构造 keep-alive / close 两套静态响应头；返回切片均指向调用方栈缓冲。
    fn buildStaticHeaders(path: []const u8, size: usize, mtime: i128, etag_buf: *[64]u8, ka_buf: *[512]u8, cl_buf: *[512]u8) StaticHeaders {
        const etag = std.fmt.bufPrint(etag_buf, "\"{x}-{x}\"", .{ mtime, size }) catch "";

        const ka_header = std.fmt.bufPrint(ka_buf, "HTTP/1.1 200 OK\r\n" ++
            "Content-Type: {s}\r\n" ++
            "Content-Length: {d}\r\n" ++
            "ETag: {s}\r\n" ++
            "Cache-Control: public, max-age=3600\r\n" ++
            "Connection: keep-alive\r\n\r\n", .{ getMimeType(path), size, etag }) catch "";

        const cl_header = std.fmt.bufPrint(cl_buf, "HTTP/1.1 200 OK\r\n" ++
            "Content-Type: {s}\r\n" ++
            "Content-Length: {d}\r\n" ++
            "ETag: {s}\r\n" ++
            "Cache-Control: public, max-age=3600\r\n" ++
            "Connection: close\r\n\r\n", .{ getMimeType(path), size, etag }) catch "";

        return .{
            .keep_alive = ka_header,
            .close = cl_header,
            .can_inline = (ka_header.len + size <= 4096) and (cl_header.len + size <= 4096),
        };
    }

    /// 写入 4 槽环形头缓存；若可内联且 tx 足够则顺便填充响应并返回 true。
    fn storeAndMaybeServeCached(ctx: *ctx_mod.RequestContext, path: []const u8, data: []const u8, size: usize, mtime: i128, headers: StaticHeaders) bool {
        if (!(path.len <= 256 and headers.keep_alive.len > 0 and headers.close.len > 0)) return false;

        const idx = next_cache_idx;
        next_cache_idx = (next_cache_idx + 1) % 4;

        var entry = &g_static_header_cache[idx];
        entry.path_len = path.len;
        @memcpy(entry.path[0..path.len], path);
        entry.size = size;
        entry.mtime = mtime;
        entry.inlined = headers.can_inline;

        if (headers.can_inline) {
            @memcpy(entry.keep_alive_resp[0..headers.keep_alive.len], headers.keep_alive);
            @memcpy(entry.keep_alive_resp[headers.keep_alive.len .. headers.keep_alive.len + size], data[0..size]);
            entry.keep_alive_len = headers.keep_alive.len + size;

            @memcpy(entry.close_resp[0..headers.close.len], headers.close);
            @memcpy(entry.close_resp[headers.close.len .. headers.close.len + size], data[0..size]);
            entry.close_len = headers.close.len + size;

            const total = if (ctx.keep_alive) entry.keep_alive_len else entry.close_len;
            const resp = if (ctx.keep_alive) entry.keep_alive_resp[0..total] else entry.close_resp[0..total];
            // 健壮性：同上，tx 不足时落到「头部 + tx_file_data 流式」路径
            if (total <= ctx.tx_buffer.len) {
                @memcpy(ctx.tx_buffer[0..total], resp);
                ctx.tx_len = total;
                ctx.tx_file_data = "";
                ctx.tx_file_off = 0;
                return true;
            }
        } else {
            entry.keep_alive_len = headers.keep_alive.len;
            @memcpy(entry.keep_alive_resp[0..headers.keep_alive.len], headers.keep_alive);

            entry.close_len = headers.close.len;
            @memcpy(entry.close_resp[0..headers.close.len], headers.close);
        }
        return false;
    }

    /// 校验相对安全路径：不含 '..' 目录段、不含嵌入 NUL。
    /// 逐级 openat + O_NOFOLLOW 打开 root 下的相对路径，返回已验证为常规文件的 fd。
    /// 防护面：
    ///  - 中间目录段软链逃逸（每段 O_DIRECTORY|O_NOFOLLOW，遇软链即 ENOTDIR/ELOOP 失败）
    ///  - 末组件软链（O_NOFOLLOW）
    ///  - 设备文件/FIFO 等非常规文件（statx EMPTY_PATH 验证 S_ISREG）
    /// root 本身允许为软链（部署配置显式指定，视为可信）。调用方负责 close。
    const OpenedFile = struct { fd: i32, stx: std.os.linux.Statx };

    fn openNoSymlink(root_z: [*:0]const u8, rel: []const u8) ?OpenedFile {
        const fd_root = std.os.linux.open(root_z, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
        if (std.os.linux.errno(fd_root) != .SUCCESS) return null;
        var fd: i32 = @intCast(fd_root);

        var comps: [64][]const u8 = undefined;
        var ncomp: usize = 0;
        var it = std.mem.splitScalar(u8, rel, '/');
        while (it.next()) |comp| {
            if (comp.len == 0 or std.mem.eql(u8, comp, ".")) continue;
            if (ncomp >= comps.len) break; // 超出深度上限：把后续段并入最后一段交给 ENOENT 裁决
            comps[ncomp] = comp;
            ncomp += 1;
        }
        if (ncomp == 0) {
            _ = std.os.linux.close(fd);
            return null;
        }

        var i: usize = 0;
        while (i < ncomp) : (i += 1) {
            const comp = comps[i];
            var seg_buf: [256]u8 = undefined;
            if (comp.len > seg_buf.len - 1) break; // 超长路径段：以未命中处理（fd 落到 root 目录 → S_ISREG 失败）
            const seg_z = std.fmt.bufPrintZ(&seg_buf, "{s}", .{comp}) catch break;
            const last = (i + 1 == ncomp);
            const flags: std.os.linux.O = if (last)
                .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true }
            else
                .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .DIRECTORY = true, .CLOEXEC = true };
            const nf = std.os.linux.openat(fd, seg_z.ptr, flags, 0);
            if (std.os.linux.errno(nf) != .SUCCESS) {
                _ = std.os.linux.close(fd);
                return null;
            }
            _ = std.os.linux.close(fd);
            fd = @intCast(nf);
        }

        // 末对象必须是常规文件（拒绝目录/设备/FIFO；目录此前会因 openat 无 DIRECTORY 而成功打开）
        // AT_EMPTY_PATH = 0x00001000（linux 常量，对空路径使用 fd 自身）
        var stx: std.os.linux.Statx = undefined;
        const mask: std.os.linux.STATX = .{ .TYPE = true, .MODE = true, .INO = true, .SIZE = true, .MTIME = true, .CTIME = true };
        const stat_rc = std.os.linux.statx(fd, "", 0x00001000, mask, &stx);
        if (std.os.linux.errno(stat_rc) != .SUCCESS or stx.mode & 0o170000 != 0o100000) {
            _ = std.os.linux.close(fd);
            return null;
        }
        return .{ .fd = fd, .stx = stx };
    }

    /// 用于拼接 root 前阻断目录遍历攻击（P1-1）。
    fn isSafeRelPath(p: []const u8) bool {
        if (p.len == 0) return false;
        // 拒绝嵌入 NUL（会截断 bufPrintZ 之后的 open 路径，造成越界读取歧义）
        if (std.mem.indexOfScalar(u8, p, 0) != null) return false;
        var it = std.mem.splitScalar(u8, p, '/');
        while (it.next()) |comp| {
            if (std.mem.eql(u8, comp, "..")) return false;
        }
        return true;
    }

    fn sendError(ctx: *ctx_mod.RequestContext, code: u16) void {
        _ = http_error.write(ctx, .{ .status = if (code == 404) 404 else 500 });
    }

    /// 根据文件扩展名获取 MIME 类型
    /// 支持 .html → text/html, .css → text/css, .js → application/javascript
    /// 默认返回 application/octet-stream
    pub fn getMimeType(path: []const u8) []const u8 {
        const ext = std.fs.path.extension(path);
        if (std.mem.eql(u8, ext, ".html")) return "text/html";
        if (std.mem.eql(u8, ext, ".css")) return "text/css";
        if (std.mem.eql(u8, ext, ".js")) return "application/javascript";
        return "application/octet-stream";
    }
};

test "static: StaticHandler MIME types" {
    try std.testing.expectEqualStrings("text/html", StaticHandler.getMimeType("index.html"));
    try std.testing.expectEqualStrings("text/css", StaticHandler.getMimeType("assets/style.css"));
    try std.testing.expectEqualStrings("application/javascript", StaticHandler.getMimeType("main.js"));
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
    try std.testing.expect(std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "ZLWebServer") != null);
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
