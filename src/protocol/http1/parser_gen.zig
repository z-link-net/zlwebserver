//! HTTP/1 请求行与头部解析器。
const std = @import("std");
const ctx_mod = @import("../../pipeline/context.zig");
const http_types = @import("../../core/http_types.zig");
const SimdParser = @import("simd_parser.zig").SimdParser;
const port_defaults = @import("../../core/port_defaults.zig");

/// HTTP/1 请求行 + 头部字节上限默认值（配置项 max_header_bytes 的默认值）。
pub const default_max_header_bytes = port_defaults.default_max_header_bytes;
/// 请求头字节上限；main 启动/热加载时以 cfg.max_header_bytes 覆盖。
pub var max_header_bytes: usize = default_max_header_bytes;
/// 请求体字节上限（P2-config: 此前编译期硬编码；main 启动/热加载时以
/// cfg.max_body_bytes 覆盖，H2 会话 body 上限共用该值）。
pub var max_body_bytes: usize = port_defaults.default_max_body_bytes;

fn parseContentLength(value: []const u8) !usize {
    const trimmed = trimOws(value);
    if (trimmed.len == 0) return error.InvalidContentLength;
    for (trimmed) |c| {
        if (!std.ascii.isDigit(c)) return error.InvalidContentLength;
    }
    return std.fmt.parseInt(usize, trimmed, 10) catch error.InvalidContentLength;
}

fn isChunkedToken(value: []const u8) bool {
    return std.ascii.eqlIgnoreCase(trimOws(value), "chunked");
}

fn hasToken(value: []const u8, token: []const u8) bool {
    var it = std.mem.tokenizeScalar(u8, value, ',');
    while (it.next()) |part| {
        if (std.ascii.eqlIgnoreCase(trimOws(part), token)) return true;
    }
    return false;
}

fn parseChunkSize(line: []const u8) !usize {
    const hex_end = findByte(line, ';') orelse line.len;
    const hex = trimOws(line[0..hex_end]);
    if (hex.len == 0 or hex.len > 16) return error.InvalidChunkSize;
    var value: usize = 0;
    for (hex) |c| {
        const digit: usize = switch (c) {
            '0'...'9' => c - '0',
            'a'...'f' => c - 'a' + 10,
            'A'...'F' => c - 'A' + 10,
            else => return error.InvalidChunkSize,
        };
        value = std.math.mul(usize, value, 16) catch return error.InvalidChunkSize;
        value = std.math.add(usize, value, digit) catch return error.InvalidChunkSize;
    }
    return value;
}

fn isForbiddenTrailer(name: []const u8) bool {
    return std.ascii.eqlIgnoreCase(name, "content-length") or
        std.ascii.eqlIgnoreCase(name, "transfer-encoding") or
        std.ascii.eqlIgnoreCase(name, "host") or
        std.ascii.eqlIgnoreCase(name, "connection") or
        std.ascii.eqlIgnoreCase(name, "trailer") or
        std.ascii.eqlIgnoreCase(name, "upgrade");
}

fn chunkedPendingLen(data_len: usize, raw_limit: usize) usize {
    const doubled = std.math.mul(usize, data_len, 2) catch return raw_limit;
    return @min(doubled, raw_limit);
}

/// 校验并解码 chunked 请求体（RFC 9112 §7.1）；trailer 段被接受但丢弃。
/// 返回 false 表示数据尚未收齐；raw_len 写入 ctx.req_len 供管线累积。
fn decodeChunked(ctx: *ctx_mod.RequestContext, data: []const u8, header_len: usize) !bool {
    const raw_limit = std.math.add(usize, header_len, std.math.add(usize, max_body_bytes, max_header_bytes) catch return error.RequestTooLarge) catch return error.RequestTooLarge;
    var pos = header_len;
    var total: usize = 0;
    while (true) {
        if (pos > raw_limit or pos > data.len) {
            if (pos > raw_limit) return error.RequestTooLarge;
            ctx.req_len = chunkedPendingLen(data.len, raw_limit);
            return false;
        }
        const line_rel = std.mem.indexOf(u8, data[pos..], "\r\n") orelse {
            if (data.len >= raw_limit) return error.RequestTooLarge;
            ctx.req_len = chunkedPendingLen(data.len, raw_limit);
            return false;
        };
        const line_end = pos + line_rel;
        const size = try parseChunkSize(data[pos..line_end]);
        pos = line_end + 2;

        if (size == 0) {
            const arena = ctx.arena.allocator();
            var trailers: std.ArrayListUnmanaged(http_types.HeaderEntry) = .empty;
            var trailer_bytes: usize = 0;
            while (true) {
                const trailer_rel = std.mem.indexOf(u8, data[pos..], "\r\n") orelse {
                    if (data.len >= raw_limit) return error.RequestTooLarge;
                    ctx.req_len = chunkedPendingLen(data.len, raw_limit);
                    return false;
                };
                const trailer_end = pos + trailer_rel;
                const trailer_line = data[pos..trailer_end];
                const trailer_line_len = trailer_line.len;
                trailer_bytes += trailer_line_len + 2;
                if (trailer_bytes > max_header_bytes) return error.RequestTooLarge;
                if (trailer_line_len > 0) {
                    const colon = findByte(trailer_line, ':') orelse return error.InvalidRequest;
                    const name = trailer_line[0..colon];
                    if (name.len == 0) return error.InvalidRequest;
                    for (name) |c| {
                        if (!isTchar(c)) return error.InvalidRequest;
                    }
                    const value = trimOws(trailer_line[colon + 1 ..]);
                    for (value) |c| {
                        if (c < 0x20 or c == 0x7f) return error.InvalidRequest;
                    }
                    if (!isForbiddenTrailer(name)) {
                        try trailers.append(arena, .{
                            .name = try arena.dupe(u8, name),
                            .value = try arena.dupe(u8, value),
                        });
                    }
                }
                pos = trailer_end + 2;
                if (trailer_line_len == 0) break;
            }
            if (pos > raw_limit) return error.RequestTooLarge;
            const body = try arena.alloc(u8, total);
            try copyChunkedBody(data, header_len, pos, body);
            ctx.body = body;
            ctx.req_trailers = try trailers.toOwnedSlice(arena);
            ctx.req_len = pos;
            return true;
        }

        if (size > max_body_bytes - total) return error.RequestTooLarge;
        total += size;
        if (pos + size + 2 > data.len) {
            if (data.len >= raw_limit) return error.RequestTooLarge;
            ctx.req_len = chunkedPendingLen(data.len, raw_limit);
            return false;
        }
        if (data[pos + size] != '\r' or data[pos + size + 1] != '\n') return error.InvalidChunkTerminator;
        pos += size + 2;
        if (pos > raw_limit) return error.RequestTooLarge;
    }
}

fn copyChunkedBody(data: []const u8, header_len: usize, raw_end: usize, out: []u8) !void {
    var pos = header_len;
    var written: usize = 0;
    while (pos < raw_end) {
        const line_end = std.mem.indexOf(u8, data[pos..raw_end], "\r\n") orelse return error.InvalidChunkSize;
        const size = try parseChunkSize(data[pos .. pos + line_end]);
        pos += line_end + 2;
        if (size == 0) break;
        @memcpy(out[written..][0..size], data[pos..][0..size]);
        written += size;
        pos += size + 2;
    }
    if (written != out.len) return error.InvalidChunkSize;
}

/// 拒绝请求方法/目标中的控制字符（RFC 9112 §2.2/§3.2.2：请求行仅可见 ASCII）。
/// 核心防御：裸 0x0A(LF)/0x0D 等经 path 混入 → access_log 以 `path={s}` 原样落盘（行以 \n 结尾）
/// 会伪造出假日志行（log forging）。fast/slow 两条解析路径均汇聚于 setRequestFraming，故在此单点校验。
fn validRequestTarget(s: []const u8) bool {
    for (s) |c| {
        if (!visible_table[c]) return false;
    }
    return true;
}

/// RFC 9110 tchar：field-name 只允许可见 token 字符（禁止空格/冒号），
/// 防止 `Content-Length : 5` 一类跨中间件解析差异。
/// 查表 + inline：原先逐字符 switch+isAlphanumeric 在 profile 中占 ~1.5%。
const tchar_table: [256]bool = blk: {
    var t = [_]bool{false} ** 256;
    for ("!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") |c| t[c] = true;
    break :blk t;
};

/// 可见 ASCII（0x20..0x7e）：请求行/请求目标控制字符校验查表。
const visible_table: [256]bool = blk: {
    var t = [_]bool{false} ** 256;
    for (0x20..0x7f) |c| t[c] = true;
    break :blk t;
};

/// 合法 header value 字节：可见 ASCII + HTAB（0x09）；拒绝其它控制字符与 0x7f。
const header_value_table: [256]bool = blk: {
    var t = [_]bool{false} ** 256;
    for (0x20..0x7f) |c| t[c] = true;
    t['\t'] = true;
    break :blk t;
};

/// 内联 trim(space/tab)：短 header 值上比 std.mem.trim 的多次 indexOfScalarPos 更快。
inline fn trimOws(s: []const u8) []const u8 {
    var start: usize = 0;
    while (start < s.len and (s[start] == ' ' or s[start] == '\t')) start += 1;
    var end = s.len;
    while (end > start and (s[end - 1] == ' ' or s[end - 1] == '\t')) end -= 1;
    return s[start..end];
}

/// 内联短串单字节查找（header 名/行内 ':' 等短串，避免 findScalarPos 调用开销）。
inline fn findByte(s: []const u8, ch: u8) ?usize {
    var i: usize = 0;
    while (i < s.len) : (i += 1) {
        if (s[i] == ch) return i;
    }
    return null;
}

inline fn isTchar(c: u8) bool {
    return tchar_table[c];
}

/// 在 data[start..end) 内查找 "\r\n" 的 '\r' 下标。16B 向量找 '\r' 候选，
/// 再验下一字节 '\n'；比逐字节双比较/ findPosLinear 快，且语义与
/// std.mem.SplitIterator("\r\n") 一致。
inline fn findCrlf(data: []const u8, start: usize, end: usize) ?usize {
    var i = start;
    while (i + 1 < end) {
        if (i + 16 <= end) {
            const chunk: @Vector(16, u8) = data[i..][0..16].*;
            const cr: @Vector(16, bool) = chunk == @as(@Vector(16, u8), @splat('\r'));
            const cmp_u8 = @select(u8, cr, @as(@Vector(16, u8), @splat(1)), @as(@Vector(16, u8), @splat(0)));
            const mask: u128 = @bitCast(cmp_u8);
            if (mask != 0) {
                const bit: usize = @ctz(mask) / 8;
                const pos = i + bit;
                if (pos + 1 < end and data[pos + 1] == '\n') return pos;
                i = pos + 1;
                continue;
            }
            i += 16;
        } else {
            if (data[i] == '\r' and data[i + 1] == '\n') return i;
            i += 1;
        }
    }
    return null;
}

/// 头字段值：拒绝 NUL/CR/LF 及除 HTAB 外的控制字符，防止裸 LF/CR 解析差分走私。
fn validHeaderValue(value: []const u8) bool {
    for (value) |c| {
        if (!header_value_table[c]) return false;
    }
    return true;
}

/// 请求行必须严格为 `METHOD SP request-target SP HTTP/1.x`，禁止裸控制字符
/// 与多余 token（版本区不再被静默忽略）。
fn validateRequestLine(line: []const u8, method: []const u8, path: []const u8) bool {
    // 单遍：可见字符校验与恰好两个空格定位合并（原实现 1 次全行扫描 + 3 次
    // indexOfScalar 空格搜索）。第三个空格按原语义立即拒绝。
    var sp1: usize = 0;
    var sp2: usize = 0;
    var spaces: u8 = 0;
    for (line, 0..) |c, idx| {
        if (!visible_table[c]) return false;
        if (c == ' ') {
            spaces += 1;
            if (spaces == 1) {
                sp1 = idx;
            } else if (spaces == 2) {
                sp2 = idx;
            } else return false;
        }
    }
    if (spaces != 2) return false;
    const after1 = sp1 + 1;
    if (!std.mem.eql(u8, line[0..sp1], method)) return false;
    if (!std.mem.eql(u8, line[after1..sp2], path)) return false;
    const version = line[sp2 + 1 ..];
    return std.mem.eql(u8, version, "HTTP/1.1") or std.mem.eql(u8, version, "HTTP/1.0");
}

/// RFC 9110 §7.6.1：Connection 点名的字段不得包含消息定界/路由关键头。
fn hasForbiddenConnectionToken(value: []const u8) bool {
    var it = std.mem.tokenizeScalar(u8, value, ',');
    while (it.next()) |part| {
        const tok = trimOws(part);
        if (std.ascii.eqlIgnoreCase(tok, "content-length") or
            std.ascii.eqlIgnoreCase(tok, "transfer-encoding") or
            std.ascii.eqlIgnoreCase(tok, "host")) return true;
    }
    return false;
}

/// 设置精确的请求边界。不支持的传输编码会被拒绝，
/// 而不是让其编码字节被解释为另一个请求。
fn setRequestFraming(ctx: *ctx_mod.RequestContext, data: []const u8, header_end: usize) !bool {
    ctx.req_trailers = &.{};
    ctx.keep_alive = true;
    if (!validRequestTarget(ctx.method) or !validRequestTarget(ctx.path)) return error.InvalidRequest;
    if (ctx.path.len == 0) return error.InvalidRequest;
    const asterisk_ok = ctx.path.len == 1 and ctx.path[0] == '*' and std.mem.eql(u8, ctx.method, "OPTIONS");
    const connect_authority_ok = std.mem.eql(u8, ctx.method, "CONNECT") and findByte(ctx.path, ':') != null;
    if (ctx.path[0] != '/' and !asterisk_ok and !connect_authority_ok) return error.InvalidRequest;
    const header_len = std.math.add(usize, header_end, 4) catch return error.InvalidRequest;
    if (header_len > max_header_bytes) return error.RequestTooLarge;

    var content_length: ?usize = null;
    var has_transfer_encoding = false;
    var chunked = false;
    var host_seen = false;
    var upgrade_h2c_seen = false;
    var connection_upgrade = false;
    var http2_settings_seen = false;
    const first_cr = findCrlf(data, 0, header_end);
    const request_line = if (first_cr) |cr| data[0..cr] else data[0..header_end];
    if (!validateRequestLine(request_line, ctx.method, ctx.path)) return error.InvalidRequest;
    var line_pos: usize = if (first_cr) |cr| cr + 2 else header_end;
    while (line_pos < header_end) {
        var line_end: usize = header_end;
        var next_line_pos: usize = header_end;
        if (findCrlf(data, line_pos, header_end)) |cr| {
            line_end = cr;
            next_line_pos = cr + 2;
        }
        const line = data[line_pos..line_end];
        line_pos = next_line_pos;
        if (line.len == 0) continue;
        // 过时的折叠字段可能向中间层隐藏分帧头部。
        if (line[0] == ' ' or line[0] == '\t') return error.InvalidRequest;
        const colon = findByte(line, ':') orelse return error.InvalidRequest;
        const name = line[0..colon];
        if (name.len == 0) return error.InvalidRequest;
        for (name) |c| {
            if (!isTchar(c)) return error.InvalidRequest;
        }
        const value = line[colon + 1 ..];
        if (!validHeaderValue(value)) return error.InvalidRequest;
        // 按名字长度分派：每行只做 1-2 次 eqlIgnoreCase（原先最多 11 次链式比较）。
        switch (name.len) {
            4 => if (std.ascii.eqlIgnoreCase(name, "host")) {
                if (host_seen) return error.DuplicateHost;
                host_seen = true;
                const host = trimOws(value);
                if (host.len == 0) return error.InvalidHost;
                for (host) |c| {
                    if (c <= 0x20 or c == 0x7f) return error.InvalidHost;
                }
                ctx.host = host;
            },
            5 => if (std.ascii.eqlIgnoreCase(name, "range")) {
                ctx.range = trimOws(value);
            },
            6 => if (std.ascii.eqlIgnoreCase(name, "expect")) {
                if (!std.ascii.eqlIgnoreCase(trimOws(value), "100-continue")) return error.UnsupportedExpectation;
                ctx.expect_continue = true;
            },
            7 => if (std.ascii.eqlIgnoreCase(name, "upgrade")) {
                if (hasToken(value, "h2c")) upgrade_h2c_seen = true;
            },
            10 => if (std.ascii.eqlIgnoreCase(name, "connection")) {
                if (hasForbiddenConnectionToken(value)) return error.InvalidRequest;
                if (hasToken(value, "upgrade")) connection_upgrade = true;
                // 与 applyConnectionHeader 一致的 close-wins 语义（trim 前后对
                // "close"/"Close" 子串判定等价，子串不含空白）。
                if (std.mem.indexOf(u8, value, "close") != null or std.mem.indexOf(u8, value, "Close") != null) ctx.keep_alive = false;
            },
            13 => if (std.ascii.eqlIgnoreCase(name, "if-none-match")) {
                ctx.if_none_match = trimOws(value);
            },
            14 => {
                if (std.ascii.eqlIgnoreCase(name, "content-length")) {
                    const parsed = try parseContentLength(value);
                    if (content_length) |previous| {
                        if (previous != parsed) return error.ConflictingContentLength;
                    } else {
                        content_length = parsed;
                    }
                } else if (std.ascii.eqlIgnoreCase(name, "http2-settings")) {
                    if (trimOws(value).len > 0) http2_settings_seen = true;
                }
            },
            15 => if (std.ascii.eqlIgnoreCase(name, "accept-encoding")) {
                ctx.accept_encoding = trimOws(value);
            },
            17 => {
                if (std.ascii.eqlIgnoreCase(name, "transfer-encoding")) {
                    if (has_transfer_encoding or !isChunkedToken(value)) return error.UnsupportedTransferEncoding;
                    has_transfer_encoding = true;
                    chunked = true;
                } else if (std.ascii.eqlIgnoreCase(name, "if-modified-since")) {
                    ctx.if_modified_since = trimOws(value);
                }
            },
            else => {},
        }
    }
    if (upgrade_h2c_seen) {
        if (!connection_upgrade or !http2_settings_seen) return error.InvalidRequest;
        if (chunked or (content_length orelse 0) != 0) return error.InvalidRequest;
        ctx.upgrade_h2c = true;
    }
    if (chunked and content_length != null) return error.AmbiguousRequestFraming;
    if (chunked) return decodeChunked(ctx, data, header_len);

    const body_len = content_length orelse 0;
    if (body_len > max_body_bytes) return error.RequestTooLarge;
    const request_len = std.math.add(usize, header_len, body_len) catch return error.RequestTooLarge;
    // 超出 rx_buffer 的请求由 pipeline 的跨 recv 累积缓冲承接（上限由
    // max_header_bytes + max_body_bytes 约束），此处只等待数据齐备。
    if (request_len > data.len) {
        ctx.req_len = request_len;
        return false;
    }

    ctx.body = data[header_len..request_len];
    ctx.req_len = request_len;
    return true;
}

/// HTTP/1.1 高性能解析器 (C: 极致特化)
/// 支持所有常见 HTTP 方法的 SIMD 快速路径 + 向量化空格搜索 + 零拷贝请求视图
/// 仅对未知/非常规方法降级到 slowParse 慢速路径
/// 慢速路径：通用 HTTP 请求行 + 头部解析
/// 仅用于未知方法或解析异常时的兜底
fn slowParse(ctx: *ctx_mod.RequestContext, data: []const u8) !bool {
    var line_it = std.mem.splitSequence(u8, data, "\r\n");
    const first_line = line_it.next() orelse return false;

    var word_it = std.mem.splitScalar(u8, first_line, ' ');
    ctx.method = word_it.next() orelse "";
    ctx.path = word_it.next() orelse "";

    ctx.keep_alive = true;
    while (line_it.next()) |line| {
        if (line.len == 0) break;
        applyConnectionHeader(line, &ctx.keep_alive);
    }
    const header_end = SimdParser.findHeaderDelim(data) orelse return false;
    return try setRequestFraming(ctx, data, header_end);
}

/// 单次解析一行 Connection 头并更新 keep_alive（大小写不敏感，close-wins）。
/// 由 fast path 与 slowParse 共用，保证两条解析路径语义一致。
fn applyConnectionHeader(line: []const u8, keep_alive: *bool) void {
    const colon = findByte(line, ':') orelse return;
    const name = trimOws(line[0..colon]);
    if (!std.ascii.eqlIgnoreCase(name, "connection")) return;
    const val = trimOws(line[colon + 1 ..]);
    if (std.mem.indexOf(u8, val, "close") != null or std.mem.indexOf(u8, val, "Close") != null) {
        keep_alive.* = false;
    }
}

/// 主解析入口 (SIMD 加速版)
/// 1. 先检查完整头部边界 \r\n\r\n，防止半包解析崩溃
/// 2. 对所有常见 HTTP 方法（GET/POST/PUT/DELETE/PATCH/HEAD/OPTIONS）使用 SIMD 向量化搜索路径结尾空格
/// 3. 快速检测 Connection: close 决定 keep_alive 标志
/// 4. 提取 Method、Path 为零拷贝切片（直接引用原始 buffer）
pub fn parse(ctx: *ctx_mod.RequestContext) !bool {
    const data = ctx.requestBytes();

    // P1-PERF 2026-09-08 (Task8): 消除全包 \r\n\r\n 双重扫描。
    // 优先复用 pipeline ReadRxBuffer 阶段预先捕获的 ctx.header_end_pos；
    // 若未预先捕获（如直接调用或未粘包首包），使用 32 字节 SIMD 向量搜索。
    const header_end = if (ctx.header_end_pos) |pos| blk: {
        ctx.header_end_pos = null;
        break :blk pos;
    } else (SimdParser.findHeaderDelim(data) orelse {
        if (data.len >= max_header_bytes) return error.RequestTooLarge;
        return false; // 等待更多数据
    });

    // 常见 HTTP 方法快速路径：命中则返回路径起始偏移，未命中落到 slowParse。
    const path_start = matchKnownMethod(ctx, data) orelse return slowParse(ctx, data);

    const final_path_end = findPathEnd(data, path_start, header_end) orelse return slowParse(ctx, data);
    ctx.path = data[path_start..final_path_end];

    // 保留原 applyConnectionHeaders 的失败回退条件（首行 CRLF 未完全落在 header_end 内）。
    if (findCrlf(data, final_path_end, header_end) == null) return slowParse(ctx, data);

    return try setRequestFraming(ctx, data, header_end);
}

/// 常见 HTTP 方法前缀匹配。命中时写入 ctx.method 并返回路径起始偏移；未命中返回 null。
/// 使用前 4 字节预检查 + 少量尾字符校验，减少完整比较次数。
fn matchKnownMethod(ctx: *ctx_mod.RequestContext, data: []const u8) ?usize {
    if (data.len < 4) return null;
    const first_4 = std.mem.readInt(u32, data[0..4], .little);
    if (first_4 == 0x20544547) { // "GET " = 0x20 0x54 0x45 0x47 (little-endian)
        ctx.method = data[0..3];
        return 4;
    } else if (data.len >= 5 and first_4 == 0x54534f50 and data[4] == ' ') { // "POST "
        ctx.method = data[0..4];
        return 5;
    } else if (first_4 == 0x20545550) { // "PUT " = 0x20 0x54 0x55 0x50
        ctx.method = data[0..3];
        return 4;
    } else if (data.len >= 7 and first_4 == 0x454c4544 and data[4] == 'T' and data[5] == 'E' and data[6] == ' ') { // "DELETE "
        ctx.method = data[0..6];
        return 7;
    } else if (data.len >= 6 and first_4 == 0x43544150 and data[4] == 'H' and data[5] == ' ') { // "PATCH "
        ctx.method = data[0..5];
        return 6;
    } else if (data.len >= 5 and first_4 == 0x44414548 and data[4] == ' ') { // "HEAD "
        ctx.method = data[0..4];
        return 5;
    } else if (data.len >= 8 and first_4 == 0x4954504f and data[4] == 'O' and data[5] == 'N' and data[6] == 'S' and data[7] == ' ') { // "OPTIONS "
        ctx.method = data[0..7];
        return 8;
    }
    return null;
}

/// 在请求行内定位路径结束空格：16 字节 SIMD 块扫描 + 尾部标量兜底。
fn findPathEnd(data: []const u8, path_start: usize, limit: usize) ?usize {
    var i: usize = path_start;
    while (i + 16 <= limit) {
        const chunk: @Vector(16, u8) = data[i..][0..16].*;
        const space: @Vector(16, u8) = @splat(' ');
        const cmp = chunk == space;
        const cmp_u8 = @select(u8, cmp, @as(@Vector(16, u8), @splat(1)), @as(@Vector(16, u8), @splat(0)));
        const val: u128 = @bitCast(cmp_u8);
        if (val != 0) {
            const idx = @ctz(val) / 8;
            return i + idx;
        }
        i += 16;
    }
    while (i < limit) {
        if (data[i] == ' ') return i;
        i += 1;
    }
    return null;
}

test "parser_gen: parser reads request line from zero-copy request view" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    var rx_storage: [64]u8 = undefined;
    var tx_storage: [64]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 7,
        .arena = arena,
        .rx_buffer = rx_storage[0..],
        .tx_buffer = tx_storage[0..],
    };

    const req =
        "GET /hello HTTP/1.1\r\n" ++
        "Host: example\r\n" ++
        "Connection: close\r\n\r\n";

    ctx.setRxZeroCopy(req, @ptrFromInt(1), null);
    try std.testing.expect(try parse(&ctx));
    try std.testing.expectEqualStrings("GET", ctx.method);
    try std.testing.expectEqualStrings("/hello", ctx.path);
    try std.testing.expect(!ctx.keep_alive);
}

test "parser_gen: parser handles all common HTTP methods with SIMD fast path" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    var rx_storage: [256]u8 = undefined;
    var tx_storage: [256]u8 = undefined;

    const methods = [_]struct { req: []const u8, method: []const u8, path: []const u8 }{
        .{ .req = "GET /index.html HTTP/1.1\r\n\r\n", .method = "GET", .path = "/index.html" },
        .{ .req = "POST /api/submit HTTP/1.1\r\n\r\n", .method = "POST", .path = "/api/submit" },
        .{ .req = "PUT /resource/1 HTTP/1.1\r\n\r\n", .method = "PUT", .path = "/resource/1" },
        .{ .req = "DELETE /resource/1 HTTP/1.1\r\n\r\n", .method = "DELETE", .path = "/resource/1" },
        .{ .req = "PATCH /resource/1 HTTP/1.1\r\n\r\n", .method = "PATCH", .path = "/resource/1" },
        .{ .req = "HEAD /index.html HTTP/1.1\r\n\r\n", .method = "HEAD", .path = "/index.html" },
        .{ .req = "OPTIONS /api HTTP/1.1\r\n\r\n", .method = "OPTIONS", .path = "/api" },
    };

    for (methods) |m| {
        var ctx = ctx_mod.RequestContext{
            .id = 1,
            .arena = arena,
            .rx_buffer = rx_storage[0..],
            .tx_buffer = tx_storage[0..],
        };
        ctx.setRxZeroCopy(m.req, @ptrFromInt(1), null);
        try std.testing.expect(try parse(&ctx));
        try std.testing.expectEqualStrings(m.method, ctx.method);
        try std.testing.expectEqualStrings(m.path, ctx.path);
    }
}

test "parser_gen: parser handles keep-alive and Content-Length correctly" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    var rx_storage: [256]u8 = undefined;
    var tx_storage: [256]u8 = undefined;

    // 测试：带 Connection close 与 body 的 POST
    {
        var ctx = ctx_mod.RequestContext{
            .id = 9,
            .arena = arena,
            .rx_buffer = rx_storage[0..],
            .tx_buffer = tx_storage[0..],
        };
        const req =
            "POST /api/v1/submit HTTP/1.1\r\n" ++
            "Host: localhost\r\n" ++
            "Connection: close\r\n" ++
            "Content-Length: 10\r\n\r\n" ++
            "1234567890";
        ctx.setRxZeroCopy(req, @ptrFromInt(1), null);
        try std.testing.expect(try parse(&ctx));
        try std.testing.expectEqualStrings("POST", ctx.method);
        try std.testing.expectEqualStrings("/api/v1/submit", ctx.path);
        try std.testing.expect(!ctx.keep_alive);
        try std.testing.expectEqual(req.len, ctx.req_len);
        try std.testing.expectEqualStrings("1234567890", ctx.body);
    }
}

test "parser_gen: parser falls back to slowParse for unknown methods" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    var rx_storage: [256]u8 = undefined;
    var tx_storage: [256]u8 = undefined;

    var ctx = ctx_mod.RequestContext{
        .id = 10,
        .arena = arena,
        .rx_buffer = rx_storage[0..],
        .tx_buffer = tx_storage[0..],
    };
    const req = "TRACE /debug HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    ctx.setRxZeroCopy(req, @ptrFromInt(1), null);
    try std.testing.expect(try parse(&ctx));
    try std.testing.expectEqualStrings("TRACE", ctx.method);
    try std.testing.expectEqualStrings("/debug", ctx.path);
    try std.testing.expect(!ctx.keep_alive);
}

test "parser_gen: Content-Length frames body and preserves a pipelined request in one buffer" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    var rx: [512]u8 = undefined;
    var tx: [64]u8 = undefined;
    var ctx = ctx_mod.RequestContext{ .id = 21, .arena = arena, .rx_buffer = &rx, .tx_buffer = &tx };
    const first = "POST /submit HTTP/1.1\r\nContent-Length: 4\r\n\r\ndata";
    const second = "GET /next HTTP/1.1\r\n\r\n";
    const combined = first ++ second;
    @memcpy(rx[0..combined.len], combined);
    ctx.rx_len = combined.len;

    try std.testing.expect(try parse(&ctx));
    try std.testing.expectEqualStrings("data", ctx.body);
    try std.testing.expectEqual(first.len, ctx.req_len);

    ctx.resetForNextRequest();
    try std.testing.expectEqual(second.len, ctx.rx_len);
    try std.testing.expectEqualStrings(second, rx[0..ctx.rx_len]);
    try std.testing.expect(try parse(&ctx));
    try std.testing.expectEqualStrings("GET", ctx.method);
    try std.testing.expectEqualStrings("/next", ctx.path);
    try std.testing.expectEqualStrings("", ctx.body);
    try std.testing.expectEqual(second.len, ctx.req_len);
}

test "parser_gen: Content-Length waits for fragmented body before setting request boundary" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    var rx: [512]u8 = undefined;
    var tx: [64]u8 = undefined;
    var ctx = ctx_mod.RequestContext{ .id = 22, .arena = arena, .rx_buffer = &rx, .tx_buffer = &tx };
    const headers = "POST /submit HTTP/1.1\r\nContent-Length: 4\r\n\r\n";
    const partial = headers ++ "da";
    const next = "GET /after HTTP/1.1\r\n\r\n";
    @memcpy(rx[0..partial.len], partial);
    ctx.rx_len = partial.len;
    try std.testing.expect(!(try parse(&ctx)));
    try std.testing.expectEqual(headers.len + 4, ctx.req_len);

    const rest = "ta" ++ next;
    @memcpy(rx[ctx.rx_len .. ctx.rx_len + rest.len], rest);
    ctx.rx_len += rest.len;
    try std.testing.expect(try parse(&ctx));
    try std.testing.expectEqualStrings("data", ctx.body);
    try std.testing.expectEqual(headers.len + 4, ctx.req_len);

    ctx.resetForNextRequest();
    try std.testing.expectEqualStrings(next, rx[0..ctx.rx_len]);
    try std.testing.expect(try parse(&ctx));
    try std.testing.expectEqualStrings("/after", ctx.path);
}

test "parser_gen: Content-Length accepts zero and identical duplicates but rejects ambiguity and invalid values" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    var rx: [512]u8 = undefined;
    var tx: [64]u8 = undefined;
    var ctx = ctx_mod.RequestContext{ .id = 23, .arena = arena, .rx_buffer = &rx, .tx_buffer = &tx };

    const zero = "POST / HTTP/1.1\r\nContent-Length: 0\r\n\r\n";
    @memcpy(rx[0..zero.len], zero);
    ctx.rx_len = zero.len;
    try std.testing.expect(try parse(&ctx));
    try std.testing.expectEqualStrings("", ctx.body);
    try std.testing.expectEqual(zero.len, ctx.req_len);

    ctx.resetForNextRequest();
    const repeated = "POST / HTTP/1.1\r\nContent-Length: 2\r\ncontent-length: 2\r\n\r\nok";
    @memcpy(rx[0..repeated.len], repeated);
    ctx.rx_len = repeated.len;
    try std.testing.expect(try parse(&ctx));
    try std.testing.expectEqualStrings("ok", ctx.body);

    ctx.resetForNextRequest();
    const conflict = "POST / HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nabc";
    @memcpy(rx[0..conflict.len], conflict);
    ctx.rx_len = conflict.len;
    try std.testing.expectError(error.ConflictingContentLength, parse(&ctx));

    ctx.resetForNextRequest();
    const malformed = [_][]const u8{
        "POST / HTTP/1.1\r\nContent-Length:\r\n\r\n",
        "POST / HTTP/1.1\r\nContent-Length: +1\r\n\r\nx",
        "POST / HTTP/1.1\r\nContent-Length: 184467440737095516160\r\n\r\n",
    };
    for (malformed) |request| {
        @memcpy(rx[0..request.len], request);
        ctx.rx_len = request.len;
        try std.testing.expectError(error.InvalidContentLength, parse(&ctx));
        ctx.resetForNextRequest();
    }
}

test "parser_gen: chunked framing decodes body, preserves raw boundary, and accepts trailers" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx: [512]u8 = undefined;
    var tx: [64]u8 = undefined;
    var ctx = ctx_mod.RequestContext{ .id = 24, .arena = arena, .rx_buffer = &rx, .tx_buffer = &tx };
    defer ctx.arena.deinit();

    const chunked = "POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: 1\r\n\r\n";
    @memcpy(rx[0..chunked.len], chunked);
    ctx.rx_len = chunked.len;
    try std.testing.expect(try parse(&ctx));
    try std.testing.expectEqualStrings("hello world", ctx.body);
    try std.testing.expectEqual(chunked.len, ctx.req_len);
    try std.testing.expectEqualStrings(chunked, ctx.requestBytes());

    ctx.resetForNextRequest();
    const partial = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ndata\r\n0\r\n";
    @memcpy(rx[0..partial.len], partial);
    ctx.rx_len = partial.len;
    try std.testing.expect(!try parse(&ctx));
    try std.testing.expect(ctx.req_len > partial.len);

    ctx.resetForNextRequest();
    const bad_size = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\ndata\r\n0\r\n\r\n";
    @memcpy(rx[0..bad_size.len], bad_size);
    ctx.rx_len = bad_size.len;
    try std.testing.expectError(error.InvalidChunkSize, parse(&ctx));

    ctx.resetForNextRequest();
    const bad_terminator = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ndataX\r\n0\r\n\r\n";
    @memcpy(rx[0..bad_terminator.len], bad_terminator);
    ctx.rx_len = bad_terminator.len;
    try std.testing.expectError(error.InvalidChunkTerminator, parse(&ctx));
}

test "parser_gen: chunked framing rejects ambiguity, other encodings, and oversize bodies" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx: [256]u8 = undefined;
    var tx: [64]u8 = undefined;
    var ctx = ctx_mod.RequestContext{ .id = 25, .arena = arena, .rx_buffer = &rx, .tx_buffer = &tx };
    defer ctx.arena.deinit();

    const ambiguous = "POST / HTTP/1.1\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\ndata";
    @memcpy(rx[0..ambiguous.len], ambiguous);
    ctx.rx_len = ambiguous.len;
    try std.testing.expectError(error.AmbiguousRequestFraming, parse(&ctx));

    ctx.resetForNextRequest();
    const gzip = "POST / HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n4\r\ndata\r\n0\r\n\r\n";
    @memcpy(rx[0..gzip.len], gzip);
    ctx.rx_len = gzip.len;
    try std.testing.expectError(error.UnsupportedTransferEncoding, parse(&ctx));

    ctx.resetForNextRequest();
    const saved = max_body_bytes;
    max_body_bytes = 4;
    defer max_body_bytes = saved;
    const too_large = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    @memcpy(rx[0..too_large.len], too_large);
    ctx.rx_len = too_large.len;
    try std.testing.expectError(error.RequestTooLarge, parse(&ctx));
}

test "parser_gen: HTTP1 framing bounds headers and bodies and rejects folded framing fields" {
    var rx: [default_max_header_bytes + 64]u8 = undefined;
    var tx: [64]u8 = undefined;
    var ctx = ctx_mod.RequestContext{ .id = 25, .arena = std.heap.ArenaAllocator.init(std.testing.allocator), .rx_buffer = &rx, .tx_buffer = &tx };
    defer ctx.deinit();
    @memset(&rx, 'x');
    ctx.rx_len = default_max_header_bytes;
    try std.testing.expectError(error.RequestTooLarge, parse(&ctx));
    const too_large = "POST / HTTP/1.1\r\nContent-Length: 1048577\r\n\r\n";
    @memcpy(rx[0..too_large.len], too_large);
    ctx.rx_len = too_large.len;
    try std.testing.expectError(error.RequestTooLarge, parse(&ctx));
    const folded = "POST / HTTP/1.1\r\nX: a\r\n Content-Length: 2\r\n\r\nok";
    @memcpy(rx[0..folded.len], folded);
    ctx.rx_len = folded.len;
    try std.testing.expectError(error.InvalidRequest, parse(&ctx));
}

test "parser_gen: parser rejects control char (bare LF) in request path — log-forging guard" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var rx: [64]u8 = undefined;
    var tx: [64]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 1,
        .arena = arena,
        .rx_buffer = rx[0..],
        .tx_buffer = tx[0..],
    };
    const req = "GET /a\nb HTTP/1.1\r\n\r\n";
    @memcpy(rx[0..req.len], req);
    ctx.rx_len = req.len;
    try std.testing.expectError(error.InvalidRequest, parse(&ctx));
}

test "parser_gen: parser accepts clean request path" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var rx: [64]u8 = undefined;
    var tx: [64]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 1,
        .arena = arena,
        .rx_buffer = rx[0..],
        .tx_buffer = tx[0..],
    };
    const req = "GET /a/b HTTP/1.1\r\n\r\n";
    @memcpy(rx[0..req.len], req);
    ctx.rx_len = req.len;
    try std.testing.expect(try parse(&ctx));
}

test "parser_gen: Expect 100-continue sets flag and unknown expectation is rejected" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx: [256]u8 = undefined;
    var tx: [64]u8 = undefined;
    var ctx = ctx_mod.RequestContext{ .id = 26, .arena = arena, .rx_buffer = &rx, .tx_buffer = &tx };
    defer ctx.arena.deinit();

    const req = "POST / HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 0\r\n\r\n";
    @memcpy(rx[0..req.len], req);
    ctx.rx_len = req.len;
    try std.testing.expect(try parse(&ctx));
    try std.testing.expect(ctx.expect_continue);

    ctx.resetForNextRequest();
    const bad = "POST / HTTP/1.1\r\nExpect: something-else\r\nContent-Length: 0\r\n\r\n";
    @memcpy(rx[0..bad.len], bad);
    ctx.rx_len = bad.len;
    try std.testing.expectError(error.UnsupportedExpectation, parse(&ctx));
}

test "parser_gen: duplicate or malformed Host is rejected" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx: [256]u8 = undefined;
    var tx: [64]u8 = undefined;
    var ctx = ctx_mod.RequestContext{ .id = 28, .arena = arena, .rx_buffer = &rx, .tx_buffer = &tx };
    defer ctx.arena.deinit();

    const dup = "GET / HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n";
    @memcpy(rx[0..dup.len], dup);
    ctx.rx_len = dup.len;
    try std.testing.expectError(error.DuplicateHost, parse(&ctx));

    ctx.resetForNextRequest();
    const bad = "GET / HTTP/1.1\r\nHost: a b\r\n\r\n";
    @memcpy(rx[0..bad.len], bad);
    ctx.rx_len = bad.len;
    try std.testing.expectError(error.InvalidHost, parse(&ctx));

    ctx.resetForNextRequest();
    const ok = "GET / HTTP/1.1\r\nHost: a.example:8080\r\n\r\n";
    @memcpy(rx[0..ok.len], ok);
    ctx.rx_len = ok.len;
    try std.testing.expect(try parse(&ctx));
    try std.testing.expectEqualStrings("a.example:8080", ctx.host);
}

test "parser_gen: header names and request-target form are strict" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx: [256]u8 = undefined;
    var tx: [64]u8 = undefined;
    var ctx = ctx_mod.RequestContext{ .id = 29, .arena = arena, .rx_buffer = &rx, .tx_buffer = &tx };
    defer ctx.arena.deinit();

    const spaced_name = "GET / HTTP/1.1\r\nHost : x\r\n\r\n";
    @memcpy(rx[0..spaced_name.len], spaced_name);
    ctx.rx_len = spaced_name.len;
    try std.testing.expectError(error.InvalidRequest, parse(&ctx));

    ctx.resetForNextRequest();
    const empty_name = "GET / HTTP/1.1\r\n: x\r\n\r\n";
    @memcpy(rx[0..empty_name.len], empty_name);
    ctx.rx_len = empty_name.len;
    try std.testing.expectError(error.InvalidRequest, parse(&ctx));

    ctx.resetForNextRequest();
    const absolute = "GET http://example/ HTTP/1.1\r\nHost: example\r\n\r\n";
    @memcpy(rx[0..absolute.len], absolute);
    ctx.rx_len = absolute.len;
    try std.testing.expectError(error.InvalidRequest, parse(&ctx));

    ctx.resetForNextRequest();
    const asterisk = "OPTIONS * HTTP/1.1\r\nHost: example\r\n\r\n";
    @memcpy(rx[0..asterisk.len], asterisk);
    ctx.rx_len = asterisk.len;
    try std.testing.expect(try parse(&ctx));
    try std.testing.expectEqualStrings("*", ctx.path);
}

test "parser_gen: CONNECT authority-form is parsed and framed" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var rx_storage: [256]u8 = undefined;
    var tx_storage: [256]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 12,
        .arena = arena,
        .rx_buffer = rx_storage[0..],
        .tx_buffer = tx_storage[0..],
    };
    const req = "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n";
    ctx.setRxZeroCopy(req, @ptrFromInt(1), null);
    try std.testing.expect(try parse(&ctx));
    try std.testing.expectEqualStrings("CONNECT", ctx.method);
    try std.testing.expectEqualStrings("example.com:443", ctx.path);
    try std.testing.expectEqual(req.len, ctx.req_len);
}

test "parser_gen: chunked request trailers are exposed on context" {
    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx_storage: [512]u8 = undefined;
    var tx_storage: [256]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 13,
        .arena = arena,
        .rx_buffer = rx_storage[0..],
        .tx_buffer = tx_storage[0..],
    };
    defer ctx.arena.deinit();
    const req =
        "POST /api/trail HTTP/1.1\r\n" ++
        "Host: localhost\r\n" ++
        "Transfer-Encoding: chunked\r\n" ++
        "Trailer: x-checksum\r\n\r\n" ++
        "5\r\nhello\r\n0\r\n" ++
        "x-checksum: abc123\r\n" ++
        "Content-Length: 999\r\n" ++
        "X-Empty: \r\n\r\n";
    ctx.setRxZeroCopy(req, @ptrFromInt(1), null);
    try std.testing.expect(try parse(&ctx));
    try std.testing.expectEqualStrings("hello", ctx.body);
    try std.testing.expectEqual(@as(usize, 2), ctx.req_trailers.len);
    try std.testing.expectEqualStrings("x-checksum", ctx.req_trailers[0].name);
    try std.testing.expectEqualStrings("abc123", ctx.req_trailers[0].value);
    try std.testing.expectEqualStrings("X-Empty", ctx.req_trailers[1].name);
    try std.testing.expectEqualStrings("", ctx.req_trailers[1].value);
}
