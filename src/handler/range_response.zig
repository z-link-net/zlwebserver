//! 统一单段 Range 语义（内置路由 / 动态路由 / 统一 HTTP 响应）。
// ============================================================================
// 静态文件由 StaticHandler 原生处理 Range；本模块为统一路由/动态路由等
// 内存响应补齐与静态一致的 206/416 语义：
//   - `bytes=start-end` / `start-` / `-suffix` 单段；多段或非法语法按无 Range（200）；
//   - 206 携带 Content-Range / Content-Length / Accept-Ranges，正文切片；
//   - 越界 416 携带 `Content-Range: bytes */<size>`；不修改 304/204/3xx/错误响应。
// H2/H3 在统一派发后调用；H1 静态路径已有同类实现。
// ============================================================================
const std = @import("std");
const http_types = @import("../core/http_types.zig");
const static_meta = @import("static_meta.zig");

const max_headers: usize = 64;
threadlocal var g_headers: [max_headers]http_types.HeaderEntry = undefined;
threadlocal var g_cr: [64]u8 = undefined;
threadlocal var g_cl: [24]u8 = undefined;
threadlocal var g_body: [1 << 16]u8 = undefined;

const max_multi_ranges: usize = 8;
const multi_boundary = "zlinkrange";

fn isControlled(name: []const u8) bool {
    return std.ascii.eqlIgnoreCase(name, "content-length") or
        std.ascii.eqlIgnoreCase(name, "content-range") or
        std.ascii.eqlIgnoreCase(name, "accept-ranges");
}

/// 若请求带合法 Range 且响应可切片，则就地改写 resp。
pub fn apply(req: *const http_types.HttpRequest, resp: *http_types.HttpResponse) void {
    if (req.headers.get("content-encoding")) |enc| {
        if (enc.len > 0) return;
    }
    const range_val = req.headers.get("range") orelse return;
    applyRangeValue(range_val, resp);
}

/// 按已提取的 Range 头字符串改写响应（H1 内置路由直接传 ctx.range）。
pub fn applyRangeValue(range_val: []const u8, resp: *http_types.HttpResponse) void {
    if (resp.status != 200 or resp.defer_response) return;
    if (resp.body.len == 0 and resp.file_payload != null) return;
    const size = resp.body.len;
    if (std.mem.indexOfScalar(u8, range_val, ',') != null) {
        if (applyMultiRange(range_val, resp, size)) return;
    }
    const parsed = static_meta.parseRange(range_val, size);
    var n: usize = 0;
    for (resp.headers) |h| {
        if (isControlled(h.name)) continue;
        if (n >= max_headers - 3) return;
        g_headers[n] = h;
        n += 1;
    }
    switch (parsed) {
        .none => return,
        .unsatisfiable => {
            const cr = std.fmt.bufPrint(&g_cr, "bytes */{d}", .{size}) catch return;
            const cl = std.fmt.bufPrint(&g_cl, "0", .{}) catch return;
            g_headers[n] = .{ .name = "content-range", .value = cr };
            g_headers[n + 1] = .{ .name = "content-length", .value = cl };
            g_headers[n + 2] = .{ .name = "accept-ranges", .value = "bytes" };
            resp.status = 416;
            resp.body = "";
            resp.body_stable = false;
            resp.headers = g_headers[0 .. n + 3];
        },
        .satisfiable => |r| {
            const cr = std.fmt.bufPrint(&g_cr, "bytes {d}-{d}/{d}", .{ r.start, r.end_exclusive - 1, size }) catch return;
            const cl = std.fmt.bufPrint(&g_cl, "{d}", .{r.end_exclusive - r.start}) catch return;
            g_headers[n] = .{ .name = "content-range", .value = cr };
            g_headers[n + 1] = .{ .name = "content-length", .value = cl };
            g_headers[n + 2] = .{ .name = "accept-ranges", .value = "bytes" };
            resp.status = 206;
            resp.body = resp.body[r.start..r.end_exclusive];
            resp.headers = g_headers[0 .. n + 3];
        },
    }
}

/// 多段 Range（`bytes=a-b,c-d`）：命中返回 true 并改写 resp；超过 8 段、
/// 语法非法或 multipart 正文超过 64 KiB 时返回 false（调用方回落 200）。
fn applyMultiRange(range_val: []const u8, resp: *http_types.HttpResponse, size: usize) bool {
    if (!std.mem.startsWith(u8, range_val, "bytes=")) return false;
    const spec = std.mem.trim(u8, range_val[6..], " \t");
    if (spec.len == 0) return false;
    var ranges: [max_multi_ranges]static_meta.Range = undefined;
    var count: usize = 0;
    var raw_count: usize = 0;
    var any_sat = false;
    var it = std.mem.splitScalar(u8, spec, ',');
    while (it.next()) |part_raw| {
        const part = std.mem.trim(u8, part_raw, " \t");
        if (part.len == 0) return false;
        raw_count += 1;
        if (raw_count > max_multi_ranges) return false;
        var tmp: [96]u8 = undefined;
        if (part.len + 6 > tmp.len) return false;
        @memcpy(tmp[0..6], "bytes=");
        @memcpy(tmp[6 .. 6 + part.len], part);
        switch (static_meta.parseRange(tmp[0 .. 6 + part.len], size)) {
            .none => return false,
            .unsatisfiable => {},
            .satisfiable => |r| {
                any_sat = true;
                if (count < ranges.len) {
                    ranges[count] = r;
                    count += 1;
                }
            },
        }
    }
    if (!any_sat or count == 0) {
        // 全部越界：与单段一致回 416。
        var n: usize = 0;
        for (resp.headers) |h| {
            if (isControlled(h.name)) continue;
            if (n >= max_headers - 3) return false;
            g_headers[n] = h;
            n += 1;
        }
        const cr = std.fmt.bufPrint(&g_cr, "bytes */{d}", .{size}) catch return false;
        g_headers[n] = .{ .name = "content-range", .value = cr };
        g_headers[n + 1] = .{ .name = "content-length", .value = "0" };
        g_headers[n + 2] = .{ .name = "accept-ranges", .value = "bytes" };
        resp.status = 416;
        resp.body = "";
        resp.body_stable = false;
        resp.headers = g_headers[0 .. n + 3];
        return true;
    }

    var n: usize = 0;
    var orig_ct: ?[]const u8 = null;
    for (resp.headers) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "content-type")) {
            orig_ct = h.value;
            continue;
        }
        if (isControlled(h.name)) continue;
        if (n >= max_headers - 3) return false;
        g_headers[n] = h;
        n += 1;
    }
    const ctype = orig_ct orelse "application/octet-stream";

    if (count == 1) {
        const r = ranges[0];
        const cr = std.fmt.bufPrint(&g_cr, "bytes {d}-{d}/{d}", .{ r.start, r.end_exclusive - 1, size }) catch return false;
        const cl = std.fmt.bufPrint(&g_cl, "{d}", .{r.end_exclusive - r.start}) catch return false;
        g_headers[n] = .{ .name = "content-range", .value = cr };
        g_headers[n + 1] = .{ .name = "content-length", .value = cl };
        g_headers[n + 2] = .{ .name = "accept-ranges", .value = "bytes" };
        resp.status = 206;
        resp.body = resp.body[r.start..r.end_exclusive];
        resp.body_stable = false;
        resp.headers = g_headers[0 .. n + 3];
        return true;
    }

    // 逐段写入并做显式边界检查；超限时 resp 尚未修改，可安全回落 200。
    var pos: usize = 0;
    for (ranges[0..count]) |r| {
        if (pos >= g_body.len) return false;
        const head = std.fmt.bufPrint(
            g_body[pos..],
            "--" ++ multi_boundary ++ "\r\nContent-Type: {s}\r\nContent-Range: bytes {d}-{d}/{d}\r\n\r\n",
            .{ ctype, r.start, r.end_exclusive - 1, size },
        ) catch return false;
        pos += head.len;
        const seg = resp.body[r.start..r.end_exclusive];
        if (pos + seg.len + 2 > g_body.len) return false;
        @memcpy(g_body[pos .. pos + seg.len], seg);
        pos += seg.len;
        g_body[pos] = '\r';
        g_body[pos + 1] = '\n';
        pos += 2;
    }
    const tail = "--" ++ multi_boundary ++ "--\r\n";
    if (pos + tail.len > g_body.len) return false;
    @memcpy(g_body[pos .. pos + tail.len], tail);
    pos += tail.len;

    const cl = std.fmt.bufPrint(&g_cl, "{d}", .{pos}) catch return false;
    g_headers[n] = .{ .name = "content-type", .value = "multipart/byteranges; boundary=" ++ multi_boundary };
    g_headers[n + 1] = .{ .name = "content-length", .value = cl };
    g_headers[n + 2] = .{ .name = "accept-ranges", .value = "bytes" };
    resp.status = 206;
    resp.body = g_body[0..pos];
    resp.body_stable = false;
    resp.headers = g_headers[0 .. n + 3];
    return true;
}

const testing = std.testing;

test "range_response: slices 200 body with 206 and content-range" {
    var req = http_types.HttpRequest{
        .method = .GET,
        .uri = "/echo",
        .version = .http2,
        .headers = .{ .entries = &.{.{ .name = "range", .value = "bytes=1-3" }} },
    };
    var resp = http_types.HttpResponse{ .status = 200, .body = "0123456789" };
    apply(&req, &resp);
    try testing.expectEqual(@as(u16, 206), resp.status);
    try testing.expectEqualStrings("123", resp.body);
    var saw_cr = false;
    for (resp.headers) |h| {
        if (std.mem.eql(u8, h.name, "content-range")) {
            try testing.expectEqualStrings("bytes 1-3/10", h.value);
            saw_cr = true;
        }
    }
    try testing.expect(saw_cr);
}

test "range_response: unsatisfiable range returns 416 and malformed is ignored" {
    var req = http_types.HttpRequest{
        .method = .GET,
        .uri = "/x",
        .version = .http2,
        .headers = .{ .entries = &.{.{ .name = "range", .value = "bytes=99-" }} },
    };
    var resp = http_types.HttpResponse{ .status = 200, .body = "abc" };
    apply(&req, &resp);
    try testing.expectEqual(@as(u16, 416), resp.status);
    try testing.expectEqualStrings("", resp.body);

    var req2 = http_types.HttpRequest{
        .method = .GET,
        .uri = "/x",
        .version = .http2,
        .headers = .{ .entries = &.{.{ .name = "range", .value = "items=0-1" }} },
    };
    var resp2 = http_types.HttpResponse{ .status = 200, .body = "abc" };
    apply(&req2, &resp2);
    try testing.expectEqual(@as(u16, 200), resp2.status);
    try testing.expectEqualStrings("abc", resp2.body);
}

test "range_response: multi-range returns multipart/byteranges" {
    var req = http_types.HttpRequest{
        .method = .GET,
        .uri = "/multi",
        .version = .http2,
        .headers = .{ .entries = &.{.{ .name = "range", .value = "bytes=0-1,4-5" }} },
    };
    var resp = http_types.HttpResponse{ .status = 200, .body = "0123456789" };
    apply(&req, &resp);
    try std.testing.expectEqual(@as(u16, 206), resp.status);
    try std.testing.expect(std.mem.startsWith(u8, resp.body, "--zlinkrange\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, resp.body, "Content-Range: bytes 0-1/10\r\n\r\n01\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp.body, "Content-Range: bytes 4-5/10\r\n\r\n45\r\n") != null);
    try std.testing.expect(std.mem.endsWith(u8, resp.body, "--zlinkrange--\r\n"));
    var saw_ct = false;
    for (resp.headers) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "content-type")) {
            try std.testing.expectEqualStrings("multipart/byteranges; boundary=zlinkrange", h.value);
            saw_ct = true;
        }
    }
    try std.testing.expect(saw_ct);
}

test "range_response: multi-range all unsatisfiable returns 416" {
    var req = http_types.HttpRequest{
        .method = .GET,
        .uri = "/multi",
        .version = .http2,
        .headers = .{ .entries = &.{.{ .name = "range", .value = "bytes=99-100,200-300" }} },
    };
    var resp = http_types.HttpResponse{ .status = 200, .body = "abc" };
    apply(&req, &resp);
    try std.testing.expectEqual(@as(u16, 416), resp.status);
}
