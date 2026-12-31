//! 运行期动态路由（radix）：配置 `[[routes]]` → 静态响应。
// ============================================================================
// 目的：不改源码即可注册精确/带参数路径（如 `/users/:id`）并返回配置的
// 状态码/正文。匹配由 radix_router 完成；路由表在启动期装配，变更需重启。
// 分发优先级：内置精确路由 > 动态路由 > [[redirects]] > 代理 > 静态回退。
// ============================================================================
const std = @import("std");
const ctx_mod = @import("../pipeline/context.zig");
const config_types = @import("../core/config_types.zig");
const http_types = @import("../core/http_types.zig");
const server_context = @import("../core/server_context.zig");
const radix = @import("radix_router.zig");

pub const Route = struct {
    path: []u8,
    status: u16,
    body: []u8,
    content_type: []u8,
    headers: [1]http_types.HeaderEntry,
};

pub const Table = struct {
    allocator: std.mem.Allocator,
    router: radix.Router,
    routes: std.ArrayListUnmanaged(*Route) = .empty,

    pub fn init(allocator: std.mem.Allocator) !*Table {
        const self = try allocator.create(Table);
        errdefer allocator.destroy(self);
        self.* = .{ .allocator = allocator, .router = try radix.Router.init(allocator) };
        return self;
    }

    pub fn deinit(self: *Table) void {
        for (self.routes.items) |route| {
            self.allocator.free(route.path);
            self.allocator.free(route.body);
            self.allocator.free(route.content_type);
            self.allocator.destroy(route);
        }
        self.routes.deinit(self.allocator);
        self.router.deinit();
        self.allocator.destroy(self);
    }

    pub fn add(self: *Table, path: []const u8, status: u16, body: []const u8, content_type: []const u8) !void {
        for (self.routes.items) |existing| {
            if (std.mem.eql(u8, existing.path, path)) return error.DuplicateRoute;
        }
        const path_copy = try self.allocator.dupe(u8, path);
        errdefer self.allocator.free(path_copy);
        const body_copy = try self.allocator.dupe(u8, body);
        errdefer self.allocator.free(body_copy);
        const content_type_copy = try self.allocator.dupe(u8, content_type);
        errdefer self.allocator.free(content_type_copy);
        const route = try self.allocator.create(Route);
        errdefer self.allocator.destroy(route);
        route.* = .{
            .path = path_copy,
            .status = status,
            .body = body_copy,
            .content_type = content_type_copy,
            .headers = undefined,
        };
        route.headers[0] = .{ .name = "content-type", .value = content_type_copy };
        try self.routes.append(self.allocator, route);
        errdefer _ = self.routes.pop();
        try self.router.addRouteWithData(path_copy, noopHandler, route);
    }

    pub fn match(self: *const Table, path: []const u8) ?*const Route {
        const raw = self.router.matchData(path) orelse return null;
        return @ptrCast(@alignCast(raw));
    }
};

fn noopHandler(_: *ctx_mod.RequestContext) void {}

fn tableFor(server_ctx: *const server_context.ServerContext) ?*Table {
    const raw = server_ctx.dynamic_routes orelse return null;
    return @ptrCast(@alignCast(raw));
}

pub fn setFor(server_ctx: *server_context.ServerContext, table: ?*Table) void {
    server_ctx.dynamic_routes = if (table) |t| @ptrCast(t) else null;
    server_ctx.dynamic_routes_deinit = if (table != null) deinitForContext else null;
}

fn deinitForContext(raw: ?*anyopaque, allocator: std.mem.Allocator) void {
    _ = allocator;
    const ptr: *Table = @ptrCast(@alignCast(raw orelse return));
    ptr.deinit();
}

pub fn matchFor(server_ctx: *const server_context.ServerContext, path: []const u8) ?*const Route {
    const table = tableFor(server_ctx) orelse return null;
    return table.match(path);
}

/// H1：头部写入 tx_buffer，正文走 tx_file_data（配置内存长期有效）。
pub fn dispatchH1(ctx: *ctx_mod.RequestContext, route: *const Route) void {
    const body = effectiveBody(route);
    var head_buf: [192]u8 = undefined;
    const keep_alive = if (ctx.keep_alive) "Connection: keep-alive\r\n" else "Connection: close\r\n";
    const status_text = (http_types.HttpResponse{ .status = route.status }).statusText();
    const head = std.fmt.bufPrint(&head_buf, "HTTP/1.1 {d} {s}\r\nContent-Type: {s}\r\nContent-Length: {d}\r\n{s}\r\n", .{
        route.status,
        status_text,
        route.content_type,
        body.len,
        keep_alive,
    }) catch return;
    if (head.len > ctx.tx_buffer.len) {
        _ = @import("../core/http_error.zig").write(ctx, .{ .status = 500, .close = true });
        return;
    }
    @memcpy(ctx.tx_buffer[0..head.len], head);
    ctx.tx_len = head.len;
    ctx.tx_off = 0;
    ctx.tx_file_data = body;
    ctx.tx_file_off = 0;
}

pub fn dispatchUnified(route: *const Route, resp: *http_types.HttpResponse) void {
    resp.status = route.status;
    resp.body = effectiveBody(route);
    resp.headers = route.headers[0..];
}

fn effectiveBody(route: *const Route) []const u8 {
    if (route.status == 204 or route.status == 304) return "";
    return route.body;
}

const validPath = config_types.validRoutePath;

test "dynamic_routes: exact and param routes match with data" {
    var table = try Table.init(std.testing.allocator);
    defer table.deinit();

    try std.testing.expectError(error.DuplicateRoute, blk: {
        try table.add("/healthz", 200, "ok", "text/plain");
        break :blk table.add("/healthz", 200, "ok", "text/plain");
    });
    try table.add("/users/:id", 201, "created", "text/plain");

    const exact = table.match("/healthz") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u16, 200), exact.status);
    try std.testing.expectEqualStrings("ok", exact.body);
    const param = table.match("/users/42") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u16, 201), param.status);
    try std.testing.expect(table.match("/users") == null);
}

test "dynamic_routes: path validation rejects unsafe forms" {
    try std.testing.expect(validPath("/a/b"));
    try std.testing.expect(validPath("/users/:id"));
    try std.testing.expect(!validPath("relative"));
    try std.testing.expect(!validPath("/a//b"));
    try std.testing.expect(!validPath("/a/../b"));
    try std.testing.expect(!validPath("/a b"));
    try std.testing.expect(!validPath("/"));
}

test "dynamic_routes: H1 and unified dispatch use configured status/body" {
    var table = try Table.init(std.testing.allocator);
    defer table.deinit();
    try table.add("/healthz", 200, "ok", "text/plain");

    var sc = server_context.ServerContext{};
    setFor(&sc, table);
    defer setFor(&sc, null);

    const route = matchFor(&sc, "/healthz") orelse return error.TestUnexpectedResult;

    const arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    var rx: [64]u8 = undefined;
    var tx: [256]u8 = undefined;
    var ctx = ctx_mod.RequestContext{ .id = 1, .arena = arena, .rx_buffer = &rx, .tx_buffer = &tx, .keep_alive = true };
    defer ctx.arena.deinit();
    dispatchH1(&ctx, route);
    try std.testing.expect(std.mem.indexOf(u8, ctx.tx_buffer[0..ctx.tx_len], "200 OK") != null);
    try std.testing.expectEqualStrings("ok", ctx.tx_file_data);

    var resp = http_types.HttpResponse{};
    dispatchUnified(route, &resp);
    try std.testing.expectEqual(@as(u16, 200), resp.status);
    try std.testing.expectEqualStrings("ok", resp.body);
    try std.testing.expectEqualStrings("text/plain", resp.headers[0].value);
}
