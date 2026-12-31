//! 基于 Radix Tree 的 HTTP 路由匹配器。
const std = @import("std");
const ctx_mod = @import("../pipeline/context.zig");

/// B 层路由：基于 Radix Tree 的 HTTP 路由匹配器，支持路径参数捕获
/// 子节点查找使用 HashMap 替代线性扫描，O(1) 平均查找时间
/// Radix Tree 路由器
pub const Router = struct {
    allocator: std.mem.Allocator,
    root: *Node,

    /// Radix Tree 节点结构
    const Node = struct {
        path: []const u8,
        // P1-2 优化：使用 HashMap 替代 ArrayList + 线性扫描
        children: std.StringHashMap(*Node),
        is_param: bool = false,
        handler: ?*const fn (*ctx_mod.RequestContext) void = null,
        /// 路由附加数据（动态路由表用）；同一节点可同时有 handler。
        data: ?*anyopaque = null,

        /// 初始化节点，复制路径到堆上
        fn init(allocator: std.mem.Allocator, path: []const u8) !*Node {
            const node = try allocator.create(Node);
            node.* = .{
                .path = try allocator.dupe(u8, path),
                .children = std.StringHashMap(*Node).init(allocator),
            };
            return node;
        }

        /// 释放节点资源
        fn deinit(self: *Node, allocator: std.mem.Allocator) void {
            var it = self.children.iterator();
            while (it.next()) |kv| {
                kv.value_ptr.*.deinit(allocator);
                allocator.destroy(kv.value_ptr.*);
            }
            self.children.deinit();
            allocator.free(self.path);
        }
    };

    /// 创建路由器实例，初始化根节点为 "/"
    pub fn init(allocator: std.mem.Allocator) !Router {
        return .{
            .allocator = allocator,
            .root = try Node.init(allocator, "/"),
        };
    }

    /// 销毁路由器
    pub fn deinit(self: *Router) void {
        self.root.deinit(self.allocator);
        self.allocator.destroy(self.root);
    }

    /// 注册路由路径到处理函数
    /// 按 "/" 分段逐级查找或创建节点
    /// 若段以 ":" 开头则标记为路径参数节点
    pub fn addRoute(self: *Router, path: []const u8, handler: *const fn (*ctx_mod.RequestContext) void) !void {
        return self.addRouteWithData(path, handler, null);
    }

    /// 注册路由并附带数据；handler 仍由 `match` 执行，`matchData` 只取数据。
    pub fn addRouteWithData(self: *Router, path: []const u8, handler: *const fn (*ctx_mod.RequestContext) void, data: ?*anyopaque) !void {
        var current = self.root;
        var it = std.mem.splitScalar(u8, path, '/');
        _ = it.next(); // 跳过第一个空字符串

        while (it.next()) |part| {
            if (part.len == 0) continue;

            // P1-2 优化：HashMap 查找 O(1) 替代线性扫描 O(n)
            if (current.children.get(part)) |child| {
                current = child;
            } else {
                const new_node = try Node.init(self.allocator, part);
                if (part[0] == ':') new_node.is_param = true;
                try current.children.put(new_node.path, new_node);
                current = new_node;
            }
        }
        current.handler = handler;
        current.data = data;
    }

    /// 仅匹配路径并返回附加数据，不执行 handler（H2/H3 与动态响应路由使用）。
    pub fn matchData(self: *const Router, path: []const u8) ?*anyopaque {
        var current = self.root;
        var it = std.mem.splitScalar(u8, path, '/');
        _ = it.next();
        while (it.next()) |part| {
            if (part.len == 0) continue;
            if (current.children.get(part)) |child| {
                current = child;
                continue;
            }
            var matched: ?*Node = null;
            var param_it = current.children.iterator();
            while (param_it.next()) |kv| {
                if (kv.value_ptr.*.is_param) {
                    matched = kv.value_ptr.*;
                    break;
                }
            }
            current = matched orelse return null;
        }
        return current.data;
    }

    /// 匹配请求路径，返回是否匹配成功
    /// 按 "/" 分段遍历树节点：
    /// 1. 先精确匹配子节点（HashMap O(1)）
    /// 2. 若未精确匹配，查找参数节点 (:param) 并捕获值
    /// 3. 到达叶子节点后执行 handler
    pub fn match(self: *const Router, ctx: *ctx_mod.RequestContext) bool {
        var current = self.root;
        var it = std.mem.splitScalar(u8, ctx.path, '/');
        _ = it.next();

        while (it.next()) |part| {
            if (part.len == 0) continue;

            var matched: ?*Node = null;

            // P1-2 优化：优先 HashMap 精确匹配 O(1)
            if (current.children.get(part)) |child| {
                matched = child;
            } else {
                // 未命中，查找参数节点（每个节点最多 1 个参数子节点）
                var param_it = current.children.iterator();
                while (param_it.next()) |kv| {
                    if (kv.value_ptr.*.is_param) {
                        // 捕获参数
                        if (ctx.param_count < 8) {
                            ctx.params[ctx.param_count] = .{
                                .key = kv.key_ptr.*,
                                .val = part,
                            };
                            ctx.param_count += 1;
                        }
                        matched = kv.value_ptr.*;
                        break;
                    }
                }
            }

            if (matched) |m| {
                current = m;
            } else {
                return false;
            }
        }

        if (current.handler) |h| {
            h(ctx);
            return true;
        }
        return false;
    }
};

fn dummyHandler(ctx: *ctx_mod.RequestContext) void {
    const msg = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK";
    @memcpy(ctx.tx_buffer[0..msg.len], msg);
    ctx.tx_len = msg.len;
}

test "radix_router: RadixRouter exact match and param capture" {
    var router = try Router.init(std.testing.allocator);
    defer router.deinit();

    try router.addRoute("/api/v1/users", dummyHandler);
    try router.addRoute("/users/:id", dummyHandler);

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var rx_buf: [128]u8 = undefined;
    var tx_buf: [256]u8 = undefined;

    // 1. 测试精确匹配
    var ctx1 = ctx_mod.RequestContext{
        .id = 1,
        .arena = arena,
        .rx_buffer = rx_buf[0..],
        .tx_buffer = tx_buf[0..],
    };
    ctx1.path = "/api/v1/users";
    try std.testing.expect(router.match(&ctx1));
    try std.testing.expectEqual(@as(usize, 0), ctx1.param_count);
    try std.testing.expect(ctx1.tx_len > 0);

    // 2. 测试参数捕获 :id
    var ctx2 = ctx_mod.RequestContext{
        .id = 2,
        .arena = arena,
        .rx_buffer = rx_buf[0..],
        .tx_buffer = tx_buf[0..],
    };
    ctx2.path = "/users/42";
    try std.testing.expect(router.match(&ctx2));
    try std.testing.expectEqual(@as(usize, 1), ctx2.param_count);
    try std.testing.expectEqualStrings(":id", ctx2.params[0].key);
    try std.testing.expectEqualStrings("42", ctx2.params[0].val);

    // 3. 测试未匹配
    var ctx3 = ctx_mod.RequestContext{
        .id = 3,
        .arena = arena,
        .rx_buffer = rx_buf[0..],
        .tx_buffer = tx_buf[0..],
    };
    ctx3.path = "/nonexistent/route";
    try std.testing.expect(!router.match(&ctx3));
}

test "radix_router: radix router handles dynamically allocated route paths safely" {
    var router = try Router.init(std.testing.allocator);
    defer router.deinit();

    const Dummy = struct {
        fn h(c: *ctx_mod.RequestContext) void {
            c.tx_len = 1;
        }
    };

    // 模拟栈/临时动态字符串注册路由，覆盖原内存后验证哈希表 Key 依旧安全有效
    {
        var temp_buf: [32]u8 = undefined;
        const dynamic_path = try std.fmt.bufPrint(&temp_buf, "/temp/{s}", .{"resource"});
        try router.addRoute(dynamic_path, &Dummy.h);
        @memset(&temp_buf, 0); // 覆写临时栈内存
    }

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var rx_buf: [64]u8 = undefined;
    var tx_buf: [64]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 1,
        .arena = arena,
        .rx_buffer = rx_buf[0..],
        .tx_buffer = tx_buf[0..],
    };
    ctx.path = "/temp/resource";
    try std.testing.expect(router.match(&ctx));
}
