//! 多实例编排入口。
// 调用方必须保证 ServerInstance 在绑定对象生命周期内地址稳定（建议堆分配）。
const std = @import("std");
const server_context = @import("server_context.zig");
const proxy = @import("../handler/proxy.zig");
const tls_engine = @import("../protocol/tls/tls_engine.zig");
const static_cache = @import("../handler/static_cache.zig");
const guard_mod = @import("../filter/guard.zig");
const firewall_mod = @import("../filter/firewall.zig");
const access_log = @import("../filter/access_log.zig");

pub const Options = struct {
    static_root: []const u8 = "www",
    proxy_enabled: bool = false,
    proxy_prefix: []const u8 = "",
    alt_svc_port: u16 = @import("port_defaults.zig").default_quic_port,
    tls: ?*tls_engine.TlsEngine = null,
    init_static_cache: bool = false,
};

pub const ServerInstance = struct {
    allocator: std.mem.Allocator,
    ctx: server_context.ServerContext = .{},
    guard: guard_mod.Guard = .{},
    firewall: firewall_mod.Firewall = .{},

    pub fn create(allocator: std.mem.Allocator, options: Options) !*ServerInstance {
        const self = try allocator.create(ServerInstance);
        self.* = .{ .allocator = allocator };
        self.ctx.guard_state = &self.guard;
        self.ctx.firewall_state = &self.firewall;
        self.ctx.setStaticRoot(options.static_root);
        self.ctx.alt_svc.setPort(options.alt_svc_port);
        proxy.configureProxyFor(&self.ctx, options.proxy_enabled, options.proxy_prefix);
        if (options.tls) |engine| tls_engine.setEngineFor(&self.ctx, engine);
        if (options.init_static_cache) static_cache.initFileCacheFor(&self.ctx, allocator);
        return self;
    }

    pub fn destroy(self: *ServerInstance) void {
        self.ctx.guard_state = null;
        self.ctx.firewall_state = null;
        tls_engine.setEngineFor(&self.ctx, null);
        if (self.ctx.dynamic_routes_deinit) |deinit_routes| {
            deinit_routes(self.ctx.dynamic_routes, self.allocator);
        }
        self.ctx.dynamic_routes = null;
        self.ctx.dynamic_routes_deinit = null;
        if (self.ctx.proxy.upstream_trust_deinit) |deinit_trust| {
            deinit_trust(self.ctx.proxy.upstream_trust, self.allocator);
        }
        self.ctx.proxy.upstream_trust = null;
        self.ctx.proxy.upstream_trust_deinit = null;
        if (self.ctx.proxy.upstream_client_deinit) |deinit_client| {
            deinit_client(self.ctx.proxy.upstream_client_creds, self.allocator);
        }
        self.ctx.proxy.upstream_client_creds = null;
        self.ctx.proxy.upstream_client_deinit = null;
        static_cache.deinitFileCacheFor(&self.ctx);
        const allocator = self.allocator;
        allocator.destroy(self);
    }

    pub fn configureAccessLog(self: *ServerInstance, enabled: bool, path: []const u8, max_size_bytes: usize, keep_files: u32, max_age_secs: u32) void {
        access_log.configureFor(&self.ctx, enabled, path);
        access_log.configureRotationFor(&self.ctx, max_size_bytes, keep_files, max_age_secs);
    }

    pub fn preloadStatic(self: *ServerInstance) usize {
        return static_cache.preloadTreeFor(&self.ctx, self.ctx.staticRoot());
    }

    /// 向本实例的上游表注册节点。
    pub fn addUpstream(self: *ServerInstance, proto: proxy.UpstreamProtocol, host: []const u8, port: u16) bool {
        return proxy.addUpstreamWithProtoFor(&self.ctx, proto, host, port);
    }

    /// 将 Worker(Net) 绑定到本实例；Worker 必须带有 server_ctx 字段。
    pub fn attachWorker(self: *ServerInstance, worker: anytype) void {
        if (comptime !@hasField(@TypeOf(worker.*), "server_ctx")) {
            @compileError("attachWorker requires a Worker with server_ctx field");
        }
        worker.server_ctx = &self.ctx;
    }

    /// 将 HealthChecker(Net) 绑定到本实例。
    pub fn attachHealthChecker(self: *ServerInstance, checker: anytype) void {
        if (comptime !@hasField(@TypeOf(checker.*), "server_ctx")) {
            @compileError("attachHealthChecker requires a HealthChecker with server_ctx field");
        }
        checker.server_ctx = &self.ctx;
    }
};

test "server_instance: default alt-svc port follows QUIC default" {
    const alloc = std.testing.allocator;
    const inst = try ServerInstance.create(alloc, .{});
    defer inst.destroy();
    try std.testing.expect(std.mem.indexOf(u8, inst.ctx.alt_svc.h3Value(), ":9443") != null);
}

test "server_instance: isolates contexts and attaches runtime objects" {
    const alloc = std.testing.allocator;
    const a = try ServerInstance.create(alloc, .{
        .static_root = "site-a",
        .proxy_enabled = true,
        .proxy_prefix = "/api-a",
        .alt_svc_port = 9443,
    });
    defer a.destroy();

    const b = try ServerInstance.create(alloc, .{
        .static_root = "site-b",
        .alt_svc_port = 0,
    });
    defer b.destroy();

    try std.testing.expectEqualStrings("site-a", a.ctx.staticRoot());
    try std.testing.expectEqualStrings("site-b", b.ctx.staticRoot());
    try std.testing.expect(a.ctx.proxy.enabled);
    try std.testing.expect(!b.ctx.proxy.enabled);
    try std.testing.expect(std.mem.indexOf(u8, a.ctx.alt_svc.h3Value(), "9443") != null);
    try std.testing.expectEqual(@as(usize, 0), b.ctx.alt_svc.h3Value().len);

    var worker: struct {
        server_ctx: *server_context.ServerContext = &server_context.global,
    } = .{};
    a.attachWorker(&worker);
    try std.testing.expect(worker.server_ctx == &a.ctx);

    var checker: struct {
        server_ctx: *server_context.ServerContext = &server_context.global,
    } = .{};
    b.attachHealthChecker(&checker);
    try std.testing.expect(checker.server_ctx == &b.ctx);
}
