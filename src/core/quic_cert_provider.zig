//! QUIC TLS 握手提供者的稳定外壳。
// ============================================================================
// HTTP/3 证书热加载与 per-site SNI：QUIC 引擎在构造时复制 `TlsHandshakeProvider`
// （ptr + vtable），之后不再查询业务层。本外壳让 ptr 永久指向自身，按 SNI 选择
// 站点凭据，并允许替换默认凭据而不重建引擎、不丢失连接状态。
//
// 线程模型：每个 Worker 独占一个外壳与 QUIC 引擎，替换发生在 Worker 事件循环
// 边界（不与握手回调并发），因此内部指针无需原子操作。
// ============================================================================
const std = @import("std");
const zlcore = @import("zlcore");
const server_context = @import("server_context.zig");

const tp = zlcore.quic.zlquic.tls_provider;
const tls_sni = zlcore.impl.tls_sni;
const QuicTlsHandshakeProvider = zlcore.quic.tls_handshake_provider.QuicTlsHandshakeProvider;
const QuicSessionCache = zlcore.quic.tls_handshake_provider.SessionCache;

const SiteProvider = struct {
    host: []u8,
    cert_path: []u8,
    key_path: []u8,
    ocsp_path: []u8,
    provider: *QuicTlsHandshakeProvider,
};

pub const SwappableProvider = struct {
    allocator: std.mem.Allocator,
    inner: ?*QuicTlsHandshakeProvider = null,
    sites: [server_context.max_sites]SiteProvider = undefined,
    site_count: usize = 0,
    client_auth_required: bool = false,
    client_ca_buf: [std.fs.max_path_bytes]u8 = undefined,
    client_ca_len: usize = 0,
    /// QUIC 会话票据缓存（PSK 恢复/0-RTT）；默认与站点 provider 共享。
    session_cache: ?*QuicSessionCache = null,
    /// QUIC TLS 首选密码套件：默认后量子混合 0xCCA8。
    cipher_suite: zlcore.impl.tls_handshake.CipherSuite = .mlkem768_x25519_sha256,

    fn applyCipherSuite(self: *const SwappableProvider, p: *QuicTlsHandshakeProvider) void {
        p.setCipherSuite(self.cipher_suite);
    }

    /// 配置 QUIC 首选密码套件并应用到当前默认/站点 provider。
    pub fn setCipherSuite(self: *SwappableProvider, suite: zlcore.impl.tls_handshake.CipherSuite) void {
        self.cipher_suite = suite;
        if (self.inner) |p| self.applyCipherSuite(p);
        for (self.sites[0..self.site_count]) |site| self.applyCipherSuite(site.provider);
    }

    fn applyClientAuth(self: *const SwappableProvider, p: *QuicTlsHandshakeProvider) !void {
        if (!self.client_auth_required) return;
        try p.setClientAuth(true, self.client_ca_buf[0..self.client_ca_len]);
    }

    fn applySessionCache(self: *const SwappableProvider, p: *QuicTlsHandshakeProvider) void {
        p.attachSessionCache(self.session_cache);
    }

    /// 启用 QUIC 会话票据缓存（恢复 + 可选 0-RTT）。
    pub fn setEarlyData(self: *SwappableProvider, enabled: bool, max_bytes: u32) void {
        if (self.session_cache) |c| c.configureEarlyData(enabled, max_bytes);
    }

    /// 配置 QUIC mTLS 客户端证书认证，并应用到当前默认/站点 provider。
    pub fn setClientAuth(self: *SwappableProvider, required: bool, ca_file: []const u8) !void {
        self.client_auth_required = required;
        const n = @min(ca_file.len, self.client_ca_buf.len);
        if (n > 0) @memcpy(self.client_ca_buf[0..n], ca_file[0..n]);
        self.client_ca_len = n;
        if (!required) return;
        if (self.inner) |p| try self.applyClientAuth(p);
        for (self.sites[0..self.site_count]) |site| try self.applyClientAuth(site.provider);
    }

    pub fn init(allocator: std.mem.Allocator, initial: *QuicTlsHandshakeProvider) SwappableProvider {
        const cache = QuicSessionCache.create(allocator) catch null;
        initial.attachSessionCache(cache);
        return .{ .allocator = allocator, .inner = initial, .session_cache = cache };
    }

    pub fn deinit(self: *SwappableProvider) void {
        if (self.inner) |p| p.destroy();
        self.inner = null;
        for (self.sites[0..self.site_count]) |site| {
            self.allocator.free(site.host);
            self.allocator.free(site.cert_path);
            self.allocator.free(site.key_path);
            self.allocator.free(site.ocsp_path);
            site.provider.destroy();
        }
        self.site_count = 0;
        if (self.session_cache) |c| c.destroy();
        self.session_cache = null;
    }

    /// 追加站点证书（启动期装载）；host 与路径由外壳持有，供 SIGHUP 重建。
    pub fn addSite(
        self: *SwappableProvider,
        host: []const u8,
        next: *QuicTlsHandshakeProvider,
        cert_path: []const u8,
        key_path: []const u8,
        ocsp_path: []const u8,
    ) !void {
        if (self.site_count >= self.sites.len) return error.SiteTableFull;
        const owned_host = try self.allocator.dupe(u8, host);
        errdefer self.allocator.free(owned_host);
        const owned_cert = try self.allocator.dupe(u8, cert_path);
        errdefer self.allocator.free(owned_cert);
        const owned_key = try self.allocator.dupe(u8, key_path);
        errdefer self.allocator.free(owned_key);
        const owned_ocsp = try self.allocator.dupe(u8, ocsp_path);
        errdefer self.allocator.free(owned_ocsp);
        try self.applyClientAuth(next);
        self.applyCipherSuite(next);
        self.applySessionCache(next);
        self.sites[self.site_count] = .{
            .host = owned_host,
            .cert_path = owned_cert,
            .key_path = owned_key,
            .ocsp_path = owned_ocsp,
            .provider = next,
        };
        self.site_count += 1;
    }

    /// SIGHUP：按启动期记录的路径重建站点 provider；失败保留旧集合。
    pub fn reloadSites(self: *SwappableProvider) void {
        var rebuilt: [server_context.max_sites]*QuicTlsHandshakeProvider = undefined;
        var rebuilt_count: usize = 0;
        for (self.sites[0..self.site_count]) |site| {
            const ocsp: ?[]const u8 = if (site.ocsp_path.len > 0) site.ocsp_path else null;
            const next = @import("quic_credentials.zig").createWithOcsp(self.allocator, site.cert_path, site.key_path, ocsp) catch |err| {
                std.log.err("QUIC 站点证书热加载失败 host={s}: {s}，继续使用旧集合", .{ site.host, @errorName(err) });
                for (rebuilt[0..rebuilt_count]) |p| p.destroy();
                return;
            };
            self.applyClientAuth(next) catch |err| {
                std.log.err("QUIC 站点 mTLS 配置应用失败 host={s}: {s}，继续使用旧集合", .{ site.host, @errorName(err) });
                next.destroy();
                for (rebuilt[0..rebuilt_count]) |p| p.destroy();
                return;
            };
            self.applyCipherSuite(next);
            self.applySessionCache(next);
            rebuilt[rebuilt_count] = next;
            rebuilt_count += 1;
        }
        for (self.sites[0..self.site_count], 0..) |site, i| {
            site.provider.destroy();
            self.sites[i].provider = rebuilt[i];
        }
        std.log.info("QUIC 站点证书已热加载 {d} 条", .{rebuilt_count});
    }

    /// 替换默认凭据提供者并销毁旧的。调用方保证当前没有握手回调在栈上。
    pub fn replace(self: *SwappableProvider, next: *QuicTlsHandshakeProvider) void {
        self.applyClientAuth(next) catch |err| {
            std.log.err("QUIC 默认证书 mTLS 配置应用失败: {s}，保留旧凭据", .{@errorName(err)});
            next.destroy();
            return;
        };
        self.applyCipherSuite(next);
        self.applySessionCache(next);
        const previous = self.inner;
        self.inner = next;
        if (previous) |p| p.destroy();
    }

    /// 按 SNI 选择站点凭据；未命中回退默认提供者。
    pub fn select(self: *SwappableProvider, host: ?[]const u8) ?*QuicTlsHandshakeProvider {
        if (host) |name| {
            for (self.sites[0..self.site_count]) |site| {
                if (std.ascii.eqlIgnoreCase(site.host, name)) return site.provider;
            }
        }
        return self.inner;
    }

    pub fn provider(self: *SwappableProvider) tp.TlsHandshakeProvider {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = tp.TlsHandshakeProvider.VTable{
        .processClientHello = processClientHello,
        .processClientFinished = processClientFinished,
        .freeFlight = freeFlight,
        .freeSecrets = freeSecrets,
    };

    fn processClientHello(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        ch_data: []const u8,
        transport_params: []const u8,
    ) anyerror!tp.ServerFlight {
        const self: *SwappableProvider = @ptrCast(@alignCast(ptr));
        const current = self.select(tls_sni.extractFromClientHello(ch_data)) orelse return error.TlsCredentialsRequired;
        return current.provider().processClientHello(allocator, ch_data, transport_params);
    }

    fn processClientFinished(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        state: *anyopaque,
        finished_data: []const u8,
    ) anyerror!tp.AppSecrets {
        _ = ptr;
        // 状态可能由 SNI 站点 provider 创建：按状态记录的所有者收敛，
        // 确保会话缓存/early data 策略与签发它的 provider 一致。
        return QuicTlsHandshakeProvider.processClientFinishedForState(allocator, state, finished_data);
    }

    fn freeFlight(ptr: *anyopaque, allocator: std.mem.Allocator, flight: *tp.ServerFlight) void {
        const self: *SwappableProvider = @ptrCast(@alignCast(ptr));
        if (self.inner) |current| current.provider().freeFlight(allocator, flight);
    }

    fn freeSecrets(ptr: *anyopaque, allocator: std.mem.Allocator, secrets: *tp.AppSecrets) void {
        const self: *SwappableProvider = @ptrCast(@alignCast(ptr));
        if (self.inner) |current| current.provider().freeSecrets(allocator, secrets);
    }
};

test "quic_cert_provider: replace swaps default and SNI selects site" {
    const alloc = std.testing.allocator;
    const first = try QuicTlsHandshakeProvider.create(alloc);
    var wrapper = SwappableProvider.init(alloc, first);
    defer wrapper.deinit();

    const site = try QuicTlsHandshakeProvider.create(alloc);
    try wrapper.addSite("a.example", site, "", "", "");
    try std.testing.expectEqual(site, wrapper.select("A.EXAMPLE").?);
    try std.testing.expectEqual(first, wrapper.select("other.example").?);
    try std.testing.expectEqual(first, wrapper.select(null).?);

    const second = try QuicTlsHandshakeProvider.create(alloc);
    wrapper.replace(second);
    try std.testing.expectEqual(second, wrapper.inner.?);
    try std.testing.expectError(error.ClientHelloTooShort, wrapper.provider().processClientHello(alloc, &.{}, &.{}));
}
