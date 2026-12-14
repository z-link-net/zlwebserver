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

const SiteProvider = struct {
    host: []u8,
    provider: *QuicTlsHandshakeProvider,
};

pub const SwappableProvider = struct {
    allocator: std.mem.Allocator,
    inner: ?*QuicTlsHandshakeProvider = null,
    sites: [server_context.max_sites]SiteProvider = undefined,
    site_count: usize = 0,

    pub fn init(allocator: std.mem.Allocator, initial: *QuicTlsHandshakeProvider) SwappableProvider {
        return .{ .allocator = allocator, .inner = initial };
    }

    pub fn deinit(self: *SwappableProvider) void {
        if (self.inner) |p| p.destroy();
        self.inner = null;
        for (self.sites[0..self.site_count]) |site| {
            self.allocator.free(site.host);
            site.provider.destroy();
        }
        self.site_count = 0;
    }

    /// 追加站点证书（启动期装载）；host 由外壳持有。
    pub fn addSite(self: *SwappableProvider, host: []const u8, next: *QuicTlsHandshakeProvider) !void {
        if (self.site_count >= self.sites.len) return error.SiteTableFull;
        const owned = try self.allocator.dupe(u8, host);
        self.sites[self.site_count] = .{ .host = owned, .provider = next };
        self.site_count += 1;
    }

    /// 替换默认凭据提供者并销毁旧的。调用方保证当前没有握手回调在栈上。
    pub fn replace(self: *SwappableProvider, next: *QuicTlsHandshakeProvider) void {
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
        const self: *SwappableProvider = @ptrCast(@alignCast(ptr));
        const current = self.inner orelse return error.TlsCredentialsRequired;
        return current.provider().processClientFinished(allocator, state, finished_data);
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
    try wrapper.addSite("a.example", site);
    try std.testing.expectEqual(site, wrapper.select("A.EXAMPLE").?);
    try std.testing.expectEqual(first, wrapper.select("other.example").?);
    try std.testing.expectEqual(first, wrapper.select(null).?);

    const second = try QuicTlsHandshakeProvider.create(alloc);
    wrapper.replace(second);
    try std.testing.expectEqual(second, wrapper.inner.?);
    try std.testing.expectError(error.ClientHelloTooShort, wrapper.provider().processClientHello(alloc, &.{}, &.{}));
}
