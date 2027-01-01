//! 纯 Zig TLS 1.3 终止引擎。
// Task 7.1: 纯 Zig TLS 1.3 终止引擎 — 替代 OpenSSL 依赖
// 基于 Zig 标准库 crypto 原语实现 TLS 1.3 握手、加解密与硬件卸载准备。
//
// 替代内容：移除 @cImport(openssl/ssl.h) C 绑定，改用纯 Zig 标准库实现。
// 保持完全相同的 API 接口（TlsEngine 方法签名不变），确保 pipeline.zig 无需修改。
//
// 2026-12-05 拆分：握手状态机 → tls_engine_handshake.zig，记录层收发 →
// tls_engine_io.zig，测试 → tls_engine_test.zig；本文件保留状态结构与门面。

const std = @import("std");
const config_types = @import("../../core/config_types.zig");
const server_context = @import("../../core/server_context.zig");
const record = @import("tls_record.zig");
const handshake = @import("tls_handshake.zig");

const Mutex = @import("zlcore").utils.mutex.Mutex;
const QuicProvider = @import("zlcore").quic.tls_handshake_provider.QuicTlsHandshakeProvider;
const TrustStore = @import("zlcore").quic.zlquic.client_peer_verify.TrustStore;

const CipherSuite = record.CipherSuite;
const HandshakeState = handshake.HandshakeState;
const HandshakeKeys = handshake.HandshakeKeys;

const tls_handshake = @import("tls_engine_handshake.zig");
const tls_io = @import("tls_engine_io.zig");

/// 会话票据缓存容量与默认票据生命期（24h）。
pub const session_cache_capacity: usize = 256;
pub const session_ticket_lifetime_secs: u32 = 24 * 60 * 60;

/// 服务端会话票据缓存条目（stateful PSK 恢复）。
pub const SessionTicket = struct {
    valid: bool = false,
    id: [32]u8 = [_]u8{0} ** 32,
    psk: [48]u8 = [_]u8{0} ** 48,
    psk_len: u8 = 0,
    cipher: CipherSuite = .mlkem768_x25519_sha256,
    expires_ns: u64 = 0,
    max_early_data: u32 = 0,
    age_add: u32 = 0,
    issued_ms: u64 = 0,
};

/// 每连接 TLS 状态
pub const TlsConn = struct {
    state: HandshakeState = .initial,
    is_tls: bool = false,
    established: bool = false,
    peer_closed: bool = false,
    keys: HandshakeKeys = .{},
    rx_buffer: std.ArrayList(u8),
    // 只接受五字节 KeyUpdate；跨 record 碎片不能使缓存无界增长。
    post_handshake: [5]u8 = undefined,
    post_handshake_len: usize = 0,
    /// 0-RTT 早期数据：已解出的明文（握手完成后交给 HTTP 解析）与早期记录序号。
    early_plain: std.ArrayListUnmanaged(u8) = .empty,
    early_rx_seq: u64 = 0,
    /// 已加密但底层 WouldBlock 未写完的密文（最多一个 record）。
    /// 下一轮发送先冲刷它，保证 TLS record 顺序与序号不回退。
    tx_pending: std.ArrayListUnmanaged(u8) = .empty,
    /// 连接级 AES-GCM key schedule / GHASH 预计算缓存（rx/tx 各一），
    /// 避免工作线程在连接间或 decrypt→encrypt 间切换时反复 prepare。
    rx_key_ctx: record.AesGcmKeyCtx = .{},
    tx_key_ctx: record.AesGcmKeyCtx = .{},
};

pub const NUM_SHARDS = 64;

/// 入向单条 TLS record 允许的最大负载：RFC 8446 §5.2 明文上限 2^14，
/// 兼容记录（legacy version record）额外留 2048B 裕量。超限即协议违例。
pub const MAX_RECORD_WIRE: u16 = 16384 + 2048;

pub const TlsShard = struct {
    lock: Mutex = .{},
    conns: std.AutoHashMap(u64, TlsConn),
};

/// 引用计数的已验证凭据。热加载后旧条目不再对新握手可见，
/// 但仍由正在握手的连接持有，最后一个持有者释放时才销毁。
pub const CredentialEntry = struct {
    provider: *QuicProvider,
    refs: usize = 1,
};

/// 站点级证书配置（Host/SNI → 证书）。
pub const SiteCertSpec = struct {
    host: []const u8,
    cert_file: []const u8,
    key_file: []const u8,
    ocsp_file: []const u8,
};

pub const SiteCredential = struct {
    host: []u8,
    entry: *CredentialEntry,
};

pub const TlsEngine = struct {
    allocator: std.mem.Allocator,
    enabled: bool = false,
    port: u16 = config_types.default_https_port,
    cipher_suite: CipherSuite = .mlkem768_x25519_sha256,
    client_auth_required: bool = false,
    client_ca_buf: [std.fs.max_path_bytes]u8 = undefined,
    client_ca_len: usize = 0,
    client_trust: ?*TrustStore = null,
    shards: [NUM_SHARDS]TlsShard = undefined,

    // 会话票据缓存（SIGHUP 不清理；跨连接共享，互斥锁保护）。
    session_lock: Mutex = .{},
    sessions: [session_cache_capacity]SessionTicket = [_]SessionTicket{.{}} ** session_cache_capacity,
    session_cursor: usize = 0,
    /// 0-RTT：是否在票据中开放 early_data 及单票上限。
    early_data_enabled: bool = false,
    max_early_data: u32 = 0,

    // 凭据切换与引用计数串行化；握手仅短暂持锁取引用，不覆盖密码学运算。
    cred_lock: Mutex = .{},
    credentials: ?*CredentialEntry = null,
    site_creds: [server_context.max_sites]SiteCredential = undefined,
    site_cred_count: usize = 0,

    pub fn parseCipherSuite(name: []const u8) CipherSuite {
        if (std.ascii.eqlIgnoreCase(name, "aes_128_gcm") or
            std.ascii.eqlIgnoreCase(name, "aes128") or
            std.ascii.eqlIgnoreCase(name, "TLS_AES_128_GCM_SHA256") or
            std.ascii.eqlIgnoreCase(name, "aes_128_gcm_sha256"))
        {
            return .aes_128_gcm_sha256;
        } else if (std.ascii.eqlIgnoreCase(name, "aes_256_gcm") or
            std.ascii.eqlIgnoreCase(name, "aes256") or
            std.ascii.eqlIgnoreCase(name, "TLS_AES_256_GCM_SHA384") or
            std.ascii.eqlIgnoreCase(name, "aes_256_gcm_sha384"))
        {
            return .aes_256_gcm_sha384;
        } else if (std.ascii.eqlIgnoreCase(name, "chacha20_poly1305") or
            std.ascii.eqlIgnoreCase(name, "chacha20") or
            std.ascii.eqlIgnoreCase(name, "TLS_CHACHA20_POLY1305_SHA256") or
            std.ascii.eqlIgnoreCase(name, "chacha20_poly1305_sha256"))
        {
            return .chacha20_poly1305_sha256;
        } else if (std.ascii.eqlIgnoreCase(name, "sm4_gcm") or
            std.ascii.eqlIgnoreCase(name, "sm4") or
            std.ascii.eqlIgnoreCase(name, "TLCP_SM4_GCM_SM3") or
            std.ascii.eqlIgnoreCase(name, "sm4_gcm_sm3"))
        {
            return .sm4_gcm_sm3;
        } else if (std.ascii.eqlIgnoreCase(name, "mlkem768_x25519") or
            std.ascii.eqlIgnoreCase(name, "mlkem768") or
            std.ascii.eqlIgnoreCase(name, "x25519_mlkem768") or
            std.ascii.eqlIgnoreCase(name, "TLS_MLKEM768_X25519_SHA256") or
            std.ascii.eqlIgnoreCase(name, "mlkem768_x25519_sha256") or
            std.ascii.eqlIgnoreCase(name, "pqc"))
        {
            return .mlkem768_x25519_sha256;
        } else {
            // 未知/空名称默认走后量子混合套件，经典套件仅显式配置启用。
            return .mlkem768_x25519_sha256;
        }
    }

    pub fn init(allocator: std.mem.Allocator) TlsEngine {
        var engine: TlsEngine = .{
            .allocator = allocator,
            .enabled = false,
            .port = config_types.default_https_port,
            .cipher_suite = .mlkem768_x25519_sha256,
        };
        for (&engine.shards) |*shard| {
            shard.* = .{
                .lock = .{},
                .conns = std.AutoHashMap(u64, TlsConn).init(allocator),
            };
        }
        return engine;
    }

    pub fn deinit(self: *TlsEngine) void {
        for (&self.shards) |*shard| {
            shard.lock.lock();
            defer shard.lock.unlock();

            var it = shard.conns.iterator();
            while (it.next()) |entry| {
                entry.value_ptr.rx_buffer.deinit(self.allocator);
                entry.value_ptr.early_plain.deinit(self.allocator);
                entry.value_ptr.tx_pending.deinit(self.allocator);
            }
            shard.conns.deinit();
        }

        if (self.credentials) |entry| self.releaseCredentials(entry);
        self.deinitSiteCredentials();
        if (self.client_trust) |trust| {
            trust.deinit();
            self.allocator.destroy(trust);
            self.client_trust = null;
        }
    }

    /// 0-RTT 早期数据策略（启动期设置；关闭时票据不携带 early_data 扩展）。
    pub fn setEarlyData(self: *TlsEngine, enabled: bool, max_bytes: u32) void {
        self.early_data_enabled = enabled;
        self.max_early_data = if (enabled) @min(max_bytes, 65535) else 0; // allow-hardcoded: 0-RTT 上限防御值
    }

    /// mTLS 凭据快照（启动期设置；当前不支持热切换模式）。
    pub fn setClientAuth(self: *TlsEngine, required: bool, ca_file: []const u8) !void {
        const n = @min(ca_file.len, self.client_ca_buf.len);
        if (required and n == 0) return error.ClientCaFileMissing;
        if (required and n > 0) {
            const peer_verify = @import("zlcore").quic.zlquic.client_peer_verify;
            const io = std.Io.Threaded.global_single_threaded.io();
            const trust = try self.allocator.create(TrustStore);
            errdefer self.allocator.destroy(trust);
            trust.* = try peer_verify.loadTrust(io, self.allocator, ca_file);
            if (self.client_trust) |old| {
                old.deinit();
                self.allocator.destroy(old);
            }
            self.client_trust = trust;
        } else {
            if (self.client_trust) |old| {
                old.deinit();
                self.allocator.destroy(old);
                self.client_trust = null;
            }
        }
        self.client_auth_required = required;
        if (n > 0) @memcpy(self.client_ca_buf[0..n], ca_file[0..n]);
        self.client_ca_len = n;
    }

    pub fn clientAuthRequired(self: *const TlsEngine) bool {
        return self.client_auth_required;
    }

    pub fn clientCaFile(self: *const TlsEngine) []const u8 {
        return self.client_ca_buf[0..self.client_ca_len];
    }

    pub inline fn getShard(self: *TlsEngine, conn_id: u64) *TlsShard {
        // conn_id（opaque token）低位是对象槽位；先做 64 位混合，避免连续
        // 连接或固定步长的槽位全部落到同一 TLS shard 锁。
        var h = conn_id;
        h ^= h >> 33;
        h *%= 0xff51afd7ed558ccd;
        h ^= h >> 33;
        return &self.shards[h & (NUM_SHARDS - 1)];
    }

    /// 加载并校验证书/私钥，返回持有 1 个初始引用的条目。
    pub fn loadCredentialEntry(self: *TlsEngine, cert_path: []const u8, key_path: []const u8, ocsp_path: ?[]const u8) !*CredentialEntry {
        const provider = try @import("../../core/quic_credentials.zig").createWithOcsp(self.allocator, cert_path, key_path, ocsp_path);
        errdefer provider.destroy();
        try tls_handshake.validateProvider(provider);
        const entry = try self.allocator.create(CredentialEntry);
        entry.* = .{ .provider = provider };
        return entry;
    }

    /// 原子切换凭据；旧条目按引用计数延迟释放。
    pub fn installCredentialEntry(self: *TlsEngine, entry: *CredentialEntry) void {
        self.cred_lock.lock();
        const old = self.credentials;
        self.credentials = entry;
        self.cred_lock.unlock();
        if (old) |previous| self.releaseCredentials(previous);
    }

    /// SIGHUP 热加载证书：仅替换凭据，端口/套件/监听状态仍需重启。
    pub fn reloadCredentials(self: *TlsEngine, cert_path: []const u8, key_path: []const u8, ocsp_path: ?[]const u8) !void {
        const entry = try self.loadCredentialEntry(cert_path, key_path, ocsp_path);
        self.installCredentialEntry(entry);
        std.log.info("TLS 证书热加载成功：{s}（新握手生效，存量连接保持）", .{cert_path});
    }

    /// 握手取凭据引用；调用方必须在用完后 releaseCredentials。
    pub fn acquireCredentials(self: *TlsEngine) ?*CredentialEntry {
        self.cred_lock.lock();
        defer self.cred_lock.unlock();
        const entry = self.credentials orelse return null;
        entry.refs += 1;
        return entry;
    }

    pub fn releaseCredentials(self: *TlsEngine, entry: *CredentialEntry) void {
        self.cred_lock.lock();
        const dead = self.dropEntryLocked(entry);
        self.cred_lock.unlock();
        if (dead) self.destroyEntry(entry);
    }

    fn dropEntryLocked(self: *TlsEngine, entry: *CredentialEntry) bool {
        _ = self;
        entry.refs -= 1;
        return entry.refs == 0;
    }

    fn destroyEntry(self: *TlsEngine, entry: *CredentialEntry) void {
        entry.provider.destroy();
        self.allocator.destroy(entry);
    }

    fn deinitSiteCredentials(self: *TlsEngine) void {
        var dead: [server_context.max_sites]*CredentialEntry = undefined;
        var dead_count: usize = 0;
        self.cred_lock.lock();
        for (self.site_creds[0..self.site_cred_count]) |site| {
            self.allocator.free(site.host);
            if (self.dropEntryLocked(site.entry)) {
                dead[dead_count] = site.entry;
                dead_count += 1;
            }
        }
        self.site_cred_count = 0;
        self.cred_lock.unlock();
        for (dead[0..dead_count]) |entry| self.destroyEntry(entry);
    }

    /// 全量替换站点证书（SIGHUP 与启动共用）；先加载后切换，失败保留旧集合。
    pub fn setSiteCredentials(self: *TlsEngine, specs: []const SiteCertSpec) !void {
        var new_hosts: [server_context.max_sites][]u8 = undefined;
        var new_entries: [server_context.max_sites]*CredentialEntry = undefined;
        var built: usize = 0;
        errdefer {
            for (new_hosts[0..built], new_entries[0..built]) |host, entry| {
                self.allocator.free(host);
                entry.provider.destroy();
                self.allocator.destroy(entry);
            }
        }
        for (specs) |spec| {
            if (spec.cert_file.len == 0 or spec.key_file.len == 0) continue;
            if (built >= server_context.max_sites) break;
            const ocsp: ?[]const u8 = if (spec.ocsp_file.len > 0) spec.ocsp_file else null;
            const entry = try self.loadCredentialEntry(spec.cert_file, spec.key_file, ocsp);
            errdefer self.destroyEntry(entry);
            const host = try self.allocator.dupe(u8, spec.host);
            new_hosts[built] = host;
            new_entries[built] = entry;
            built += 1;
        }

        var dead: [server_context.max_sites]*CredentialEntry = undefined;
        var dead_count: usize = 0;
        self.cred_lock.lock();
        for (self.site_creds[0..self.site_cred_count]) |site| {
            self.allocator.free(site.host);
            if (self.dropEntryLocked(site.entry)) {
                dead[dead_count] = site.entry;
                dead_count += 1;
            }
        }
        for (new_hosts[0..built], new_entries[0..built], 0..) |host, entry, i| {
            self.site_creds[i] = .{ .host = host, .entry = entry };
        }
        self.site_cred_count = built;
        self.cred_lock.unlock();
        for (dead[0..dead_count]) |entry| self.destroyEntry(entry);
        std.log.info("TLS 站点证书已装载 {d} 条（按 SNI 选择）", .{built});
    }

    /// 按 SNI 选择站点凭据；未命中或未提供 SNI 时回退默认凭据。
    pub fn acquireCredentialsForHost(self: *TlsEngine, host: ?[]const u8) ?*CredentialEntry {
        self.cred_lock.lock();
        defer self.cred_lock.unlock();
        if (host) |name| {
            for (self.site_creds[0..self.site_cred_count]) |site| {
                if (std.ascii.eqlIgnoreCase(site.host, name)) {
                    site.entry.refs += 1;
                    return site.entry;
                }
            }
        }
        const entry = self.credentials orelse return null;
        entry.refs += 1;
        return entry;
    }

    /// 根据配置加载证书与私钥（纯 Zig，无 OpenSSL）
    pub fn setup(self: *TlsEngine, cert_path: []const u8, key_path: []const u8, ocsp_path: ?[]const u8, port: u16, cipher_suite_name: []const u8) !void {
        return tls_handshake.setup(self, cert_path, key_path, ocsp_path, port, cipher_suite_name);
    }

    /// 判断连接是否为 TLS 连接
    pub fn isTls(self: *TlsEngine, conn_id: u64) bool {
        if (!self.enabled) return false;
        const shard = self.getShard(conn_id);
        shard.lock.lock();
        defer shard.lock.unlock();
        if (shard.conns.get(conn_id)) |conn| {
            return conn.is_tls;
        }
        return false;
    }

    /// 判断连接是否已完成 TLS 握手
    pub fn isEstablished(self: *TlsEngine, conn_id: u64) bool {
        if (!self.enabled) return false;
        const shard = self.getShard(conn_id);
        shard.lock.lock();
        defer shard.lock.unlock();
        if (shard.conns.get(conn_id)) |conn| {
            return conn.established;
        }
        return false;
    }

    /// 获取连接协商的 ALPN 应用层协议
    pub fn getAlpn(self: *TlsEngine, conn_id: u64) handshake.AlpnProtocol {
        if (!self.enabled) return .none;
        const shard = self.getShard(conn_id);
        shard.lock.lock();
        defer shard.lock.unlock();
        if (shard.conns.get(conn_id)) |conn| {
            return conn.keys.negotiated_alpn;
        }
        return .none;
    }

    pub fn isPeerClosed(self: *TlsEngine, conn_id: u64) bool {
        if (!self.enabled) return false;
        const shard = self.getShard(conn_id);
        shard.lock.lock();
        defer shard.lock.unlock();
        if (shard.conns.get(conn_id)) |conn| {
            return conn.peer_closed;
        }
        return false;
    }

    /// 获取或创建连接的 TLS 状态
    pub fn getOrCreateConn(self: *TlsEngine, shard: *TlsShard, conn_id: u64) !*TlsConn {
        if (shard.conns.getPtr(conn_id)) |ptr| {
            return ptr;
        }

        try shard.conns.put(conn_id, .{
            .state = .initial,
            .is_tls = true,
            .established = false,
            .keys = .{
                .cipher_suite = self.cipher_suite,
            },
            .rx_buffer = std.ArrayList(u8).empty,
        });

        return shard.conns.getPtr(conn_id).?;
    }

    /// 驱动 TLS 握手状态机，并发送握手响应报文
    pub fn handleHandshake(self: *TlsEngine, conn_id: u64, raw_input: []const u8, Net: anytype) !bool {
        return tls_handshake.handleHandshake(self, conn_id, raw_input, Net);
    }

    /// 解密已接收的应用层数据
    pub fn decrypt(self: *TlsEngine, conn_id: u64, raw_input: []const u8, plaintext_out: []u8, Net: anytype) !usize {
        return tls_io.decrypt(self, conn_id, raw_input, plaintext_out, Net);
    }

    /// 加密 HTTP 响应并发送；返回已消费的明文长度与是否仍有密文滞留。
    /// pending=true 时调用方保留发送状态，待 send_ready 续发；不得关闭连接。
    pub fn encryptAndSend(self: *TlsEngine, conn_id: u64, plaintext: []const u8, Net: anytype) !tls_io.SendOutcome {
        return tls_io.encryptAndSend(self, conn_id, plaintext, Net);
    }

    /// 冲刷上一轮 WouldBlock 滞留的 TLS 密文；返回 true 表示仍有滞留。
    pub fn flushPendingTx(self: *TlsEngine, conn_id: u64, Net: anytype) !bool {
        return tls_io.flushPendingTx(self, conn_id, Net);
    }

    /// 清理连接
    pub fn removeConn(self: *TlsEngine, conn_id: u64) void {
        const shard = self.getShard(conn_id);
        shard.lock.lock();
        defer shard.lock.unlock();

        if (shard.conns.fetchRemove(conn_id)) |kv| {
            var conn = kv.value;
            conn.rx_buffer.deinit(self.allocator);
            conn.early_plain.deinit(self.allocator);
            conn.tx_pending.deinit(self.allocator);
        }
    }
};

/// 指定服务上下文中的 TLS 引擎。
pub fn engineFor(server_ctx: *server_context.ServerContext) ?*TlsEngine {
    const raw = server_ctx.tls_engine orelse return null;
    return @ptrCast(@alignCast(raw));
}

pub fn setEngineFor(server_ctx: *server_context.ServerContext, engine: ?*TlsEngine) void {
    server_ctx.tls_engine = if (engine) |e| @ptrCast(e) else null;
}

/// 进程级当前 TLS 引擎（兼容入口）。
pub fn currentEngine() ?*TlsEngine {
    return engineFor(&server_context.global);
}

pub fn setEngine(engine: ?*TlsEngine) void {
    setEngineFor(&server_context.global, engine);
}

test "tls_engine: connection shard hash spreads fixed low-bit opaque tokens" {
    var engine = TlsEngine.init(std.testing.allocator);
    defer engine.deinit();
    var hits = [_]bool{false} ** NUM_SHARDS;
    for (0..256) |i| {
        const token: u64 = @as(u64, 0xFFFF_0000_0000_0000) |
            (@as(u64, 1) << 17) |
            (@as(u64, i) * 64);
        const shard = engine.getShard(token);
        const offset = @intFromPtr(shard) - @intFromPtr(&engine.shards);
        hits[offset / @sizeOf(TlsShard)] = true;
    }
    var distinct: usize = 0;
    for (hits) |hit| {
        if (hit) distinct += 1;
    }
    try std.testing.expect(distinct >= 48);
}

test "tls_engine: reloadCredentials swaps provider and keeps old on failure" {
    var engine = TlsEngine.init(std.testing.allocator);
    defer engine.deinit();
    try engine.setup("certs/server.crt", "certs/server.key", null, 8443, "aes_128_gcm");
    const first = engine.credentials orelse return error.TestUnexpectedResult;
    try engine.reloadCredentials("certs/server.crt", "certs/server.key", null);
    const second = engine.credentials orelse return error.TestUnexpectedResult;
    try std.testing.expect(second != first);

    var failed = false;
    engine.reloadCredentials("certs/does-not-exist.crt", "certs/server.key", null) catch {
        failed = true;
    };
    try std.testing.expect(failed);
    try std.testing.expectEqual(second, engine.credentials.?);
}

test "tls_engine: site credentials selected by SNI with default fallback" {
    var engine = TlsEngine.init(std.testing.allocator);
    defer engine.deinit();
    try engine.setup("certs/server.crt", "certs/server.key", null, 8443, "aes_128_gcm");

    const specs = [_]SiteCertSpec{.{
        .host = "a.example",
        .cert_file = "certs/server.crt",
        .key_file = "certs/server.key",
        .ocsp_file = "",
    }};
    try engine.setSiteCredentials(&specs);

    const default_entry = engine.credentials.?;
    const site_entry = engine.acquireCredentialsForHost("A.EXAMPLE") orelse return error.TestUnexpectedResult;
    try std.testing.expect(site_entry != default_entry);
    engine.releaseCredentials(site_entry);

    const fallback = engine.acquireCredentialsForHost("unknown.example") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(default_entry, fallback);
    engine.releaseCredentials(fallback);

    const no_sni = engine.acquireCredentialsForHost(null) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(default_entry, no_sni);
    engine.releaseCredentials(no_sni);
}
