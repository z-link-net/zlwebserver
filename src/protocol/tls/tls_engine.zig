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

const CipherSuite = record.CipherSuite;
const HandshakeState = handshake.HandshakeState;
const HandshakeKeys = handshake.HandshakeKeys;

const tls_handshake = @import("tls_engine_handshake.zig");
const tls_io = @import("tls_engine_io.zig");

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
};

pub const NUM_SHARDS = 64;

/// 入向单条 TLS record 允许的最大负载：RFC 8446 §5.2 明文上限 2^14，
/// 兼容记录（legacy version record）额外留 2048B 裕量。超限即协议违例。
pub const MAX_RECORD_WIRE: u16 = 16384 + 2048;

pub const TlsShard = struct {
    lock: Mutex = .{},
    conns: std.AutoHashMap(u64, TlsConn),
};

pub const TlsEngine = struct {
    allocator: std.mem.Allocator,
    enabled: bool = false,
    port: u16 = config_types.default_https_port,
    cipher_suite: CipherSuite = .aes_128_gcm_sha256,
    shards: [NUM_SHARDS]TlsShard = undefined,

    // 不可变的已验证凭据在所有 worker 线程停止前保持存活。
    credentials: ?*@import("zlcore").quic.tls_handshake_provider.QuicTlsHandshakeProvider = null,

    pub fn parseCipherSuite(name: []const u8) CipherSuite {
        if (std.ascii.eqlIgnoreCase(name, "aes_256_gcm") or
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
            return .aes_128_gcm_sha256;
        }
    }

    pub fn init(allocator: std.mem.Allocator) TlsEngine {
        var engine: TlsEngine = .{
            .allocator = allocator,
            .enabled = false,
            .port = config_types.default_https_port,
            .cipher_suite = .aes_128_gcm_sha256,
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
            }
            shard.conns.deinit();
        }

        if (self.credentials) |p| p.destroy();
    }

    pub inline fn getShard(self: *TlsEngine, conn_id: u64) *TlsShard {
        const h = conn_id ^ (conn_id >> 16);
        return &self.shards[h & (NUM_SHARDS - 1)];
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

    /// 加密 HTTP 响应并发送
    pub fn encryptAndSend(self: *TlsEngine, conn_id: u64, plaintext: []const u8, Net: anytype) !void {
        return tls_io.encryptAndSend(self, conn_id, plaintext, Net);
    }

    /// 清理连接
    pub fn removeConn(self: *TlsEngine, conn_id: u64) void {
        const shard = self.getShard(conn_id);
        shard.lock.lock();
        defer shard.lock.unlock();

        if (shard.conns.fetchRemove(conn_id)) |kv| {
            var conn = kv.value;
            conn.rx_buffer.deinit(self.allocator);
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
