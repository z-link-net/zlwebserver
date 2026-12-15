//! TLS 1.3 握手状态机。
// ============================================================================
// TLS 1.3 握手状态机（TLS Handshake）
//
// 自 tls_engine.zig 拆分（2026-12-05）：setup 凭据加载、ClientHello 处理、
// Client Finished 校验与 KeyUpdate 消费。入口仍由 TlsEngine 门面薄转发。
// ============================================================================
const std = @import("std");
const engine_mod = @import("tls_engine.zig");
const TlsEngine = engine_mod.TlsEngine;
const TlsConn = engine_mod.TlsConn;
const MAX_RECORD_WIRE = engine_mod.MAX_RECORD_WIRE;

const record = @import("tls_record.zig");
const handshake = @import("tls_handshake.zig");
const ContentType = handshake.ContentType;
const tls_client_auth = @import("zlcore").impl.tls_client_auth;

/// 校验单条 TLS record 能承载的证书链上限（初始化与热加载共用）。
pub fn validateProvider(provider: *@import("zlcore").quic.tls_handshake_provider.QuicTlsHandshakeProvider) !void {
    // TCP 当前在单个有界 TLS record 中发送握手。
    // EC 链沿用 7600B 保守上限；ML-DSA 叶+CA 链约 10.9KB，留出 CV/Finished 余量。
    if (provider.cert_entries) |entries| {
        if (entries.len > 20000) return error.TlsCertificateChainTooLarge;
    } else if (provider.creds.?.cert_der.len > 7600) {
        return error.TlsCertificateChainTooLarge;
    }
}

/// 根据配置加载证书与私钥（纯 Zig，无 OpenSSL）
pub fn setup(engine: *TlsEngine, cert_path: []const u8, key_path: []const u8, ocsp_path: ?[]const u8, port: u16, cipher_suite_name: []const u8) !void {
    const entry = try engine.loadCredentialEntry(cert_path, key_path, ocsp_path);
    engine.installCredentialEntry(entry);
    engine.port = port;
    engine.cipher_suite = TlsEngine.parseCipherSuite(cipher_suite_name);
    engine.enabled = true;
    std.log.info("TLS 引擎初始化成功（纯 Zig，64 分片）：监听端口 {}，加密套件 {s} (配置: {s})，证书 {s}", .{
        port,
        @tagName(engine.cipher_suite),
        cipher_suite_name,
        cert_path,
    });
}

/// 驱动 TLS 握手状态机，并发送握手响应报文
pub fn handleHandshake(engine: *TlsEngine, conn_id: u64, raw_input: []const u8, Net: anytype) !bool {
    const shard = engine.getShard(conn_id);
    shard.lock.lock();
    defer shard.lock.unlock();

    const conn = try engine.getOrCreateConn(shard, conn_id);
    if (conn.established) return true;

    // 追加输入到缓冲
    if (raw_input.len > 0) {
        try conn.rx_buffer.appendSlice(engine.allocator, raw_input);
    }

    switch (conn.state) {
        .initial => return handleInitialState(engine, conn, conn_id, Net),
        .wait_client_finished => return handleWaitClientFinished(engine, conn, conn_id),
        .established => return true,
        .closed => return error.ConnectionClosed,
        else => return false,
    }
}

/// initial 状态：解析 ClientHello、发送 ServerHello、消费记录并尝试即时完成握手。
fn handleInitialState(engine: *TlsEngine, conn: *TlsConn, conn_id: u64, Net: anytype) !bool {
    // 尝试解析 ClientHello
    if (conn.rx_buffer.items.len < 5) return false;

    const buf = conn.rx_buffer.items;
    if (buf[0] != @intFromEnum(ContentType.handshake)) {
        return false;
    }

    const record_len = std.mem.readInt(u16, buf[3..5], .big);
    // 超大记录不可能是合法 ClientHello：早裁断连，防 rx_buffer 无界增长
    if (record_len > MAX_RECORD_WIRE) return error.TlsRecordTooLarge;
    if (buf.len < 5 + record_len) return false;

    // 解析 ClientHello 并执行密钥交换
    const record_data = buf[5 .. 5 + record_len];
    try handshake.processClientHello(&conn.keys, record_data);
    conn.keys.client_auth_required = engine.clientAuthRequired();
    const entry = engine.acquireCredentialsForHost(conn.keys.sni) orelse return error.TlsCredentialsRequired;
    defer engine.releaseCredentials(entry);
    const credentials = entry.provider;
    if (!@import("zlcore").quic.tls_handshake_provider.QuicTlsHandshakeProvider.clientOffersScheme(record_data, credentials.creds.?.scheme())) return error.NoSupportedSignatureAlgorithm;

    // 构建 ServerHello + 加密握手消息
    var response_buf: [32768]u8 = undefined;
    const response_len = try handshake.buildServerHelloResponseWithChain(&conn.keys, &credentials.creds.?, credentials.cert_entries, &response_buf);

    // 发送响应
    try sendHandshakeResponse(conn_id, response_buf[0..response_len], Net);

    // 消费已处理的 ClientHello record
    const consumed = 5 + record_len;
    if (conn.rx_buffer.items.len > consumed) {
        const remaining = conn.rx_buffer.items.len - consumed;
        std.mem.copyForwards(u8, conn.rx_buffer.items[0..remaining], conn.rx_buffer.items[consumed..]);
        conn.rx_buffer.shrinkRetainingCapacity(remaining);
    } else {
        conn.rx_buffer.clearRetainingCapacity();
    }

    conn.state = .wait_client_finished;
    std.log.debug("TLS ServerHello 已发送，等待 Client Finished: conn_id={}", .{conn_id});

    // 若缓冲中已携带 Client Finished (例如 pipelined)，立即验证
    if (conn.rx_buffer.items.len >= 5) {
        if (verifyClientFinishedFor(engine, conn)) |cf_consumed| {
            const remaining = conn.rx_buffer.items.len - cf_consumed;
            if (remaining > 0) {
                std.mem.copyForwards(u8, conn.rx_buffer.items[0..remaining], conn.rx_buffer.items[cf_consumed..]);
                conn.rx_buffer.shrinkRetainingCapacity(remaining);
            } else {
                conn.rx_buffer.clearRetainingCapacity();
            }
            conn.state = .established;
            conn.established = true;
            std.log.debug("TLS 握手完成 (即时完成): conn_id={}", .{conn_id});
            return true;
        } else |_| {}
    }
    return false;
}

/// 统一入口：mTLS 下走 Certificate/CertificateVerify/Finished，否则走原 Finished 校验。
pub fn verifyClientFinishedFor(engine: *TlsEngine, conn: *TlsConn) !usize {
    if (engine.clientAuthRequired()) {
        const ca: ?[]const u8 = if (engine.clientCaFile().len > 0) engine.clientCaFile() else null;
        const io = std.Io.Threaded.global_single_threaded.io();
        return tls_client_auth.verifyClientAuthAndFinished(&conn.keys, conn.rx_buffer.items, io, engine.allocator, ca, engine.client_trust);
    }
    return handshake.verifyClientFinished(&conn.keys, conn.rx_buffer.items);
}

/// wait_client_finished 状态：验证 Client Finished 并转 established。
fn handleWaitClientFinished(engine: *TlsEngine, conn: *TlsConn, conn_id: u64) !bool {
    if (conn.rx_buffer.items.len < 5) return false;
    const cf_consumed = verifyClientFinishedFor(engine, conn) catch |err| switch (err) {
        error.IncompleteRecord, error.ExpectedEncryptedRecord => return false,
        else => {
            std.log.err("TLS 验证 Client Finished 失败 conn={}: {any}", .{ conn_id, err });
            return err;
        },
    };
    const remaining = conn.rx_buffer.items.len - cf_consumed;
    if (remaining > 0) {
        std.mem.copyForwards(u8, conn.rx_buffer.items[0..remaining], conn.rx_buffer.items[cf_consumed..]);
        conn.rx_buffer.shrinkRetainingCapacity(remaining);
    } else {
        conn.rx_buffer.clearRetainingCapacity();
    }
    conn.state = .established;
    conn.established = true;
    std.log.debug("TLS 握手完成: conn_id={}", .{conn_id});
    return true;
}

/// 分片锁内循环发送完整握手响应；短写续发，0 字节视为停滞错误。
fn sendHandshakeResponse(conn_id: u64, data: []const u8, Net: anytype) !void {
    var sent: usize = 0;
    while (sent < data.len) {
        const n = try Net.send(conn_id, data[sent..]);
        // P2-fix: 底层返回 0 字节时立即报错，避免持分片锁死循环自旋
        if (n == 0) return error.TlsSendStalled;
        sent += n;
    }
    if (comptime @hasDecl(Net, "flushPendingTxNotify")) {
        Net.flushPendingTxNotify();
    }
}

pub fn consumeRx(conn: *TlsConn, consumed: usize) void {
    const remaining = conn.rx_buffer.items.len - consumed;
    std.mem.copyForwards(u8, conn.rx_buffer.items[0..remaining], conn.rx_buffer.items[consumed..]);
    conn.rx_buffer.shrinkRetainingCapacity(remaining);
}

pub fn failConn(conn: *TlsConn) void {
    conn.peer_closed = true;
    conn.state = .closed;
    conn.established = false;
}

pub fn handleKeyUpdate(conn: *TlsConn, conn_id: u64, plaintext: []const u8, Net: anytype) !void {
    if (plaintext.len == 0 or plaintext.len > conn.post_handshake.len - conn.post_handshake_len) {
        return error.InvalidKeyUpdateLength;
    }
    @memcpy(conn.post_handshake[conn.post_handshake_len..][0..plaintext.len], plaintext);
    conn.post_handshake_len += plaintext.len;
    if (conn.post_handshake[0] != 0x18) return error.UnexpectedPostHandshake;
    if (conn.post_handshake_len >= 4 and !std.mem.eql(u8, conn.post_handshake[1..4], &.{ 0, 0, 1 })) {
        return error.InvalidKeyUpdateLength;
    }
    if (conn.post_handshake_len < 5) return;
    const request = conn.post_handshake[4];
    if (request > 1) return error.InvalidKeyUpdateRequest;
    conn.post_handshake_len = 0;
    handshake.updateApplicationRx(&conn.keys);
    if (request == 0) return;

    // 分片锁已持有，不能重入 encryptAndSend。短写只续发同一份旧 TX 密文。
    var response: [27]u8 = undefined;
    const response_len = try record.encryptTls13Record(
        conn.keys.cipher_suite,
        &conn.keys.app_tx_key,
        &conn.keys.app_tx_iv,
        conn.keys.tx_seq,
        0x16,
        &.{ 0x18, 0, 0, 1, 0 },
        &response,
    );
    var sent: usize = 0;
    while (sent < response_len) {
        const n = try Net.send(conn_id, response[sent..response_len]);
        if (n == 0) return error.TlsSendStalled;
        if (n > response_len - sent) return error.InvalidSendLength;
        sent += n;
    }
    if (comptime @hasDecl(Net, "flushPendingTxNotify")) {
        Net.flushPendingTxNotify();
    }
    // 仅下层完整接收后才切 TX epoch；任何失败由 decrypt 的 errdefer 关闭连接。
    handshake.updateApplicationTx(&conn.keys);
}
