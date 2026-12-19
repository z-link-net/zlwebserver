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
        .wait_client_finished => {
            try consumeEarlyDataRecords(engine, conn);
            return handleWaitClientFinished(engine, conn, conn_id, Net);
        },
        .established => return true,
        .closed => return error.ConnectionClosed,
        else => return false,
    }
}

/// 消费 0-RTT 早期数据记录（early traffic key 解密；不匹配则留给握手记录处理）。
fn consumeEarlyDataRecords(engine: *TlsEngine, conn: *TlsConn) !void {
    if (!conn.keys.early_data_key_ready) return;
    const key_len: usize = switch (conn.keys.cipher_suite) {
        .aes_256_gcm_sha384, .chacha20_poly1305_sha256 => 32,
        else => 16,
    };
    var scratch: [16384 + 1]u8 = undefined; // allow-hardcoded: TLS 记录明文上限
    while (true) {
        if (conn.rx_buffer.items.len < 5) return;
        const buf = conn.rx_buffer.items;
        if (buf[0] == 0x14) {
            const l = std.mem.readInt(u16, buf[3..5], .big);
            if (l > MAX_RECORD_WIRE) return error.TlsRecordTooLarge;
            if (buf.len < 5 + l) return;
            consumeRx(conn, 5 + l);
            continue;
        }
        if (buf[0] != 0x17) return;
        const rec_len = std.mem.readInt(u16, buf[3..5], .big);
        if (rec_len > MAX_RECORD_WIRE) return error.TlsRecordTooLarge;
        if (buf.len < 5 + rec_len) return;
        const dec = record.decryptTls13Record(
            conn.keys.cipher_suite,
            conn.keys.early_data_key[0..key_len],
            &conn.keys.early_data_iv,
            conn.early_rx_seq,
            buf[0 .. 5 + rec_len],
            &scratch,
        ) catch return;
        if (dec.content_type == 0x16 and dec.plaintext.len == 4 and dec.plaintext[0] == 0x05 and
            dec.plaintext[1] == 0 and dec.plaintext[2] == 0 and dec.plaintext[3] == 0)
        {
            // EndOfEarlyData 在部分客户端（OpenSSL）下以 early 密钥加密：计入 transcript 并结束早期阶段。
            if (!conn.keys.psk_early_data_accepted) return;
            conn.keys.transcript.update(dec.plaintext[0..4]);
            conn.early_rx_seq += 1;
            consumeRx(conn, 5 + rec_len);
            conn.keys.early_data_key_ready = false;
            return;
        }
        if (dec.content_type != 0x17) return;
        if (conn.keys.psk_early_data_accepted) {
            if (conn.early_plain.items.len + dec.plaintext.len > conn.keys.early_data_max) {
                return error.EarlyDataTooLarge;
            }
            try conn.early_plain.appendSlice(engine.allocator, dec.plaintext);
        }
        conn.early_rx_seq += 1;
        consumeRx(conn, 5 + rec_len);
    }
}

fn monotonicNowNs() u64 {
    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(std.os.linux.CLOCK.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

/// TLS 1.3 PSK 票据查询回调（客户端 pre_shared_key identity → 缓存条目）。
fn lookupPsk(ctx: ?*anyopaque, identity: []const u8) ?handshake.PskOffer {
    const engine: *TlsEngine = @ptrCast(@alignCast(ctx orelse return null));
    if (identity.len != 32) return null;
    const now = monotonicNowNs();
    engine.session_lock.lock();
    defer engine.session_lock.unlock();
    for (&engine.sessions) |*s| {
        if (!s.valid or s.expires_ns <= now) continue;
        if (!std.mem.eql(u8, s.id[0..32], identity)) continue;
        var offer: handshake.PskOffer = .{};
        offer.psk = s.psk;
        offer.psk_len = s.psk_len;
        offer.cipher_suite = s.cipher;
        offer.max_early_data = s.max_early_data;
        offer.ticket_age_add = s.age_add;
        offer.issued_at_ms = s.issued_ms;
        offer.accept_ctx = @ptrCast(engine);
        offer.accept_fn = &acceptPsk;
        return offer;
    }
    return null;
}

/// PSK binder 校验通过后消费票据（单次使用，严格抵御 0-RTT/会话票据重放）。
fn acceptPsk(ctx: ?*anyopaque, identity: []const u8) bool {
    const engine: *TlsEngine = @ptrCast(@alignCast(ctx orelse return false));
    if (identity.len != 32) return false;
    const now = monotonicNowNs();
    engine.session_lock.lock();
    defer engine.session_lock.unlock();
    for (&engine.sessions) |*s| {
        if (!s.valid or s.expires_ns <= now) continue;
        if (!std.mem.eql(u8, s.id[0..32], identity)) continue;
        // 单次消费：立即失效并清零密钥材料；并发第二个握手会在此失败。
        s.valid = false;
        @memset(s.psk[0..], 0);
        s.psk_len = 0;
        return true;
    }
    return false;
}

fn sendAllTlsData(conn_id: u64, data: []const u8, Net: anytype) !void {
    var sent: usize = 0;
    while (sent < data.len) {
        const n = try Net.send(conn_id, data[sent..]);
        if (n == 0) return error.TlsSendStalled;
        if (n > data.len - sent) return error.InvalidSendLength;
        sent += n;
    }
    if (comptime @hasDecl(Net, "flushPendingTxNotify")) {
        Net.flushPendingTxNotify();
    }
}

/// 握手完成后签发 NewSessionTicket：缓存 PSK 并用应用流量密钥加密发送。
pub fn issueSessionTicket(engine: *TlsEngine, conn: *TlsConn, conn_id: u64, Net: anytype) !void {
    if (!conn.keys.resumption_ready) return;
    const secure_random = @import("zlcore").utils.secure_random;
    var ticket_id: [32]u8 = undefined;
    try secure_random.getRandomBytes(&ticket_id);
    var nonce: [8]u8 = undefined;
    try secure_random.getRandomBytes(&nonce);
    var age_buf: [4]u8 = undefined;
    try secure_random.getRandomBytes(&age_buf);
    const age_add = std.mem.readInt(u32, &age_buf, .little);
    var psk: [48]u8 = undefined;
    const psk_len = handshake.deriveResumptionPsk(&conn.keys, &nonce, &psk);
    const max_early: u32 = if (engine.early_data_enabled and !engine.client_auth_required) engine.max_early_data else 0;
    const now_ns = monotonicNowNs();

    engine.session_lock.lock();
    var slot_idx: usize = 0;
    var placed = false;
    const start = engine.session_cursor % engine.sessions.len;
    var probe: usize = 0;
    while (probe < engine.sessions.len) : (probe += 1) {
        const idx = (start + probe) % engine.sessions.len;
        if (!engine.sessions[idx].valid or engine.sessions[idx].expires_ns <= now_ns) {
            slot_idx = idx;
            placed = true;
            break;
        }
    }
    if (!placed) slot_idx = start;
    const entry = &engine.sessions[slot_idx];
    entry.* = .{
        .valid = true,
        .id = ticket_id,
        .psk = psk,
        .psk_len = @intCast(psk_len),
        .cipher = conn.keys.cipher_suite,
        .expires_ns = now_ns + @as(u64, engine_session_ticket_lifetime_secs) * std.time.ns_per_s,
        .max_early_data = max_early,
        .age_add = age_add,
        .issued_ms = now_ns / std.time.ns_per_ms,
    };
    engine.session_cursor = (slot_idx + 1) % engine.sessions.len;
    engine.session_lock.unlock();

    var rec_buf: [256]u8 = undefined;
    const rec_len = try handshake.buildNewSessionTicketRecord(
        &conn.keys,
        &ticket_id,
        &nonce,
        engine_session_ticket_lifetime_secs,
        age_add,
        max_early,
        conn.keys.tx_seq,
        &rec_buf,
    );
    try sendAllTlsData(conn_id, rec_buf[0..rec_len], Net);
    conn.keys.tx_seq += 1;
}

const engine_session_ticket_lifetime_secs: u32 = engine_mod.session_ticket_lifetime_secs;

test "tls_engine: session ticket is single-use and rejects replay" {
    const testing = std.testing;
    var engine = TlsEngine.init(testing.allocator);
    defer engine.deinit();
    var ticket_id: [32]u8 = undefined;
    for (&ticket_id, 0..) |*b, i| b.* = @intCast((i * 7 + 3) & 0xff);
    engine.sessions[0] = .{
        .valid = true,
        .id = ticket_id,
        .psk = [_]u8{0x5a} ** 48,
        .psk_len = 32,
        .expires_ns = monotonicNowNs() + 60 * std.time.ns_per_s,
        .max_early_data = 4096, // allow-hardcoded: 测试用 0-RTT 上限
    };
    const offer = lookupPsk(@ptrCast(&engine), &ticket_id) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u32, 4096), offer.max_early_data); // allow-hardcoded: 测试用 0-RTT 上限
    const accept = offer.accept_fn orelse return error.TestUnexpectedResult;
    try testing.expect(accept(offer.accept_ctx, &ticket_id));
    // 重放：第二次 lookup 命中不到，强制 accept 也返回 false。
    try testing.expect(lookupPsk(@ptrCast(&engine), &ticket_id) == null);
    try testing.expect(!accept(offer.accept_ctx, &ticket_id));
    // 未知/过期票据同样拒绝。
    var unknown: [32]u8 = [_]u8{0xaa} ** 32;
    try testing.expect(lookupPsk(@ptrCast(&engine), &unknown) == null);
    engine.sessions[1] = .{
        .valid = true,
        .id = unknown,
        .psk = [_]u8{0x11} ** 48,
        .psk_len = 32,
        .expires_ns = monotonicNowNs() -| 1,
    };
    try testing.expect(lookupPsk(@ptrCast(&engine), &unknown) == null);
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

    // 解析 ClientHello 并执行密钥交换（先注入 mTLS 要求与 PSK 票据查询回调）
    const record_data = buf[5 .. 5 + record_len];
    conn.keys.client_auth_required = engine.clientAuthRequired();
    conn.keys.psk_resolver = &lookupPsk;
    conn.keys.psk_ctx = engine;
    try handshake.processClientHello(&conn.keys, record_data);
    const entry = engine.acquireCredentialsForHost(conn.keys.sni) orelse return error.TlsCredentialsRequired;
    defer engine.releaseCredentials(entry);
    const credentials = entry.provider;
    if (!conn.keys.using_psk and !@import("zlcore").quic.tls_handshake_provider.QuicTlsHandshakeProvider.clientOffersScheme(record_data, credentials.creds.?.scheme())) return error.NoSupportedSignatureAlgorithm;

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
    // ClientHello 后可能紧跟 0-RTT 早期数据记录：先按 early key 消费。
    try consumeEarlyDataRecords(engine, conn);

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
            try issueSessionTicket(engine, conn, conn_id, Net);
            std.log.debug("TLS 握手完成 (即时完成): conn_id={}", .{conn_id});
            return true;
        } else |_| {}
    }
    return false;
}

/// 统一入口：mTLS 下走 Certificate/CertificateVerify/Finished，否则走原 Finished 校验。
pub fn verifyClientFinishedFor(engine: *TlsEngine, conn: *TlsConn) !usize {
    if (engine.clientAuthRequired()) {
        if (engine.clientCaFile().len == 0 or engine.client_trust == null) return error.ClientAuthNotConfigured;
        const io = std.Io.Threaded.global_single_threaded.io();
        return tls_client_auth.verifyClientAuthAndFinished(&conn.keys, conn.rx_buffer.items, io, engine.allocator, engine.clientCaFile(), engine.client_trust);
    }
    return handshake.verifyClientFinished(&conn.keys, conn.rx_buffer.items);
}

/// wait_client_finished 状态：验证 Client Finished 并转 established。
fn handleWaitClientFinished(engine: *TlsEngine, conn: *TlsConn, conn_id: u64, Net: anytype) !bool {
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
    try issueSessionTicket(engine, conn, conn_id, Net);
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
