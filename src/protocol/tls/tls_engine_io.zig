//! TLS 1.3 记录层收发。
// ============================================================================
// TLS 1.3 记录层收发（TLS Record I/O）
//
// 自 tls_engine.zig 拆分（2026-12-05）：应用数据解密（含 KeyUpdate 分派与
// 背压语义）与响应加密分片发送。入口仍由 TlsEngine 门面薄转发。
// ============================================================================
const std = @import("std");
const engine_mod = @import("tls_engine.zig");
const TlsEngine = engine_mod.TlsEngine;
const TlsConn = engine_mod.TlsConn;
const MAX_RECORD_WIRE = engine_mod.MAX_RECORD_WIRE;

const record = @import("tls_record.zig");
const handshake = @import("tls_handshake.zig");
const ContentType = handshake.ContentType;
const tls_handshake = @import("tls_engine_handshake.zig");

/// 解密已接收的应用层数据
pub fn decrypt(engine: *TlsEngine, conn_id: u64, raw_input: []const u8, plaintext_out: []u8, Net: anytype) !usize {
    const shard = engine.getShard(conn_id);
    shard.lock.lock();
    defer shard.lock.unlock();

    const conn = shard.conns.getPtr(conn_id) orelse return error.NotTlsConn;
    if (conn.peer_closed or conn.state == .closed) return error.ConnectionClosed;
    if (!conn.established) return error.NotConnected;
    errdefer tls_handshake.failConn(conn);

    if (raw_input.len > 0) {
        try conn.rx_buffer.appendSlice(engine.allocator, raw_input);
    }

    var total_read: usize = 0;
    // 0-RTT：先交付握手期间已解出的早期明文，再处理后续应用记录。
    if (conn.early_plain.items.len > 0) {
        const n = @min(conn.early_plain.items.len, plaintext_out.len);
        if (n == 0) return 0;
        @memcpy(plaintext_out[0..n], conn.early_plain.items[0..n]);
        const rest = conn.early_plain.items.len - n;
        if (rest > 0) {
            std.mem.copyForwards(u8, conn.early_plain.items[0..rest], conn.early_plain.items[n..]);
            conn.early_plain.items.len = rest;
        } else {
            conn.early_plain.clearRetainingCapacity();
        }
        total_read = n;
        if (total_read == plaintext_out.len) return total_read;
    }

    // 独立 scratch 先认证/分类；输出暂满时仍可处理 KeyUpdate，但不消费应用 record。
    var scratch: [16384]u8 = undefined;
    while (conn.rx_buffer.items.len >= 5) {
        const buf = conn.rx_buffer.items;
        const record_len = std.mem.readInt(u16, buf[3..5], .big);
        // 入向记录超 RFC 上限 → fail-closed 断连（旧实现照单全收并等待填满）
        if (record_len > MAX_RECORD_WIRE) {
            conn.peer_closed = true;
            return error.TlsRecordTooLarge;
        }
        if (buf.len < 5 + record_len) break;

        const content_type = buf[0];

        if (content_type == @intFromEnum(ContentType.change_cipher_spec)) {
            if (conn.post_handshake_len != 0) return error.InterleavedPostHandshake;
            // 忽略 TLS 1.3 中间件兼容模式的 ChangeCipherSpec (0x14)
            const consumed = 5 + record_len;
            const remaining = conn.rx_buffer.items.len - consumed;
            std.mem.copyForwards(u8, conn.rx_buffer.items[0..remaining], conn.rx_buffer.items[consumed..]);
            conn.rx_buffer.shrinkRetainingCapacity(remaining);
            continue;
        }

        if (!conn.keys.client_finished_processed and content_type == @intFromEnum(ContentType.application_data)) {
            // 兜底：若 Client Finished 混入 decrypt，直接验证并消费
            if (tls_handshake.verifyClientFinishedFor(engine, conn)) |cf_consumed| {
                const remaining = conn.rx_buffer.items.len - cf_consumed;
                std.mem.copyForwards(u8, conn.rx_buffer.items[0..remaining], conn.rx_buffer.items[cf_consumed..]);
                conn.rx_buffer.shrinkRetainingCapacity(remaining);
                continue;
            } else |_| {}
        }

        if (content_type != @intFromEnum(ContentType.application_data)) return error.UnexpectedRecordType;
        const decrypted = try record.decryptTls13RecordCtx(
            &conn.rx_key_ctx,
            conn.keys.cipher_suite,
            &conn.keys.app_rx_key,
            &conn.keys.app_rx_iv,
            conn.keys.rx_seq,
            buf[0 .. 5 + record_len],
            &scratch,
        );
        if (conn.post_handshake_len != 0 and decrypted.content_type != 0x16) {
            return error.InterleavedPostHandshake;
        }
        if (decrypted.content_type == 0x17 and decrypted.plaintext.len > plaintext_out.len - total_read) {
            // 背压不消费密文、不推进序号，下轮仍以同一 epoch/seq 认证。
            break;
        }
        conn.keys.rx_seq += 1;
        tls_handshake.consumeRx(conn, 5 + record_len);
        switch (decrypted.content_type) {
            0x16 => try tls_handshake.handleKeyUpdate(conn, conn_id, decrypted.plaintext, Net),
            0x17 => {
                @memcpy(plaintext_out[total_read..][0..decrypted.plaintext.len], decrypted.plaintext);
                total_read += decrypted.plaintext.len;
            },
            0x15 => {
                tls_handshake.failConn(conn);
                if (total_read > 0) return total_read;
                if (decrypted.plaintext.len == 2 and decrypted.plaintext[1] == 0) return error.PeerClosed;
                return error.TlsAlertReceived;
            },
            else => return error.UnexpectedRecordType,
        }
    }

    // 刷新可能由解密触发的回复报文
    if (comptime @hasDecl(Net, "flushPendingTxNotify")) {
        Net.flushPendingTxNotify();
    }

    return total_read;
}

/// 加密 HTTP 响应并发送；返回已消费明文长度与是否仍有密文滞留。
///
/// 底层 Net.send 是部分写/WouldBlock 契约：单条 TLS record 可能只写出前缀，
/// 剩余密文必须暂存到连接内，待 send_ready 先冲刷，绝不能在 WouldBlock 时
/// 丢弃 record 或关闭连接。
pub const SendOutcome = struct {
    consumed: usize = 0,
    pending: bool = false,
};

fn flushPendingCiphertextLocked(
    engine: *TlsEngine,
    conn: *TlsConn,
    conn_id: u64,
    Net: anytype,
) !bool {
    if (conn.tx_pending.items.len == 0) return false;
    var sent: usize = 0;
    while (sent < conn.tx_pending.items.len) {
        const n = Net.send(conn_id, conn.tx_pending.items[sent..]) catch |err| switch (err) {
            error.WouldBlock => break,
            else => return err,
        };
        if (n == 0) return error.TlsSendStalled;
        if (n > conn.tx_pending.items.len - sent) return error.InvalidSendLength;
        sent += n;
    }
    if (sent > 0) {
        const remaining = conn.tx_pending.items.len - sent;
        if (remaining > 0) {
            std.mem.copyForwards(u8, conn.tx_pending.items[0..remaining], conn.tx_pending.items[sent..]);
        }
        conn.tx_pending.shrinkRetainingCapacity(remaining);
    }
    _ = engine;
    return conn.tx_pending.items.len != 0;
}

fn flushNotify(comptime Net: type) void {
    if (comptime @hasDecl(Net, "flushPendingTxNotify")) {
        Net.flushPendingTxNotify();
    }
}

/// send_ready 重入：只冲刷滞留密文，不生成新 record。
pub fn flushPendingTx(engine: *TlsEngine, conn_id: u64, Net: anytype) !bool {
    const shard = engine.getShard(conn_id);
    shard.lock.lock();
    defer shard.lock.unlock();

    const conn = shard.conns.getPtr(conn_id) orelse return error.NotTlsConn;
    if (conn.peer_closed or conn.state == .closed) return error.ConnectionClosed;
    errdefer tls_handshake.failConn(conn);

    const still_pending = try flushPendingCiphertextLocked(engine, conn, conn_id, Net);
    if (!still_pending) flushNotify(Net);
    return still_pending;
}

pub fn encryptAndSend(engine: *TlsEngine, conn_id: u64, plaintext: []const u8, Net: anytype) !SendOutcome {
    const shard = engine.getShard(conn_id);
    shard.lock.lock();
    defer shard.lock.unlock();

    const conn = shard.conns.getPtr(conn_id) orelse return error.NotTlsConn;
    if (conn.peer_closed or conn.state == .closed) return error.ConnectionClosed;
    if (!conn.established) return error.NotConnected;
    errdefer tls_handshake.failConn(conn);

    if (try flushPendingCiphertextLocked(engine, conn, conn_id, Net)) {
        flushNotify(Net);
        return .{ .pending = true };
    }
    if (plaintext.len == 0) {
        flushNotify(Net);
        return .{};
    }

    // 加密: 按 TLS 记录上限(16384B)分片，逐条 record 加密并发送。
    // P1-fix: 原实现把整段 plaintext 一次性交给固定 record_buf，明文 >16384B 时
    // encryptRecord 因超出单记录容量返回错误，导致大 HTTPS 响应被截断、连接中断。
    const MAX_RECORD_PLAIN: usize = 16384;
    var record_buf: [16384 + 256]u8 = undefined;
    var consumed: usize = 0;
    var pos: usize = 0;
    while (pos < plaintext.len) {
        const chunk = plaintext[pos..@min(pos + MAX_RECORD_PLAIN, plaintext.len)];
        const seq = conn.keys.tx_seq;
        const ciphertext_len = try record.encryptRecordCtx(
            &conn.tx_key_ctx,
            conn.keys.cipher_suite,
            &conn.keys.app_tx_key,
            &conn.keys.app_tx_iv,
            seq,
            chunk,
            &record_buf,
            5, // 跳过 record header
        );
        conn.keys.tx_seq += 1;

        // 记录头
        record_buf[0] = @intFromEnum(ContentType.application_data);
        std.mem.writeInt(u16, record_buf[1..3], 0x0303, .big);
        std.mem.writeInt(u16, record_buf[3..5], @intCast(ciphertext_len), .big);

        const total_len = 5 + ciphertext_len;
        var sent: usize = 0;
        while (sent < total_len) {
            const n = Net.send(conn_id, record_buf[sent..total_len]) catch |err| switch (err) {
                error.WouldBlock => {
                    try conn.tx_pending.appendSlice(engine.allocator, record_buf[sent..total_len]);
                    consumed += chunk.len;
                    pos += chunk.len;
                    flushNotify(Net);
                    return .{ .consumed = consumed, .pending = true };
                },
                else => return err,
            };
            // P2-fix: 底层返回 0 字节（异常/半关闭）时立即报错，避免死循环自旋并持锁空转
            if (n == 0) return error.TlsSendStalled;
            if (n > total_len - sent) return error.InvalidSendLength;
            sent += n;
        }
        consumed += chunk.len;
        pos += chunk.len;
    }
    flushNotify(Net);
    return .{ .consumed = consumed, .pending = false };
}
