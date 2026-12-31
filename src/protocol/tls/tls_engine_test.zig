//! TLS 引擎单元测试。
// ============================================================================
// TLS 引擎单元测试（TLS Engine Tests）
//
// 自 tls_engine.zig 拆分（2026-12-05）：覆盖 KeyUpdate 纪元推进、跨 record
// 碎片、背压与发送错误 fail-closed，以及 init/生命周期与套件别名解析。
// ============================================================================
const std = @import("std");
const engine_mod = @import("tls_engine.zig");
const TlsEngine = engine_mod.TlsEngine;
const TlsConn = engine_mod.TlsConn;
const record = @import("tls_record.zig");
const handshake = @import("tls_handshake.zig");
const CipherSuite = record.CipherSuite;
const HandshakeKeys = handshake.HandshakeKeys;

test "tls_engine: KeyUpdate request0 resets RX epoch instead of ignoring handshake" {
    var engine = TlsEngine.init(std.testing.allocator);
    defer engine.deinit();
    const conn = try engine.getOrCreateConn(engine.getShard(7), 7);
    conn.established = true;
    conn.state = .established;
    conn.keys.client_finished_processed = true;
    conn.keys.rx_seq = 3;
    var wire: [64]u8 = undefined;
    const wire_len = try @import("zlcore").impl.tls_record.encryptTls13Record(
        conn.keys.cipher_suite,
        &conn.keys.app_rx_key,
        &conn.keys.app_rx_iv,
        conn.keys.rx_seq,
        0x16,
        &.{ 0x18, 0, 0, 1, 0 },
        &wire,
    );
    const NoSend = struct {
        pub fn send(_: u64, _: []const u8) !usize {
            return error.UnexpectedKeyUpdateResponse;
        }
    };
    var out: [64]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), try engine.decrypt(7, wire[0..wire_len], &out, NoSend));
    try std.testing.expectEqual(@as(u64, 0), conn.keys.rx_seq);
    try std.testing.expectEqual(@as(u64, 0), conn.keys.tx_seq);
    try std.testing.expectEqual(@as(usize, 0), conn.rx_buffer.items.len);
}

const KeyUpdateTestNet = struct {
    var wire: [512]u8 = undefined;
    var len: usize = 0;
    var calls: usize = 0;
    var limit: usize = 512;
    var fail_after: usize = 0;
    var failure: enum { none, zero, would_block, broken } = .none;

    fn reset() void {
        len = 0;
        calls = 0;
        limit = 512;
        fail_after = 0;
        failure = .none;
    }

    pub fn send(_: u64, data: []const u8) !usize {
        calls += 1;
        if (len >= fail_after) switch (failure) {
            .none => {},
            .zero => return 0,
            .would_block => return error.WouldBlock,
            .broken => return error.BrokenPipe,
        };
        const n = @min(limit, data.len);
        if (n > wire.len - len) return error.TestBufferFull;
        @memcpy(wire[len..][0..n], data[0..n]);
        len += n;
        return n;
    }
};

fn keyUpdateTestConn(engine: *TlsEngine, suite: CipherSuite) !*TlsConn {
    const conn = try engine.getOrCreateConn(engine.getShard(7), 7);
    conn.established = true;
    conn.state = .established;
    conn.keys.client_finished_processed = true;
    conn.keys.cipher_suite = suite;
    for (&conn.keys.app_rx_secret, &conn.keys.app_tx_secret, 0..) |*rx, *tx, i| {
        rx.* = @intCast(i);
        tx.* = @intCast(i + 48);
    }
    handshake.updateApplicationRx(&conn.keys);
    handshake.updateApplicationTx(&conn.keys);
    conn.keys.rx_seq = 5;
    conn.keys.tx_seq = 9;
    KeyUpdateTestNet.reset();
    return conn;
}

fn keyUpdateTestRecord(keys: *const HandshakeKeys, seq: u64, inner_type: u8, plaintext: []const u8, out: []u8) !usize {
    return record.encryptTls13Record(keys.cipher_suite, &keys.app_rx_key, &keys.app_rx_iv, seq, inner_type, plaintext, out);
}

test "tls_engine: KeyUpdate response uses old TX then new epoch and request0 never responds" {
    for ([_]CipherSuite{ .aes_128_gcm_sha256, .aes_256_gcm_sha384, .chacha20_poly1305_sha256 }) |suite| {
        var engine = TlsEngine.init(std.testing.allocator);
        defer engine.deinit();
        const conn = try keyUpdateTestConn(&engine, suite);
        const old = conn.keys;
        var next = old;
        handshake.updateApplicationRx(&next);
        handshake.updateApplicationTx(&next);
        var wire: [256]u8 = undefined;
        const ku_len = try keyUpdateTestRecord(&old, old.rx_seq, 0x16, &.{ 0x18, 0, 0, 1, 1 }, &wire);
        const app_len = try keyUpdateTestRecord(&next, 0, 0x17, "client", wire[ku_len..]);
        KeyUpdateTestNet.limit = 3;
        var out: [64]u8 = undefined;
        const n = try engine.decrypt(7, wire[0 .. ku_len + app_len], &out, KeyUpdateTestNet);
        try std.testing.expectEqualStrings("client", out[0..n]);
        try std.testing.expectEqual(@as(u64, 1), conn.keys.rx_seq);
        try std.testing.expectEqual(@as(u64, 0), conn.keys.tx_seq);
        try std.testing.expectEqualSlices(u8, &next.app_tx_key, &conn.keys.app_tx_key);
        try std.testing.expectEqual(@as(usize, 9), KeyUpdateTestNet.calls);
        const response_len = KeyUpdateTestNet.len;
        const response = try record.decryptTls13Record(suite, &old.app_tx_key, &old.app_tx_iv, old.tx_seq, KeyUpdateTestNet.wire[0..response_len], &out);
        try std.testing.expectEqual(@as(u8, 0x16), response.content_type);
        try std.testing.expectEqualSlices(u8, &.{ 0x18, 0, 0, 1, 0 }, response.plaintext);
        try std.testing.expectError(error.DecryptFailed, record.decryptTls13Record(suite, &next.app_tx_key, &next.app_tx_iv, 0, KeyUpdateTestNet.wire[0..response_len], &out));
        _ = try engine.encryptAndSend(7, "server", KeyUpdateTestNet);
        const app = try record.decryptTls13Record(suite, &next.app_tx_key, &next.app_tx_iv, 0, KeyUpdateTestNet.wire[response_len..KeyUpdateTestNet.len], &out);
        try std.testing.expectEqualStrings("server", app.plaintext);
        try std.testing.expectError(error.DecryptFailed, record.decryptTls13Record(suite, &old.app_tx_key, &old.app_tx_iv, 0, KeyUpdateTestNet.wire[response_len..KeyUpdateTestNet.len], &out));
        // 对端后续 request0 只推进 RX，不能触发响应循环，也不能改 TX。
        const sent_len = KeyUpdateTestNet.len;
        const ku0_len = try keyUpdateTestRecord(&next, 1, 0x16, &.{ 0x18, 0, 0, 1, 0 }, &wire);
        try std.testing.expectEqual(@as(usize, 0), try engine.decrypt(7, wire[0..ku0_len], &out, KeyUpdateTestNet));
        try std.testing.expectEqual(sent_len, KeyUpdateTestNet.len);
        try std.testing.expectEqual(@as(u64, 0), conn.keys.rx_seq);
        try std.testing.expectEqual(@as(u64, 1), conn.keys.tx_seq);
        handshake.updateApplicationRx(&next);
        try std.testing.expectEqualSlices(u8, &next.app_rx_secret, &conn.keys.app_rx_secret);
    }
}

test "tls_engine: KeyUpdate TCP and cross-record fragments with no application output space" {
    const message = [_]u8{ 0x18, 0, 0, 1, 0 };
    for (1..message.len) |split| {
        var engine = TlsEngine.init(std.testing.allocator);
        defer engine.deinit();
        const conn = try keyUpdateTestConn(&engine, .aes_128_gcm_sha256);
        var expected = conn.keys;
        handshake.updateApplicationRx(&expected);
        var wire: [128]u8 = undefined;
        const first_len = try keyUpdateTestRecord(&conn.keys, 5, 0x16, message[0..split], &wire);
        const last_len = try keyUpdateTestRecord(&conn.keys, 6, 0x16, message[split..], wire[first_len..]);
        for (0..first_len) |i| {
            try std.testing.expectEqual(@as(usize, 0), try engine.decrypt(7, wire[i..][0..1], &.{}, KeyUpdateTestNet));
        }
        try std.testing.expectEqual(split, conn.post_handshake_len);
        try std.testing.expectEqual(@as(u64, 6), conn.keys.rx_seq);
        for (first_len..first_len + last_len) |i| {
            try std.testing.expectEqual(@as(usize, 0), try engine.decrypt(7, wire[i..][0..1], &.{}, KeyUpdateTestNet));
        }
        try std.testing.expectEqual(@as(usize, 0), conn.post_handshake_len);
        try std.testing.expectEqual(@as(u64, 0), conn.keys.rx_seq);
        try std.testing.expectEqualSlices(u8, &expected.app_rx_key, &conn.keys.app_rx_key);
        try std.testing.expectEqual(@as(usize, 0), KeyUpdateTestNet.len);
    }
}

test "tls_engine: KeyUpdate malformed messages and interleaved application data fail closed" {
    const cases = [_]struct { message: []const u8, err: anyerror }{
        .{ .message = &.{ 4, 0, 0, 1, 0 }, .err = error.UnexpectedPostHandshake },
        .{ .message = &.{ 0x18, 0, 0, 0 }, .err = error.InvalidKeyUpdateLength },
        .{ .message = &.{ 0x18, 0, 0, 2 }, .err = error.InvalidKeyUpdateLength },
        .{ .message = &.{ 0x18, 1, 0, 1 }, .err = error.InvalidKeyUpdateLength },
        .{ .message = &.{ 0x18, 0, 0, 1, 2 }, .err = error.InvalidKeyUpdateRequest },
        .{ .message = &.{ 0x18, 0, 0, 1, 0, 0 }, .err = error.InvalidKeyUpdateLength },
        .{ .message = &.{ 0x18, 0, 0, 1, 0, 0x18, 0, 0, 1, 0 }, .err = error.InvalidKeyUpdateLength },
        .{ .message = &.{}, .err = error.InvalidKeyUpdateLength },
    };
    for (cases) |case| {
        var engine = TlsEngine.init(std.testing.allocator);
        defer engine.deinit();
        const conn = try keyUpdateTestConn(&engine, .aes_128_gcm_sha256);
        var wire: [128]u8 = undefined;
        const n = try keyUpdateTestRecord(&conn.keys, 5, 0x16, case.message, &wire);
        try std.testing.expectError(case.err, engine.decrypt(7, wire[0..n], &.{}, KeyUpdateTestNet));
        try std.testing.expect(conn.peer_closed and !conn.established and conn.state == .closed);
        try std.testing.expectError(error.ConnectionClosed, engine.encryptAndSend(7, "forbidden", KeyUpdateTestNet));
    }
    for ([_]u8{ 0x17, 0x15, 0x14 }) |inner_type| {
        var engine = TlsEngine.init(std.testing.allocator);
        defer engine.deinit();
        const conn = try keyUpdateTestConn(&engine, .aes_128_gcm_sha256);
        var wire: [128]u8 = undefined;
        const first_len = try keyUpdateTestRecord(&conn.keys, 5, 0x16, &.{ 0x18, 0 }, &wire);
        const next_len = try keyUpdateTestRecord(&conn.keys, 6, inner_type, &.{}, wire[first_len..]);
        try std.testing.expectError(error.InterleavedPostHandshake, engine.decrypt(7, wire[0 .. first_len + next_len], &.{}, KeyUpdateTestNet));
        try std.testing.expect(conn.peer_closed);
    }
}

test "tls_engine: KeyUpdate same batch and output backpressure preserve epoch record and sequence" {
    var engine = TlsEngine.init(std.testing.allocator);
    defer engine.deinit();
    const conn = try keyUpdateTestConn(&engine, .aes_256_gcm_sha384);
    const old = conn.keys;
    var next = old;
    handshake.updateApplicationRx(&next);
    var wire: [256]u8 = undefined;
    const first_len = try keyUpdateTestRecord(&old, 5, 0x17, "old", &wire);
    const ku_len = try keyUpdateTestRecord(&old, 6, 0x16, &.{ 0x18, 0, 0, 1, 0 }, wire[first_len..]);
    const app_len = try keyUpdateTestRecord(&next, 0, 0x17, "new epoch", wire[first_len + ku_len ..]);
    const total_len = first_len + ku_len + app_len;
    var out: [64]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), try engine.decrypt(7, wire[0..total_len], &.{}, KeyUpdateTestNet));
    try std.testing.expectEqual(@as(u64, 5), conn.keys.rx_seq);
    try std.testing.expectEqualSlices(u8, wire[0..total_len], conn.rx_buffer.items);
    try std.testing.expectEqual(@as(usize, 3), try engine.decrypt(7, &.{}, out[0..3], KeyUpdateTestNet));
    try std.testing.expectEqualStrings("old", out[0..3]);
    try std.testing.expectEqual(@as(u64, 0), conn.keys.rx_seq);
    try std.testing.expectEqualSlices(u8, wire[first_len + ku_len .. total_len], conn.rx_buffer.items);
    try std.testing.expectEqual(@as(usize, 0), try engine.decrypt(7, &.{}, out[0..1], KeyUpdateTestNet));
    try std.testing.expectEqual(@as(u64, 0), conn.keys.rx_seq);
    const n = try engine.decrypt(7, &.{}, &out, KeyUpdateTestNet);
    try std.testing.expectEqualStrings("new epoch", out[0..n]);
    try std.testing.expectEqual(@as(u64, 1), conn.keys.rx_seq);
    try std.testing.expectEqual(@as(usize, 0), conn.rx_buffer.items.len);
    try std.testing.expectError(error.DecryptFailed, record.decryptTls13Record(old.cipher_suite, &old.app_rx_key, &old.app_rx_iv, 0, wire[first_len + ku_len .. total_len], &out));
}

test "tls_engine: KeyUpdate zero WouldBlock and send errors forbid later application writes" {
    for (0..2) |partial| {
        for ([_]@TypeOf(KeyUpdateTestNet.failure){ .zero, .would_block, .broken }) |failure| {
            var engine = TlsEngine.init(std.testing.allocator);
            defer engine.deinit();
            const conn = try keyUpdateTestConn(&engine, .aes_128_gcm_sha256);
            const old = conn.keys;
            KeyUpdateTestNet.limit = 3;
            KeyUpdateTestNet.fail_after = partial * 3;
            KeyUpdateTestNet.failure = failure;
            var wire: [128]u8 = undefined;
            const ku_len = try keyUpdateTestRecord(&old, 5, 0x16, &.{ 0x18, 0, 0, 1, 1 }, &wire);
            const expected_error = switch (failure) {
                .zero => error.TlsSendStalled,
                .would_block => error.WouldBlock,
                else => error.BrokenPipe,
            };
            try std.testing.expectError(expected_error, engine.decrypt(7, wire[0..ku_len], &.{}, KeyUpdateTestNet));
            try std.testing.expect(conn.peer_closed and conn.state == .closed and !conn.established);
            try std.testing.expectEqual(partial * 3, KeyUpdateTestNet.len);
            try std.testing.expectEqual(old.tx_seq, conn.keys.tx_seq);
            try std.testing.expectEqualSlices(u8, &old.app_tx_secret, &conn.keys.app_tx_secret);
            const calls = KeyUpdateTestNet.calls;
            try std.testing.expectError(error.ConnectionClosed, engine.encryptAndSend(7, "forbidden", KeyUpdateTestNet));
            try std.testing.expectError(error.ConnectionClosed, engine.decrypt(7, &.{}, &.{}, KeyUpdateTestNet));
            try std.testing.expectEqual(calls, KeyUpdateTestNet.calls);
        }
    }
}

test "tls_engine: encryptAndSend buffers partial record across WouldBlock" {
    var engine = TlsEngine.init(std.testing.allocator);
    defer engine.deinit();
    const conn = try keyUpdateTestConn(&engine, .aes_128_gcm_sha256);
    const old = conn.keys;
    KeyUpdateTestNet.reset();
    KeyUpdateTestNet.limit = 7;
    KeyUpdateTestNet.fail_after = 14;
    KeyUpdateTestNet.failure = .would_block;

    const first = try engine.encryptAndSend(7, "hello", KeyUpdateTestNet);
    try std.testing.expect(first.pending);
    try std.testing.expectEqual(@as(usize, 5), first.consumed);
    try std.testing.expect(KeyUpdateTestNet.len > 0);

    // 滞留密文未冲刷前，新明文不得抢跑加密或消费。
    const blocked = try engine.encryptAndSend(7, "again", KeyUpdateTestNet);
    try std.testing.expect(blocked.pending);
    try std.testing.expectEqual(@as(usize, 0), blocked.consumed);
    try std.testing.expectEqual(old.tx_seq + 1, conn.keys.tx_seq);

    KeyUpdateTestNet.fail_after = 1024;
    try std.testing.expect(!(try engine.flushPendingTx(7, KeyUpdateTestNet)));
    const total_len = KeyUpdateTestNet.len;
    var out: [128]u8 = undefined;
    const decrypted = try record.decryptTls13Record(
        old.cipher_suite,
        &old.app_tx_key,
        &old.app_tx_iv,
        old.tx_seq,
        KeyUpdateTestNet.wire[0..total_len],
        &out,
    );
    try std.testing.expectEqual(@as(u8, 0x17), decrypted.content_type);
    try std.testing.expectEqualStrings("hello", decrypted.plaintext);
}

test "tls_engine: TlsEngine init and conn lifecycle" {
    var engine = TlsEngine.init(std.testing.allocator);
    defer engine.deinit();

    // 不调用 setup（需要真实证书文件），仅测试 init/lifecycle
    try std.testing.expect(!engine.enabled);

    // 手动创建连接测试
    engine.enabled = true; // isTls requires enabled flag
    const shard = engine.getShard(1001);
    try shard.conns.put(1001, .{
        .state = .initial,
        .is_tls = true,
        .established = false,
        .rx_buffer = std.ArrayList(u8).empty,
    });

    try std.testing.expect(engine.isTls(1001));
    try std.testing.expect(!engine.isEstablished(1001));

    engine.removeConn(1001);
    try std.testing.expect(!engine.isTls(1001));
}

test "tls_engine: TlsEngine parseCipherSuite" {
    try std.testing.expectEqual(CipherSuite.aes_128_gcm_sha256, TlsEngine.parseCipherSuite("aes_128_gcm"));
    try std.testing.expectEqual(CipherSuite.mlkem768_x25519_sha256, TlsEngine.parseCipherSuite("unknown_fallback"));
    try std.testing.expectEqual(CipherSuite.aes_256_gcm_sha384, TlsEngine.parseCipherSuite("aes_256_gcm"));
    try std.testing.expectEqual(CipherSuite.aes_256_gcm_sha384, TlsEngine.parseCipherSuite("TLS_AES_256_GCM_SHA384"));
    try std.testing.expectEqual(CipherSuite.chacha20_poly1305_sha256, TlsEngine.parseCipherSuite("chacha20_poly1305"));
    try std.testing.expectEqual(CipherSuite.chacha20_poly1305_sha256, TlsEngine.parseCipherSuite("TLS_CHACHA20_POLY1305_SHA256"));
    try std.testing.expectEqual(CipherSuite.sm4_gcm_sm3, TlsEngine.parseCipherSuite("sm4_gcm"));
    try std.testing.expectEqual(CipherSuite.sm4_gcm_sm3, TlsEngine.parseCipherSuite("TLCP_SM4_GCM_SM3"));
    try std.testing.expectEqual(CipherSuite.mlkem768_x25519_sha256, TlsEngine.parseCipherSuite("mlkem768_x25519"));
    try std.testing.expectEqual(CipherSuite.mlkem768_x25519_sha256, TlsEngine.parseCipherSuite("mlkem768"));
    try std.testing.expectEqual(CipherSuite.mlkem768_x25519_sha256, TlsEngine.parseCipherSuite("TLS_MLKEM768_X25519_SHA256"));
    try std.testing.expectEqual(CipherSuite.mlkem768_x25519_sha256, TlsEngine.parseCipherSuite("pqc"));
}

test "tls_engine: mTLS mode preloads client CA trust and reports config" {
    var engine = TlsEngine.init(std.testing.allocator);
    defer engine.deinit();
    try engine.setup("certs/server.crt", "certs/server.key", null, 8443, "aes_128_gcm");
    try engine.setClientAuth(true, "certs/server.crt");
    try std.testing.expect(engine.clientAuthRequired());
    try std.testing.expectEqualStrings("certs/server.crt", engine.clientCaFile());
    try std.testing.expect(engine.client_trust != null);
}
