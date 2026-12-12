//! 使用 OpenSSL 加载并严格匹配 QUIC 证书与私钥。
const std = @import("std");
const zlcore = @import("zlcore");
const c = @cImport({
    @cInclude("openssl/pem.h");
    @cInclude("openssl/evp.h");
    @cInclude("openssl/core_names.h");
    @cInclude("openssl/bn.h");
    @cInclude("openssl/x509v3.h");
});

fn noPassword(_: [*c]u8, _: c_int, _: c_int, _: ?*anyopaque) callconv(.c) c_int {
    return 0;
}

pub fn create(allocator: std.mem.Allocator, cert_path: []const u8, key_path: []const u8) !*zlcore.quic.tls_handshake_provider.QuicTlsHandshakeProvider {
    return createWithOcsp(allocator, cert_path, key_path, null);
}

pub fn createWithOcsp(
    allocator: std.mem.Allocator,
    cert_path: []const u8,
    key_path: []const u8,
    ocsp_path: ?[]const u8,
) !*zlcore.quic.tls_handshake_provider.QuicTlsHandshakeProvider {
    if (cert_path.len == 0 or key_path.len == 0) return error.QuicCredentialsRequired;
    const io = std.Io.Threaded.global_single_threaded.io();
    const pem = try std.Io.Dir.cwd().readFileAlloc(io, cert_path, allocator, .limited(1024 * 1024));
    defer allocator.free(pem);
    const key_pem = try std.Io.Dir.cwd().readFileAlloc(io, key_path, allocator, .limited(1024 * 1024));
    defer allocator.free(key_pem);
    var ocsp_der: ?[]u8 = null;
    if (ocsp_path) |path| {
        ocsp_der = try std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(1024 * 1024));
    }
    defer if (ocsp_der) |der| allocator.free(der);
    // ML-DSA-65 由 zlcore 纯 Zig 凭据加载；EC 证书继续走下方 OpenSSL 链校验。
    if (std.mem.indexOf(u8, key_pem, "-----BEGIN ML-DSA PRIVATE KEY-----") != null) {
        var creds = try zlcore.impl.tls_handshake.CertificateCredentials.loadFromPemWithOcsp(allocator, pem, key_pem, ocsp_der);
        defer creds.deinit();
        return zlcore.quic.tls_handshake_provider.QuicTlsHandshakeProvider.createFromCredentials(allocator, &creds);
    }
    const begin = "-----BEGIN CERTIFICATE-----";
    const end = "-----END CERTIFICATE-----";
    var certs: [16]*c.X509 = undefined;
    var cert_count: usize = 0;
    defer for (certs[0..cert_count]) |item| c.X509_free(item);
    var remaining = std.mem.trim(u8, pem, " \t\r\n");
    while (remaining.len != 0) {
        if (cert_count == certs.len) return error.QuicCertificateChainTooLong;
        const begin_at = std.mem.indexOf(u8, remaining, begin) orelse break;
        remaining = remaining[begin_at..];
        const end_at = std.mem.indexOf(u8, remaining, end) orelse return error.InvalidQuicCertificate;
        const block_len = end_at + end.len;
        const bio = c.BIO_new_mem_buf(remaining.ptr, @intCast(block_len)) orelse return error.OutOfMemory;
        const parsed = c.PEM_read_bio_X509(bio, null, null, null);
        _ = c.BIO_free(bio);
        certs[cert_count] = parsed orelse return error.InvalidQuicCertificate;
        cert_count += 1;
        remaining = std.mem.trim(u8, remaining[block_len..], " \t\r\n");
    }
    if (cert_count == 0) return error.InvalidQuicCertificate;
    const cert = certs[0];
    for (certs[0..cert_count], 0..) |item, i| {
        if (c.X509_cmp_current_time(c.X509_get0_notBefore(item)) >= 0 or
            c.X509_cmp_current_time(c.X509_get0_notAfter(item)) <= 0) return error.QuicCertificateNotCurrentlyValid;
        if (i + 1 < cert_count) {
            const issuer = certs[i + 1];
            if (c.X509_check_issued(issuer, item) != c.X509_V_OK or c.X509_check_ca(issuer) <= 0) return error.InvalidQuicCertificateChain;
            const issuer_key = c.X509_get_pubkey(issuer) orelse return error.InvalidQuicCertificateChain;
            const verified = c.X509_verify(item, issuer_key);
            c.EVP_PKEY_free(issuer_key);
            if (verified != 1) return error.InvalidQuicCertificateChain;
        }
    }
    const key_z = try allocator.dupeZ(u8, key_path);
    defer allocator.free(key_z);
    const key_bio = c.BIO_new_file(key_z.ptr, "r") orelse return error.InvalidQuicPrivateKey;
    defer _ = c.BIO_free(key_bio);
    const key = c.PEM_read_bio_PrivateKey(key_bio, null, noPassword, null) orelse return error.InvalidQuicPrivateKey;
    defer c.EVP_PKEY_free(key);
    if (c.EVP_PKEY_is_a(key, "EC") != 1) return error.UnsupportedQuicPrivateKey;
    var group: [80]u8 = undefined;
    var group_len: usize = 0;
    if (c.EVP_PKEY_get_utf8_string_param(key, c.OSSL_PKEY_PARAM_GROUP_NAME, &group, group.len, &group_len) != 1 or
        group_len >= group.len or !std.mem.eql(u8, group[0..group_len], "prime256v1")) return error.UnsupportedQuicPrivateKey;
    const pubkey = c.X509_get_pubkey(cert) orelse return error.InvalidQuicCertificate;
    defer c.EVP_PKEY_free(pubkey);
    if (c.EVP_PKEY_eq(key, pubkey) != 1) return error.QuicCertificateKeyMismatch;
    var bn: ?*c.BIGNUM = null;
    if (c.EVP_PKEY_get_bn_param(key, c.OSSL_PKEY_PARAM_PRIV_KEY, &bn) != 1 or bn == null) return error.InvalidQuicPrivateKey;
    defer c.BN_clear_free(bn);
    var scalar: [32]u8 = undefined;
    defer @memset(&scalar, 0);
    if (c.BN_bn2binpad(bn, &scalar, scalar.len) != scalar.len) return error.InvalidQuicPrivateKey;
    var ders: [16][]u8 = undefined;
    var der_count: usize = 0;
    defer for (ders[0..der_count]) |der| allocator.free(der);
    var chain_bytes: usize = 0;
    for (certs[0..cert_count]) |item| {
        const len = c.i2d_X509(item, null);
        if (len <= 0 or len > 65531 or chain_bytes > 65536 - @as(usize, @intCast(len)) - 5) return error.QuicCertificateChainTooLarge;
        const der = try allocator.alloc(u8, @intCast(len));
        ders[der_count] = der;
        der_count += 1;
        chain_bytes += der.len + 5;
        var cursor: [*c]u8 = der.ptr;
        if (c.i2d_X509(item, &cursor) != len) return error.InvalidQuicCertificate;
    }
    var chain: [16][]const u8 = undefined;
    for (ders[0..der_count], 0..) |der, i| chain[i] = der;
    const provider = try zlcore.quic.tls_handshake_provider.QuicTlsHandshakeProvider.createWithValidatedCertificateChain(allocator, chain[0..der_count], scalar);
    errdefer provider.destroy();
    if (ocsp_der) |der| {
        if (provider.creds) |*creds| creds.ocsp_response = try allocator.dupe(u8, der);
    }
    return provider;
}

fn writeTempFile(path: [*:0]const u8, content: []const u8) !void {
    const rc = std.os.linux.open(path, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    if (std.os.linux.errno(rc) != .SUCCESS) return error.SkipZigTest;
    const fd: i32 = @intCast(rc);
    defer _ = std.os.linux.close(fd);
    _ = std.os.linux.write(fd, content.ptr, content.len);
}

test "quic_credentials: requires non-empty cert and key paths" {
    try std.testing.expectError(error.QuicCredentialsRequired, create(std.testing.allocator, "", ""));
    try std.testing.expectError(error.QuicCredentialsRequired, create(std.testing.allocator, "certs/server.crt", ""));
}

test "quic_credentials: loads repo P-256 certificate and matching key" {
    const provider = try create(std.testing.allocator, "certs/server.crt", "certs/server.key");
    defer provider.destroy();
    try std.testing.expect(provider.cert_entries != null);
    try std.testing.expect(provider.cert_entries.?.len > 0);
}

test "quic_credentials: loads single ML-DSA-65 certificate through zlcore" {
    const allocator = std.testing.allocator;
    const generated = try zlcore.quic.mldsa_cert.generate(allocator, [_]u8{0x22} ** 32, "localhost", "260101000000Z", "300101000000Z");
    defer allocator.free(generated.cert_der);
    const cert_pem = try zlcore.quic.mldsa_cert.encodePem(allocator, "CERTIFICATE", generated.cert_der);
    defer allocator.free(cert_pem);
    const key_pem = try zlcore.quic.mldsa_cert.encodePem(allocator, "ML-DSA PRIVATE KEY", &generated.key_seed);
    defer allocator.free(key_pem);
    const cert_path: [*:0]const u8 = "/tmp/zlws-mldsa-cert.pem";
    const key_path: [*:0]const u8 = "/tmp/zlws-mldsa-key.pem";
    defer _ = std.os.linux.unlink(cert_path);
    defer _ = std.os.linux.unlink(key_path);
    try writeTempFile(cert_path, cert_pem);
    try writeTempFile(key_path, key_pem);
    const provider = try create(allocator, std.mem.span(cert_path), std.mem.span(key_path));
    defer provider.destroy();
    try std.testing.expectEqual(@as(u16, 0x0905), provider.creds.?.scheme());
    try std.testing.expect(provider.cert_entries == null);
}

test "quic_credentials: loads ML-DSA leaf + CA chain through zlcore" {
    const allocator = std.testing.allocator;
    const chain = try zlcore.quic.mldsa_cert.generateChain(
        allocator,
        [_]u8{0x23} ** 32,
        [_]u8{0x24} ** 32,
        "localhost-ca",
        "localhost",
        "260101000000Z",
        "300101000000Z",
    );
    defer allocator.free(chain.leaf_cert_der);
    defer allocator.free(chain.ca_cert_der);
    const leaf_pem = try zlcore.quic.mldsa_cert.encodePem(allocator, "CERTIFICATE", chain.leaf_cert_der);
    defer allocator.free(leaf_pem);
    const ca_pem = try zlcore.quic.mldsa_cert.encodePem(allocator, "CERTIFICATE", chain.ca_cert_der);
    defer allocator.free(ca_pem);
    const chain_pem = try std.mem.concat(allocator, u8, &.{ leaf_pem, ca_pem });
    defer allocator.free(chain_pem);
    const key_pem = try zlcore.quic.mldsa_cert.encodePem(allocator, "ML-DSA PRIVATE KEY", &chain.leaf_key_seed);
    defer allocator.free(key_pem);
    const cert_path: [*:0]const u8 = "/tmp/zlws-mldsa-chain.pem";
    const key_path: [*:0]const u8 = "/tmp/zlws-mldsa-chain-key.pem";
    defer _ = std.os.linux.unlink(cert_path);
    defer _ = std.os.linux.unlink(key_path);
    try writeTempFile(cert_path, chain_pem);
    try writeTempFile(key_path, key_pem);

    const provider = try create(allocator, std.mem.span(cert_path), std.mem.span(key_path));
    defer provider.destroy();
    try std.testing.expectEqual(@as(u16, 0x0905), provider.creds.?.scheme());
    try std.testing.expect(provider.cert_entries != null);
    try std.testing.expect(provider.cert_entries.?.len > chain.leaf_cert_der.len);
}

test "quic_credentials: invalid PEM is rejected" {
    const path: [*:0]const u8 = "/tmp/zlws-quic-invalid-cert.pem";
    defer _ = std.os.linux.unlink(path);
    try writeTempFile(path, "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
    try std.testing.expectError(
        error.InvalidQuicCertificate,
        create(std.testing.allocator, "/tmp/zlws-quic-invalid-cert.pem", "certs/server.key"),
    );
}

test "quic_credentials: missing cert/key files fail closed" {
    const missing_cert: [*:0]const u8 = "/tmp/zlws-quic-missing-cert.pem";
    const missing_key: [*:0]const u8 = "/tmp/zlws-quic-missing-key.pem";
    _ = std.os.linux.unlink(missing_cert);
    _ = std.os.linux.unlink(missing_key);
    defer _ = std.os.linux.unlink(missing_cert);
    defer _ = std.os.linux.unlink(missing_key);

    try std.testing.expectError(
        error.FileNotFound,
        create(std.testing.allocator, "/tmp/zlws-quic-missing-cert.pem", "certs/server.key"),
    );
    try std.testing.expectError(
        error.FileNotFound,
        create(std.testing.allocator, "certs/server.crt", "/tmp/zlws-quic-missing-key.pem"),
    );
}

test "quic_credentials: loads ML-DSA chain with OCSP staple" {
    const allocator = std.testing.allocator;
    const chain = try zlcore.quic.mldsa_cert.generateChain(
        allocator,
        [_]u8{0x25} ** 32,
        [_]u8{0x26} ** 32,
        "localhost-ca",
        "localhost",
        "260101000000Z",
        "300101000000Z",
    );
    defer allocator.free(chain.leaf_cert_der);
    defer allocator.free(chain.ca_cert_der);
    const leaf_pem = try zlcore.quic.mldsa_cert.encodePem(allocator, "CERTIFICATE", chain.leaf_cert_der);
    defer allocator.free(leaf_pem);
    const ca_pem = try zlcore.quic.mldsa_cert.encodePem(allocator, "CERTIFICATE", chain.ca_cert_der);
    defer allocator.free(ca_pem);
    const chain_pem = try std.mem.concat(allocator, u8, &.{ leaf_pem, ca_pem });
    defer allocator.free(chain_pem);
    const key_pem = try zlcore.quic.mldsa_cert.encodePem(allocator, "ML-DSA PRIVATE KEY", &chain.leaf_key_seed);
    defer allocator.free(key_pem);

    var produced: [15]u8 = undefined;
    var this_update: [15]u8 = undefined;
    var next_update: [15]u8 = undefined;
    zlcore.quic.mldsa_cert.generalizedTime(&produced, 1767225600);
    zlcore.quic.mldsa_cert.generalizedTime(&this_update, 1767225600);
    zlcore.quic.mldsa_cert.generalizedTime(&next_update, 1798761600);
    const ocsp = try zlcore.quic.mldsa_cert.generateOcspForCertificates(
        allocator,
        chain.leaf_cert_der,
        chain.ca_cert_der,
        chain.ca_key_seed,
        &produced,
        &this_update,
        &next_update,
    );
    defer allocator.free(ocsp);

    const cert_path: [*:0]const u8 = "/tmp/zlws-mldsa-ocsp-chain.pem";
    const key_path: [*:0]const u8 = "/tmp/zlws-mldsa-ocsp-key.pem";
    const ocsp_path: [*:0]const u8 = "/tmp/zlws-mldsa-ocsp.der";
    defer _ = std.os.linux.unlink(cert_path);
    defer _ = std.os.linux.unlink(key_path);
    defer _ = std.os.linux.unlink(ocsp_path);
    try writeTempFile(cert_path, chain_pem);
    try writeTempFile(key_path, key_pem);
    try writeTempFile(ocsp_path, ocsp);

    const provider = try createWithOcsp(allocator, std.mem.span(cert_path), std.mem.span(key_path), std.mem.span(ocsp_path));
    defer provider.destroy();
    try std.testing.expect(provider.creds.?.ocsp_response != null);
    try std.testing.expect(provider.cert_entries != null);
}
