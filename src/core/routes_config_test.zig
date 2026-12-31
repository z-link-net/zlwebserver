//! `[[routes]]` 配置解析测试（独立文件，避免推高 config_test.zig 行数棘轮）。
const std = @import("std");
const config = @import("config.zig");

const Config = config.Config;

test "config: [[routes]] parses path/status/body/content_type" {
    const tmp: [*:0]const u8 = "zig-test-routes.toml";
    const fd = std.os.linux.open(tmp, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    if (std.os.linux.errno(fd) != .SUCCESS) return error.SkipZigTest;
    const sfd: i32 = @intCast(fd);
    defer _ = std.os.linux.close(sfd);
    defer _ = std.os.linux.unlink(tmp);
    const body =
        \\[[routes]]
        \\path = "/healthz"
        \\body = "ok"
        \\[[routes]]
        \\path = "/users/:id"
        \\status = 201
        \\content_type = "application/json"
    ;
    const w = std.os.linux.write(sfd, body.ptr, body.len);
    if (std.os.linux.errno(w) != .SUCCESS) return error.SkipZigTest;

    var cfg = Config.init(std.testing.allocator);
    defer cfg.deinit();
    try cfg.load("zig-test-routes.toml");
    try std.testing.expectEqual(@as(usize, 2), cfg.routes.items.len);
    try std.testing.expectEqualStrings("/healthz", cfg.routes.items[0].path);
    try std.testing.expectEqual(@as(u16, 200), cfg.routes.items[0].status);
    try std.testing.expectEqualStrings("ok", cfg.routes.items[0].body);
    try std.testing.expectEqualStrings("text/plain", cfg.routes.items[0].content_type);
    try std.testing.expectEqualStrings("/users/:id", cfg.routes.items[1].path);
    try std.testing.expectEqual(@as(u16, 201), cfg.routes.items[1].status);
    try std.testing.expectEqualStrings("application/json", cfg.routes.items[1].content_type);
}

test "config: duplicate [[routes]] paths fail validation" {
    const tmp: [*:0]const u8 = "zig-test-routes-dup.toml";
    const fd = std.os.linux.open(tmp, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    if (std.os.linux.errno(fd) != .SUCCESS) return error.SkipZigTest;
    const sfd: i32 = @intCast(fd);
    defer _ = std.os.linux.close(sfd);
    defer _ = std.os.linux.unlink(tmp);
    const body =
        \\[[routes]]
        \\path = "/dup"
        \\[[routes]]
        \\path = "/dup"
    ;
    const w = std.os.linux.write(sfd, body.ptr, body.len);
    if (std.os.linux.errno(w) != .SUCCESS) return error.SkipZigTest;

    var cfg = Config.init(std.testing.allocator);
    defer cfg.deinit();
    try cfg.load("zig-test-routes-dup.toml");
    try std.testing.expectError(error.DuplicateRoutePath, cfg.validate());
}

test "config: tls upstream schemes and proxy TLS knobs" {
    const tmp: [*:0]const u8 = "zig-test-upstream-tls.toml";
    const fd = std.os.linux.open(tmp, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    if (std.os.linux.errno(fd) != .SUCCESS) return error.SkipZigTest;
    const sfd: i32 = @intCast(fd);
    defer _ = std.os.linux.close(sfd);
    defer _ = std.os.linux.unlink(tmp);
    const body =
        \\[proxy]
        \\enabled = true
        \\upstream_verify_tls = false
        \\upstream_ca_file = "certs/ca.pem"
        \\[[upstreams]]
        \\node = "tls://127.0.0.1:8443"
        \\[[upstreams]]
        \\node = "https://example.com"
    ;
    const w = std.os.linux.write(sfd, body.ptr, body.len);
    if (std.os.linux.errno(w) != .SUCCESS) return error.SkipZigTest;

    var cfg = Config.init(std.testing.allocator);
    defer cfg.deinit();
    try cfg.load("zig-test-upstream-tls.toml");
    try std.testing.expectEqual(@as(usize, 2), cfg.upstreams.items.len);
    try std.testing.expect(cfg.upstreams.items[0].tls);
    try std.testing.expectEqual(@as(u16, 8443), cfg.upstreams.items[0].port);
    try std.testing.expect(cfg.upstreams.items[1].tls);
    try std.testing.expectEqual(@as(u16, 443), cfg.upstreams.items[1].port);
    try std.testing.expectEqualStrings("example.com", cfg.upstreams.items[1].host);
    try std.testing.expect(!cfg.proxy.upstream_verify_tls);
    try std.testing.expectEqualStrings("certs/ca.pem", cfg.proxy.upstream_ca_file);
}

test "config: mTLS require parses and validates CA" {
    const tmp: [*:0]const u8 = "zig-test-mtls.toml";
    const fd = std.os.linux.open(tmp, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    if (std.os.linux.errno(fd) != .SUCCESS) return error.SkipZigTest;
    const sfd: i32 = @intCast(fd);
    defer _ = std.os.linux.close(sfd);
    defer _ = std.os.linux.unlink(tmp);
    const body =
        \\[tls]
        \\enabled = true
        \\cert_file = "certs/server.crt"
        \\key_file = "certs/server.key"
        \\client_auth = "require"
        \\client_ca_file = "certs/server.crt"
    ;
    const w = std.os.linux.write(sfd, body.ptr, body.len);
    if (std.os.linux.errno(w) != .SUCCESS) return error.SkipZigTest;

    var cfg = Config.init(std.testing.allocator);
    defer cfg.deinit();
    try cfg.load("zig-test-mtls.toml");
    try std.testing.expect(cfg.tls.client_auth_required);
    try std.testing.expectEqualStrings("certs/server.crt", cfg.tls.client_ca_file);
    try cfg.validate();
}

test "config: mTLS require without CA fails validation" {
    const tmp: [*:0]const u8 = "zig-test-mtls-noca.toml";
    const fd = std.os.linux.open(tmp, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    if (std.os.linux.errno(fd) != .SUCCESS) return error.SkipZigTest;
    const sfd: i32 = @intCast(fd);
    defer _ = std.os.linux.close(sfd);
    defer _ = std.os.linux.unlink(tmp);
    const body =
        \\[tls]
        \\enabled = true
        \\cert_file = "certs/server.crt"
        \\key_file = "certs/server.key"
        \\client_auth = "require"
    ;
    const w = std.os.linux.write(sfd, body.ptr, body.len);
    if (std.os.linux.errno(w) != .SUCCESS) return error.SkipZigTest;

    var cfg = Config.init(std.testing.allocator);
    defer cfg.deinit();
    try cfg.load("zig-test-mtls-noca.toml");
    try std.testing.expectError(error.ClientCaFileMissing, cfg.validate());
}

test "config: mTLS require is allowed when HTTP/3 is enabled" {
    const tmp: [*:0]const u8 = "zig-test-mtls-h3.toml";
    const fd = std.os.linux.open(tmp, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    if (std.os.linux.errno(fd) != .SUCCESS) return error.SkipZigTest;
    const sfd: i32 = @intCast(fd);
    defer _ = std.os.linux.close(sfd);
    defer _ = std.os.linux.unlink(tmp);
    const body =
        \\enable_http3 = true
        \\[tls]
        \\enabled = true
        \\cert_file = "certs/server.crt"
        \\key_file = "certs/server.key"
        \\client_auth = "require"
        \\client_ca_file = "certs/server.crt"
    ;
    const w = std.os.linux.write(sfd, body.ptr, body.len);
    if (std.os.linux.errno(w) != .SUCCESS) return error.SkipZigTest;

    var cfg = Config.init(std.testing.allocator);
    defer cfg.deinit();
    try cfg.load("zig-test-mtls-h3.toml");
    try cfg.validate();
}

test "config: parseUpstreamNode recognises h2 and h2c schemes" {
    const h2 = config.parseUpstreamNode("h2://api.example.com");
    try std.testing.expectEqual(config.UpstreamProtocol.tcp, h2.proto);
    try std.testing.expectEqualStrings("api.example.com", h2.host);
    try std.testing.expectEqual(@as(u16, 443), h2.port);
    try std.testing.expect(h2.tls);
    try std.testing.expect(h2.h2);

    const grpcs = config.parseUpstreamNode("grpcs://grpc.example.com:9443");
    try std.testing.expectEqual(@as(u16, 9443), grpcs.port);
    try std.testing.expect(grpcs.tls and grpcs.h2);

    const h2c = config.parseUpstreamNode("h2c://127.0.0.1:8081");
    try std.testing.expectEqual(@as(u16, 8081), h2c.port);
    try std.testing.expect(!h2c.tls);
    try std.testing.expect(h2c.h2);

    const grpc = config.parseUpstreamNode("grpc://backend");
    try std.testing.expectEqual(@as(u16, 80), grpc.port);
    try std.testing.expect(!grpc.tls and grpc.h2);
}

test "config: parseUpstreamNode parses h3 IPv6 bracket literals" {
    const a = config.parseUpstreamNode("h3://[2001:db8::1]:8443");
    try std.testing.expectEqual(@as(u16, 8443), a.port);
    try std.testing.expectEqualStrings("2001:db8::1", a.host);
    const b = config.parseUpstreamNode("h3://[::1]");
    try std.testing.expectEqual(@as(u16, 443), b.port);
    try std.testing.expectEqualStrings("::1", b.host);
}
