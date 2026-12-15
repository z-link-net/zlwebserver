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
