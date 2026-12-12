//! Config 解析与校验测试。
// ============================================================================
// Config 解析与校验测试（自 core/config.zig 机械拆分）
//
// 仅测试代码；生产解析逻辑仍由 config.zig 的 Config 提供。
// ============================================================================
const std = @import("std");
const config = @import("config.zig");

const Config = config.Config;
const UpstreamProtocol = config.UpstreamProtocol;
const QuicEngineType = config.QuicEngineType;
const QuicCongestionControl = config.QuicCongestionControl;
const parseUpstreamNode = config.parseUpstreamNode;
const detectConfigPath = config.detectConfigPath;

test "config: P3 [proxy] section parses with fail-safe defaults" {
    const tmp: [*:0]const u8 = "zig-test-proxy.toml";
    // Zig 0.16 std.fs 收敛：测试落盘走裸 linux 调用（与 config.load 绝对路径分支同源）
    const fd = std.os.linux.open(tmp, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    if (std.os.linux.errno(fd) != .SUCCESS) return error.SkipZigTest;
    const sfd: i32 = @intCast(fd);
    defer _ = std.os.linux.close(sfd);
    defer _ = std.os.linux.unlink(tmp);
    // upstreams 不参与热加载（V1）：[proxy] 独立段 + [[upstreams]] 混合布局
    const body =
        \\port = 9099
        \\[proxy]
        \\enabled = true
        \\path_prefix = "/svc"
        \\connect_timeout_ms = 777
        \\bridge_idle_timeout_ms = 60000
        \\max_buffered_request = 4096
        \\health_check_interval_ms = 1500
        \\[[upstreams]]
        \\node = "10.1.2.3:8080"
    ;
    const w = std.os.linux.write(sfd, body.ptr, body.len);
    if (std.os.linux.errno(w) != .SUCCESS) return error.SkipZigTest;

    var cfg = Config.init(std.testing.allocator);
    defer cfg.deinit();
    try cfg.load("zig-test-proxy.toml");

    try std.testing.expect(cfg.proxy.enabled);
    try std.testing.expectEqualStrings("/svc", cfg.proxy.path_prefix);
    try std.testing.expectEqual(@as(u32, 777), cfg.proxy.connect_timeout_ms);
    try std.testing.expectEqual(@as(u32, 60000), cfg.proxy.bridge_idle_timeout_ms);
    try std.testing.expectEqual(@as(usize, 4096), cfg.proxy.max_buffered_request);
    try std.testing.expectEqual(@as(u32, 1500), cfg.proxy.health_check_interval_ms);
    try std.testing.expectEqual(@as(u16, 9099), cfg.port);
    try std.testing.expectEqual(@as(usize, 1), cfg.upstreams.items.len);
    try std.testing.expectEqualStrings("10.1.2.3", cfg.upstreams.items[0].host);
    try std.testing.expectEqual(@as(u16, 8080), cfg.upstreams.items[0].port);

    // 默认值红线：未配置 [proxy] 时 enabled=false（零影响承诺）
    var dflt = Config.init(std.testing.allocator);
    defer dflt.deinit();
    try std.testing.expect(!dflt.proxy.enabled);
    try std.testing.expectEqual(@as(u32, 3000), dflt.proxy.connect_timeout_ms);
    try std.testing.expectEqual(@as(u32, 300_000), dflt.proxy.bridge_idle_timeout_ms);
}

test "config: parseUpstreamNode supports TCP, UDP, and UDS schemes" {
    const t1 = parseUpstreamNode("10.0.0.1:8080");
    try std.testing.expectEqual(UpstreamProtocol.tcp, t1.proto);
    try std.testing.expectEqualStrings("10.0.0.1", t1.host);
    try std.testing.expectEqual(@as(u16, 8080), t1.port);

    const t2 = parseUpstreamNode("tcp://localhost:9000");
    try std.testing.expectEqual(UpstreamProtocol.tcp, t2.proto);
    try std.testing.expectEqualStrings("localhost", t2.host);
    try std.testing.expectEqual(@as(u16, 9000), t2.port);

    const t3 = parseUpstreamNode("udp://127.0.0.1:5353");
    try std.testing.expectEqual(UpstreamProtocol.udp, t3.proto);
    try std.testing.expectEqualStrings("127.0.0.1", t3.host);
    try std.testing.expectEqual(@as(u16, 5353), t3.port);

    const t4 = parseUpstreamNode("unix:/var/run/app.sock");
    try std.testing.expectEqual(UpstreamProtocol.unix_stream, t4.proto);
    try std.testing.expectEqualStrings("/var/run/app.sock", t4.host);
    try std.testing.expectEqual(@as(u16, 0), t4.port);

    const t5 = parseUpstreamNode("unix-dgram:/dev/log");
    try std.testing.expectEqual(UpstreamProtocol.unix_dgram, t5.proto);
    try std.testing.expectEqualStrings("/dev/log", t5.host);
    try std.testing.expectEqual(@as(u16, 0), t5.port);
}

test "config: load config path works" {
    var cfg = Config.init(std.testing.allocator);
    defer cfg.deinit();

    const path = detectConfigPath();
    cfg.load(path) catch |err| {
        if (err == error.FileNotFound) {
            return;
        }
        return err;
    };
    try std.testing.expectEqual(@as(u16, 8080), cfg.port);
    try std.testing.expectEqual(@as(u16, 8), cfg.workers);
    try std.testing.expectEqual(false, cfg.enable_http3);
    try std.testing.expectEqual(@as(u16, 9443), cfg.quic_port);
    try std.testing.expectEqual(@as(u32, 16384), cfg.max_concurrent_streams);
    try std.testing.expectEqual(true, cfg.tls.enabled);
    try std.testing.expectEqual(@as(u16, 8443), cfg.tls.port);
    try std.testing.expectEqualStrings("aes_128_gcm", cfg.tls.cipher_suite);
}

test "config: [guard] section parses with fail-safe defaults and max_body_bytes override" {
    const tmp: [*:0]const u8 = "zig-test-guard.toml";
    const fd = std.os.linux.open(tmp, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    if (std.os.linux.errno(fd) != .SUCCESS) return error.SkipZigTest;
    const sfd: i32 = @intCast(fd);
    defer _ = std.os.linux.close(sfd);
    defer _ = std.os.linux.unlink(tmp);
    const body =
        \\max_body_bytes = 2097152
        \\[guard]
        \\enabled = true
        \\rate = 5000.0
        \\burst = 10000
    ;
    const w = std.os.linux.write(sfd, body.ptr, body.len);
    if (std.os.linux.errno(w) != .SUCCESS) return error.SkipZigTest;

    var cfg = Config.init(std.testing.allocator);
    defer cfg.deinit();
    try cfg.load("zig-test-guard.toml");
    try std.testing.expect(cfg.guard.enabled);
    try std.testing.expectEqual(@as(f64, 5000.0), cfg.guard.rate);
    try std.testing.expectEqual(@as(f64, 10000.0), cfg.guard.burst);
    try std.testing.expectEqual(@as(usize, 2097152), cfg.max_body_bytes);

    // 默认值红线：未配置 [guard] 时关闭（零影响承诺）
    var dflt = Config.init(std.testing.allocator);
    defer dflt.deinit();
    try std.testing.expect(!dflt.guard.enabled);
    try std.testing.expectEqual(@as(usize, 1024 * 1024), dflt.max_body_bytes);
}

test "config: firewall unknown peer policy parses and rejects invalid values" {
    const tmp: [*:0]const u8 = "zig-test-firewall-policy.toml";
    const fd = std.os.linux.open(tmp, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o600);
    if (std.os.linux.errno(fd) != .SUCCESS) return error.SkipZigTest;
    const sfd: i32 = @intCast(fd);
    defer _ = std.os.linux.close(sfd);
    defer _ = std.os.linux.unlink(tmp);
    const body =
        \\[firewall]
        \\enabled = true
        \\unknown_peer = "reject"
    ;
    const w = std.os.linux.write(sfd, body.ptr, body.len);
    if (std.os.linux.errno(w) != .SUCCESS) return error.SkipZigTest;

    var cfg = Config.init(std.testing.allocator);
    defer cfg.deinit();
    try cfg.load("zig-test-firewall-policy.toml");
    try std.testing.expect(cfg.firewall.enabled);
    try std.testing.expectEqual(@as(@TypeOf(cfg.firewall.unknown_peer), .reject), cfg.firewall.unknown_peer);

    var dflt = Config.init(std.testing.allocator);
    defer dflt.deinit();
    try std.testing.expectEqual(@as(@TypeOf(dflt.firewall.unknown_peer), .allow), dflt.firewall.unknown_peer);

    const bad_fd = std.os.linux.open(tmp, .{ .ACCMODE = .WRONLY, .TRUNC = true }, 0o600);
    if (std.os.linux.errno(bad_fd) != .SUCCESS) return error.SkipZigTest;
    const bad_sfd: i32 = @intCast(bad_fd);
    defer _ = std.os.linux.close(bad_sfd);
    const bad_body = "[firewall]\nunknown_peer = \"typo\"\n";
    const bad_w = std.os.linux.write(bad_sfd, bad_body.ptr, bad_body.len);
    if (std.os.linux.errno(bad_w) != .SUCCESS) return error.SkipZigTest;
    var bad_cfg = Config.init(std.testing.allocator);
    defer bad_cfg.deinit();
    try std.testing.expectError(error.InvalidUnknownPeerPolicy, bad_cfg.load("zig-test-firewall-policy.toml"));
}

test "config: validate fails with Http3RequiresTls when HTTP/3 is enabled without TLS" {
    var cfg = Config.init(std.testing.allocator);
    defer cfg.deinit();
    cfg.enable_http3 = true;
    cfg.tls.enabled = false;

    const res = cfg.validate();
    try std.testing.expectError(error.Http3RequiresTls, res);
}

test "config: validate fails with TlsCertificateMissing when TLS is enabled with empty cert_file" {
    var cfg = Config.init(std.testing.allocator);
    defer cfg.deinit();
    cfg.enable_http3 = false;
    cfg.tls.enabled = true;
    cfg.tls.cert_file = "";
    cfg.tls.key_file = "certs/server.key";

    const res = cfg.validate();
    try std.testing.expectError(error.TlsCertificateMissing, res);
}

test "config: validate fails with TlsCertFileNotFound when cert_file does not exist" {
    var cfg = Config.init(std.testing.allocator);
    defer cfg.deinit();
    cfg.enable_http3 = true;
    cfg.tls.enabled = true;
    cfg.tls.cert_file = "non_existent_cert.crt";
    cfg.tls.key_file = "non_existent_key.key";

    const res = cfg.validate();
    try std.testing.expectError(error.TlsCertFileNotFound, res);
}

test "config: validate fails with TlsOcspFileNotFound when ocsp_file does not exist" {
    var cfg = Config.init(std.testing.allocator);
    defer cfg.deinit();
    cfg.enable_http3 = false;
    cfg.tls.enabled = true;
    cfg.tls.cert_file = "certs/server.crt";
    cfg.tls.key_file = "certs/server.key";
    cfg.tls.ocsp_file = "non_existent_ocsp.der";

    const res = cfg.validate();
    try std.testing.expectError(error.TlsOcspFileNotFound, res);
}

test "config: validate succeeds when HTTP/3 is disabled and TLS is disabled (cleartext h1/h2c)" {
    var cfg = Config.init(std.testing.allocator);
    defer cfg.deinit();
    cfg.enable_http3 = false;
    cfg.tls.enabled = false;

    try cfg.validate();
}

test "config: validate succeeds for default zlwebserver.toml with HTTP/3 and TLS" {
    var cfg = Config.init(std.testing.allocator);
    defer cfg.deinit();
    try cfg.load(detectConfigPath());
    try cfg.validate();
}

test "config: quic_engine configuration parsing" {
    var cfg = Config.init(std.testing.allocator);
    defer cfg.deinit();

    try std.testing.expectEqual(QuicEngineType.native, cfg.quic_engine_type);

    const tmp: [*:0]const u8 = "zig-test-quic-engine.toml";
    const fd = std.os.linux.open(tmp, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    if (std.os.linux.errno(fd) != .SUCCESS) return error.SkipZigTest;
    const sfd: i32 = @intCast(fd);
    defer _ = std.os.linux.close(sfd);
    defer _ = std.os.linux.unlink(tmp);
    const body =
        \\enable_http3 = true
        \\quic_engine = "native"
        \\quic_port = 9443
    ;
    _ = std.os.linux.write(sfd, body.ptr, body.len);
    try cfg.load("zig-test-quic-engine.toml");

    try std.testing.expectEqual(true, cfg.enable_http3);
    try std.testing.expectEqual(QuicEngineType.native, cfg.quic_engine_type);
    try std.testing.expectEqual(@as(u16, 9443), cfg.quic_port);
}

test "config: unknown keys warn but known keys still apply" {
    const tmp: [*:0]const u8 = "zig-test-unknown-key.toml";
    const fd = std.os.linux.open(tmp, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    if (std.os.linux.errno(fd) != .SUCCESS) return error.SkipZigTest;
    const sfd: i32 = @intCast(fd);
    defer _ = std.os.linux.close(sfd);
    defer _ = std.os.linux.unlink(tmp);
    const body =
        \\port = 8123
        \\totally_unknown = "x"
        \\[tuning]
        \\control_reap_budget = 123
        \\mystery = 7
    ;
    const w = std.os.linux.write(sfd, body.ptr, body.len);
    if (std.os.linux.errno(w) != .SUCCESS) return error.SkipZigTest;

    const before = config.unknown_key_warnings.load(.monotonic);
    var cfg = Config.init(std.testing.allocator);
    defer cfg.deinit();
    try cfg.load("zig-test-unknown-key.toml");

    // 未知键不阻断加载，已知键照常生效
    try std.testing.expectEqual(@as(u16, 8123), cfg.port);
    try std.testing.expectEqual(@as(usize, 123), cfg.tuning.control_reap_budget);
    try std.testing.expectEqual(before + 2, config.unknown_key_warnings.load(.monotonic));
}

test "config: [access_log] defaults off and enabled parses" {
    var cfg = Config.init(std.testing.allocator);
    defer cfg.deinit();
    try std.testing.expect(!cfg.access_log.enabled);
    try std.testing.expectEqualStrings("/tmp/zlwebserver_access.log", cfg.access_log.path);

    var sections = Config.SectionState{};
    try cfg.parseLine("[access_log]", &sections);
    try cfg.parseLine("enabled = true", &sections);
    try cfg.parseLine("path = \"/var/log/zlwebserver_access.log\"", &sections);
    try std.testing.expect(cfg.access_log.enabled);
    try std.testing.expectEqualStrings("/var/log/zlwebserver_access.log", cfg.access_log.path);
}

test "config: [metrics] defaults empty and parses absolute proc_dir" {
    var cfg = Config.init(std.testing.allocator);
    defer cfg.deinit();
    try std.testing.expectEqualStrings("", cfg.metrics.proc_dir);

    var sections = Config.SectionState{};
    try cfg.parseLine("[metrics]", &sections);
    try cfg.parseLine("proc_dir = \"/var/run/zlwebserver\"", &sections);
    try std.testing.expectEqualStrings("/var/run/zlwebserver", cfg.metrics.proc_dir);
    try cfg.validate();

    cfg.metrics.proc_dir = "relative/metrics";
    try std.testing.expectError(error.InvalidMetricsDir, cfg.validate());
}

test "config: access_log enabled requires a non-empty absolute path" {
    var cfg = Config.init(std.testing.allocator);
    defer cfg.deinit();
    cfg.access_log.enabled = true;

    cfg.access_log.path = "";
    try std.testing.expectError(error.InvalidAccessLogPath, cfg.validate());
    cfg.access_log.path = "relative.log";
    try std.testing.expectError(error.InvalidAccessLogPath, cfg.validate());
    cfg.access_log.path = "/tmp/zlwebserver_access.log";
    try cfg.validate();
}

test "config: unknown section keys do not leak into top-level" {
    var cfg = Config.init(std.testing.allocator);
    defer cfg.deinit();
    cfg.port = 8080;

    var sections = Config.SectionState{};
    try cfg.parseLine("[logging]", &sections);
    try cfg.parseLine("port = 9999", &sections);
    try std.testing.expectEqual(@as(u16, 8080), cfg.port);

    // 回到顶层段落（空行后的键仍属 [logging] 语义），重新进入顶层需新段落标记；
    // 这里直接验证已知段落仍可恢复解析。
    try cfg.parseLine("[tls]", &sections);
    try cfg.parseLine("port = 8443", &sections);
    try std.testing.expectEqual(@as(u16, 8443), cfg.tls.port);
}

test "config: quic congestion control configuration parsing" {
    var cfg = Config.init(std.testing.allocator);
    defer cfg.deinit();

    try std.testing.expectEqual(QuicCongestionControl.cubic, cfg.quic_congestion_control);
    try std.testing.expectEqual(QuicCongestionControl.bbr, QuicCongestionControl.parse("BBR"));
    try std.testing.expectEqual(QuicCongestionControl.bbr2, QuicCongestionControl.parse("bbr2"));
    try std.testing.expectEqual(QuicCongestionControl.bbr3, QuicCongestionControl.parse("BBR3"));
    try std.testing.expectEqual(QuicCongestionControl.reno, QuicCongestionControl.parse("newreno"));
    try std.testing.expectEqual(QuicCongestionControl.cubic, QuicCongestionControl.parse("unknown"));

    const tmp: [*:0]const u8 = "zig-test-quic-cc.toml";
    const fd = std.os.linux.open(tmp, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    if (std.os.linux.errno(fd) != .SUCCESS) return error.SkipZigTest;
    const sfd: i32 = @intCast(fd);
    defer _ = std.os.linux.close(sfd);
    defer _ = std.os.linux.unlink(tmp);
    const body =
        \\quic_cc = "bbr"
    ;
    _ = std.os.linux.write(sfd, body.ptr, body.len);
    try cfg.load("zig-test-quic-cc.toml");

    try std.testing.expectEqual(QuicCongestionControl.bbr, cfg.quic_congestion_control);
}

test "config: driver key parses and rejects unknown values" {
    var cfg = Config.init(std.testing.allocator);
    defer cfg.deinit();
    try std.testing.expectEqual(config.NetworkDriver.auto, cfg.driver);

    var sections = Config.SectionState{};
    try cfg.parseLine("driver = \"user\"", &sections);
    try std.testing.expectEqual(config.NetworkDriver.user, cfg.driver);
    try cfg.parseLine("driver = \"user-direct\"", &sections);
    try std.testing.expectEqual(config.NetworkDriver.user_direct, cfg.driver);
    try cfg.parseLine("driver = \"posix\"", &sections);
    try std.testing.expectEqual(config.NetworkDriver.kernel, cfg.driver);

    // 非法值 fail-closed，且不污染已生效配置
    try std.testing.expectError(error.InvalidDriver, cfg.parseLine("driver = \"bogus\"", &sections));
    try std.testing.expectEqual(config.NetworkDriver.kernel, cfg.driver);
}

test "config: duplicate string keys take last value without leaking" {
    const tmp: [*:0]const u8 = "zig-test-dup-string.toml";
    const fd = std.os.linux.open(tmp, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    if (std.os.linux.errno(fd) != .SUCCESS) return error.SkipZigTest;
    const sfd: i32 = @intCast(fd);
    defer _ = std.os.linux.close(sfd);
    defer _ = std.os.linux.unlink(tmp);
    const body =
        \\static_root = "first"
        \\static_root = "second"
        \\[tls]
        \\cert_file = "a.crt"
        \\cert_file = "b.crt"
        \\[proxy]
        \\path_prefix = "/v1"
        \\path_prefix = "/v2"
        \\[firewall]
        \\blacklist = "1.1.1.1"
        \\blacklist = "2.2.2.2"
    ;
    const w = std.os.linux.write(sfd, body.ptr, body.len);
    if (std.os.linux.errno(w) != .SUCCESS) return error.SkipZigTest;

    // 每个重复键都会登记一份所有权；deinit 后 allocator 泄漏检测可验证无泄漏。
    var cfg = Config.init(std.testing.allocator);
    defer cfg.deinit();
    try cfg.load("zig-test-dup-string.toml");

    try std.testing.expectEqualStrings("second", cfg.static_root);
    try std.testing.expectEqualStrings("b.crt", cfg.tls.cert_file);
    try std.testing.expectEqualStrings("/v2", cfg.proxy.path_prefix);
    try std.testing.expectEqualStrings("2.2.2.2", cfg.firewall.blacklist);
}
