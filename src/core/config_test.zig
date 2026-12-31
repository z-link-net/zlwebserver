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
const LbStrategy = @import("../handler/proxy_types.zig").LbStrategy;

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
        \\dns_timeout_ms = 2500
        \\lb = "least_conn"
        \\[[upstreams]]
        \\node = "10.1.2.3:8080"
        \\weight = 5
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
    try std.testing.expectEqual(@as(u32, 2500), cfg.proxy.dns_timeout_ms);
    try std.testing.expectEqual(@as(u16, 9099), cfg.port);
    try std.testing.expectEqual(@as(usize, 1), cfg.upstreams.items.len);
    try std.testing.expectEqualStrings("10.1.2.3", cfg.upstreams.items[0].host);
    try std.testing.expectEqual(@as(u16, 8080), cfg.upstreams.items[0].port);
    try std.testing.expectEqual(@as(u16, 5), cfg.upstreams.items[0].weight);
    try std.testing.expectEqual(LbStrategy.least_conn, cfg.proxy.lb);

    // 默认值红线：未配置 [proxy] 时 enabled=false（零影响承诺）
    var dflt = Config.init(std.testing.allocator);
    defer dflt.deinit();
    try std.testing.expect(!dflt.proxy.enabled);
    try std.testing.expectEqual(@as(u32, 3000), dflt.proxy.connect_timeout_ms);
    try std.testing.expectEqual(@as(u32, 300_000), dflt.proxy.bridge_idle_timeout_ms);
    try std.testing.expectEqual(@as(u32, 5000), dflt.proxy.dns_timeout_ms);
    try std.testing.expectEqual(LbStrategy.round_robin, dflt.proxy.lb);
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
    try std.testing.expectEqualStrings("mlkem768_x25519", cfg.tls.cipher_suite);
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
    try std.testing.expectEqual(@as(@TypeOf(dflt.firewall.unknown_peer), .reject), dflt.firewall.unknown_peer);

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
    try cfg.parseLine("[unknown_section]", &sections);
    try cfg.parseLine("port = 9999", &sections);
    try std.testing.expectEqual(@as(u16, 8080), cfg.port);

    // 回到顶层段落（空行后的键仍属该未知段落语义），重新进入顶层需新段落标记；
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

test "config: transport limits and [quic] section parse with historical defaults" {
    var cfg = Config.init(std.testing.allocator);
    defer cfg.deinit();

    // 默认值必须与改造前的硬编码完全一致，未配置时行为不变。
    try std.testing.expectEqual(@as(usize, 16 * 1024), cfg.max_header_bytes);
    try std.testing.expectEqual(@as(u32, 3600), cfg.static_max_age_secs);
    try std.testing.expectEqual(@as(u32, 86400), cfg.alt_svc_max_age_secs);
    try std.testing.expect(cfg.alt_svc_persist);
    try std.testing.expectEqual(@as(u64, 10_000), cfg.quic.idle_timeout_ms);
    try std.testing.expectEqual(@as(u64, 2), cfg.quic.initial_rtt_ms);
    try std.testing.expectEqual(@as(u64, 1), cfg.quic.max_ack_delay_ms);
    try std.testing.expectEqual(@as(u32, 4), cfg.quic.ack_frequency);
    try std.testing.expectEqual(@as(u16, 1472), cfg.quic.initial_ptu);
    try std.testing.expectEqual(@as(u16, 1472), cfg.quic.max_ptu);

    var sections = Config.SectionState{};
    try cfg.parseLine("max_header_bytes = 32768", &sections);
    try cfg.parseLine("static_max_age_secs = 600", &sections);
    try cfg.parseLine("alt_svc_max_age_secs = 120", &sections);
    try cfg.parseLine("alt_svc_persist = false", &sections);
    try cfg.parseLine("[quic]", &sections);
    try cfg.parseLine("idle_timeout_ms = 20000", &sections);
    try cfg.parseLine("initial_rtt_ms = 5", &sections);
    try cfg.parseLine("max_ack_delay_ms = 2", &sections);
    try cfg.parseLine("ack_frequency = 8", &sections);
    try cfg.parseLine("initial_ptu = 1400", &sections);
    try cfg.parseLine("max_ptu = 1500", &sections);

    try std.testing.expectEqual(@as(usize, 32768), cfg.max_header_bytes);
    try std.testing.expectEqual(@as(u32, 600), cfg.static_max_age_secs);
    try std.testing.expectEqual(@as(u32, 120), cfg.alt_svc_max_age_secs);
    try std.testing.expect(!cfg.alt_svc_persist);
    try std.testing.expectEqual(@as(u64, 20000), cfg.quic.idle_timeout_ms);
    try std.testing.expectEqual(@as(u64, 5), cfg.quic.initial_rtt_ms);
    try std.testing.expectEqual(@as(u64, 2), cfg.quic.max_ack_delay_ms);
    try std.testing.expectEqual(@as(u32, 8), cfg.quic.ack_frequency);
    try std.testing.expectEqual(@as(u16, 1400), cfg.quic.initial_ptu);
    try std.testing.expectEqual(@as(u16, 1500), cfg.quic.max_ptu);
    try cfg.validate();
}

test "config: runtime static compression keys parse and validate" {
    var cfg = Config.init(std.testing.allocator);
    defer cfg.deinit();
    // 默认关闭：未配置时行为与 sidecar 方案一致。
    try std.testing.expect(!cfg.static_runtime_compress);
    try std.testing.expectEqual(@as(usize, 1024), cfg.static_runtime_compress_min_bytes);
    try std.testing.expectEqual(@as(usize, 256 * 1024), cfg.static_runtime_compress_max_bytes);

    var sections = Config.SectionState{};
    try cfg.parseLine("static_runtime_compress = true", &sections);
    try cfg.parseLine("static_runtime_compress_min_bytes = 2048", &sections);
    try cfg.parseLine("static_runtime_compress_max_bytes = 131072", &sections);
    try std.testing.expect(cfg.static_runtime_compress);
    try std.testing.expectEqual(@as(usize, 2048), cfg.static_runtime_compress_min_bytes);
    try std.testing.expectEqual(@as(usize, 131072), cfg.static_runtime_compress_max_bytes);
    try cfg.validate();

    cfg.static_runtime_compress_max_bytes = 1024;
    try std.testing.expectError(error.InvalidRuntimeCompressRange, cfg.validate());
}

test "config: cleanup intervals parse and validate" {
    var cfg = Config.init(std.testing.allocator);
    defer cfg.deinit();
    try std.testing.expectEqual(@as(u32, 10), cfg.tuning.tcp_cleanup_interval_ms);
    try std.testing.expectEqual(@as(u32, 1), cfg.tuning.quic_cleanup_interval_ms);

    var sections = Config.SectionState{};
    try cfg.parseLine("[tuning]", &sections);
    try cfg.parseLine("tcp_cleanup_interval_ms = 20", &sections);
    try cfg.parseLine("quic_cleanup_interval_ms = 3", &sections);
    try std.testing.expectEqual(@as(u32, 20), cfg.tuning.tcp_cleanup_interval_ms);
    try std.testing.expectEqual(@as(u32, 3), cfg.tuning.quic_cleanup_interval_ms);
    try cfg.validate();

    cfg.tuning.tcp_cleanup_interval_ms = 0;
    try std.testing.expectError(error.InvalidTcpCleanupInterval, cfg.validate());
    cfg.tuning.tcp_cleanup_interval_ms = 20;
    cfg.tuning.quic_cleanup_interval_ms = 0;
    try std.testing.expectError(error.InvalidQuicCleanupInterval, cfg.validate());
}

test "config: transport config validation fails closed" {
    var cfg = Config.init(std.testing.allocator);
    defer cfg.deinit();

    cfg.max_header_bytes = 128;
    try std.testing.expectError(error.InvalidMaxHeaderBytes, cfg.validate());
    cfg.max_header_bytes = 16 * 1024;

    cfg.quic.initial_rtt_ms = 0;
    try std.testing.expectError(error.InvalidQuicInitialRtt, cfg.validate());
    cfg.quic = .{};

    cfg.quic.ack_frequency = 0;
    try std.testing.expectError(error.InvalidQuicAckFrequency, cfg.validate());
    cfg.quic = .{};

    cfg.quic.initial_ptu = 1199;
    try std.testing.expectError(error.InvalidQuicPtu, cfg.validate());
    cfg.quic = .{};

    cfg.quic.max_ptu = 1400; // 小于 initial_ptu
    try std.testing.expectError(error.InvalidQuicPtu, cfg.validate());
    cfg.quic = .{};

    // 出站槽位固定 1536，initial_ptu 不得越界
    cfg.quic.initial_ptu = config.max_quic_tx_payload + 1;
    cfg.quic.max_ptu = cfg.quic.initial_ptu;
    try std.testing.expectError(error.InvalidQuicPtu, cfg.validate());
    cfg.quic = .{};

    cfg.proxy.dns_timeout_ms = 0;
    try std.testing.expectError(error.InvalidDnsTimeout, cfg.validate());
    cfg.proxy.dns_timeout_ms = 60_001;
    try std.testing.expectError(error.InvalidDnsTimeout, cfg.validate());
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

test "config: capacity and lifecycle tuning knobs parse" {
    var cfg = Config.init(std.testing.allocator);
    defer cfg.deinit();
    var sections = Config.SectionState{};

    try cfg.parseLine("[guard]", &sections);
    try cfg.parseLine("per_ip_slots = 1024", &sections);
    try cfg.parseLine("per_ip_probe = 24", &sections);
    try cfg.parseLine("[firewall]", &sections);
    try cfg.parseLine("max_entries = 512", &sections);
    try cfg.parseLine("[proxy]", &sections);
    try cfg.parseLine("max_upstreams = 8", &sections);
    try cfg.parseLine("unhealthy_after = 5", &sections);
    try cfg.parseLine("dns_poll_interval_us = 2000", &sections);
    try cfg.parseLine("dns_retry_interval_us = 750", &sections);
    try cfg.parseLine("[tuning]", &sections);
    try cfg.parseLine("h2_max_headers = 96", &sections);
    try cfg.parseLine("h2_max_header_block_bytes = 32768", &sections);
    try cfg.parseLine("h3_max_request_headers = 48", &sections);
    try cfg.parseLine("h3_max_response_headers = 24", &sections);
    try cfg.parseLine("metrics_interval_ms = 2000", &sections);
    try cfg.parseLine("malloc_trim_every_ticks = 10", &sections);
    try cfg.parseLine("drain_poll_interval_ms = 50", &sections);
    try cfg.parseLine("drain_timeout_secs = 9", &sections);
    try cfg.validate();

    try std.testing.expectEqual(@as(usize, 1024), cfg.guard.per_ip_slots);
    try std.testing.expectEqual(@as(usize, 24), cfg.guard.per_ip_probe);
    try std.testing.expectEqual(@as(usize, 512), cfg.firewall.max_entries);
    try std.testing.expectEqual(@as(usize, 8), cfg.proxy.max_upstreams);
    try std.testing.expectEqual(@as(u32, 5), cfg.proxy.unhealthy_after);
    try std.testing.expectEqual(@as(u32, 2000), cfg.proxy.dns_poll_interval_us);
    try std.testing.expectEqual(@as(u32, 750), cfg.proxy.dns_retry_interval_us);
    try std.testing.expectEqual(@as(usize, 96), cfg.tuning.h2_max_headers);
    try std.testing.expectEqual(@as(usize, 32768), cfg.tuning.h2_max_header_block_bytes);
    try std.testing.expectEqual(@as(usize, 48), cfg.tuning.h3_max_request_headers);
    try std.testing.expectEqual(@as(usize, 24), cfg.tuning.h3_max_response_headers);
    try std.testing.expectEqual(@as(u32, 2000), cfg.tuning.metrics_interval_ms);
    try std.testing.expectEqual(@as(u32, 10), cfg.tuning.malloc_trim_every_ticks);
    try std.testing.expectEqual(@as(u32, 50), cfg.tuning.drain_poll_interval_ms);
    try std.testing.expectEqual(@as(u64, 9), cfg.tuning.drain_timeout_secs);

    // 默认值红线：未配置时保持既有容量与节拍
    var dflt = Config.init(std.testing.allocator);
    defer dflt.deinit();
    try std.testing.expectEqual(@as(usize, 4096), dflt.guard.per_ip_slots);
    try std.testing.expectEqual(@as(usize, 16), dflt.guard.per_ip_probe);
    try std.testing.expectEqual(@as(usize, 1024), dflt.firewall.max_entries);
    try std.testing.expectEqual(@as(usize, 64), dflt.proxy.max_upstreams);
    try std.testing.expectEqual(@as(u32, 3), dflt.proxy.unhealthy_after);
    try std.testing.expectEqual(@as(usize, 128), dflt.tuning.h2_max_headers);
    try std.testing.expectEqual(@as(u32, 1000), dflt.tuning.metrics_interval_ms);
    try std.testing.expectEqual(@as(u64, 5), dflt.tuning.drain_timeout_secs);
}

test "config: capacity tuning rejects out-of-range values" {
    var cfg = Config.init(std.testing.allocator);
    defer cfg.deinit();

    cfg.guard.per_ip_slots = 1000;
    try std.testing.expectError(error.InvalidGuardPerIpSlots, cfg.validate());
    cfg.guard.per_ip_slots = 4096;

    cfg.guard.per_ip_probe = 0;
    try std.testing.expectError(error.InvalidGuardPerIpProbe, cfg.validate());
    cfg.guard.per_ip_probe = 16;

    cfg.firewall.max_entries = 0;
    try std.testing.expectError(error.InvalidFirewallMaxEntries, cfg.validate());
    cfg.firewall.max_entries = 1024;

    cfg.proxy.max_upstreams = 65;
    try std.testing.expectError(error.InvalidMaxUpstreams, cfg.validate());
    cfg.proxy.max_upstreams = 64;

    cfg.proxy.unhealthy_after = 0;
    try std.testing.expectError(error.InvalidUnhealthyAfter, cfg.validate());
    cfg.proxy.unhealthy_after = 3;

    cfg.proxy.dns_poll_interval_us = 49;
    try std.testing.expectError(error.InvalidDnsPollInterval, cfg.validate());
    cfg.proxy.dns_poll_interval_us = 1000;

    cfg.tuning.metrics_interval_ms = 99;
    try std.testing.expectError(error.InvalidMetricsInterval, cfg.validate());
    cfg.tuning.metrics_interval_ms = 1000;

    cfg.tuning.drain_timeout_secs = 3601;
    try std.testing.expectError(error.InvalidDrainTimeout, cfg.validate());
    cfg.tuning.drain_timeout_secs = 5;

    cfg.tuning.h2_max_headers = 129;
    try std.testing.expectError(error.InvalidH2MaxHeaders, cfg.validate());
    cfg.tuning.h2_max_headers = 128;

    cfg.tuning.h3_max_response_headers = 33;
    try std.testing.expectError(error.InvalidH3ResponseHeaders, cfg.validate());
    cfg.tuning.h3_max_response_headers = 32;

    try cfg.validate();
}

test "config: [[redirects]] parses from/to/status and rejects invalid from" {
    const tmp: [*:0]const u8 = "zig-test-redirects.toml";
    const fd = std.os.linux.open(tmp, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    if (std.os.linux.errno(fd) != .SUCCESS) return error.SkipZigTest;
    const sfd: i32 = @intCast(fd);
    defer _ = std.os.linux.close(sfd);
    defer _ = std.os.linux.unlink(tmp);
    const body =
        \\[[redirects]]
        \\from = "/old"
        \\to = "/new"
        \\status = 301
        \\[[redirects]]
        \\from = "relative"
        \\to = "/x"
    ;
    const w = std.os.linux.write(sfd, body.ptr, body.len);
    if (std.os.linux.errno(w) != .SUCCESS) return error.SkipZigTest;

    var cfg = Config.init(std.testing.allocator);
    defer cfg.deinit();
    try cfg.load("zig-test-redirects.toml");
    try std.testing.expectEqual(@as(usize, 1), cfg.redirects.items.len);
    try std.testing.expectEqualStrings("/old", cfg.redirects.items[0].from);
    try std.testing.expectEqualStrings("/new", cfg.redirects.items[0].to);
    try std.testing.expectEqual(@as(u16, 301), cfg.redirects.items[0].status);
}

test "config: [[headers]] parses and scopes name/value per table" {
    const tmp: [*:0]const u8 = "zig-test-headers.toml";
    const fd = std.os.linux.open(tmp, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    if (std.os.linux.errno(fd) != .SUCCESS) return error.SkipZigTest;
    const sfd: i32 = @intCast(fd);
    defer _ = std.os.linux.close(sfd);
    defer _ = std.os.linux.unlink(tmp);
    const body =
        \\[[headers]]
        \\match = "/a"
        \\name = "X-Frame-Options"
        \\value = "DENY"
        \\[[headers]]
        \\match = "bad"
        \\name = "X-Leak"
        \\value = "no"
    ;
    const w = std.os.linux.write(sfd, body.ptr, body.len);
    if (std.os.linux.errno(w) != .SUCCESS) return error.SkipZigTest;

    var cfg = Config.init(std.testing.allocator);
    defer cfg.deinit();
    try cfg.load("zig-test-headers.toml");
    try std.testing.expectEqual(@as(usize, 1), cfg.headers.items.len);
    try std.testing.expectEqualStrings("/a", cfg.headers.items[0].match);
    try std.testing.expectEqualStrings("X-Frame-Options", cfg.headers.items[0].name);
    try std.testing.expectEqualStrings("DENY", cfg.headers.items[0].value);
}

test "config: [[rewrites]] parses from/to and rejects non-'/' targets" {
    const tmp: [*:0]const u8 = "zig-test-rewrites.toml";
    const fd = std.os.linux.open(tmp, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    if (std.os.linux.errno(fd) != .SUCCESS) return error.SkipZigTest;
    const sfd: i32 = @intCast(fd);
    defer _ = std.os.linux.close(sfd);
    defer _ = std.os.linux.unlink(tmp);
    const body =
        \\[[rewrites]]
        \\from = "/assets"
        \\to = "/static"
        \\[[rewrites]]
        \\from = "/bad"
        \\to = "relative"
    ;
    const w = std.os.linux.write(sfd, body.ptr, body.len);
    if (std.os.linux.errno(w) != .SUCCESS) return error.SkipZigTest;

    var cfg = Config.init(std.testing.allocator);
    defer cfg.deinit();
    try cfg.load("zig-test-rewrites.toml");
    // 第二个表的 to 非法 → 该 from 保留但 to 为空（wire 阶段跳过），不污染第一个表。
    try std.testing.expectEqual(@as(usize, 2), cfg.rewrites.items.len);
    try std.testing.expectEqualStrings("/assets", cfg.rewrites.items[0].from);
    try std.testing.expectEqualStrings("/static", cfg.rewrites.items[0].to);
    try std.testing.expectEqualStrings("/bad", cfg.rewrites.items[1].from);
    try std.testing.expectEqualStrings("", cfg.rewrites.items[1].to);
}

test "config: [logging] level parses and keeps previous on invalid" {
    var cfg = Config.init(std.testing.allocator);
    defer cfg.deinit();
    var sections = Config.SectionState{};
    try cfg.parseLine("[logging]", &sections);
    try cfg.parseLine("level = \"info\"", &sections);
    try std.testing.expectEqual(std.log.Level.info, cfg.logging.level);
    try cfg.parseLine("level = \"bogus\"", &sections);
    try std.testing.expectEqual(std.log.Level.info, cfg.logging.level);
}

test "config: [[sites]] parses host/root per table" {
    const tmp: [*:0]const u8 = "zig-test-sites.toml";
    const fd = std.os.linux.open(tmp, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    if (std.os.linux.errno(fd) != .SUCCESS) return error.SkipZigTest;
    const sfd: i32 = @intCast(fd);
    defer _ = std.os.linux.close(sfd);
    defer _ = std.os.linux.unlink(tmp);
    const body =
        \\[[sites]]
        \\host = "a.example"
        \\root = "/srv/a"
        \\[[sites]]
        \\host = "b.example"
        \\root = "/srv/b"
        \\[[sites]]
        \\host = "c.example"
        \\proxy_prefix = "/api/"
        \\cert_file = "certs/server.crt"
        \\key_file = "certs/server.key"
        \\ocsp_file = "certs/ocsp.der"
    ;
    const w = std.os.linux.write(sfd, body.ptr, body.len);
    if (std.os.linux.errno(w) != .SUCCESS) return error.SkipZigTest;

    var cfg = Config.init(std.testing.allocator);
    defer cfg.deinit();
    try cfg.load("zig-test-sites.toml");
    try std.testing.expectEqual(@as(usize, 3), cfg.sites.items.len);
    try std.testing.expectEqualStrings("a.example", cfg.sites.items[0].host);
    try std.testing.expectEqualStrings("/srv/a", cfg.sites.items[0].root);
    try std.testing.expectEqualStrings("", cfg.sites.items[0].proxy_prefix);
    try std.testing.expectEqualStrings("b.example", cfg.sites.items[1].host);
    try std.testing.expectEqualStrings("/srv/b", cfg.sites.items[1].root);
    try std.testing.expectEqualStrings("c.example", cfg.sites.items[2].host);
    try std.testing.expectEqualStrings("", cfg.sites.items[2].root);
    try std.testing.expectEqualStrings("/api", cfg.sites.items[2].proxy_prefix);
    try std.testing.expectEqualStrings("certs/server.crt", cfg.sites.items[2].cert_file);
    try std.testing.expectEqualStrings("certs/server.key", cfg.sites.items[2].key_file);
    try std.testing.expectEqualStrings("certs/ocsp.der", cfg.sites.items[2].ocsp_file);
}

test "config: upstream_groups and locations parse with defaults and header ops" {
    const tmp: [*:0]const u8 = "zig-test-locations.toml";
    const fd = std.os.linux.open(tmp, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o600);
    if (std.os.linux.errno(fd) != .SUCCESS) return error.SkipZigTest;
    const sfd: i32 = @intCast(fd);
    defer _ = std.os.linux.close(sfd);
    defer _ = std.os.linux.unlink(tmp);
    const body =
        \\[proxy]
        \\enabled = true
        \\lb = "round_robin"
        \\connect_timeout_ms = 3000
        \\bridge_idle_timeout_ms = 300000
        \\max_buffered_request = 131072
        \\[[upstream_groups]]
        \\name = "api"
        \\lb = "least_conn"
        \\unhealthy_after = 2
        \\[[upstreams]]
        \\node = "10.0.0.1:9000"
        \\group = "api"
        \\weight = 3
        \\[[upstreams]]
        \\node = "h2c://10.0.0.2:9000"
        \\group = "api"
        \\[[upstreams]]
        \\node = "127.0.0.1:9100"
        \\[[locations]]
        \\match = "/api/v1"
        \\host = "api.test"
        \\upstream_group = "api"
        \\strip_prefix = "/v2"
        \\connect_timeout_ms = 1500
        \\bridge_idle_timeout_ms = 60000
        \\max_buffered_request = 2048
        \\forwarded_headers = true
        \\set_request_header = "Host: up.internal"
        \\remove_request_header = "X-Internal"
        \\add_response_header = "X-Gateway: zl"
        \\remove_response_header = "Server"
    ;
    const w = std.os.linux.write(sfd, body.ptr, body.len);
    if (std.os.linux.errno(w) != .SUCCESS) return error.SkipZigTest;

    var cfg = Config.init(std.testing.allocator);
    defer cfg.deinit();
    try cfg.load("zig-test-locations.toml");
    try cfg.validate();
    try std.testing.expectEqual(@as(usize, 3), cfg.upstreams.items.len);
    try std.testing.expectEqualStrings("api", cfg.upstreams.items[0].group);
    try std.testing.expectEqualStrings("api", cfg.upstreams.items[1].group);
    try std.testing.expectEqualStrings("", cfg.upstreams.items[2].group);
    try std.testing.expectEqual(@as(u16, 3), cfg.upstreams.items[0].weight);
    try std.testing.expectEqual(@as(usize, 1), cfg.upstream_groups.items.len);
    try std.testing.expectEqualStrings("api", cfg.upstream_groups.items[0].name);
    try std.testing.expectEqual(LbStrategy.least_conn, cfg.upstream_groups.items[0].lb.?);
    try std.testing.expectEqual(@as(u32, 2), cfg.upstream_groups.items[0].unhealthy_after.?);
    try std.testing.expectEqual(@as(usize, 1), cfg.locations.items.len);
    const loc = cfg.locations.items[0];
    try std.testing.expectEqualStrings("/api/v1", loc.match);
    try std.testing.expectEqualStrings("api.test", loc.host);
    try std.testing.expectEqualStrings("api", loc.upstream_group);
    try std.testing.expectEqualStrings("/v2", loc.strip_prefix.?);
    try std.testing.expectEqual(@as(u32, 1500), loc.connect_timeout_ms.?);
    try std.testing.expectEqual(@as(u32, 60000), loc.bridge_idle_timeout_ms.?);
    try std.testing.expectEqual(@as(usize, 2048), loc.max_buffered_request.?);
    try std.testing.expect(loc.forwarded_headers);
    try std.testing.expectEqual(@as(usize, 2), loc.req_ops.items.len);
    try std.testing.expectEqual(@as(usize, 2), loc.resp_ops.items.len);
    try std.testing.expectEqualStrings("Host", loc.req_ops.items[0].name);
    try std.testing.expectEqualStrings("up.internal", loc.req_ops.items[0].value);
    try std.testing.expectEqual(@as(@TypeOf(loc.req_ops.items[1].kind), .remove), loc.req_ops.items[1].kind);
    try std.testing.expectEqualStrings("X-Internal", loc.req_ops.items[1].name);
    try std.testing.expectEqual(@as(@TypeOf(loc.resp_ops.items[1].kind), .remove), loc.resp_ops.items[1].kind);
}

test "config: proxy HA keys (health probe + sticky) parse and validate" {
    const tmp: [*:0]const u8 = "zig-test-proxy-ha.toml";
    const fd = std.os.linux.open(tmp, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o600);
    if (std.os.linux.errno(fd) != .SUCCESS) return error.SkipZigTest;
    const sfd: i32 = @intCast(fd);
    defer _ = std.os.linux.close(sfd);
    defer _ = std.os.linux.unlink(tmp);
    const body =
        \\[proxy]
        \\enabled = true
        \\lb = "hash"
        \\hash_key = "header:X-Tenant"
        \\health_check_path = "/healthz"
        \\health_check_timeout_ms = 1200
        \\health_check_healthy_after = 2
        \\sticky_cookie = "zl_sticky"
        \\sticky_ttl_secs = 3600
        \\next_upstream_status = "502,503,504"
        \\slow_start_secs = 30
        \\[[upstream_groups]]
        \\name = "api"
        \\sticky_cookie = "api_sticky"
        \\sticky_ttl_secs = 60
        \\hash_key = "uri"
        \\health_check_path = "/group-healthz"
        \\health_check_timeout_ms = 800
        \\health_check_healthy_after = 3
        \\slow_start_secs = 10
        \\[[upstreams]]
        \\node = "127.0.0.1:9000"
        \\group = "api"
    ;
    const w = std.os.linux.write(sfd, body.ptr, body.len);
    if (std.os.linux.errno(w) != .SUCCESS) return error.SkipZigTest;

    var cfg = Config.init(std.testing.allocator);
    defer cfg.deinit();
    try cfg.load("zig-test-proxy-ha.toml");
    try cfg.validate();
    try std.testing.expectEqualStrings("/healthz", cfg.proxy.health_check_path);
    try std.testing.expectEqual(@as(u32, 1200), cfg.proxy.health_check_timeout_ms);
    try std.testing.expectEqual(@as(u32, 2), cfg.proxy.health_check_healthy_after);
    try std.testing.expectEqualStrings("zl_sticky", cfg.proxy.sticky_cookie);
    try std.testing.expectEqual(@as(u32, 3600), cfg.proxy.sticky_ttl_secs);
    try std.testing.expectEqual(LbStrategy.hash, cfg.proxy.lb);
    try std.testing.expectEqualStrings("header:X-Tenant", cfg.proxy.hash_key);
    try std.testing.expectEqualStrings("502,503,504", cfg.proxy.next_upstream_status);
    try std.testing.expectEqual(@as(u32, 30), cfg.proxy.slow_start_secs);
    try std.testing.expectEqualStrings("api_sticky", cfg.upstream_groups.items[0].sticky_cookie.?);
    try std.testing.expectEqual(@as(u32, 60), cfg.upstream_groups.items[0].sticky_ttl_secs.?);
    try std.testing.expectEqualStrings("uri", cfg.upstream_groups.items[0].hash_key.?);
    try std.testing.expectEqualStrings("/group-healthz", cfg.upstream_groups.items[0].health_check_path.?);
    try std.testing.expectEqual(@as(u32, 800), cfg.upstream_groups.items[0].health_check_timeout_ms.?);
    try std.testing.expectEqual(@as(u32, 3), cfg.upstream_groups.items[0].health_check_healthy_after.?);
    try std.testing.expectEqual(@as(u32, 10), cfg.upstream_groups.items[0].slow_start_secs.?);
}

test "config: proxy HA invalid values fail closed" {
    const path: [*:0]const u8 = "zig-test-proxy-ha-bad.toml";
    const cases = [_]struct { body: []const u8, expected: anyerror }{
        .{ .body = "[proxy]\nhealth_check_path = \"healthz\"\n", .expected = error.InvalidHealthCheckPath },
        .{ .body = "[proxy]\nhealth_check_timeout_ms = 99\n", .expected = error.InvalidHealthCheckTimeout },
        .{ .body = "[proxy]\nhealth_check_healthy_after = 0\n", .expected = error.InvalidHealthCheckHealthyAfter },
        .{ .body = "[proxy]\nsticky_cookie = \"bad cookie\"\n", .expected = error.InvalidStickyCookie },
        .{ .body = "[proxy]\nsticky_ttl_secs = 31536001\n", .expected = error.InvalidStickyTtl },
        .{ .body = "[proxy]\nhash_key = \"header:\"\n", .expected = error.InvalidHashKey },
        .{ .body = "[proxy]\nhash_key = \"path\"\n", .expected = error.InvalidHashKey },
        .{ .body = "[[upstream_groups]]\nname = \"api\"\nhash_key = \"cookie:bad name\"\n", .expected = error.InvalidHashKey },
        .{ .body = "[[upstream_groups]]\nname = \"api\"\nhealth_check_path = \"relative\"\n", .expected = error.InvalidHealthCheckPath },
        .{ .body = "[[upstream_groups]]\nname = \"api\"\nhealth_check_timeout_ms = 50\n", .expected = error.InvalidHealthCheckTimeout },
        .{ .body = "[[upstream_groups]]\nname = \"api\"\nhealth_check_healthy_after = 101\n", .expected = error.InvalidHealthCheckHealthyAfter },
        .{ .body = "[proxy]\nnext_upstream_status = \"abc\"\n", .expected = error.InvalidNextUpstreamStatus },
        .{ .body = "[proxy]\nnext_upstream_status = \"600\"\n", .expected = error.InvalidNextUpstreamStatus },
        .{ .body = "[proxy]\nslow_start_secs = 3601\n", .expected = error.InvalidSlowStart },
        .{ .body = "[[upstream_groups]]\nname = \"api\"\nslow_start_secs = 3601\n", .expected = error.InvalidSlowStart },
    };
    for (cases) |case| {
        const fd = std.os.linux.open(path, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o600);
        if (std.os.linux.errno(fd) != .SUCCESS) return error.SkipZigTest;
        const sfd: i32 = @intCast(fd);
        defer _ = std.os.linux.close(sfd);
        defer _ = std.os.linux.unlink(path);
        const w = std.os.linux.write(sfd, case.body.ptr, case.body.len);
        if (std.os.linux.errno(w) != .SUCCESS) return error.SkipZigTest;

        var cfg = Config.init(std.testing.allocator);
        defer cfg.deinit();
        try cfg.load("zig-test-proxy-ha-bad.toml");
        try std.testing.expectError(case.expected, cfg.validate());
    }
}

test "config: invalid location references and header ops fail closed" {
    const path: [*:0]const u8 = "zig-test-locations-bad.toml";
    const cases = [_]struct { body: []const u8, expected: anyerror }{
        .{
            .body =
            \\[[upstream_groups]]
            \\name = "api"
            \\[[upstreams]]
            \\node = "127.0.0.1:9000"
            \\group = "api"
            \\[[locations]]
            \\match = "/api"
            \\upstream_group = "missing"
            ,
            .expected = error.UnknownUpstreamGroup,
        },
        .{
            .body =
            \\[[upstreams]]
            \\node = "127.0.0.1:9000"
            \\[[locations]]
            \\match = "/api"
            \\upstream_group = "default"
            \\set_request_header = "Content-Length: 1"
            ,
            .expected = error.InvalidLocationHeaderOp,
        },
        .{
            .body =
            \\[[upstreams]]
            \\node = "127.0.0.1:9000"
            \\[[locations]]
            \\match = "/api"
            \\upstream_group = "default"
            \\[[locations]]
            \\match = "/api"
            \\upstream_group = "default"
            ,
            .expected = error.DuplicateLocation,
        },
    };
    for (cases) |case| {
        const fd = std.os.linux.open(path, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o600);
        if (std.os.linux.errno(fd) != .SUCCESS) return error.SkipZigTest;
        const sfd: i32 = @intCast(fd);
        defer _ = std.os.linux.close(sfd);
        defer _ = std.os.linux.unlink(path);
        const w = std.os.linux.write(sfd, case.body.ptr, case.body.len);
        if (std.os.linux.errno(w) != .SUCCESS) return error.SkipZigTest;
        var cfg = Config.init(std.testing.allocator);
        defer cfg.deinit();
        try cfg.load("zig-test-locations-bad.toml");
        try std.testing.expectError(case.expected, cfg.validate());
    }
}

test "config: auth policies, location ACL/cache and firewall allowlist parse and validate" {
    const path: [*:0]const u8 = "zig-test-auth-acl.toml";
    const fd = std.os.linux.open(path, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o600);
    if (std.os.linux.errno(fd) != .SUCCESS) return error.SkipZigTest;
    const sfd: i32 = @intCast(fd);
    defer _ = std.os.linux.close(sfd);
    defer _ = std.os.linux.unlink(path);
    const body =
        \\[proxy]
        \\enabled = true
        \\[firewall]
        \\enabled = true
        \\blacklist = "10.0.0.0/8, 2001:db8::/32"
        \\allowlist = "192.168.0.0/16"
        \\[[upstreams]]
        \\node = "127.0.0.1:9000"
        \\[[auth_policies]]
        \\name = "ops"
        \\type = "bearer"
        \\realm = "ops"
        \\tokens = "a, b"
        \\[[auth_policies]]
        \\name = "jwt"
        \\type = "jwt"
        \\secret = "s3cr3t"
        \\issuer = "zl"
        \\audience = "api"
        \\leeway_secs = 5
        \\[[locations]]
        \\match = "/api"
        \\upstream_group = "default"
        \\auth = "ops"
        \\allow = "10.0.0.0/8, 2001:db8::/32"
        \\deny = "10.1.0.0/16"
        \\cache_ttl_secs = 30
    ;
    const w = std.os.linux.write(sfd, body.ptr, body.len);
    if (std.os.linux.errno(w) != .SUCCESS) return error.SkipZigTest;
    var cfg = Config.init(std.testing.allocator);
    defer cfg.deinit();
    try cfg.load("zig-test-auth-acl.toml");
    try cfg.validate();
    try std.testing.expectEqualStrings("192.168.0.0/16", cfg.firewall.allowlist);
    try std.testing.expectEqual(@as(usize, 2), cfg.auth_policies.items.len);
    try std.testing.expectEqual(@as(@TypeOf(cfg.auth_policies.items[0].kind), .bearer), cfg.auth_policies.items[0].kind);
    try std.testing.expectEqualStrings("s3cr3t", cfg.auth_policies.items[1].secret);
    try std.testing.expectEqual(@as(u32, 5), cfg.auth_policies.items[1].leeway_secs);
    const loc = cfg.locations.items[0];
    try std.testing.expectEqualStrings("ops", loc.auth);
    try std.testing.expectEqual(@as(usize, 2), loc.allow.items.len);
    try std.testing.expectEqual(@as(usize, 1), loc.deny.items.len);
    try std.testing.expectEqual(@as(?u32, 30), loc.cache_ttl_secs);
}

test "config: invalid firewall CIDR fails closed" {
    const path: [*:0]const u8 = "zig-test-firewall-cidr-bad.toml";
    const cases = [_][]const u8{
        "[firewall]\nenabled = true\nblacklist = \"not-a-cidr\"\n",
        "[firewall]\nenabled = true\nallowlist = \"10.0.0.0/33\"\n",
        "[firewall]\nenabled = true\nallowlist = \"10.0.0.0/8, 2001:db8::/129\"\n",
    };
    for (cases) |body| {
        const fd = std.os.linux.open(path, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o600);
        if (std.os.linux.errno(fd) != .SUCCESS) return error.SkipZigTest;
        const sfd: i32 = @intCast(fd);
        defer _ = std.os.linux.close(sfd);
        defer _ = std.os.linux.unlink(path);
        const w = std.os.linux.write(sfd, body.ptr, body.len);
        if (std.os.linux.errno(w) != .SUCCESS) return error.SkipZigTest;
        var cfg = Config.init(std.testing.allocator);
        defer cfg.deinit();
        try cfg.load("zig-test-firewall-cidr-bad.toml");
        try std.testing.expectError(error.InvalidFirewallCidr, cfg.validate());
    }
}

test "config: invalid auth, ACL and cache settings fail closed" {
    const path: [*:0]const u8 = "zig-test-auth-acl-bad.toml";
    const cases = [_]struct { body: []const u8, expected: anyerror }{
        .{
            .body =
            \\[proxy]
            \\enabled = true
            \\[[upstreams]]
            \\node = "127.0.0.1:9000"
            \\[[locations]]
            \\match = "/api"
            \\upstream_group = "default"
            \\auth = "missing"
            ,
            .expected = error.UnknownAuthPolicy,
        },
        .{
            .body =
            \\[proxy]
            \\enabled = true
            \\[[upstreams]]
            \\node = "127.0.0.1:9000"
            \\[[locations]]
            \\match = "/api"
            \\upstream_group = "default"
            \\allow = "not-a-cidr"
            ,
            .expected = error.InvalidLocationAcl,
        },
        .{
            .body =
            \\[proxy]
            \\enabled = true
            \\[[upstreams]]
            \\node = "127.0.0.1:9000"
            \\[[locations]]
            \\match = "/api"
            \\upstream_group = "default"
            \\cache_ttl_secs = 86401
            ,
            .expected = error.InvalidLocationCacheTtl,
        },
        .{
            .body =
            \\[[auth_policies]]
            \\name = "basic-bad"
            \\type = "basic"
            \\credentials = "nocolon"
            ,
            .expected = error.InvalidAuthCredential,
        },
        .{
            .body =
            \\[[auth_policies]]
            \\name = "type-bad"
            \\type = "barer"
            \\tokens = "x"
            ,
            .expected = error.InvalidAuthPolicyType,
        },
    };
    for (cases) |case| {
        const fd = std.os.linux.open(path, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o600);
        if (std.os.linux.errno(fd) != .SUCCESS) return error.SkipZigTest;
        const sfd: i32 = @intCast(fd);
        defer _ = std.os.linux.close(sfd);
        defer _ = std.os.linux.unlink(path);
        const w = std.os.linux.write(sfd, case.body.ptr, case.body.len);
        if (std.os.linux.errno(w) != .SUCCESS) return error.SkipZigTest;
        var cfg = Config.init(std.testing.allocator);
        defer cfg.deinit();
        try cfg.load("zig-test-auth-acl-bad.toml");
        try std.testing.expectError(case.expected, cfg.validate());
    }
}
