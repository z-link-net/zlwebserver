//! Config TOML 解析实现。
// ============================================================================
// Config TOML 解析（Config Parser）
//
// 自 config.zig 拆分（2026-12-05）：段落状态、表驱动键值赋值、各 [section]
// 解析与顶层键解析。Config 保留结构、加载、校验与 parseLine 薄转发。
// ============================================================================
const std = @import("std");
const config_mod = @import("config.zig");
const Config = config_mod.Config;

/// TOML 段落状态（同一时刻最多一个为 true）。
pub const SectionState = struct {
    upstream: bool = false,
    keepalive: bool = false,
    tuning: bool = false,
    tls: bool = false,
    proxy: bool = false,
    guard: bool = false,
    firewall: bool = false,
    access_log: bool = false,
    metrics: bool = false,
    /// 未识别段落：其下键值全部忽略（避免误落到 top-level 解析）。
    unknown: bool = false,
};

/// 解析单行：段落头切换状态，键值行按当前段落分发。
pub fn parseLine(self: *Config, line: []const u8, sections: *SectionState) !void {
    const trimmed = std.mem.trim(u8, line, " \t\r");
    if (trimmed.len == 0 or trimmed[0] == '#') return;

    // 处理 [section] 段落标记
    if (trimmed[0] == '[' and trimmed[trimmed.len - 1] == ']') {
        const section = std.mem.trim(u8, trimmed, "[] ");
        sections.* = .{
            .upstream = std.mem.eql(u8, section, "upstreams"),
            .keepalive = std.mem.eql(u8, section, "keepalive"),
            .tuning = std.mem.eql(u8, section, "tuning"),
            .tls = std.mem.eql(u8, section, "tls") or std.mem.eql(u8, section, "server.tls"),
            .proxy = std.mem.eql(u8, section, "proxy"),
            .guard = std.mem.eql(u8, section, "guard"),
            .firewall = std.mem.eql(u8, section, "firewall"),
            .access_log = std.mem.eql(u8, section, "access_log"),
            .metrics = std.mem.eql(u8, section, "metrics"),
        };
        sections.unknown = !(sections.upstream or sections.keepalive or sections.tuning or sections.tls or sections.proxy or sections.guard or sections.firewall or sections.access_log or sections.metrics);
        if (sections.unknown) {
            std.log.warn("config: unknown section [{s}] ignored", .{section});
        }
        return;
    }

    // 未识别段落下的键不属于任何已知语义，直接忽略。
    if (sections.unknown) return;

    const eq_idx = std.mem.indexOf(u8, trimmed, "=") orelse return;
    const key = std.mem.trim(u8, trimmed[0..eq_idx], " ");
    const raw_val = std.mem.trim(u8, trimmed[eq_idx + 1 ..], " ");
    const val = if (std.mem.indexOfScalar(u8, raw_val, '#')) |comment_idx|
        std.mem.trim(u8, raw_val[0..comment_idx], " \"")
    else
        std.mem.trim(u8, raw_val, " \"");

    if (sections.tuning) return parseTuningSection(self, key, val);
    if (sections.keepalive) return parseKeepaliveSection(self, key, val);
    if (sections.tls) return parseTlsSection(self, key, val);
    if (sections.proxy) return parseProxySection(self, key, val);
    if (sections.guard) return parseGuardSection(self, key, val);
    if (sections.firewall) return parseFirewallSection(self, key, val);
    if (sections.access_log) return parseAccessLogSection(self, key, val);
    if (sections.metrics) return parseMetricsSection(self, key, val);
    if (sections.upstream) return parseUpstreamKey(self, key, val);
    return parseTopLevelKey(self, key, val);
}

/// 配置值类型（用于编译期表驱动解析）。
const ValueKind = enum { u16, u32, u64, usize, f64, boolean, string };

/// 单条键定义：names 支持别名，field 为所在段内的字段名。
/// custom 用于枚举映射、堆内存替换等无法用通用赋值表达的场景。
const KeySpec = struct {
    names: []const []const u8,
    field: []const u8 = "",
    kind: ValueKind = .usize,
    custom: ?*const fn (*Config, []const u8) anyerror!void = null,
};

fn matchesAny(names: []const []const u8, key: []const u8) bool {
    for (names) |name| {
        if (std.mem.eql(u8, name, key)) return true;
    }
    return false;
}

fn isTrue(val: []const u8) bool {
    return std.mem.eql(u8, val, "true") or std.mem.eql(u8, val, "1");
}

/// 表驱动应用一条键值；返回 false 表示当前段不认识该键。
fn applyKey(self: *Config, section_name: []const u8, section: anytype, comptime specs: anytype, key: []const u8, val: []const u8) !bool {
    _ = section_name;
    inline for (specs) |spec| {
        if (matchesAny(spec.names, key)) {
            if (spec.custom) |custom| {
                try custom(self, val);
            } else switch (spec.kind) {
                .u16 => @field(section.*, spec.field) = try std.fmt.parseUnsigned(u16, val, 10),
                .u32 => @field(section.*, spec.field) = try std.fmt.parseUnsigned(u32, val, 10),
                .u64 => @field(section.*, spec.field) = try std.fmt.parseUnsigned(u64, val, 10),
                .usize => @field(section.*, spec.field) = try std.fmt.parseUnsigned(usize, val, 10),
                .f64 => @field(section.*, spec.field) = try std.fmt.parseFloat(f64, val),
                .boolean => @field(section.*, spec.field) = isTrue(val),
                .string => @field(section.*, spec.field) = try self.dupeOwned(val),
            }
            return true;
        }
    }
    return false;
}

/// 未识别键告警（此前静默忽略）。
fn warnUnknownKey(section: []const u8, key: []const u8) void {
    _ = config_mod.unknown_key_warnings.fetchAdd(1, .monotonic);
    std.log.warn("config: unknown key '{s}' in [{s}] section", .{ key, section });
}

fn setAliasTlsPort(self: *Config, val: []const u8) anyerror!void {
    self.tls.port = try std.fmt.parseUnsigned(u16, val, 10);
}

fn setQuicEngine(self: *Config, val: []const u8) anyerror!void {
    if (std.mem.eql(u8, val, "native")) {
        self.quic_engine_type = .native;
    } else {
        self.quic_engine_type = .hybrid;
    }
}

fn setQuicCongestionControl(self: *Config, val: []const u8) anyerror!void {
    self.quic_congestion_control = config_mod.QuicCongestionControl.parse(val);
}

fn setDriver(self: *Config, val: []const u8) anyerror!void {
    self.driver = try config_mod.NetworkDriver.parse(val);
}

fn setProxyPathPrefix(self: *Config, val: []const u8) anyerror!void {
    self.proxy.path_prefix = try self.dupeOwned(val);
}

fn setFirewallBlacklist(self: *Config, val: []const u8) anyerror!void {
    self.firewall.blacklist = try self.dupeOwned(val);
}

fn setFirewallUnknownPeer(self: *Config, val: []const u8) anyerror!void {
    if (std.mem.eql(u8, val, "allow")) {
        self.firewall.unknown_peer = .allow;
    } else if (std.mem.eql(u8, val, "reject")) {
        self.firewall.unknown_peer = .reject;
    } else {
        return error.InvalidUnknownPeerPolicy;
    }
}

/// [tuning] 段。
fn parseTuningSection(self: *Config, key: []const u8, val: []const u8) !void {
    const specs = [_]KeySpec{
        .{ .names = &.{"control_reap_budget"}, .field = "control_reap_budget", .kind = .usize },
        .{ .names = &.{"control_accept_budget"}, .field = "control_accept_budget", .kind = .usize },
        .{ .names = &.{"control_outgoing_budget"}, .field = "control_outgoing_budget", .kind = .usize },
        .{ .names = &.{"control_busy_poll_interval"}, .field = "control_busy_poll_interval", .kind = .usize },
        .{ .names = &.{"profile_sample_rate"}, .field = "profile_sample_rate", .kind = .u32 },
        .{ .names = &.{"zero_copy_tx"}, .field = "zero_copy_tx", .kind = .boolean },
        .{ .names = &.{"reap_batch_size"}, .field = "reap_batch_size", .kind = .usize },
        .{ .names = &.{"adaptive_spin_count"}, .field = "adaptive_spin_count", .kind = .usize },
        .{ .names = &.{"shm_magazine_capacity"}, .field = "shm_magazine_capacity", .kind = .usize },
        .{ .names = &.{"shm_magazine_batch_refill"}, .field = "shm_magazine_batch_refill", .kind = .usize },
        .{ .names = &.{"h2_max_streams"}, .field = "h2_max_streams", .kind = .u16 },
    };
    if (!try applyKey(self, "tuning", &self.tuning, specs, key, val)) warnUnknownKey("tuning", key);
}

/// [keepalive] 段。
fn parseKeepaliveSection(self: *Config, key: []const u8, val: []const u8) !void {
    const specs = [_]KeySpec{
        .{ .names = &.{"idle_timeout_secs"}, .field = "idle_timeout_secs", .kind = .u64 },
        .{ .names = &.{"max_requests"}, .field = "max_requests", .kind = .u32 },
    };
    if (!try applyKey(self, "keepalive", &self.keepalive, specs, key, val)) warnUnknownKey("keepalive", key);
}

/// [tls] / [server.tls] 段。
fn parseTlsSection(self: *Config, key: []const u8, val: []const u8) !void {
    const specs = [_]KeySpec{
        .{ .names = &.{"enabled"}, .field = "enabled", .kind = .boolean },
        .{ .names = &.{"port"}, .field = "port", .kind = .u16 },
        .{ .names = &.{"cert_file"}, .field = "cert_file", .kind = .string },
        .{ .names = &.{"key_file"}, .field = "key_file", .kind = .string },
        .{ .names = &.{"ocsp_file"}, .field = "ocsp_file", .kind = .string },
        .{ .names = &.{"cipher_suite"}, .field = "cipher_suite", .kind = .string },
    };
    if (!try applyKey(self, "tls", &self.tls, specs, key, val)) warnUnknownKey("tls", key);
}

/// [proxy] 段。
fn parseProxySection(self: *Config, key: []const u8, val: []const u8) !void {
    const specs = [_]KeySpec{
        .{ .names = &.{"enabled"}, .field = "enabled", .kind = .boolean },
        .{ .names = &.{"path_prefix"}, .custom = setProxyPathPrefix },
        .{ .names = &.{"connect_timeout_ms"}, .field = "connect_timeout_ms", .kind = .u32 },
        .{ .names = &.{"bridge_idle_timeout_ms"}, .field = "bridge_idle_timeout_ms", .kind = .u32 },
        .{ .names = &.{"max_buffered_request"}, .field = "max_buffered_request", .kind = .usize },
        .{ .names = &.{"health_check_interval_ms"}, .field = "health_check_interval_ms", .kind = .u32 },
    };
    if (!try applyKey(self, "proxy", &self.proxy, specs, key, val)) warnUnknownKey("proxy", key);
}

/// [guard] 段。
fn parseGuardSection(self: *Config, key: []const u8, val: []const u8) !void {
    const specs = [_]KeySpec{
        .{ .names = &.{"enabled"}, .field = "enabled", .kind = .boolean },
        .{ .names = &.{"rate"}, .field = "rate", .kind = .f64 },
        .{ .names = &.{"burst"}, .field = "burst", .kind = .f64 },
        .{ .names = &.{"per_ip_rate"}, .field = "per_ip_rate", .kind = .f64 },
        .{ .names = &.{"per_ip_burst"}, .field = "per_ip_burst", .kind = .f64 },
    };
    if (!try applyKey(self, "guard", &self.guard, specs, key, val)) warnUnknownKey("guard", key);
}

/// [firewall] 段。
fn parseFirewallSection(self: *Config, key: []const u8, val: []const u8) !void {
    const specs = [_]KeySpec{
        .{ .names = &.{"enabled"}, .field = "enabled", .kind = .boolean },
        .{ .names = &.{"blacklist"}, .custom = setFirewallBlacklist },
        .{ .names = &.{"unknown_peer"}, .custom = setFirewallUnknownPeer },
    };
    if (!try applyKey(self, "firewall", &self.firewall, specs, key, val)) warnUnknownKey("firewall", key);
}

/// [access_log] 段（默认关闭）。
fn parseAccessLogSection(self: *Config, key: []const u8, val: []const u8) !void {
    const specs = [_]KeySpec{
        .{ .names = &.{"enabled"}, .field = "enabled", .kind = .boolean },
        .{ .names = &.{"path"}, .field = "path", .kind = .string },
    };
    if (!try applyKey(self, "access_log", &self.access_log, specs, key, val)) warnUnknownKey("access_log", key);
}

/// [metrics] 段（指标/超时快照目录）。
fn parseMetricsSection(self: *Config, key: []const u8, val: []const u8) !void {
    const specs = [_]KeySpec{
        .{ .names = &.{"proc_dir"}, .field = "proc_dir", .kind = .string },
    };
    if (!try applyKey(self, "metrics", &self.metrics, specs, key, val)) warnUnknownKey("metrics", key);
}

/// [[upstreams]] 段：仅识别 node = "proto://host:port"。
fn parseUpstreamKey(self: *Config, key: []const u8, val: []const u8) !void {
    if (!std.mem.eql(u8, key, "node")) {
        warnUnknownKey("upstreams", key);
        return;
    }
    const parsed = config_mod.parseUpstreamNode(val);
    try self.upstreams.append(self.allocator, .{
        .proto = parsed.proto,
        .host = try self.allocator.dupe(u8, parsed.host),
        .port = parsed.port,
    });
}

/// 顶层键（无段落或未识别段落时）。
fn parseTopLevelKey(self: *Config, key: []const u8, val: []const u8) !void {
    const specs = [_]KeySpec{
        .{ .names = &.{"driver"}, .custom = setDriver },
        .{ .names = &.{"port"}, .field = "port", .kind = .u16 },
        .{ .names = &.{ "http2_port", "tls_port", "https_port" }, .custom = setAliasTlsPort },
        .{ .names = &.{"workers"}, .field = "workers", .kind = .u16 },
        .{ .names = &.{"static_root"}, .field = "static_root", .kind = .string },
        .{ .names = &.{"enable_http3"}, .field = "enable_http3", .kind = .boolean },
        .{ .names = &.{ "quic_engine", "quic_engine_type" }, .custom = setQuicEngine },
        .{ .names = &.{ "quic_congestion_control", "quic_cc" }, .custom = setQuicCongestionControl },
        .{ .names = &.{ "http3_port", "quic_port" }, .field = "quic_port", .kind = .u16 },
        .{ .names = &.{"max_concurrent_streams"}, .field = "max_concurrent_streams", .kind = .u32 },
        .{ .names = &.{"worker_capacity"}, .field = "worker_capacity", .kind = .u32 },
        .{ .names = &.{"max_conns_per_worker"}, .field = "max_conns_per_worker", .kind = .u32 },
        .{ .names = &.{"max_body_bytes"}, .field = "max_body_bytes", .kind = .usize },
    };
    if (!try applyKey(self, "top-level", self, specs, key, val)) warnUnknownKey("top-level", key);
}
