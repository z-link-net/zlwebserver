//! Config TOML 解析实现。
// ============================================================================
// Config TOML 解析（Config Parser）
//
// 自 config.zig 拆分（2026-12-05）：段落状态、表驱动键值赋值、各 [section]
// 解析与顶层键解析。Config 保留结构、加载、校验与 parseLine 薄转发。
// ============================================================================
const std = @import("std");
const config_mod = @import("config.zig");
const log_level = @import("log_level.zig");
const Config = config_mod.Config;
const types = @import("config_types.zig");
const header_ops = @import("../handler/header_ops.zig");
const proxy_types = @import("../handler/proxy_types.zig");

/// TOML 段落状态（同一时刻最多一个为 true）。
pub const SectionState = struct {
    upstream: bool = false,
    upstream_group: bool = false,
    location: bool = false,
    auth_policies: bool = false,
    redirects: bool = false,
    headers: bool = false,
    rewrites: bool = false,
    sites: bool = false,
    routes: bool = false,
    logging: bool = false,
    keepalive: bool = false,
    tuning: bool = false,
    quic: bool = false,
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
            .upstream_group = std.mem.eql(u8, section, "upstream_groups"),
            .location = std.mem.eql(u8, section, "locations"),
            .auth_policies = std.mem.eql(u8, section, "auth_policies"),
            .redirects = std.mem.eql(u8, section, "redirects"),
            .headers = std.mem.eql(u8, section, "headers"),
            .rewrites = std.mem.eql(u8, section, "rewrites"),
            .sites = std.mem.eql(u8, section, "sites"),
            .routes = std.mem.eql(u8, section, "routes"),
            .logging = std.mem.eql(u8, section, "logging"),
            .keepalive = std.mem.eql(u8, section, "keepalive"),
            .tuning = std.mem.eql(u8, section, "tuning"),
            .quic = std.mem.eql(u8, section, "quic"),
            .tls = std.mem.eql(u8, section, "tls") or std.mem.eql(u8, section, "server.tls"),
            .proxy = std.mem.eql(u8, section, "proxy"),
            .guard = std.mem.eql(u8, section, "guard"),
            .firewall = std.mem.eql(u8, section, "firewall"),
            .access_log = std.mem.eql(u8, section, "access_log"),
            .metrics = std.mem.eql(u8, section, "metrics"),
        };
        sections.unknown = !(sections.upstream or sections.upstream_group or sections.location or sections.auth_policies or sections.redirects or sections.headers or sections.rewrites or sections.sites or sections.routes or sections.logging or sections.keepalive or sections.tuning or sections.quic or sections.tls or sections.proxy or sections.guard or sections.firewall or sections.access_log or sections.metrics);
        if (sections.unknown) {
            std.log.warn("config: unknown section [{s}] ignored", .{section});
        }
        if (sections.upstream_group) self.upstream_group_epoch +%= 1;
        if (sections.location) self.location_epoch +%= 1;
        if (sections.auth_policies) self.auth_policy_epoch +%= 1;
        if (sections.redirects) self.redirect_epoch +%= 1;
        if (sections.headers) self.header_epoch +%= 1;
        if (sections.rewrites) self.rewrite_epoch +%= 1;
        if (sections.sites) self.site_epoch +%= 1;
        if (sections.routes) self.route_epoch +%= 1;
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
    if (sections.quic) return parseQuicSection(self, key, val);
    if (sections.keepalive) return parseKeepaliveSection(self, key, val);
    if (sections.tls) return parseTlsSection(self, key, val);
    if (sections.proxy) return parseProxySection(self, key, val);
    if (sections.guard) return parseGuardSection(self, key, val);
    if (sections.firewall) return parseFirewallSection(self, key, val);
    if (sections.access_log) return parseAccessLogSection(self, key, val);
    if (sections.metrics) return parseMetricsSection(self, key, val);
    if (sections.upstream) return parseUpstreamKey(self, key, val);
    if (sections.upstream_group) return parseUpstreamGroupKey(self, key, val);
    if (sections.location) return parseLocationKey(self, key, val);
    if (sections.auth_policies) return parseAuthPolicyKey(self, key, val);
    if (sections.redirects) return parseRedirectKey(self, key, val);
    if (sections.headers) return parseHeaderKey(self, key, val);
    if (sections.rewrites) return parseRewriteKey(self, key, val);
    if (sections.sites) return parseSiteKey(self, key, val);
    if (sections.routes) return parseRouteKey(self, key, val);
    if (sections.logging) return parseLoggingSection(self, key, val);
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

fn setProxyLb(self: *Config, val: []const u8) anyerror!void {
    if (std.mem.eql(u8, val, "round_robin") or std.mem.eql(u8, val, "round-robin") or std.mem.eql(u8, val, "rr")) {
        self.proxy.lb = .round_robin;
    } else if (std.mem.eql(u8, val, "least_conn") or std.mem.eql(u8, val, "least-conn")) {
        self.proxy.lb = .least_conn;
    } else if (std.mem.eql(u8, val, "ip_hash") or std.mem.eql(u8, val, "ip-hash")) {
        self.proxy.lb = .ip_hash;
    } else if (std.mem.eql(u8, val, "hash")) {
        self.proxy.lb = .hash;
    } else {
        std.log.warn("config: unknown proxy.lb={s}, keep round_robin", .{val});
        self.proxy.lb = .round_robin;
    }
}

fn setFirewallBlacklist(self: *Config, val: []const u8) anyerror!void {
    self.firewall.blacklist = try self.dupeOwned(val);
}

fn setFirewallAllowlist(self: *Config, val: []const u8) anyerror!void {
    self.firewall.allowlist = try self.dupeOwned(val);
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
        .{ .names = &.{"h2_max_headers"}, .field = "h2_max_headers", .kind = .usize },
        .{ .names = &.{"h2_max_header_block_bytes"}, .field = "h2_max_header_block_bytes", .kind = .usize },
        .{ .names = &.{"h3_max_request_headers"}, .field = "h3_max_request_headers", .kind = .usize },
        .{ .names = &.{"h3_max_response_headers"}, .field = "h3_max_response_headers", .kind = .usize },
        .{ .names = &.{"tcp_cleanup_interval_ms"}, .field = "tcp_cleanup_interval_ms", .kind = .u32 },
        .{ .names = &.{"quic_cleanup_interval_ms"}, .field = "quic_cleanup_interval_ms", .kind = .u32 },
        .{ .names = &.{"metrics_interval_ms"}, .field = "metrics_interval_ms", .kind = .u32 },
        .{ .names = &.{"malloc_trim_every_ticks"}, .field = "malloc_trim_every_ticks", .kind = .u32 },
        .{ .names = &.{"drain_poll_interval_ms"}, .field = "drain_poll_interval_ms", .kind = .u32 },
        .{ .names = &.{"drain_timeout_secs"}, .field = "drain_timeout_secs", .kind = .u64 },
        .{ .names = &.{"idle_sleep_5us_threshold"}, .field = "idle_sleep_5us_threshold", .kind = .usize },
        .{ .names = &.{"idle_sleep_20us_threshold"}, .field = "idle_sleep_20us_threshold", .kind = .usize },
        .{ .names = &.{"idle_sleep_100us_threshold"}, .field = "idle_sleep_100us_threshold", .kind = .usize },
        .{ .names = &.{"active_spin_count"}, .field = "active_spin_count", .kind = .usize },
    };
    if (!try applyKey(self, "tuning", &self.tuning, specs, key, val)) warnUnknownKey("tuning", key);
}

/// [quic] 段：QUIC 传输参数（此前硬编码在 worker 初始化处）。
fn parseQuicSection(self: *Config, key: []const u8, val: []const u8) !void {
    const specs = [_]KeySpec{
        .{ .names = &.{"idle_timeout_ms"}, .field = "idle_timeout_ms", .kind = .u64 },
        .{ .names = &.{"initial_rtt_ms"}, .field = "initial_rtt_ms", .kind = .u64 },
        .{ .names = &.{"max_ack_delay_ms"}, .field = "max_ack_delay_ms", .kind = .u64 },
        .{ .names = &.{"ack_frequency"}, .field = "ack_frequency", .kind = .u32 },
        .{ .names = &.{"enable_pacing"}, .field = "enable_pacing", .kind = .boolean },
        .{ .names = &.{"pacing_burst_packets"}, .field = "pacing_burst_packets", .kind = .u16 },
        .{ .names = &.{"initial_ptu"}, .field = "initial_ptu", .kind = .u16 },
        .{ .names = &.{"max_ptu"}, .field = "max_ptu", .kind = .u16 },
    };
    if (!try applyKey(self, "quic", &self.quic, specs, key, val)) warnUnknownKey("quic", key);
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
        .{ .names = &.{"client_ca_file"}, .field = "client_ca_file", .kind = .string },
        .{ .names = &.{"client_auth"}, .custom = setClientAuth },
        .{ .names = &.{"enable_0rtt"}, .field = "enable_0rtt", .kind = .boolean },
        .{ .names = &.{"max_early_data"}, .field = "max_early_data", .kind = .u32 },
    };
    if (!try applyKey(self, "tls", &self.tls, specs, key, val)) warnUnknownKey("tls", key);
}

fn setClientAuth(self: *Config, val: []const u8) !void {
    if (std.ascii.eqlIgnoreCase(val, "require") or std.ascii.eqlIgnoreCase(val, "required")) {
        self.tls.client_auth_required = true;
    } else if (std.ascii.eqlIgnoreCase(val, "off") or std.ascii.eqlIgnoreCase(val, "none")) {
        self.tls.client_auth_required = false;
    } else {
        std.log.warn("config: tls.client_auth={s} invalid (off|require)", .{val});
    }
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
        .{ .names = &.{"health_check_timeout_ms"}, .field = "health_check_timeout_ms", .kind = .u32 },
        .{ .names = &.{"health_check_healthy_after"}, .field = "health_check_healthy_after", .kind = .u32 },
        .{ .names = &.{"health_check_path"}, .field = "health_check_path", .kind = .string },
        .{ .names = &.{"sticky_cookie"}, .field = "sticky_cookie", .kind = .string },
        .{ .names = &.{"sticky_ttl_secs"}, .field = "sticky_ttl_secs", .kind = .u32 },
        .{ .names = &.{"dns_timeout_ms"}, .field = "dns_timeout_ms", .kind = .u32 },
        .{ .names = &.{"max_upstreams"}, .field = "max_upstreams", .kind = .usize },
        .{ .names = &.{"unhealthy_after"}, .field = "unhealthy_after", .kind = .u32 },
        .{ .names = &.{"dns_poll_interval_us"}, .field = "dns_poll_interval_us", .kind = .u32 },
        .{ .names = &.{"dns_retry_interval_us"}, .field = "dns_retry_interval_us", .kind = .u32 },
        .{ .names = &.{"lb"}, .custom = setProxyLb },
        .{ .names = &.{"hash_key"}, .field = "hash_key", .kind = .string },
        .{ .names = &.{"next_upstream_status"}, .field = "next_upstream_status", .kind = .string },
        .{ .names = &.{"slow_start_secs"}, .field = "slow_start_secs", .kind = .u32 },
        .{ .names = &.{"upstream_verify_tls"}, .field = "upstream_verify_tls", .kind = .boolean },
        .{ .names = &.{"upstream_ca_file"}, .field = "upstream_ca_file", .kind = .string },
        .{ .names = &.{"upstream_client_cert_file"}, .field = "upstream_client_cert_file", .kind = .string },
        .{ .names = &.{"upstream_client_key_file"}, .field = "upstream_client_key_file", .kind = .string },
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
        .{ .names = &.{"per_ip_slots"}, .field = "per_ip_slots", .kind = .usize },
        .{ .names = &.{"per_ip_probe"}, .field = "per_ip_probe", .kind = .usize },
    };
    if (!try applyKey(self, "guard", &self.guard, specs, key, val)) warnUnknownKey("guard", key);
}

/// [firewall] 段。
fn parseFirewallSection(self: *Config, key: []const u8, val: []const u8) !void {
    const specs = [_]KeySpec{
        .{ .names = &.{"enabled"}, .field = "enabled", .kind = .boolean },
        .{ .names = &.{"blacklist"}, .custom = setFirewallBlacklist },
        .{ .names = &.{"allowlist"}, .custom = setFirewallAllowlist },
        .{ .names = &.{"unknown_peer"}, .custom = setFirewallUnknownPeer },
        .{ .names = &.{"max_entries"}, .field = "max_entries", .kind = .usize },
    };
    if (!try applyKey(self, "firewall", &self.firewall, specs, key, val)) warnUnknownKey("firewall", key);
}

/// [access_log] 段（默认关闭）。
fn parseAccessLogSection(self: *Config, key: []const u8, val: []const u8) !void {
    const specs = [_]KeySpec{
        .{ .names = &.{"enabled"}, .field = "enabled", .kind = .boolean },
        .{ .names = &.{"path"}, .field = "path", .kind = .string },
        .{ .names = &.{"max_size_bytes"}, .field = "max_size_bytes", .kind = .usize },
        .{ .names = &.{"keep_files"}, .field = "keep_files", .kind = .u32 },
        .{ .names = &.{"max_age_secs"}, .field = "max_age_secs", .kind = .u32 },
    };
    if (!try applyKey(self, "access_log", &self.access_log, specs, key, val)) warnUnknownKey("access_log", key);
}

/// [metrics] 段（指标/超时快照目录）。
fn parseMetricsSection(self: *Config, key: []const u8, val: []const u8) !void {
    const specs = [_]KeySpec{
        .{ .names = &.{"proc_dir"}, .field = "proc_dir", .kind = .string },
        .{ .names = &.{"http_enabled"}, .field = "http_enabled", .kind = .boolean },
        .{ .names = &.{"http_path"}, .field = "http_path", .kind = .string },
        .{ .names = &.{"allowlist"}, .field = "allowlist", .kind = .string },
        .{ .names = &.{"allow_unknown_peer"}, .field = "allow_unknown_peer", .kind = .boolean },
    };
    if (!try applyKey(self, "metrics", &self.metrics, specs, key, val)) warnUnknownKey("metrics", key);
}

/// [[upstreams]] 段：识别 node = "proto://host:port" 与可选 weight（跟随其前的 node）。
fn parseUpstreamKey(self: *Config, key: []const u8, val: []const u8) !void {
    if (std.mem.eql(u8, key, "weight")) {
        if (self.upstreams.items.len == 0) {
            warnUnknownKey("upstreams", key);
            return;
        }
        const w = std.fmt.parseUnsigned(u16, val, 10) catch {
            std.log.warn("config: upstreams.weight={s} invalid, keep previous", .{val});
            return;
        };
        self.upstreams.items[self.upstreams.items.len - 1].weight = @max(w, 1);
        return;
    }
    if (std.mem.eql(u8, key, "group")) {
        if (self.upstreams.items.len == 0) {
            warnUnknownKey("upstreams", key);
            return;
        }
        if (val.len > 32) {
            std.log.warn("config: upstreams.group='{s}' too long, ignored", .{val});
            return;
        }
        const last = &self.upstreams.items[self.upstreams.items.len - 1];
        if (last.group.len > 0) self.allocator.free(last.group);
        last.group = if (val.len > 0) try self.allocator.dupe(u8, val) else "";
        return;
    }
    if (!std.mem.eql(u8, key, "node")) {
        warnUnknownKey("upstreams", key);
        return;
    }
    const parsed = config_mod.parseUpstreamNode(val);
    try self.upstreams.append(self.allocator, .{
        .proto = parsed.proto,
        .host = try self.allocator.dupe(u8, parsed.host),
        .port = parsed.port,
        .tls = parsed.tls,
        .h2 = parsed.h2,
    });
}

fn parseLbStrategy(val: []const u8) ?proxy_types.LbStrategy {
    if (std.mem.eql(u8, val, "round_robin") or std.mem.eql(u8, val, "round-robin") or std.mem.eql(u8, val, "rr")) return .round_robin;
    if (std.mem.eql(u8, val, "least_conn") or std.mem.eql(u8, val, "least-conn")) return .least_conn;
    if (std.mem.eql(u8, val, "ip_hash") or std.mem.eql(u8, val, "ip-hash")) return .ip_hash;
    if (std.mem.eql(u8, val, "hash")) return .hash;
    return null;
}

/// [[upstream_groups]] 段：name（锚点，须先出现）→ lb / unhealthy_after。
fn parseUpstreamGroupKey(self: *Config, key: []const u8, val: []const u8) !void {
    if (std.mem.eql(u8, key, "name")) {
        try self.upstream_groups.append(self.allocator, .{
            .name = try self.allocator.dupe(u8, val),
        });
        self.upstream_group_cur_epoch = self.upstream_group_epoch;
        return;
    }
    if (self.upstream_groups.items.len == 0 or self.upstream_group_cur_epoch != self.upstream_group_epoch) {
        warnUnknownKey("upstream_groups", key);
        return;
    }
    const last = &self.upstream_groups.items[self.upstream_groups.items.len - 1];
    if (std.mem.eql(u8, key, "lb")) {
        if (parseLbStrategy(val)) |strategy| {
            last.lb = strategy;
        } else {
            std.log.warn("config: upstream_groups.lb={s} unknown, keep default", .{val});
        }
        return;
    }
    if (std.mem.eql(u8, key, "unhealthy_after")) {
        const ua = std.fmt.parseUnsigned(u32, val, 10) catch {
            std.log.warn("config: upstream_groups.unhealthy_after={s} invalid, keep default", .{val});
            return;
        };
        last.unhealthy_after = ua;
        return;
    }
    if (std.mem.eql(u8, key, "sticky_cookie")) {
        if (last.sticky_cookie) |old| {
            if (old.len > 0) self.allocator.free(old);
        }
        last.sticky_cookie = if (val.len > 0) try self.allocator.dupe(u8, val) else null;
        return;
    }
    if (std.mem.eql(u8, key, "sticky_ttl_secs")) {
        const ttl = std.fmt.parseUnsigned(u32, val, 10) catch {
            std.log.warn("config: upstream_groups.sticky_ttl_secs={s} invalid, keep default", .{val});
            return;
        };
        last.sticky_ttl_secs = ttl;
        return;
    }
    if (std.mem.eql(u8, key, "hash_key")) {
        if (last.hash_key) |old| {
            if (old.len > 0) self.allocator.free(old);
        }
        last.hash_key = if (val.len > 0) try self.allocator.dupe(u8, val) else null;
        return;
    }
    if (std.mem.eql(u8, key, "health_check_path")) {
        if (last.health_check_path) |old| {
            if (old.len > 0) self.allocator.free(old);
        }
        last.health_check_path = if (val.len > 0) try self.allocator.dupe(u8, val) else null;
        return;
    }
    if (std.mem.eql(u8, key, "health_check_timeout_ms")) {
        const timeout = std.fmt.parseUnsigned(u32, val, 10) catch {
            std.log.warn("config: upstream_groups.health_check_timeout_ms={s} invalid, keep default", .{val});
            return;
        };
        last.health_check_timeout_ms = timeout;
        return;
    }
    if (std.mem.eql(u8, key, "health_check_healthy_after")) {
        const healthy = std.fmt.parseUnsigned(u32, val, 10) catch {
            std.log.warn("config: upstream_groups.health_check_healthy_after={s} invalid, keep default", .{val});
            return;
        };
        last.health_check_healthy_after = healthy;
        return;
    }
    if (std.mem.eql(u8, key, "slow_start_secs")) {
        const slow = std.fmt.parseUnsigned(u32, val, 10) catch {
            std.log.warn("config: upstream_groups.slow_start_secs={s} invalid, keep default", .{val});
            return;
        };
        last.slow_start_secs = slow;
        return;
    }
    warnUnknownKey("upstream_groups", key);
}

fn setLocationStringSlot(allocator: std.mem.Allocator, slot: *[]const u8, val: []const u8) !void {
    if (slot.*.len > 0) allocator.free(slot.*);
    slot.* = if (val.len > 0) try allocator.dupe(u8, val) else "";
}

fn appendLocationHeaderOp(
    self: *Config,
    last: *types.LocationConfig,
    is_request: bool,
    kind: header_ops.OpKind,
    val: []const u8,
) !void {
    var name: []const u8 = "";
    var value: []const u8 = "";
    if (kind == .remove) {
        name = std.mem.trim(u8, val, " \t");
    } else if (std.mem.indexOfScalar(u8, val, ':')) |colon| {
        name = std.mem.trim(u8, val[0..colon], " \t");
        value = std.mem.trim(u8, val[colon + 1 ..], " \t");
    } else {
        name = std.mem.trim(u8, val, " \t");
    }
    const name_owned = if (name.len > 0) try self.allocator.dupe(u8, name) else "";
    errdefer if (name_owned.len > 0) self.allocator.free(name_owned);
    const value_owned = if (value.len > 0) try self.allocator.dupe(u8, value) else "";
    errdefer if (value_owned.len > 0) self.allocator.free(value_owned);
    const list = if (is_request) &last.req_ops else &last.resp_ops;
    try list.append(self.allocator, .{
        .kind = kind,
        .name = name_owned,
        .value = value_owned,
    });
}

fn appendLocationAcl(self: *Config, list: *std.ArrayListUnmanaged([]const u8), val: []const u8) !void {
    var it = std.mem.splitScalar(u8, val, ',');
    while (it.next()) |tok| {
        const trimmed = std.mem.trim(u8, tok, " \t");
        if (trimmed.len == 0) continue;
        try list.append(self.allocator, try self.allocator.dupe(u8, trimmed));
    }
}

/// [[locations]] 段：match（锚点，须先出现）→ 路由/参数/头操作/ACL/鉴权/缓存。
fn parseLocationKey(self: *Config, key: []const u8, val: []const u8) !void {
    if (std.mem.eql(u8, key, "match")) {
        try self.locations.append(self.allocator, .{
            .match = try self.allocator.dupe(u8, val),
        });
        self.location_cur_epoch = self.location_epoch;
        return;
    }
    if (self.locations.items.len == 0 or self.location_cur_epoch != self.location_epoch) {
        warnUnknownKey("locations", key);
        return;
    }
    const last = &self.locations.items[self.locations.items.len - 1];
    if (std.mem.eql(u8, key, "host")) {
        try setLocationStringSlot(self.allocator, &last.host, val);
        return;
    }
    if (std.mem.eql(u8, key, "upstream_group")) {
        try setLocationStringSlot(self.allocator, &last.upstream_group, val);
        return;
    }
    if (std.mem.eql(u8, key, "strip_prefix")) {
        if (last.strip_prefix) |old| {
            if (old.len > 0) self.allocator.free(old);
        }
        last.strip_prefix = if (val.len > 0) try self.allocator.dupe(u8, val) else "";
        return;
    }
    if (std.mem.eql(u8, key, "connect_timeout_ms")) {
        const v = std.fmt.parseUnsigned(u32, val, 10) catch {
            std.log.warn("config: locations.connect_timeout_ms={s} invalid, ignored", .{val});
            return;
        };
        last.connect_timeout_ms = v;
        return;
    }
    if (std.mem.eql(u8, key, "bridge_idle_timeout_ms")) {
        const v = std.fmt.parseUnsigned(u32, val, 10) catch {
            std.log.warn("config: locations.bridge_idle_timeout_ms={s} invalid, ignored", .{val});
            return;
        };
        last.bridge_idle_timeout_ms = v;
        return;
    }
    if (std.mem.eql(u8, key, "max_buffered_request")) {
        const v = std.fmt.parseUnsigned(usize, val, 10) catch {
            std.log.warn("config: locations.max_buffered_request={s} invalid, ignored", .{val});
            return;
        };
        last.max_buffered_request = v;
        return;
    }
    if (std.mem.eql(u8, key, "forwarded_headers")) {
        last.forwarded_headers = isTrue(val);
        return;
    }
    if (std.mem.eql(u8, key, "auth")) {
        try setLocationStringSlot(self.allocator, &last.auth, val);
        return;
    }
    if (std.mem.eql(u8, key, "allow")) {
        try appendLocationAcl(self, &last.allow, val);
        return;
    }
    if (std.mem.eql(u8, key, "deny")) {
        try appendLocationAcl(self, &last.deny, val);
        return;
    }
    if (std.mem.eql(u8, key, "cache_ttl_secs")) {
        const v = std.fmt.parseUnsigned(u32, val, 10) catch {
            std.log.warn("config: locations.cache_ttl_secs={s} invalid, ignored", .{val});
            return;
        };
        last.cache_ttl_secs = v;
        return;
    }
    const op_entries = [_]struct { key: []const u8, is_request: bool, kind: header_ops.OpKind }{
        .{ .key = "set_request_header", .is_request = true, .kind = .set },
        .{ .key = "add_request_header", .is_request = true, .kind = .add },
        .{ .key = "remove_request_header", .is_request = true, .kind = .remove },
        .{ .key = "set_response_header", .is_request = false, .kind = .set },
        .{ .key = "add_response_header", .is_request = false, .kind = .add },
        .{ .key = "remove_response_header", .is_request = false, .kind = .remove },
    };
    inline for (op_entries) |entry| {
        if (std.mem.eql(u8, key, entry.key)) {
            try appendLocationHeaderOp(self, last, entry.is_request, entry.kind, val);
            return;
        }
    }
    warnUnknownKey("locations", key);
}

fn setAuthStringSlot(allocator: std.mem.Allocator, slot: *[]const u8, val: []const u8) !void {
    if (slot.*.len > 0) allocator.free(slot.*);
    slot.* = if (val.len > 0) try allocator.dupe(u8, val) else "";
}

/// [[auth_policies]] 段：name（锚点，须先出现）→ type/realm/凭据/校验参数。
fn parseAuthPolicyKey(self: *Config, key: []const u8, val: []const u8) !void {
    if (std.mem.eql(u8, key, "name")) {
        try self.auth_policies.append(self.allocator, .{
            .name = try self.allocator.dupe(u8, val),
            .realm = try self.allocator.dupe(u8, "restricted"),
        });
        self.auth_policy_cur_epoch = self.auth_policy_epoch;
        return;
    }
    if (self.auth_policies.items.len == 0 or self.auth_policy_cur_epoch != self.auth_policy_epoch) {
        warnUnknownKey("auth_policies", key);
        return;
    }
    const last = &self.auth_policies.items[self.auth_policies.items.len - 1];
    if (std.mem.eql(u8, key, "type")) {
        if (types.AuthPolicyType.parse(val)) |kind| {
            last.kind = kind;
            last.invalid_type = false;
        } else {
            last.invalid_type = true;
            std.log.warn("config: auth_policies.type={s} invalid (basic|bearer|jwt)", .{val});
        }
        return;
    }
    if (std.mem.eql(u8, key, "realm")) {
        try setAuthStringSlot(self.allocator, &last.realm, val);
        return;
    }
    if (std.mem.eql(u8, key, "credentials")) {
        try setAuthStringSlot(self.allocator, &last.credentials, val);
        return;
    }
    if (std.mem.eql(u8, key, "tokens")) {
        try setAuthStringSlot(self.allocator, &last.tokens, val);
        return;
    }
    if (std.mem.eql(u8, key, "secret")) {
        try setAuthStringSlot(self.allocator, &last.secret, val);
        return;
    }
    if (std.mem.eql(u8, key, "issuer")) {
        try setAuthStringSlot(self.allocator, &last.issuer, val);
        return;
    }
    if (std.mem.eql(u8, key, "audience")) {
        try setAuthStringSlot(self.allocator, &last.audience, val);
        return;
    }
    if (std.mem.eql(u8, key, "leeway_secs")) {
        const v = std.fmt.parseUnsigned(u32, val, 10) catch {
            std.log.warn("config: auth_policies.leeway_secs={s} invalid, ignored", .{val});
            return;
        };
        last.leeway_secs = v;
        return;
    }
    warnUnknownKey("auth_policies", key);
}

/// [[redirects]] 段：from（前缀，须先出现）→ to → status（可选，默认 302）。
fn parseRedirectKey(self: *Config, key: []const u8, val: []const u8) !void {
    if (std.mem.eql(u8, key, "from")) {
        if (val.len == 0 or val[0] != '/') {
            std.log.warn("config: redirects.from={s} must start with '/', ignored", .{val});
            return;
        }
        try self.redirects.append(self.allocator, .{
            .from = try self.allocator.dupe(u8, val),
            .to = "",
            .status = 302,
        });
        self.redirect_cur_epoch = self.redirect_epoch;
        return;
    }
    // to/status 只能作用于本 [[redirects]] 表中已接受的 from，避免跨表误用。
    if (self.redirects.items.len == 0 or self.redirect_cur_epoch != self.redirect_epoch) {
        warnUnknownKey("redirects", key);
        return;
    }
    const last = &self.redirects.items[self.redirects.items.len - 1];
    if (std.mem.eql(u8, key, "to")) {
        if (last.to.len != 0) self.allocator.free(last.to);
        last.to = try self.allocator.dupe(u8, val);
        return;
    }
    if (std.mem.eql(u8, key, "status")) {
        const code = std.fmt.parseUnsigned(u16, val, 10) catch {
            std.log.warn("config: redirects.status={s} invalid, keep 302", .{val});
            return;
        };
        if (code == 301 or code == 302 or code == 303 or code == 307 or code == 308) {
            last.status = code;
        } else {
            std.log.warn("config: redirects.status={d} not a redirect code, keep 302", .{code});
        }
        return;
    }
    warnUnknownKey("redirects", key);
}

/// [[headers]] 段：match（空前缀=全站，须先出现）→ name → value。
fn parseHeaderKey(self: *Config, key: []const u8, val: []const u8) !void {
    if (std.mem.eql(u8, key, "match")) {
        if (val.len != 0 and val[0] != '/') {
            std.log.warn("config: headers.match={s} must be empty or start with '/', ignored", .{val});
            return;
        }
        try self.headers.append(self.allocator, .{
            .match = try self.allocator.dupe(u8, val),
            .name = "",
            .value = "",
        });
        self.header_cur_epoch = self.header_epoch;
        return;
    }
    if (self.headers.items.len == 0 or self.header_cur_epoch != self.header_epoch) {
        warnUnknownKey("headers", key);
        return;
    }
    const last = &self.headers.items[self.headers.items.len - 1];
    if (std.mem.eql(u8, key, "name")) {
        if (last.name.len != 0) self.allocator.free(last.name);
        last.name = try self.allocator.dupe(u8, val);
        return;
    }
    if (std.mem.eql(u8, key, "value")) {
        if (last.value.len != 0) self.allocator.free(last.value);
        last.value = try self.allocator.dupe(u8, val);
        return;
    }
    warnUnknownKey("headers", key);
}

/// [[rewrites]] 段：from（须先出现）→ to。
fn parseRewriteKey(self: *Config, key: []const u8, val: []const u8) !void {
    if (std.mem.eql(u8, key, "from")) {
        if (val.len == 0 or val[0] != '/') {
            std.log.warn("config: rewrites.from={s} must start with '/', ignored", .{val});
            return;
        }
        try self.rewrites.append(self.allocator, .{
            .from = try self.allocator.dupe(u8, val),
            .to = "",
        });
        self.rewrite_cur_epoch = self.rewrite_epoch;
        return;
    }
    if (self.rewrites.items.len == 0 or self.rewrite_cur_epoch != self.rewrite_epoch) {
        warnUnknownKey("rewrites", key);
        return;
    }
    const last = &self.rewrites.items[self.rewrites.items.len - 1];
    if (std.mem.eql(u8, key, "to")) {
        if (val.len == 0 or val[0] != '/') {
            std.log.warn("config: rewrites.to={s} must start with '/', ignored", .{val});
            return;
        }
        if (last.to.len != 0) self.allocator.free(last.to);
        last.to = try self.allocator.dupe(u8, val);
        return;
    }
    warnUnknownKey("rewrites", key);
}

fn setLoggingLevel(self: *Config, val: []const u8) anyerror!void {
    if (log_level.fromName(val)) |l| {
        self.logging.level = l;
    } else {
        std.log.warn("config: logging.level={s} invalid (error|warn|info), keep warn", .{val});
    }
}

fn parseLoggingSection(self: *Config, key: []const u8, val: []const u8) !void {
    const specs = [_]KeySpec{
        .{ .names = &.{"level"}, .custom = setLoggingLevel },
    };
    if (!try applyKey(self, "logging", &self.logging, specs, key, val)) warnUnknownKey("logging", key);
}

/// [[sites]] 段：host（须先出现）→ root。
fn parseSiteKey(self: *Config, key: []const u8, val: []const u8) !void {
    if (std.mem.eql(u8, key, "host")) {
        if (val.len == 0) {
            std.log.warn("config: sites.host empty, ignored", .{});
            return;
        }
        try self.sites.append(self.allocator, .{
            .host = try self.allocator.dupe(u8, val),
            .root = "",
            .proxy_prefix = "",
            .cert_file = "",
            .key_file = "",
            .ocsp_file = "",
        });
        self.site_cur_epoch = self.site_epoch;
        return;
    }
    if (self.sites.items.len == 0 or self.site_cur_epoch != self.site_epoch) {
        warnUnknownKey("sites", key);
        return;
    }
    const last = &self.sites.items[self.sites.items.len - 1];
    if (std.mem.eql(u8, key, "root")) {
        if (val.len == 0) {
            std.log.warn("config: sites.root empty, ignored", .{});
            return;
        }
        if (last.root.len != 0) self.allocator.free(last.root);
        last.root = try self.allocator.dupe(u8, val);
        return;
    }
    if (std.mem.eql(u8, key, "proxy_prefix")) {
        if (val.len == 0 or val[0] != '/') {
            std.log.warn("config: sites.proxy_prefix must start with '/', ignored", .{});
            return;
        }
        // 去掉尾部 '/'（根前缀 "/" 除外），避免段边界匹配把 "/app/" 误判。
        const normalized = if (val.len > 1 and val[val.len - 1] == '/') val[0 .. val.len - 1] else val;
        if (last.proxy_prefix.len != 0) self.allocator.free(last.proxy_prefix);
        last.proxy_prefix = try self.allocator.dupe(u8, normalized);
        return;
    }
    if (std.mem.eql(u8, key, "cert_file") or std.mem.eql(u8, key, "key_file") or std.mem.eql(u8, key, "ocsp_file")) {
        if (val.len == 0) {
            std.log.warn("config: sites.{s} empty, ignored", .{key});
            return;
        }
        const field = if (std.mem.eql(u8, key, "cert_file"))
            &last.cert_file
        else if (std.mem.eql(u8, key, "key_file"))
            &last.key_file
        else
            &last.ocsp_file;
        if (field.*.len != 0) self.allocator.free(field.*);
        field.* = try self.allocator.dupe(u8, val);
        return;
    }
    warnUnknownKey("sites", key);
}

/// [[routes]] 段：path（表头）→ status / body / content_type。
fn parseRouteKey(self: *Config, key: []const u8, val: []const u8) !void {
    if (std.mem.eql(u8, key, "path")) {
        if (!types.validRoutePath(val)) {
            std.log.warn("config: routes.path invalid, ignored: {s}", .{val});
            return;
        }
        try self.routes.append(self.allocator, .{
            .path = try self.allocator.dupe(u8, val),
            .status = 200,
            .body = "",
            .content_type = try self.allocator.dupe(u8, "text/plain"),
        });
        self.route_cur_epoch = self.route_epoch;
        return;
    }
    if (self.routes.items.len == 0 or self.route_cur_epoch != self.route_epoch) {
        warnUnknownKey("routes", key);
        return;
    }
    const last = &self.routes.items[self.routes.items.len - 1];
    if (std.mem.eql(u8, key, "status")) {
        const parsed = std.fmt.parseInt(u16, val, 10) catch {
            std.log.warn("config: routes.status invalid, ignored: {s}", .{val});
            return;
        };
        if (parsed < 100 or parsed > 599) {
            std.log.warn("config: routes.status out of range, ignored: {d}", .{parsed});
            return;
        }
        last.status = parsed;
        return;
    }
    if (std.mem.eql(u8, key, "body")) {
        self.allocator.free(last.body);
        last.body = try self.allocator.dupe(u8, val);
        return;
    }
    if (std.mem.eql(u8, key, "content_type")) {
        if (val.len == 0 or std.mem.indexOfAny(u8, val, "\r\n") != null) {
            std.log.warn("config: routes.content_type invalid, ignored", .{});
            return;
        }
        self.allocator.free(last.content_type);
        last.content_type = try self.allocator.dupe(u8, val);
        return;
    }
    warnUnknownKey("routes", key);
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
        .{ .names = &.{"max_header_bytes"}, .field = "max_header_bytes", .kind = .usize },
        .{ .names = &.{"static_max_age_secs"}, .field = "static_max_age_secs", .kind = .u32 },
        .{ .names = &.{"static_runtime_compress"}, .field = "static_runtime_compress", .kind = .boolean },
        .{ .names = &.{"static_runtime_compress_min_bytes"}, .field = "static_runtime_compress_min_bytes", .kind = .usize },
        .{ .names = &.{"static_runtime_compress_max_bytes"}, .field = "static_runtime_compress_max_bytes", .kind = .usize },
        .{ .names = &.{"alt_svc_max_age_secs"}, .field = "alt_svc_max_age_secs", .kind = .u32 },
        .{ .names = &.{"alt_svc_persist"}, .field = "alt_svc_persist", .kind = .boolean },
    };
    if (!try applyKey(self, "top-level", self, specs, key, val)) warnUnknownKey("top-level", key);
}
