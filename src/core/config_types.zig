//! 配置值类型定义。
// ============================================================================
// 配置值类型（Config Value Types）
//
// 自 config.zig 拆分（2026-12-05）：各 [section] 的结构体定义、QUIC 枚举与
// 上游节点字符串解析。config.zig 保留 Config 本体、TOML 解析与校验，并
// re-export 本文件符号以维持既有导入路径。
// ============================================================================
const std = @import("std");
const proxy_mod = @import("../handler/proxy.zig");
const proxy_types = @import("../handler/proxy_types.zig");
const header_ops_mod = @import("../handler/header_ops.zig");
const ip_acl_mod = @import("ip_acl.zig");

pub const UpstreamProtocol = proxy_mod.UpstreamProtocol;

/// 上游节点配置
pub const UpstreamConfig = struct {
    proto: UpstreamProtocol = .tcp,
    host: []const u8,
    port: u16 = 0,
    /// 轮询权重（>=1；round_robin 生效）
    weight: u16 = 1,
    /// 是否对上游启用 TLS（`tls://` / `https://` / `h2://` / `grpcs://` 前缀）。
    tls: bool = false,
    /// 是否使用 HTTP/2 上游（`h2://` / `h2c://` / `grpc://` / `grpcs://`）。
    h2: bool = false,
    /// 所属上游组名；空串或 "default" 归入隐式默认组。
    group: []const u8 = "",
};

/// 上游组配置（[[upstream_groups]]）：组级 LB 与健康阈值，可空继承 [proxy]。
pub const UpstreamGroupConfig = struct {
    name: []const u8 = "",
    lb: ?proxy_types.LbStrategy = null,
    unhealthy_after: ?u32 = null,
    /// 组级粘性会话 cookie 名（null/空 = 继承 [proxy].sticky_cookie）。
    sticky_cookie: ?[]const u8 = null,
    /// 组级粘性 cookie Max-Age 秒数（null = 继承 [proxy].sticky_ttl_secs）。
    sticky_ttl_secs: ?u32 = null,
    /// 组级通用 hash 键规格（null = 继承 [proxy].hash_key）。
    hash_key: ?[]const u8 = null,
    /// 组级 HTTP 主动探活路径（null = 继承 [proxy].health_check_path）。
    health_check_path: ?[]const u8 = null,
    /// 组级主动探活超时毫秒（null = 继承 [proxy].health_check_timeout_ms）。
    health_check_timeout_ms: ?u32 = null,
    /// 组级主动探活恢复阈值（null = 继承 [proxy].health_check_healthy_after）。
    health_check_healthy_after: ?u32 = null,
    /// 组级慢启动窗口秒数（null = 继承 [proxy].slow_start_secs）。
    slow_start_secs: ?u32 = null,
};

/// location 级头操作配置（[[locations]] 内重复键展开）。
pub const HeaderOpConfig = header_ops_mod.Op;

/// 按路径的代理路由配置（[[locations]]）：段边界最长前缀 → 上游组 + 位置级参数。
pub const LocationConfig = struct {
    host: []const u8 = "",
    match: []const u8 = "",
    upstream_group: []const u8 = "",
    /// null 表示未配置（不改路径）；"" 表示剥离匹配前缀；"/v2" 表示替换前缀。
    strip_prefix: ?[]const u8 = null,
    connect_timeout_ms: ?u32 = null,
    bridge_idle_timeout_ms: ?u32 = null,
    max_buffered_request: ?usize = null,
    forwarded_headers: bool = false,
    /// 引用的 [[auth_policies]].name；空串表示不鉴权。
    auth: []const u8 = "",
    /// location 级 ACL：允许/拒绝的 IPv4/IPv6 CIDR（可重复键或逗号分隔）。
    allow: std.ArrayListUnmanaged([]const u8) = .empty,
    deny: std.ArrayListUnmanaged([]const u8) = .empty,
    /// 代理缓存 TTL（秒）；null/0 表示禁用缓存。
    cache_ttl_secs: ?u32 = null,
    req_ops: std.ArrayListUnmanaged(HeaderOpConfig) = .empty,
    resp_ops: std.ArrayListUnmanaged(HeaderOpConfig) = .empty,
};

/// 鉴权策略类型（[[auth_policies]]）。
pub const AuthPolicyType = enum {
    basic,
    bearer,
    jwt,

    pub fn parse(s: []const u8) ?AuthPolicyType {
        if (std.ascii.eqlIgnoreCase(s, "basic")) return .basic;
        if (std.ascii.eqlIgnoreCase(s, "bearer")) return .bearer;
        if (std.ascii.eqlIgnoreCase(s, "jwt")) return .jwt;
        return null;
    }
};

/// 鉴权策略配置（[[auth_policies]]）：name 锚点 + 类型与凭据/校验参数。
pub const AuthPolicyConfig = struct {
    name: []const u8 = "",
    kind: AuthPolicyType = .basic,
    /// 解析期发现 type 取值非法（校验期 fail-closed 拒绝）。
    invalid_type: bool = false,
    realm: []const u8 = "restricted",
    /// Basic：逗号分隔的 `user:pass` 列表。
    credentials: []const u8 = "",
    /// Bearer：逗号分隔静态令牌列表。
    tokens: []const u8 = "",
    /// JWT HS256：共享密钥、可选 issuer/audience 与时钟偏差容忍秒数。
    secret: []const u8 = "",
    issuer: []const u8 = "",
    audience: []const u8 = "",
    leeway_secs: u32 = 0,
};

/// 策略名合法：1..32 字节字母数字/_/-。
pub fn validAuthPolicyName(name: []const u8) bool {
    return validGroupName(name);
}

/// 单个 location 允许/拒绝 CIDR 规则条数上限（与运行时共用同一常量）。
pub const max_location_acl: usize = ip_acl_mod.location_acl_capacity;

/// 鉴权 realm 合法：非空 ≤128，不含引号/反斜杠/控制字符（避免响应头注入）。
pub fn validAuthRealm(realm: []const u8) bool {
    if (realm.len == 0 or realm.len > 128) return false;
    for (realm) |ch| {
        if (ch < 0x20 or ch == 0x7f or ch == '"' or ch == '\\') return false;
    }
    return true;
}

/// 上游组名合法：1..32 字节，字母数字/_/-，保留名 "default" 不可显式声明。
pub fn validGroupName(name: []const u8) bool {
    if (name.len == 0 or name.len > 32) return false;
    for (name) |ch| {
        const ok = std.ascii.isAlphanumeric(ch) or ch == '_' or ch == '-';
        if (!ok) return false;
    }
    return true;
}

/// 粘性会话 cookie 名合法：RFC 6265 token 字符、长度 1..64；空串表示关闭（由调用方判定）。
pub fn validCookieName(name: []const u8) bool {
    if (name.len == 0 or name.len > 64) return false; // allow-hardcoded: cookie 名长度上限
    for (name) |ch| {
        const ok = std.ascii.isAlphanumeric(ch) or switch (ch) {
            '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~' => true,
            else => false,
        };
        if (!ok) return false;
    }
    return true;
}

/// 主动探活路径合法：以 '/' 开头、≤256 字节、仅可见 ASCII 且不含空白/控制字符。
pub fn validHealthCheckPath(path: []const u8) bool {
    if (path.len == 0 or path.len > 256) return false; // allow-hardcoded: 探活路径长度上限
    if (path[0] != '/') return false;
    for (path) |ch| {
        if (ch <= 0x20 or ch >= 0x7f) return false;
    }
    return true;
}

/// location match 合法：以 '/' 开头、≤256、无尾随 '/'（根 "/" 除外）、
/// 无空段/`.`/`..`/控制字符/查询与片段分隔符。
pub fn validLocationMatch(path: []const u8) bool {
    if (path.len == 0 or path.len > 256 or path[0] != '/') return false;
    if (path.len > 1 and path[path.len - 1] == '/') return false;
    var it = std.mem.splitScalar(u8, path, '/');
    _ = it.next();
    var saw_segment = false;
    while (it.next()) |part| {
        saw_segment = true;
        if (part.len == 0 or std.mem.eql(u8, part, ".") or std.mem.eql(u8, part, "..")) return false;
        for (part) |c| {
            if (c <= 0x20 or c == 0x7f or c == '?' or c == '#' or c == '\\') return false;
        }
    }
    return saw_segment;
}

/// strip_prefix 合法：空串（剥离）、"/"（等价空替换）或合法路径前缀。
pub fn validStripPrefix(value: []const u8) bool {
    if (value.len == 0) return true;
    if (std.mem.eql(u8, value, "/")) return true;
    return validLocationMatch(value);
}

/// location host 合法：空（通配）或 ≤255、无空白/控制字符/路径分隔符。
pub fn validLocationHost(host: []const u8) bool {
    if (host.len == 0) return true;
    if (host.len > 255) return false;
    for (host) |ch| {
        if (ch <= 0x20 or ch == 0x7f or ch == '/' or ch == '\\' or ch == '?' or ch == '#' or ch == '@') return false;
    }
    return true;
}

/// 静态重定向规则（[[redirects]]）：前缀匹配后 3xx 重定向到 `to`。
pub const RedirectConfig = struct {
    /// 匹配前缀（必须以 '/' 开头；按段边界匹配）
    from: []const u8 = "",
    /// 目标基址（可为绝对 URL 或站内路径）
    to: []const u8 = "",
    /// 3xx 状态码：301/302/303/307/308
    status: u16 = 302,
};

/// 静态响应头注入规则（[[headers]]）：match（空前缀=全站）匹配后追加 name: value。
pub const HeaderRuleConfig = struct {
    match: []const u8 = "",
    name: []const u8 = "",
    value: []const u8 = "",
};

/// 路径重写规则（[[rewrites]]）：静态查找前把前缀 from 替换为 to。
pub const RewriteConfig = struct {
    from: []const u8 = "",
    to: []const u8 = "",
};

/// 动态路由（[[routes]]）：路径 → 静态响应。路径支持 `:name` 段参数。
pub const RouteConfig = struct {
    path: []const u8 = "",
    status: u16 = 200,
    body: []const u8 = "",
    content_type: []const u8 = "",
};

/// 校验动态路由路径：以 '/' 开头、无空段/./..、无控制符与查询/片段分隔符。
pub fn validRoutePath(path: []const u8) bool {
    if (path.len == 0 or path.len > 256 or path[0] != '/') return false;
    var it = std.mem.splitScalar(u8, path, '/');
    _ = it.next();
    var saw_segment = false;
    while (it.next()) |part| {
        saw_segment = true;
        if (part.len == 0 or std.mem.eql(u8, part, ".") or std.mem.eql(u8, part, "..")) return false;
        for (part) |c| {
            if (c <= 0x20 or c == 0x7f or c == '?' or c == '#' or c == '\\') return false;
        }
        if (part[0] == ':') {
            if (part.len < 2) return false;
            for (part[1..]) |c| {
                if (!std.ascii.isAlphanumeric(c) and c != '_') return false;
            }
        }
    }
    return saw_segment;
}

/// 多站点规则（[[sites]]）：Host → 静态根目录 / 站点级代理前缀。
pub const SiteConfig = struct {
    host: []const u8 = "",
    root: []const u8 = "",
    /// 站点级代理前缀；空串表示沿用全局 `[proxy].path_prefix`。
    proxy_prefix: []const u8 = "",
    /// 站点级 TLS 证书/私钥/OCSP（TCP/TLS SNI 选择）；三者留空表示沿用 `[tls]` 默认凭据。
    cert_file: []const u8 = "",
    key_file: []const u8 = "",
    ocsp_file: []const u8 = "",
};

/// 解析上游 node 字符串，支持 schema:
/// - "unix:/path.sock"
/// - "unix-dgram:/path.sock"
/// - "udp://host:port"
/// - "tcp://host:port"
/// - "tls://host:port" / "https://host:port"（TLS + HTTP/1.1 ALPN）
/// - "h2://host:port" / "grpcs://host:port"（TLS + h2 ALPN）
/// - "h2c://host:port" / "grpc://host:port"（明文 HTTP/2）
/// - "host:port"
pub fn parseUpstreamNode(val: []const u8) struct { proto: UpstreamProtocol, host: []const u8, port: u16, tls: bool, h2: bool } {
    if (std.mem.startsWith(u8, val, "unix-dgram:")) {
        return .{ .proto = .unix_dgram, .host = val["unix-dgram:".len..], .port = 0, .tls = false, .h2 = false };
    } else if (std.mem.startsWith(u8, val, "unix:")) {
        return .{ .proto = .unix_stream, .host = val["unix:".len..], .port = 0, .tls = false, .h2 = false };
    } else if (std.mem.startsWith(u8, val, "udp://")) {
        const rest = val["udp://".len..];
        var it = std.mem.splitScalar(u8, rest, ':');
        const host = it.next() orelse "";
        const port_str = it.next() orelse "53";
        const port = std.fmt.parseUnsigned(u16, port_str, 10) catch 53;
        return .{ .proto = .udp, .host = host, .port = port, .tls = false, .h2 = false };
    } else if (std.mem.startsWith(u8, val, "tls://") or std.mem.startsWith(u8, val, "https://")) {
        const scheme_len: usize = if (std.mem.startsWith(u8, val, "tls://")) "tls://".len else "https://".len;
        const rest = val[scheme_len..];
        var it = std.mem.splitScalar(u8, rest, ':');
        const host = it.next() orelse "";
        const port_str = it.next() orelse "443";
        const port = std.fmt.parseUnsigned(u16, port_str, 10) catch 443;
        return .{ .proto = .tcp, .host = host, .port = port, .tls = true, .h2 = false };
    } else if (std.mem.startsWith(u8, val, "tcp://")) {
        const rest = val["tcp://".len..];
        var it = std.mem.splitScalar(u8, rest, ':');
        const host = it.next() orelse "";
        const port_str = it.next() orelse "80";
        const port = std.fmt.parseUnsigned(u16, port_str, 10) catch 80;
        return .{ .proto = .tcp, .host = host, .port = port, .tls = false, .h2 = false };
    } else if (std.mem.startsWith(u8, val, "h2://") or std.mem.startsWith(u8, val, "grpcs://")) {
        const scheme_len: usize = if (std.mem.startsWith(u8, val, "h2://")) "h2://".len else "grpcs://".len;
        const rest = val[scheme_len..];
        var it = std.mem.splitScalar(u8, rest, ':');
        const host = it.next() orelse "";
        const port_str = it.next() orelse "443";
        const port = std.fmt.parseUnsigned(u16, port_str, 10) catch 443;
        return .{ .proto = .tcp, .host = host, .port = port, .tls = true, .h2 = true };
    } else if (std.mem.startsWith(u8, val, "h3://")) {
        const rest = val["h3://".len..];
        if (rest.len > 0 and rest[0] == '[') {
            // IPv6 字面量：h3://[addr]:port
            const close = std.mem.indexOfScalar(u8, rest, ']') orelse {
                return .{ .proto = .h3, .host = "", .port = 443, .tls = false, .h2 = false };
            };
            const host = rest[1..close];
            var port: u16 = 443;
            if (close + 1 < rest.len and rest[close + 1] == ':') {
                port = std.fmt.parseUnsigned(u16, rest[close + 2 ..], 10) catch 443;
            }
            return .{ .proto = .h3, .host = host, .port = port, .tls = false, .h2 = false };
        }
        var it = std.mem.splitScalar(u8, rest, ':');
        const host = it.next() orelse "";
        const port_str = it.next() orelse "443";
        const port = std.fmt.parseUnsigned(u16, port_str, 10) catch 443;
        return .{ .proto = .h3, .host = host, .port = port, .tls = false, .h2 = false };
    } else if (std.mem.startsWith(u8, val, "h2c://") or std.mem.startsWith(u8, val, "grpc://")) {
        const scheme_len: usize = if (std.mem.startsWith(u8, val, "h2c://")) "h2c://".len else "grpc://".len;
        const rest = val[scheme_len..];
        var it = std.mem.splitScalar(u8, rest, ':');
        const host = it.next() orelse "";
        const port_str = it.next() orelse "80";
        const port = std.fmt.parseUnsigned(u16, port_str, 10) catch 80;
        return .{ .proto = .tcp, .host = host, .port = port, .tls = false, .h2 = true };
    } else {
        var it = std.mem.splitScalar(u8, val, ':');
        const host = it.next() orelse "";
        const port_str = it.next() orelse "80";
        const port = std.fmt.parseUnsigned(u16, port_str, 10) catch 80;
        return .{ .proto = .tcp, .host = host, .port = port, .tls = false, .h2 = false };
    }
}

/// Keep-Alive 空闲超时默认值（秒），供 Config 与 Worker 兜底共用。
pub const default_keepalive_idle_timeout_secs: u64 = 10;

/// Keep-Alive 配置
pub const KeepAliveConfig = struct {
    /// 连接空闲超时（秒），默认 10
    idle_timeout_secs: u64 = default_keepalive_idle_timeout_secs,
    /// 单连接最大 Keep-Alive 请求数，0 表示不限制
    max_requests: u32 = 0,
};

const port_defaults = @import("port_defaults.zig");

/// 默认监听端口（实现集中在 port_defaults.zig，保持既有导出名）。
pub const default_http_port = port_defaults.default_http_port;
pub const default_https_port = port_defaults.default_https_port;
pub const default_quic_port = port_defaults.default_quic_port;
/// HTTP 运行时默认值（Alt-Svc / 静态缓存），供 Config 与运行时上下文共用。
pub const default_alt_svc_max_age_secs = port_defaults.default_alt_svc_max_age_secs;
pub const default_alt_svc_persist = port_defaults.default_alt_svc_persist;
pub const default_static_max_age_secs = port_defaults.default_static_max_age_secs;
/// 运行期静态资源压缩的默认开关与大小区间（关闭；区间 1 KiB ~ 256 KiB）。
pub const default_runtime_compress_min_bytes = port_defaults.default_runtime_compress_min_bytes;
pub const default_runtime_compress_max_bytes = port_defaults.default_runtime_compress_max_bytes;
pub const default_max_header_bytes = port_defaults.default_max_header_bytes;
pub const default_max_body_bytes = port_defaults.default_max_body_bytes;
pub const max_quic_tx_payload = port_defaults.max_quic_tx_payload;

/// 阶段三：TLS 安全配置
pub const TlsConfig = struct {
    /// 是否启用 TLS/HTTPS
    enabled: bool = false,
    /// TLS 监听端口，默认 8443
    port: u16 = default_https_port,
    /// 证书文件路径
    cert_file: []const u8 = "",
    /// 私钥文件路径
    key_file: []const u8 = "",
    /// 可选 OCSP BasicResponse DER 文件路径（作为叶证书 staple 下发）
    ocsp_file: []const u8 = "",
    /// 加密算法套件：默认后量子混合 mlkem768_x25519（X25519MLKEM768 + AES-128-GCM）；
    /// aes_128_gcm / aes_256_gcm / chacha20_poly1305 / sm4_gcm 仅作为显式可选项。
    cipher_suite: []const u8 = "mlkem768_x25519",
    /// mTLS：要求客户端证书（`client_auth = "require"`）
    client_auth_required: bool = false,
    /// 客户端证书 CA 文件（PEM/DER）；mTLS 必填
    client_ca_file: []const u8 = "",
    /// TLS 1.3 0-RTT 早期数据开关（默认开启，票据单次消费防重放；可用 false 显式关闭）
    enable_0rtt: bool = true,
    /// 单张票据允许的 0-RTT 早期数据上限（字节）
    max_early_data: u32 = 16384, // allow-hardcoded: 0-RTT 默认早期数据上限
};

/// 性能调优参数配置 (可由 zlwebserver.toml [tuning] 灵活调优，改配置重启即生效)
pub const TuningConfig = struct {
    /// Worker 单轮事件收割批处理预算
    control_reap_budget: usize = 4096, // allow-hardcoded: 调优默认值单一事实源
    /// 新连接并发 accept 批量预算
    control_accept_budget: usize = 2048, // allow-hardcoded: 调优默认值单一事实源
    /// 待发送数据刷新预算
    control_outgoing_budget: usize = 2048, // allow-hardcoded: 调优默认值单一事实源
    /// 忙碌轮询控制面驱动节拍
    control_busy_poll_interval: usize = 8,
    /// 耗时采样率（每 N 个请求采样一次 clock_gettime，0 为禁用）
    profile_sample_rate: u32 = 128,
    /// 启用 UMEM 借出池零拷贝发送 (sendLent)
    zero_copy_tx: bool = false,
    /// Worker 单次从底层 Shard 批量拉取的事件条数
    reap_batch_size: usize = 256,
    /// 自适应轮询（Adaptive Polling）陷入内核睡眠前的 CPU 自旋次数
    adaptive_spin_count: usize = 64,
    /// SHM 共享内存每个线程私有 Magazine 容量（默认 512，上限 1024）
    shm_magazine_capacity: usize = 512,
    /// SHM 共享内存 Magazine 批量预充/归还步长（默认 256）
    shm_magazine_batch_refill: usize = 256,
    /// HTTP/2 MAX_CONCURRENT_STREAMS 运行时上限；0 = 使用构建期容量（-Dh2-max-streams）。
    /// 取值会被钳制到 [1, 构建期容量]。
    h2_max_streams: u16 = 0,
    /// HTTP/2 单请求头字段数上限（不得超过构建期容量 128）
    h2_max_headers: usize = 128, // allow-hardcoded: 调优默认值单一事实源
    /// HTTP/2 头块聚合上限（字节，含 CONTINUATION）
    h2_max_header_block_bytes: usize = 64 * 1024, // allow-hardcoded: 调优默认值单一事实源
    /// HTTP/3 请求头条目上限（不得超过 threadlocal 容量 64）
    h3_max_request_headers: usize = 64, // allow-hardcoded: 调优默认值单一事实源
    /// HTTP/3 响应头条目上限（不得超过 threadlocal 容量 32）
    h3_max_response_headers: usize = 32, // allow-hardcoded: 调优默认值单一事实源
    /// TCP 连接超时清理节拍（毫秒）
    tcp_cleanup_interval_ms: u32 = 10,
    /// QUIC 连接到期清理节拍（毫秒）
    quic_cleanup_interval_ms: u32 = 1,
    /// 后台指标/proc 快照刷新间隔（毫秒）
    metrics_interval_ms: u32 = 1000, // allow-hardcoded: 调优默认值单一事实源
    /// 每 N 个指标周期执行一次 malloc_trim
    malloc_trim_every_ticks: u32 = 5,
    /// 排空阶段日志窗口与轮询粒度（毫秒）
    drain_poll_interval_ms: u32 = 100, // allow-hardcoded: 调优默认值单一事实源
    /// 排空超时（秒）；env ZLWEBSERVER_DRAIN_TIMEOUT_SECS 优先
    drain_timeout_secs: u64 = 5,
    /// 空闲退避阈值：连续空闲轮次达到后分别睡眠 5us/20us/100us（需递增）。
    idle_sleep_5us_threshold: usize = 2048, // allow-hardcoded: 调优默认值单一事实源
    idle_sleep_20us_threshold: usize = 8192, // allow-hardcoded: 调优默认值单一事实源
    idle_sleep_100us_threshold: usize = 16384, // allow-hardcoded: 调优默认值单一事实源
    /// 活跃 TCP 连接下 worker 陷入内核睡眠前的自旋轮次上限（默认 32）。
    active_spin_count: usize = 32, // allow-hardcoded: 调优默认值单一事实源
};

/// QUIC 传输参数（[quic] 段）：此前硬编码在 worker 初始化处，现由配置驱动。
/// 默认值与历史硬编码完全一致，未配置时行为不变。
pub const QuicParamsConfig = struct {
    /// 本端通告的 max_idle_timeout（毫秒，0 = 不宣告空闲超时）
    idle_timeout_ms: u64 = 10_000, // allow-hardcoded: QUIC 默认参数单一事实源
    /// RFC 9002 初始 RTT 猜测（毫秒），必须 > 0
    initial_rtt_ms: u64 = 2,
    /// RFC 9000 max_ack_delay（毫秒），必须 < 2^21
    max_ack_delay_ms: u64 = 1,
    /// ACK 频率（每 N 个包确认一次），取值 1..=255
    ack_frequency: u32 = 4,
    /// native 引擎 send pacing 开关（ngtcp2 恒定开启）
    enable_pacing: bool = true,
    /// pacing 门控打开后单轮允许连续发送的数据报数（>=1）；默认 4 放宽小响应突发
    pacing_burst_packets: u16 = 4,
    /// 初始路径 MTU（RFC 9000 首包最小 1200）
    initial_ptu: u16 = 1472, // allow-hardcoded: QUIC 默认参数单一事实源
    /// 本端愿意接收的最大 UDP 载荷，必须 >= initial_ptu 且 <= 65527
    max_ptu: u16 = 1472, // allow-hardcoded: QUIC 默认参数单一事实源
};

/// 反向代理配置（P3 接线，docs/08 §4）：全部 fail-safe 默认，**默认关闭**。
/// 未配置 [proxy] 时段时行为与接线前完全一致（零影响）。
pub const ProxyConfig = struct {
    /// 总开关：false 时路由不挂载 proxy，健康检查不启动
    enabled: bool = false,
    /// 命中前缀的请求走反向代理（在精确路由之后、静态回退之前判断）
    path_prefix: []const u8 = "/api",
    /// 上游 connect 完成上限（毫秒）；超时视为失败换下一节点
    connect_timeout_ms: u32 = proxy_types.default_connect_timeout_ms,
    /// 已建桥下游长连接空闲上限（毫秒，WS 友好）
    bridge_idle_timeout_ms: u32 = proxy_types.default_bridge_idle_timeout_ms,
    /// 请求字节缓存上限（超限 413/502 fail-closed）
    max_buffered_request: usize = proxy_types.default_max_buffered_request,
    /// 主动健康检查间隔（毫秒）
    health_check_interval_ms: u32 = proxy_types.default_health_check_interval_ms,
    /// 主动健康检查单次探测超时（毫秒）
    health_check_timeout_ms: u32 = proxy_types.default_health_check_timeout_ms,
    /// 主动健康检查连续成功达到该次数后恢复节点
    health_check_healthy_after: u32 = proxy_types.default_health_check_healthy_after,
    /// HTTP 主动探活路径（如 "/healthz"；空 = 仅连接级探测）
    health_check_path: []const u8 = "",
    /// 粘性会话 cookie 名（空 = 关闭）；作为各上游组的默认值
    sticky_cookie: []const u8 = "",
    /// 粘性 cookie Max-Age（秒，0 = 会话级 cookie）
    sticky_ttl_secs: u32 = 0,
    /// 响应级重试状态码列表（逗号分隔，如 "502,503,504"；空串 = 关闭）
    next_upstream_status: []const u8 = "",
    /// 慢启动窗口秒数（0 = 关闭）：节点恢复后在窗口内权重从 1 线性爬升到配置权重
    slow_start_secs: u32 = 0,
    /// 上游域名 DNS 解析超时（毫秒）
    dns_timeout_ms: u32 = proxy_types.default_dns_timeout_ms,
    /// 上游节点表运行时上限（不得超过编译期容量 64）
    max_upstreams: usize = proxy_types.max_upstreams,
    /// 连续失败达到该次数后将节点标记为不健康
    unhealthy_after: u32 = proxy_types.default_unhealthy_after,
    /// DNS 用户态轮询间隔（微秒）
    dns_poll_interval_us: u32 = proxy_types.default_dns_poll_interval_us,
    /// DNS 用户态重试间隔（微秒）
    dns_retry_interval_us: u32 = proxy_types.default_dns_retry_interval_us,
    /// 负载均衡策略：round_robin（默认）/ least_conn / ip_hash / hash
    lb: proxy_types.LbStrategy = .round_robin,
    /// 通用 hash 策略键规格：uri（默认）/ ip / header:<name> / cookie:<name>
    hash_key: []const u8 = "uri",
    /// TLS 回源是否校验证书链/主机名（默认开启）
    upstream_verify_tls: bool = true,
    /// TLS 回源 CA 文件（PEM/DER）；空串使用系统信任库
    upstream_ca_file: []const u8 = "",
    /// 回源 mTLS 客户端证书/私钥文件（PEM）；两者需同时配置，仅对 TLS/H2 上游生效
    upstream_client_cert_file: []const u8 = "",
    upstream_client_key_file: []const u8 = "",
};

/// 流量守卫配置（[guard] 段）：令牌桶限流。全部 fail-safe 默认，**默认关闭**。
/// 未配置 [guard] 段时行为与接线前完全一致（零影响）。
pub const GuardConfig = struct {
    /// 总开关：false 时守卫恒允许
    enabled: bool = false,
    /// 每秒生成令牌数（请求速率上限）；需 > 0 才生效
    rate: f64 = 0,
    /// 桶容量（突发容忍）；0 表示取 rate 值
    burst: f64 = 0,
    /// 每对端 IP 令牌桶速率（req/s）；0 关闭 per-IP 维度
    per_ip_rate: f64 = 0,
    /// 每对端 IP 突发容量；0 表示取 per_ip_rate 值
    per_ip_burst: f64 = 0,
    /// per-IP 令牌桶槽数（2 的幂，<= 编译期容量 4096）
    per_ip_slots: usize = 4096, // allow-hardcoded: 守卫默认值单一事实源
    /// per-IP 开放定址最大探测次数
    per_ip_probe: usize = 16,
};

/// L3/L4 防火墙配置（[firewall] 段）：默认关闭；启用后未知对端默认拒绝。
pub const FirewallConfig = struct {
    enabled: bool = false,
    /// 逗号分隔 IPv4/IPv6 CIDR 黑名单（如 "1.2.3.4, 10.0.0.0/8, 2001:db8::/32"）
    blacklist: []const u8 = "",
    /// 逗号分隔 IPv4/IPv6 CIDR 白名单；非空时仅允许命中项（未知对端一律拒绝）。
    allowlist: []const u8 = "",
    /// peer_known=false（包括无 IPv4 身份的后端）时的决策。
    unknown_peer: @import("../filter/firewall.zig").UnknownPeerPolicy = .reject,
    /// 每个名单的条目运行时上限（不得超过编译期容量 1024）
    max_entries: usize = 1024, // allow-hardcoded: 防火墙默认值单一事实源
};

/// 访问日志默认路径；保持历史行为，配置可覆盖。
pub const default_access_log_path = "/tmp/zlwebserver_access.log"; // allow-hardcoded: access log default, overridable via [access_log].path

/// 访问日志配置（[access_log] 段）：默认关闭，零配置零影响。
pub const AccessLogConfig = struct {
    /// 是否启用访问日志（启动时读取；修改需重启）
    enabled: bool = false,
    /// 日志文件绝对路径；默认沿用历史 /tmp 路径。
    path: []const u8 = default_access_log_path,
    /// 单文件大小上限（字节）；0 表示不按大小轮转。
    max_size_bytes: usize = 0,
    /// 轮转保留的历史文件数（path.1..path.N）。
    keep_files: u32 = 5,
    /// 轮转文件最长保留时间（秒）；0 表示不按时间清理。
    max_age_secs: u32 = 0,
};

/// 日志配置（[logging] 段）：运行期级别过滤，默认 warn。
pub const LoggingConfig = struct {
    /// error / warn / info（debug 未编入，会被钳制为 info）。
    level: std.log.Level = .warn,
};

/// 指标/超时快照目录默认值；空表示由启动层按构建后端选择。
pub const default_proc_dir = "";

/// 指标与超时快照配置（[metrics] 段）。
pub const MetricsConfig = struct {
    /// proc 文件写入目录（如 /var/run/zlwebserver）；
    /// 空 = 按构建后端自动选择（/var/run/zlstack 或 /var/run/zlwebserver）。
    proc_dir: []const u8 = default_proc_dir,
    /// 是否在主 HTTP 监听上暴露 Prometheus 文本端点（默认关闭）。
    http_enabled: bool = false,
    /// 端点路径（须以 '/' 开头，默认 /metrics）。
    http_path: []const u8 = "/metrics",
    /// 允许访问的 IPv4 列表（逗号分隔）；空 = 允许任意已知对端。
    allowlist: []const u8 = "",
    /// 是否放行无 IPv4 身份（peer_known=false）的对端；默认 false（拒绝）。
    allow_unknown_peer: bool = false,
};

/// QUIC 引擎类型选型
pub const QuicEngineType = enum {
    hybrid,
    native,
};

/// 网络驱动选择（顶层 driver 键）。
/// auto 表示配置文件未显式指定，由启动流程按构建形态取默认值。
pub const NetworkDriver = enum {
    auto,
    /// 解耦适配器：Worker 与 zlstack 分片解耦（DecoupledSocketAdapter）
    user,
    /// 直连 zlcore 用户态 socket
    user_direct,
    /// Linux 内核 POSIX 栈
    kernel,

    /// 解析配置值；无法识别时返回错误（fail-closed，不做静默回退）。
    pub fn parse(s: []const u8) !NetworkDriver {
        if (std.ascii.eqlIgnoreCase(s, "user")) return .user;
        if (std.ascii.eqlIgnoreCase(s, "user-direct") or std.ascii.eqlIgnoreCase(s, "user_direct")) return .user_direct;
        if (std.ascii.eqlIgnoreCase(s, "kernel") or std.ascii.eqlIgnoreCase(s, "posix")) return .kernel;
        return error.InvalidDriver;
    }

    /// 配置/日志展示用的规范名称。
    pub fn name(self: NetworkDriver) []const u8 {
        return switch (self) {
            .auto => "auto",
            .user => "user",
            .user_direct => "user-direct",
            .kernel => "kernel",
        };
    }
};

/// QUIC 拥塞控制算法选择（与 zlquic.config.QuicConfig.CongestionControl 对齐）
pub const QuicCongestionControl = enum {
    cubic,
    reno,
    bbr,
    /// BBRv2：丢包率阈值 + inflight_hi 上界 + recover 收敛（native 引擎）
    bbr2,
    /// BBRv3：6 相位增益循环 + 丢包定界不离开 ProbeBW（native 引擎）
    bbr3,

    /// 解析不区分大小写的配置值；无法识别时回退 cubic（与 TCP 侧 unknown->noop 不同，
    /// QUIC 默认 cubic 保持既有行为）
    pub fn parse(s: []const u8) QuicCongestionControl {
        if (std.ascii.eqlIgnoreCase(s, "bbr3")) return .bbr3;
        if (std.ascii.eqlIgnoreCase(s, "bbr2")) return .bbr2;
        if (std.ascii.eqlIgnoreCase(s, "bbr") or std.ascii.eqlIgnoreCase(s, "bbr1")) return .bbr;
        if (std.ascii.eqlIgnoreCase(s, "reno") or std.ascii.eqlIgnoreCase(s, "newreno")) return .reno;
        return .cubic;
    }
};
