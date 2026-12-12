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

pub const UpstreamProtocol = proxy_mod.UpstreamProtocol;

/// 上游节点配置
pub const UpstreamConfig = struct {
    proto: UpstreamProtocol = .tcp,
    host: []const u8,
    port: u16 = 0,
};

/// 解析上游 node 字符串，支持 schema:
/// - "unix:/path.sock"
/// - "unix-dgram:/path.sock"
/// - "udp://host:port"
/// - "tcp://host:port"
/// - "host:port"
pub fn parseUpstreamNode(val: []const u8) struct { proto: UpstreamProtocol, host: []const u8, port: u16 } {
    if (std.mem.startsWith(u8, val, "unix-dgram:")) {
        return .{ .proto = .unix_dgram, .host = val["unix-dgram:".len..], .port = 0 };
    } else if (std.mem.startsWith(u8, val, "unix:")) {
        return .{ .proto = .unix_stream, .host = val["unix:".len..], .port = 0 };
    } else if (std.mem.startsWith(u8, val, "udp://")) {
        const rest = val["udp://".len..];
        var it = std.mem.splitScalar(u8, rest, ':');
        const host = it.next() orelse "";
        const port_str = it.next() orelse "53";
        const port = std.fmt.parseUnsigned(u16, port_str, 10) catch 53;
        return .{ .proto = .udp, .host = host, .port = port };
    } else if (std.mem.startsWith(u8, val, "tcp://")) {
        const rest = val["tcp://".len..];
        var it = std.mem.splitScalar(u8, rest, ':');
        const host = it.next() orelse "";
        const port_str = it.next() orelse "80";
        const port = std.fmt.parseUnsigned(u16, port_str, 10) catch 80;
        return .{ .proto = .tcp, .host = host, .port = port };
    } else {
        var it = std.mem.splitScalar(u8, val, ':');
        const host = it.next() orelse "";
        const port_str = it.next() orelse "80";
        const port = std.fmt.parseUnsigned(u16, port_str, 10) catch 80;
        return .{ .proto = .tcp, .host = host, .port = port };
    }
}

/// Keep-Alive 配置
pub const KeepAliveConfig = struct {
    /// 连接空闲超时（秒），默认 10
    idle_timeout_secs: u64 = 10,
    /// 单连接最大 Keep-Alive 请求数，0 表示不限制
    max_requests: u32 = 0,
};

const port_defaults = @import("port_defaults.zig");

/// 默认监听端口（实现集中在 port_defaults.zig，保持既有导出名）。
pub const default_http_port = port_defaults.default_http_port;
pub const default_https_port = port_defaults.default_https_port;
pub const default_quic_port = port_defaults.default_quic_port;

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
    /// 加密算法套件：aes_128_gcm, aes_256_gcm, chacha20_poly1305, sm4_gcm, mlkem768_x25519
    cipher_suite: []const u8 = "aes_128_gcm",
};

/// 性能调优参数配置 (可由 zlwebserver.toml [tuning] 灵活调优，改配置重启即生效)
pub const TuningConfig = struct {
    /// Worker 单轮事件收割批处理预算
    control_reap_budget: usize = 4096,
    /// 新连接并发 accept 批量预算
    control_accept_budget: usize = 2048,
    /// 待发送数据刷新预算
    control_outgoing_budget: usize = 2048,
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
};

/// 反向代理配置（P3 接线，docs/08 §4）：全部 fail-safe 默认，**默认关闭**。
/// 未配置 [proxy] 时段时行为与接线前完全一致（零影响）。
pub const ProxyConfig = struct {
    /// 总开关：false 时路由不挂载 proxy，健康检查不启动
    enabled: bool = false,
    /// 命中前缀的请求走反向代理（在精确路由之后、静态回退之前判断）
    path_prefix: []const u8 = "/api",
    /// 上游 connect 完成上限（毫秒）；超时视为失败换下一节点
    connect_timeout_ms: u32 = 3000,
    /// 已建桥下游长连接空闲上限（毫秒，WS 友好）
    bridge_idle_timeout_ms: u32 = 300_000,
    /// 请求字节缓存上限（超限 413/502 fail-closed）
    max_buffered_request: usize = 131_072,
    /// 主动健康检查间隔（毫秒）
    health_check_interval_ms: u32 = 5000,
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
};

/// L3/L4 防火墙配置（[firewall] 段）：默认关闭；未知对端默认放行。
pub const FirewallConfig = struct {
    enabled: bool = false,
    /// 逗号分隔 IPv4 黑名单（如 "1.2.3.4, 5.6.7.8"）
    blacklist: []const u8 = "",
    /// peer_known=false（包括无 IPv4 身份的后端）时的决策。
    unknown_peer: @import("../filter/firewall.zig").UnknownPeerPolicy = .allow,
};

/// 访问日志默认路径；保持历史行为，配置可覆盖。
pub const default_access_log_path = "/tmp/zlwebserver_access.log"; // allow-hardcoded: access log default, overridable via [access_log].path

/// 访问日志配置（[access_log] 段）：默认关闭，零配置零影响。
pub const AccessLogConfig = struct {
    /// 是否启用访问日志（启动时读取；修改需重启）
    enabled: bool = false,
    /// 日志文件绝对路径；默认沿用历史 /tmp 路径。
    path: []const u8 = default_access_log_path,
};

/// 指标/超时快照目录默认值；空表示由启动层按构建后端选择。
pub const default_proc_dir = "";

/// 指标与超时快照配置（[metrics] 段）。
pub const MetricsConfig = struct {
    /// proc 文件写入目录（如 /var/run/zlwebserver）；
    /// 空 = 按构建后端自动选择（/var/run/zlstack 或 /var/run/zlwebserver）。
    proc_dir: []const u8 = default_proc_dir,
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
