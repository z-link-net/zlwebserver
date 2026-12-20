//! 反向代理类型定义。
// ============================================================================
// 反向代理类型定义（Proxy Types）
//
// 自 handler/proxy.zig 拆分（2026-12-05）：仅承载上游节点、IP 族与启动期
// 运行参数等纯数据类型，供 proxy_dns / proxy_upstreams / proxy.zig 共享，
// 避免为类型引入反向依赖。
// ============================================================================
const std = @import("std");
const proxy_retry = @import("proxy_retry.zig");

/// 上游节点表容量
pub const max_upstreams: usize = 64;
/// 上游组容量上限（含隐式默认组）。
pub const max_upstream_groups: usize = 16; // allow-hardcoded: 上游组容量上限
/// location 路由容量上限。
pub const max_locations: usize = 64; // allow-hardcoded: location 路由容量上限

/// 启动期默认运行参数：`[proxy]` 配置与 ProxyParams 共用同一事实源。
pub const default_connect_timeout_ms: u32 = 3000; // allow-hardcoded: 代理默认参数单一事实源
pub const default_bridge_idle_timeout_ms: u32 = 300_000; // allow-hardcoded: 代理默认参数单一事实源
pub const default_max_buffered_request: usize = 128 * 1024; // allow-hardcoded: 代理默认参数单一事实源
pub const default_dns_timeout_ms: u32 = 5000; // allow-hardcoded: 代理默认参数单一事实源
pub const default_health_check_interval_ms: u32 = 5000; // allow-hardcoded: 代理默认参数单一事实源
pub const default_health_check_timeout_ms: u32 = 2000; // allow-hardcoded: 代理默认参数单一事实源
pub const default_health_check_healthy_after: u32 = 1; // allow-hardcoded: 代理默认参数单一事实源
pub const default_health_check_timeout_ns: i128 = @as(i128, default_health_check_timeout_ms) * std.time.ns_per_ms;
pub const default_unhealthy_after: u32 = 3;
pub const default_dns_poll_interval_us: u32 = 1000; // allow-hardcoded: 代理默认参数单一事实源
pub const default_dns_retry_interval_us: u32 = 500;
pub const default_connect_timeout_ns: i128 = @as(i128, default_connect_timeout_ms) * std.time.ns_per_ms;
pub const default_bridge_idle_ns: i128 = @as(i128, default_bridge_idle_timeout_ms) * std.time.ns_per_ms;

pub const UpstreamProtocol = enum(u8) {
    tcp = 0,
    udp = 1,
    unix_stream = 2,
    unix_dgram = 3,
    /// HTTP/3 over QUIC 上游（h3://host:port；zlquic 客户端回源）。
    h3 = 4,
};

/// 负载均衡策略（[proxy].lb）：默认轮询，行为与接线前一致。
pub const LbStrategy = enum(u8) {
    round_robin = 0,
    least_conn = 1,
    ip_hash = 2,
    /// 按请求键（`hash_key`：uri / header:<name> / cookie:<name> / ip）哈希选点。
    hash = 3,
};

/// 上游节点配置
/// 包含协议类型、主机地址、端口、缓存 IP（支持 IPv4 与 IPv6 双栈）和健康状态，用于反向代理负载均衡
pub const UpstreamNode = struct {
    /// 上游协议类型（TCP、UDP、UDS Stream、UDS Dgram）
    proto: UpstreamProtocol = .tcp,
    /// 上游服务器主机地址（IP、域名或 UDS 路径；指向静态池）
    host: []const u8 = "",
    /// 上游服务器端口 (UDS 为 0)
    port: u16 = 0,
    /// 轮询权重（>=1；[proxy].lb=round_robin 时生效）
    weight: u16 = 1,
    /// 当前活跃桥接连接数（least_conn 选点依据；建桥 +1、关闭 -1）
    active_conns: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
    /// 缓存的解析后 IPv4 地址（若为域名，启动期/探活解析后存入，避免热路径阻塞）
    resolved_ip: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
    /// 缓存的解析后 IPv6 地址（16 字节，支持双栈或纯 IPv6 节点）
    resolved_ip6: [16]u8 = [_]u8{0} ** 16,
    /// 是否对上游启用 TLS 回源（仅 TCP）
    tls: bool = false,
    /// 是否使用 HTTP/2 上游（h2:// / h2c:// / grpc:// / grpcs://）
    h2: bool = false,
    /// 是否为 IPv6 节点标识
    has_ipv6: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    /// 节点健康状态标识（原子操作，支持运行时健康检测）
    is_alive: std.atomic.Value(bool) = std.atomic.Value(bool).init(true),
    /// 连续失败次数（用于健康检查决策）
    fail_count: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
    /// 主动探活连续成功次数（恢复阈值判定用，失败时清零）
    ok_count: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
    /// 最近一次从下线恢复的时间戳（纳秒，单调时钟；0 = 未经历恢复，不触发慢启动）
    recovered_at_ns: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    /// 所属上游组索引（装配期写入；用于组级 unhealthy_after 判定）。
    group_idx: u8 = 0,
    /// 是否属于 IPv6 上游节点
    pub fn isIpv6(self: *const UpstreamNode) bool {
        return self.has_ipv6.load(.acquire);
    }
    /// 标记节点为不健康（连续失败达到 unhealthy_after 次后下线）
    pub fn markUnhealthy(self: *UpstreamNode, unhealthy_after: u32) void {
        const fails = self.fail_count.fetchAdd(1, .monotonic) + 1;
        if (fails >= @max(1, unhealthy_after)) {
            self.is_alive.store(false, .monotonic);
            std.log.warn("Proxy: upstream {s}:{d} marked unhealthy (fail_count={d})", .{ self.host, self.port, fails });
        }
    }
    /// 标记节点恢复健康（由健康检查器调用）
    pub fn markHealthy(self: *UpstreamNode) void {
        self.fail_count.store(0, .monotonic);
        self.ok_count.store(0, .monotonic);
        self.is_alive.store(true, .monotonic);
    }
    /// 主动探活成功：累计连续成功次数，达到 `healthy_after` 后才恢复存活并清零失败计数。
    /// 未达到阈值前保留当前存活状态，避免探测抖动造成节点反复上下线。
    pub fn markProbeSuccess(self: *UpstreamNode, healthy_after: u32) void {
        self.fail_count.store(0, .monotonic);
        const oks = self.ok_count.fetchAdd(1, .monotonic) + 1;
        if (oks >= @max(1, healthy_after)) self.is_alive.store(true, .monotonic);
    }
    /// 主动探活失败：清零连续成功计数并按 `unhealthy_after` 累计失败次数。
    pub fn markProbeFailure(self: *UpstreamNode, unhealthy_after: u32) void {
        self.ok_count.store(0, .monotonic);
        self.markUnhealthy(unhealthy_after);
    }
    /// 被动成功（建桥/回源连接建立成功）：清零连续失败计数，避免瞬时失败长期累积。
    pub fn notePassiveSuccess(self: *UpstreamNode) void {
        self.fail_count.store(0, .monotonic);
    }
    /// 慢启动生效权重：恢复后 `slow_start_secs` 内从 1 线性爬升到配置权重（0 = 关闭）。
    /// 未经历恢复（recovered_at_ns=0）或已过窗口时直接返回配置权重。
    pub fn effectiveWeight(self: *const UpstreamNode, slow_start_secs: u32, now_ns: u64) usize {
        const base: usize = @max(self.weight, 1);
        if (slow_start_secs == 0) return base;
        const rec = self.recovered_at_ns.load(.monotonic);
        if (rec == 0 or now_ns <= rec) return base;
        const dur: u64 = @as(u64, slow_start_secs) * std.time.ns_per_s;
        const elapsed: u64 = now_ns - rec;
        if (elapsed >= dur) return base;
        const scaled: u128 = (@as(u128, base) * @as(u128, elapsed)) / @as(u128, dur);
        return @max(@as(usize, @intCast(scaled)), 1);
    }
};

pub const IpFamily = enum(u8) {
    none = 0,
    ipv4 = 1,
    ipv6 = 2,
};

pub const IpAddr = union(IpFamily) {
    none: void,
    ipv4: u32,
    ipv6: [16]u8,
};

/// P3 运行参数（docs/08 §4）：默认值即 P2 编译期内联常量，main 启动时按 [proxy]
/// 配置 setParams 覆盖；worker 建桥逻辑经 params() 读取，热路径无锁（启动后只读）。
pub const ProxyParams = struct {
    connect_timeout_ns: i128 = default_connect_timeout_ns,
    max_buffered_request: usize = default_max_buffered_request,
    bridge_idle_ns: i128 = default_bridge_idle_ns,
    /// 连续失败达到该次数后标记节点不健康（[proxy].unhealthy_after）
    unhealthy_after: u32 = default_unhealthy_after,
    /// 主动探活超时（[proxy].health_check_timeout_ms）
    health_check_timeout_ns: i128 = default_health_check_timeout_ns,
    /// 主动探活连续成功达到该次数后恢复节点（[proxy].health_check_healthy_after）
    health_check_healthy_after: u32 = default_health_check_healthy_after,
    /// 响应级重试策略（[proxy].next_upstream_status）；空策略 = 关闭
    retry: proxy_retry.RetryPolicy = .{},
};
