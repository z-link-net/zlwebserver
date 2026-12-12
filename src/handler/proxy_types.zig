//! 反向代理类型定义。
// ============================================================================
// 反向代理类型定义（Proxy Types）
//
// 自 handler/proxy.zig 拆分（2026-12-05）：仅承载上游节点、IP 族与启动期
// 运行参数等纯数据类型，供 proxy_dns / proxy_upstreams / proxy.zig 共享，
// 避免为类型引入反向依赖。
// ============================================================================
const std = @import("std");

/// 上游节点表容量
pub const max_upstreams: usize = 64;

pub const UpstreamProtocol = enum(u8) {
    tcp = 0,
    udp = 1,
    unix_stream = 2,
    unix_dgram = 3,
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
    /// 缓存的解析后 IPv4 地址（若为域名，启动期/探活解析后存入，避免热路径阻塞）
    resolved_ip: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
    /// 缓存的解析后 IPv6 地址（16 字节，支持双栈或纯 IPv6 节点）
    resolved_ip6: [16]u8 = [_]u8{0} ** 16,
    /// 是否为 IPv6 节点标识
    has_ipv6: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    /// 节点健康状态标识（原子操作，支持运行时健康检测）
    is_alive: std.atomic.Value(bool) = std.atomic.Value(bool).init(true),
    /// 连续失败次数（用于健康检查决策）
    fail_count: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
    /// 是否属于 IPv6 上游节点
    pub fn isIpv6(self: *const UpstreamNode) bool {
        return self.has_ipv6.load(.acquire);
    }
    /// 标记节点为不健康（连续失败超过阈值时触发）
    pub fn markUnhealthy(self: *UpstreamNode) void {
        const fails = self.fail_count.fetchAdd(1, .monotonic) + 1;
        if (fails >= 3) {
            self.is_alive.store(false, .monotonic);
            std.log.warn("Proxy: upstream {s}:{d} marked unhealthy (fail_count={d})", .{ self.host, self.port, fails });
        }
    }
    /// 标记节点恢复健康（由健康检查器调用）
    pub fn markHealthy(self: *UpstreamNode) void {
        self.fail_count.store(0, .monotonic);
        self.is_alive.store(true, .monotonic);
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
    connect_timeout_ns: i128 = 3 * std.time.ns_per_s,
    max_buffered_request: usize = 128 * 1024,
    bridge_idle_ns: i128 = 300 * std.time.ns_per_s,
};
