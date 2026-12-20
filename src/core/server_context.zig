//! 进程级服务上下文。
// 热路径只读；配置变更仍要求重启。测试可通过 reset() 或字段覆盖隔离。
const std = @import("std");
const proxy_types = @import("../handler/proxy_types.zig");
const header_ops = @import("../handler/header_ops.zig");
const port_defaults = @import("port_defaults.zig");
const file_cache = @import("file_cache.zig");
const ip_acl = @import("ip_acl.zig");
const auth_store = @import("auth_store.zig");
const zlcore = @import("zlcore");

pub const ProxyState = struct {
    enabled: bool = false,
    prefix_buf: [256]u8 = undefined,
    prefix_len: usize = 0,
    params: proxy_types.ProxyParams = .{},
    upstream_verify_tls: bool = true,
    ca_buf: [std.fs.max_path_bytes]u8 = undefined,
    ca_len: usize = 0,
    /// HTTP 主动探活路径（[proxy].health_check_path；空 = 仅 TCP/QUIC 连接探测）。
    health_check_path_buf: [256]u8 = undefined, // allow-hardcoded: 探活路径静态缓冲上限
    health_check_path_len: usize = 0,
    /// 预加载的 TLS 回源信任库（zlquic.client_peer_verify.TrustStore）。
    upstream_trust: ?*anyopaque = null,
    upstream_trust_deinit: ?*const fn (?*anyopaque, std.mem.Allocator) void = null,
    /// 回源 mTLS 客户端凭据所有者（core/upstream_tls.UpstreamClientCreds）。
    upstream_client_creds: ?*anyopaque = null,
    upstream_client_deinit: ?*const fn (?*anyopaque, std.mem.Allocator) void = null,

    pub fn prefix(self: *const ProxyState) []const u8 {
        return self.prefix_buf[0..self.prefix_len];
    }

    pub fn caFile(self: *const ProxyState) []const u8 {
        return self.ca_buf[0..self.ca_len];
    }

    pub fn setCaFile(self: *ProxyState, value: []const u8) void {
        const n = @min(value.len, self.ca_buf.len);
        if (n > 0) @memcpy(self.ca_buf[0..n], value[0..n]);
        self.ca_len = n;
    }

    pub fn setPrefix(self: *ProxyState, value: []const u8) void {
        const n = @min(value.len, self.prefix_buf.len);
        if (n > 0) {
            @memcpy(self.prefix_buf[0..n], value[0..n]);
            self.prefix_len = n;
        } else {
            self.prefix_len = 0;
        }
    }

    /// 生效的 HTTP 主动探活路径（空 = 关闭 HTTP 层探活）。
    pub fn healthCheckPath(self: *const ProxyState) []const u8 {
        return self.health_check_path_buf[0..self.health_check_path_len];
    }

    /// 写入 HTTP 主动探活路径快照（超长截断到缓冲上限）。
    pub fn setHealthCheckPath(self: *ProxyState, value: []const u8) void {
        const n = @min(value.len, self.health_check_path_buf.len);
        if (n > 0) @memcpy(self.health_check_path_buf[0..n], value[0..n]);
        self.health_check_path_len = n;
    }
};

fn renderInto(buf: []u8, comptime fmt: []const u8, args: anytype) usize {
    const out = std.fmt.bufPrint(buf, fmt, args) catch return 0;
    return out.len;
}

pub const AltSvcState = struct {
    port: u16 = port_defaults.default_quic_port,
    /// Alt-Svc 的 ma 参数（秒），与 [alt_svc_max_age_secs] 配置对应。
    max_age_secs: u32 = port_defaults.default_alt_svc_max_age_secs,
    /// 是否携带 persist=1。
    persist: bool = port_defaults.default_alt_svc_persist,
    rendered: bool = false,
    line_buf: [96]u8 = undefined,
    line_len: usize = 0,
    index_buf: [512]u8 = undefined,
    index_len: usize = 0,
    status_buf: [512]u8 = undefined,
    status_len: usize = 0,
    not_found_buf: [512]u8 = undefined,
    not_found_len: usize = 0,
    h3_buf: [64]u8 = undefined,
    h3_len: usize = 0,

    pub fn setPort(self: *AltSvcState, port: u16) void {
        self.port = port;
        self.rendered = true;
        self.line_len = 0;
        self.h3_len = 0;
        if (port == 0) {
            self.index_len = renderInto(&self.index_buf, "HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nHello Final", .{});
            self.status_len = renderInto(&self.status_buf, "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nUP-AND-OK", .{});
            self.not_found_len = renderInto(&self.not_found_buf, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n", .{});
            return;
        }
        const persist_part = if (self.persist) "; persist=1" else "";
        const line_text = std.fmt.bufPrint(&self.line_buf, "Alt-Svc: h3=\":{d}\"; ma={d}{s}\r\n", .{ port, self.max_age_secs, persist_part }) catch return;
        self.line_len = line_text.len;
        self.index_len = renderInto(&self.index_buf, "HTTP/1.1 200 OK\r\nContent-Length: 11\r\n{s}\r\nHello Final", .{line_text});
        self.status_len = renderInto(&self.status_buf, "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n{s}\r\nUP-AND-OK", .{line_text});
        self.not_found_len = renderInto(&self.not_found_buf, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n{s}\r\n", .{line_text});
        self.h3_len = renderInto(&self.h3_buf, "h3=\":{d}\"; ma={d}{s}", .{ port, self.max_age_secs, persist_part });
    }

    /// 一次性配置端口与缓存策略；端口为 0 时不下发 Alt-Svc。
    pub fn configure(self: *AltSvcState, port: u16, max_age_secs: u32, persist: bool) void {
        self.max_age_secs = max_age_secs;
        self.persist = persist;
        self.setPort(port);
    }

    fn ensure(self: *AltSvcState) void {
        if (!self.rendered) self.setPort(self.port);
    }

    pub fn line(self: *AltSvcState) []const u8 {
        self.ensure();
        return self.line_buf[0..self.line_len];
    }

    pub fn indexMsg(self: *AltSvcState) []const u8 {
        self.ensure();
        return self.index_buf[0..self.index_len];
    }

    pub fn statusMsg(self: *AltSvcState) []const u8 {
        self.ensure();
        return self.status_buf[0..self.status_len];
    }

    pub fn notFoundMsg(self: *AltSvcState) []const u8 {
        self.ensure();
        return self.not_found_buf[0..self.not_found_len];
    }

    pub fn h3Value(self: *AltSvcState) []const u8 {
        self.ensure();
        return self.h3_buf[0..self.h3_len];
    }
};

pub const StaticCacheState = struct {
    cache: ?*file_cache.FileCache = null,
    allocator: ?std.mem.Allocator = null,
    owned: bool = false,
};

/// 上游组：组内连续节点区间 + 独立 LB 游标与健康阈值。
pub const UpstreamGroup = struct {
    name: []const u8 = "",
    node_start: u16 = 0,
    node_count: u16 = 0,
    strategy: proxy_types.LbStrategy = .round_robin,
    unhealthy_after: u32 = proxy_types.default_unhealthy_after,
    /// 组级粘性会话 cookie 名（空 = 关闭）；指向快照静态池。
    sticky_cookie: []const u8 = "",
    /// 粘性 cookie Max-Age（秒，0 = 会话级 cookie）。
    sticky_ttl_secs: u32 = 0,
    /// 通用 hash 策略键规格（uri / ip / header:<name> / cookie:<name>）；指向快照静态池。
    hash_key: []const u8 = "uri",
    /// 组级 HTTP 主动探活路径（仅 health_check_path_set=true 时覆盖全局）；指向快照静态池。
    health_check_path: []const u8 = "",
    /// 是否显式配置了组级探活路径（true 时空串表示关闭该组的 HTTP 探活）。
    health_check_path_set: bool = false,
    /// 组级主动探活超时（纳秒，0 = 继承 [proxy] 值）。
    health_check_timeout_ns: i128 = 0,
    /// 组级主动探活恢复阈值（连续成功次数，0 = 继承 [proxy] 值）。
    health_check_healthy_after: u32 = 0,
    /// 组级慢启动窗口（秒，0 = 关闭）：节点恢复后权重在窗口内线性爬升。
    slow_start_secs: u32 = 0,
    rr_cursor: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
};

pub const UpstreamState = struct {
    nodes: [proxy_types.max_upstreams]proxy_types.UpstreamNode = undefined,
    count: usize = 0,
    /// 运行时有效节点上限（<= 编译期容量）。
    max_nodes: usize = proxy_types.max_upstreams,
    host_pool: [4096]u8 = undefined,
    host_used: usize = 0,
    rr_cursor: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    /// 负载均衡策略（[proxy].lb）；作为隐式默认组/未指定组级策略时的缺省。
    strategy: proxy_types.LbStrategy = .round_robin,
    /// 上游组表（旧 [[upstreams]] 自动归入名为 "default" 的隐式组）。
    groups: [proxy_types.max_upstream_groups]UpstreamGroup = undefined,
    group_count: usize = 0,
    default_group_idx: u8 = 0xff,
    group_name_pool: [512]u8 = undefined, // allow-hardcoded: 上游组名静态池
    group_name_used: usize = 0,
    /// 组级粘性 cookie 名静态池（空串不占用）。
    sticky_pool: [512]u8 = undefined, // allow-hardcoded: 上游组粘性 cookie 名静态池
    sticky_used: usize = 0,
    /// 组级 hash 键规格静态池。
    hash_pool: [512]u8 = undefined, // allow-hardcoded: 上游组 hash 键规格静态池
    hash_used: usize = 0,
    /// 组级探活路径静态池。
    hc_path_pool: [512]u8 = undefined, // allow-hardcoded: 上游组探活路径静态池
    hc_path_used: usize = 0,
};

/// location 路由条目：最长前缀匹配目标 + 位置级生效参数 + 请求/响应头操作。
pub const LocationEntry = struct {
    host: []const u8 = "",
    match: []const u8 = "",
    upstream_group: u8 = 0,
    strip_prefix: ?[]const u8 = null,
    forwarded_headers: bool = false,
    connect_timeout_ns: i128 = proxy_types.default_connect_timeout_ns,
    bridge_idle_ns: i128 = proxy_types.default_bridge_idle_ns,
    max_buffered_request: usize = proxy_types.default_max_buffered_request,
    req_ops: [header_ops.max_ops_per_direction]header_ops.Op = undefined,
    req_op_count: u8 = 0,
    resp_ops: [header_ops.max_ops_per_direction]header_ops.Op = undefined,
    resp_op_count: u8 = 0,
    /// 绑定的鉴权策略索引（no_policy = 不鉴权）。
    auth_policy: u8 = auth_store.no_policy,
    /// location 级 ACL（CIDR allow/deny）。
    allow_rules: [ip_acl.location_acl_capacity]ip_acl.Cidr = [_]ip_acl.Cidr{.{}} ** ip_acl.location_acl_capacity,
    allow_count: u8 = 0,
    deny_rules: [ip_acl.location_acl_capacity]ip_acl.Cidr = [_]ip_acl.Cidr{.{}} ** ip_acl.location_acl_capacity,
    deny_count: u8 = 0,
    /// 代理缓存 TTL（秒，0 = 不缓存）。
    cache_ttl_secs: u32 = 0,

    pub fn reqOps(self: *const LocationEntry) []const header_ops.Op {
        return self.req_ops[0..self.req_op_count];
    }

    pub fn respOps(self: *const LocationEntry) []const header_ops.Op {
        return self.resp_ops[0..self.resp_op_count];
    }

    pub fn allowRules(self: *const LocationEntry) []const ip_acl.Cidr {
        return self.allow_rules[0..self.allow_count];
    }

    pub fn denyRules(self: *const LocationEntry) []const ip_acl.Cidr {
        return self.deny_rules[0..self.deny_count];
    }
};

pub const LocationState = struct {
    entries: [proxy_types.max_locations]LocationEntry = undefined,
    count: usize = 0,
    host_pool: [2048]u8 = undefined, // allow-hardcoded: location host 静态池
    host_used: usize = 0,
    match_pool: [8192]u8 = undefined, // allow-hardcoded: location match 静态池
    match_used: usize = 0,
    strip_pool: [4096]u8 = undefined, // allow-hardcoded: location strip_prefix 静态池
    strip_used: usize = 0,
    op_name_pool: [4096]u8 = undefined, // allow-hardcoded: location 头名静态池
    op_name_used: usize = 0,
    op_value_pool: [8192]u8 = undefined, // allow-hardcoded: location 头值静态池
    op_value_used: usize = 0,
};

/// 静态重定向规则（[[redirects]]）；from/to 拷贝进静态池，启动后只读。
pub const max_redirects: usize = 64;

pub const RedirectEntry = struct { from: []const u8, to: []const u8, status: u16 };

pub const RedirectState = struct {
    entries: [max_redirects]RedirectEntry = undefined,
    count: usize = 0,
    from_pool: [4096]u8 = undefined, // allow-hardcoded: 重定向前缀静态池
    from_used: usize = 0,
    to_pool: [8192]u8 = undefined, // allow-hardcoded: 重定向目标静态池
    to_used: usize = 0,
};

/// 静态响应头注入规则（[[headers]]）：匹配前缀后追加 name: value。
pub const max_header_rules: usize = 64;

pub const HeaderRuleEntry = struct { match: []const u8, name: []const u8, value: []const u8 };

pub const HeaderRuleState = struct {
    entries: [max_header_rules]HeaderRuleEntry = undefined,
    count: usize = 0,
    match_pool: [4096]u8 = undefined, // allow-hardcoded: 响应头匹配前缀静态池
    match_used: usize = 0,
    name_pool: [2048]u8 = undefined, // allow-hardcoded: 响应头名静态池
    name_used: usize = 0,
    value_pool: [8192]u8 = undefined, // allow-hardcoded: 响应头值静态池
    value_used: usize = 0,
};

/// 路径重写（[[rewrites]]）：静态查找前把前缀 from 替换为 to。
pub const max_rewrites: usize = 64;

pub const RewriteEntry = struct { from: []const u8, to: []const u8 };

pub const RewriteState = struct {
    entries: [max_rewrites]RewriteEntry = undefined,
    count: usize = 0,
    from_pool: [4096]u8 = undefined, // allow-hardcoded: 重写源前缀静态池
    from_used: usize = 0,
    to_pool: [4096]u8 = undefined, // allow-hardcoded: 重写目标前缀静态池
    to_used: usize = 0,
};

/// 多站点（[[sites]]）：按 Host 选择静态根目录。
pub const max_sites: usize = 64;

pub const SiteEntry = struct {
    host: []const u8,
    root: []const u8,
    proxy_prefix: []const u8,
};

pub const SiteState = struct {
    entries: [max_sites]SiteEntry = undefined,
    count: usize = 0,
    host_pool: [4096]u8 = undefined, // allow-hardcoded: 站点 host 静态池
    host_used: usize = 0,
    root_pool: [4096]u8 = undefined, // allow-hardcoded: 站点 root 静态池
    root_used: usize = 0,
    prefix_pool: [4096]u8 = undefined, // allow-hardcoded: 站点代理前缀静态池
    prefix_used: usize = 0,
};

pub const AccessLogState = struct {
    enabled: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    path_buf: [std.fs.max_path_bytes]u8 = undefined,
    path_len: usize = 0,
    fd: i32 = -1,
    mutex: zlcore.utils.mutex.Mutex = .{},
    /// 轮转：单文件上限（0=关闭）、保留数量、按时间清理上限（0=关闭）。
    max_size_bytes: usize = 0,
    keep_files: u32 = 5,
    max_age_secs: u32 = 0,
};

/// 证书热加载快照：主线程发布，Worker 轮询代际后在本地重建 QUIC provider。
/// 锁只保护路径拷贝（写者为主线程 SIGHUP，读者为各 Worker 轮询）。
pub const TlsCertReload = struct {
    lock: zlcore.utils.mutex.Mutex = .{},
    seq: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    cert_buf: [std.fs.max_path_bytes]u8 = undefined,
    cert_len: usize = 0,
    key_buf: [std.fs.max_path_bytes]u8 = undefined,
    key_len: usize = 0,
    ocsp_buf: [std.fs.max_path_bytes]u8 = undefined,
    ocsp_len: usize = 0,
};

pub const TlsCertSnapshot = struct {
    seq: u64,
    cert_len: usize,
    key_len: usize,
    ocsp_len: usize,
};

/// 可热加载的路由/上游/站点/头规则/鉴权策略快照。
/// 热加载时在主线程构建新对象并原子发布；旧快照保留在 prev 链上供在途请求继续
/// 读取（按 generation 查找），进程关停时统一释放。
pub const RuntimeTables = struct {
    generation: u64 = 1,
    prev: ?*RuntimeTables = null,
    upstreams: UpstreamState = .{},
    locations: LocationState = .{},
    redirects: RedirectState = .{},
    response_headers: HeaderRuleState = .{},
    rewrites: RewriteState = .{},
    sites: SiteState = .{},
    auth: auth_store.AuthState = .{},
};

pub const ServerContext = struct {
    static_root_buf: [4096]u8 = undefined,
    static_root_len: usize = 0,
    proxy: ProxyState = .{},
    alt_svc: AltSvcState = .{},
    static_cache: StaticCacheState = .{},
    /// 已发布的运行时表快照；null 时回退内联 tables_inline（启动前/单测）。
    tables_pub: std.atomic.Value(?*RuntimeTables) = std.atomic.Value(?*RuntimeTables).init(null),
    /// 未发布堆快照时的内联表（启动装配与单测直接使用）。
    tables_inline: RuntimeTables = .{},
    /// 堆快照分配器（仅主线程热加载发布时设置，关停时释放 prev 链）。
    snapshot_allocator: ?std.mem.Allocator = null,
    access_log: AccessLogState = .{},
    guard_state: ?*anyopaque = null,
    firewall_state: ?*anyopaque = null,
    /// 指向 TlsEngine；用 anyopaque 避免 core 反向依赖 protocol/tls。
    tls_engine: ?*anyopaque = null,
    /// TCP/TLS 与 HTTP/3 共用的证书热加载快照。
    tls_cert_reload: TlsCertReload = .{},
    /// 运行期动态路由表（router/dynamic_routes.zig）；anyopaque 避免 core→router 依赖。
    dynamic_routes: ?*anyopaque = null,
    dynamic_routes_deinit: ?*const fn (?*anyopaque, std.mem.Allocator) void = null,
    /// HTTP/2 运行时 MAX_CONCURRENT_STREAMS（<= 构建期流槽容量）。
    h2_max_streams: u16 = 16,
    /// HTTP/2 单请求头字段上限（<= 编译期数组容量）。
    h2_header_limit: usize = 128,
    /// HTTP/2 头块聚合上限（字节）。
    h2_header_block_limit: usize = 64 * 1024, // allow-hardcoded: 运行时默认值与调优默认值一致
    /// HTTP/3 请求/响应头条目上限（<= threadlocal 数组容量）。
    h3_request_header_limit: usize = 64,
    h3_response_header_limit: usize = 32,
    /// 后台维护线程指标刷新间隔与 trim 周期（热加载与线程并发读，使用原子）。
    lifecycle_metrics_interval_ms: std.atomic.Value(u32) = std.atomic.Value(u32).init(1000), // allow-hardcoded: 运行时默认值与调优默认值一致
    lifecycle_malloc_trim_ticks: std.atomic.Value(u32) = std.atomic.Value(u32).init(5),
    /// 排空阶段日志窗口与轮询粒度（毫秒）。
    lifecycle_drain_poll_ms: u32 = 100, // allow-hardcoded: 运行时默认值与调优默认值一致
    /// 排空超时（秒）；env 覆盖值在启动/热加载时写入。
    lifecycle_drain_timeout_secs: u64 = 5,
    /// 后台维护线程句柄；关停时 join，保证线程不再读取已销毁的 ServerContext。
    timer_thread: ?std.Thread = null,
    /// 静态文件 Cache-Control max-age（秒）；仅 H1 静态响应使用。
    static_max_age_secs: u32 = port_defaults.default_static_max_age_secs,
    /// 运行期静态资源 gzip 压缩（预压缩 sidecar 未命中时的兜底，默认关闭）。
    runtime_compress_enabled: bool = false,
    /// 运行期压缩的实体字节区间：过小收益不足，过大则放弃（保 CPU 与延迟）。
    runtime_compress_min_bytes: usize = port_defaults.default_runtime_compress_min_bytes,
    runtime_compress_max_bytes: usize = port_defaults.default_runtime_compress_max_bytes,

    pub fn staticCacheMaxAgeSecs(self: *const ServerContext) u32 {
        return self.static_max_age_secs;
    }

    pub fn setStaticCacheMaxAgeSecs(self: *ServerContext, secs: u32) void {
        self.static_max_age_secs = secs;
    }

    /// 发布新证书路径快照（SIGHUP 主线程调用）；seq 递增唤醒 Worker 重建。
    pub fn publishTlsCertReload(self: *ServerContext, cert: []const u8, key: []const u8, ocsp: []const u8) void {
        const reload = &self.tls_cert_reload;
        reload.lock.lock();
        defer reload.lock.unlock();
        reload.cert_len = @min(cert.len, reload.cert_buf.len);
        @memcpy(reload.cert_buf[0..reload.cert_len], cert[0..reload.cert_len]);
        reload.key_len = @min(key.len, reload.key_buf.len);
        @memcpy(reload.key_buf[0..reload.key_len], key[0..reload.key_len]);
        reload.ocsp_len = @min(ocsp.len, reload.ocsp_buf.len);
        @memcpy(reload.ocsp_buf[0..reload.ocsp_len], ocsp[0..reload.ocsp_len]);
        reload.seq.store(reload.seq.load(.monotonic) + 1, .release);
    }

    pub fn tlsCertReloadSeq(self: *const ServerContext) u64 {
        return self.tls_cert_reload.seq.load(.acquire);
    }

    /// 原子拷贝当前证书路径快照，返回发布代际；调用方在锁外创建 provider。
    pub fn snapshotTlsCertReload(self: *ServerContext, cert_out: []u8, key_out: []u8, ocsp_out: []u8) TlsCertSnapshot {
        const reload = &self.tls_cert_reload;
        reload.lock.lock();
        defer reload.lock.unlock();
        const cert_len = @min(reload.cert_len, cert_out.len);
        @memcpy(cert_out[0..cert_len], reload.cert_buf[0..cert_len]);
        const key_len = @min(reload.key_len, key_out.len);
        @memcpy(key_out[0..key_len], reload.key_buf[0..key_len]);
        const ocsp_len = @min(reload.ocsp_len, ocsp_out.len);
        @memcpy(ocsp_out[0..ocsp_len], reload.ocsp_buf[0..ocsp_len]);
        return .{
            .seq = reload.seq.load(.monotonic),
            .cert_len = cert_len,
            .key_len = key_len,
            .ocsp_len = ocsp_len,
        };
    }

    /// 当前生效的运行时表（原子读取；热路径只读）。
    pub fn tables(self: *const ServerContext) *const RuntimeTables {
        return self.tables_pub.load(.acquire) orelse &self.tables_inline;
    }

    /// 启动期/单测可变入口；若已发布堆快照则返回该快照（热加载构建应使用新对象）。
    pub fn tablesMut(self: *ServerContext) *RuntimeTables {
        return self.tables_pub.load(.acquire) orelse &self.tables_inline;
    }

    /// 按请求捕获的代际查找可变快照入口（仅原子字段更新：健康/连接数/游标）。
    pub fn tablesMutForGen(self: *ServerContext, gen: u64) *RuntimeTables {
        if (gen == 0) return self.tablesMut();
        var cur = self.tables_pub.load(.acquire);
        while (cur) |t| {
            if (t.generation == gen) return t;
            cur = t.prev;
        }
        if (gen == self.tables_inline.generation) return &self.tables_inline;
        return self.tablesMut();
    }

    /// 按请求捕获的代际查找快照；未找到回退当前快照。
    pub fn tablesForGen(self: *const ServerContext, gen: u64) *const RuntimeTables {
        if (gen == 0) return self.tables();
        var cur = self.tables_pub.load(.acquire);
        while (cur) |t| {
            if (t.generation == gen) return t;
            cur = t.prev;
        }
        // 首次热加载前启动期请求捕获的是内联表代际（1）；内联表保留只读。
        if (gen == self.tables_inline.generation) return &self.tables_inline;
        return self.tables();
    }

    /// 当前快照代际。
    pub fn tablesGeneration(self: *const ServerContext) u64 {
        return self.tables().generation;
    }

    /// 原子发布新的运行时表快照（主线程 SIGHUP 调用）。
    pub fn publishTables(self: *ServerContext, next: *RuntimeTables) void {
        const old = self.tables_pub.load(.acquire);
        next.prev = old;
        next.generation = if (old) |o| o.generation + 1 else self.tables_inline.generation + 1;
        self.tables_pub.store(next, .release);
    }

    /// 释放通过 publishTables 发布的全部堆快照（Worker 已停止后调用）。
    pub fn freePublishedTables(self: *ServerContext) void {
        const alloc = self.snapshot_allocator orelse return;
        var cur = self.tables_pub.swap(null, .acq_rel);
        while (cur) |t| {
            const prev = t.prev;
            alloc.destroy(t);
            cur = prev;
        }
        self.snapshot_allocator = null;
    }

    pub fn staticRoot(self: *const ServerContext) []const u8 {
        if (self.static_root_len == 0) return "www";
        return self.static_root_buf[0..self.static_root_len];
    }

    pub fn setStaticRoot(self: *ServerContext, root: []const u8) void {
        if (root.len == 0 or root.len > self.static_root_buf.len) return;
        @memcpy(self.static_root_buf[0..root.len], root);
        self.static_root_len = root.len;
    }
};

pub var global: ServerContext = .{};

test "server_context: default alt-svc port follows QUIC default" {
    var a = ServerContext{};
    try std.testing.expect(std.mem.indexOf(u8, a.alt_svc.indexMsg(), "h3=\":9443\"") != null);
}

test "server_context: alt-svc ma and persist are configurable" {
    var a = ServerContext{};
    a.alt_svc.configure(9443, 120, false);
    try std.testing.expect(std.mem.indexOf(u8, a.alt_svc.indexMsg(), "ma=120") != null);
    try std.testing.expect(std.mem.indexOf(u8, a.alt_svc.indexMsg(), "persist=1") == null);
    try std.testing.expectEqualStrings("h3=\":9443\"; ma=120", a.alt_svc.h3Value());

    // 仅改端口时保留既有策略。
    a.alt_svc.setPort(9444);
    try std.testing.expectEqualStrings("h3=\":9444\"; ma=120", a.alt_svc.h3Value());
}

test "server_context: static cache max-age defaults to 3600 and is mutable" {
    var a = ServerContext{};
    try std.testing.expectEqual(@as(u32, 3600), a.staticCacheMaxAgeSecs());
    a.setStaticCacheMaxAgeSecs(600);
    try std.testing.expectEqual(@as(u32, 600), a.staticCacheMaxAgeSecs());
}

test "server_context: instances isolate static root and proxy route" {
    var a = ServerContext{};
    var b = ServerContext{};

    a.setStaticRoot("www-a");
    b.setStaticRoot("www-b");
    try std.testing.expectEqualStrings("www-a", a.staticRoot());
    try std.testing.expectEqualStrings("www-b", b.staticRoot());

    a.proxy.enabled = true;
    a.proxy.setPrefix("/api-a");
    try std.testing.expect(a.proxy.enabled);
    try std.testing.expect(!b.proxy.enabled);
    try std.testing.expectEqualStrings("/api-a", a.proxy.prefix());
    try std.testing.expectEqualStrings("", b.proxy.prefix());
}

test "server_context: empty static root falls back to www" {
    const ctx = ServerContext{};
    try std.testing.expectEqualStrings("www", ctx.staticRoot());
}

test "server_context: published tables keep retired generations readable" {
    var sc = ServerContext{};
    sc.snapshot_allocator = std.testing.allocator;
    const a = try std.testing.allocator.create(RuntimeTables);
    a.* = .{};
    a.locations.count = 0;
    sc.publishTables(a);
    const gen_a = sc.tablesGeneration();
    try std.testing.expectEqual(@as(*const RuntimeTables, a), sc.tables());

    const b = try std.testing.allocator.create(RuntimeTables);
    b.* = .{};
    sc.publishTables(b);
    const gen_b = sc.tablesGeneration();
    try std.testing.expectEqual(gen_a + 1, gen_b);
    try std.testing.expectEqual(@as(*const RuntimeTables, b), sc.tables());
    // 在途请求按旧代际仍可读取旧快照。
    try std.testing.expectEqual(@as(*const RuntimeTables, a), sc.tablesForGen(gen_a));
    try std.testing.expectEqual(@as(*const RuntimeTables, b), sc.tablesForGen(gen_b));
    sc.freePublishedTables();
    try std.testing.expect(sc.tables_pub.load(.acquire) == null);
}

test "server_context: alt-svc templates are per context" {
    var a = ServerContext{};
    var b = ServerContext{};
    a.alt_svc.setPort(9443);
    b.alt_svc.setPort(0);

    try std.testing.expect(std.mem.indexOf(u8, a.alt_svc.indexMsg(), "h3=\":9443\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, b.alt_svc.indexMsg(), "Alt-Svc:") == null);
    try std.testing.expect(std.mem.indexOf(u8, a.alt_svc.h3Value(), "9443") != null);
    try std.testing.expectEqual(@as(usize, 0), b.alt_svc.h3Value().len);
}
