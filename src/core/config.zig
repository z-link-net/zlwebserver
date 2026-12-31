//! 配置结构定义与 TOML 加载器。
// ============================================================================
// 配置定义和加载器 (Config)
//
// 配置结构体定义和 TOML 格式加载器。
// 支持端口、Worker 数量、静态文件根目录、上游节点、
// HTTP/3 开关、QUIC 端口、最大并发流数等配置项。
// 配置文件格式为简化的 TOML（支持 # 注释和 [section] 分段）。
// ============================================================================
const std = @import("std");
const types = @import("config_types.zig");
const parser = @import("config_parse.zig");

// 2026-12-05 拆分：配置值类型与上游节点解析移至 config_types.zig，
// 此处 re-export 以保持既有导入路径与 Config 内部引用不变。
pub const UpstreamProtocol = types.UpstreamProtocol;
pub const UpstreamConfig = types.UpstreamConfig;
pub const parseUpstreamNode = types.parseUpstreamNode;
pub const KeepAliveConfig = types.KeepAliveConfig;
pub const TlsConfig = types.TlsConfig;
pub const TuningConfig = types.TuningConfig;
pub const QuicParamsConfig = types.QuicParamsConfig;
pub const max_quic_tx_payload = types.max_quic_tx_payload;
pub const default_keepalive_idle_timeout_secs = types.default_keepalive_idle_timeout_secs;
pub const ProxyConfig = types.ProxyConfig;
pub const GuardConfig = types.GuardConfig;
pub const FirewallConfig = types.FirewallConfig;
pub const AccessLogConfig = types.AccessLogConfig;
pub const LoggingConfig = types.LoggingConfig;
pub const MetricsConfig = types.MetricsConfig;
pub const QuicEngineType = types.QuicEngineType;
pub const QuicCongestionControl = types.QuicCongestionControl;
pub const NetworkDriver = types.NetworkDriver;

/// 未知配置键告警计数（供测试与运维观测，不影响加载行为）。
pub var unknown_key_warnings = std.atomic.Value(usize).init(0);

/// 动态探测配置文件路径（兼容子目录运行与工作区根目录测试）
pub fn detectConfigPath() []const u8 {
    const rc = std.os.linux.access("zlwebserver.toml", 0);
    if (std.os.linux.errno(rc) == .SUCCESS) return "zlwebserver.toml";
    const rc2 = std.os.linux.access("zlwebserver/zlwebserver.toml", 0);
    if (std.os.linux.errno(rc2) == .SUCCESS) return "zlwebserver/zlwebserver.toml";
    return "zlwebserver.toml";
}

/// 检查文件是否存在且当前进程具有读权限 (R_OK = 4)
pub fn checkFileReadable(path: []const u8) bool {
    if (path.len == 0) return false;
    var buf: [1024]u8 = undefined;
    if (path.len >= buf.len) return false;

    // 1. 直接路径尝试
    @memcpy(buf[0..path.len], path);
    buf[path.len] = 0;
    const p1: [*:0]const u8 = @ptrCast(buf[0..path.len :0]);
    if (std.os.linux.errno(std.os.linux.access(p1, 4)) == .SUCCESS) return true;

    // 绝对路径不再尝试相对路径前缀
    if (std.mem.startsWith(u8, path, "/")) return false;

    // 2. 尝试添加 "zlwebserver/" 前缀（兼容从项目根目录启动）
    {
        const prefix = "zlwebserver/";
        if (prefix.len + path.len < buf.len) {
            @memcpy(buf[0..prefix.len], prefix);
            @memcpy(buf[prefix.len .. prefix.len + path.len], path);
            buf[prefix.len + path.len] = 0;
            const p2: [*:0]const u8 = @ptrCast(buf[0 .. prefix.len + path.len :0]);
            if (std.os.linux.errno(std.os.linux.access(p2, 4)) == .SUCCESS) return true;
        }
    }

    // 3. 尝试添加 "../" 前缀（兼容从子目录启动）
    {
        const prefix = "../";
        if (prefix.len + path.len < buf.len) {
            @memcpy(buf[0..prefix.len], prefix);
            @memcpy(buf[prefix.len .. prefix.len + path.len], path);
            buf[prefix.len + path.len] = 0;
            const p3: [*:0]const u8 = @ptrCast(buf[0 .. prefix.len + path.len :0]);
            if (std.os.linux.errno(std.os.linux.access(p3, 4)) == .SUCCESS) return true;
        }
    }

    return false;
}

/// 全局服务配置
pub const Config = struct {
    /// 监听端口，默认 8080
    port: u16 = types.default_http_port,
    /// 网络驱动（顶层 driver 键）；auto = 未配置，按构建形态取默认值
    driver: NetworkDriver = .auto,
    /// Worker 线程数，默认 1
    workers: u16 = 1,
    /// 静态文件根目录，默认 "www"
    static_root: []const u8 = "www",
    /// 上游反向代理节点列表
    upstreams: std.ArrayListUnmanaged(UpstreamConfig),
    /// 上游组（[[upstream_groups]]）：组级 LB 与健康阈值。
    upstream_groups: std.ArrayListUnmanaged(types.UpstreamGroupConfig) = .empty,
    upstream_group_epoch: u32 = 0,
    upstream_group_cur_epoch: u32 = 0,
    /// 按路径的代理路由（[[locations]]）：最长前缀 → 上游组 + 位置级参数。
    locations: std.ArrayListUnmanaged(types.LocationConfig) = .empty,
    location_epoch: u32 = 0,
    location_cur_epoch: u32 = 0,
    /// 鉴权策略（[[auth_policies]]）：name 锚点 + 类型/凭据。
    auth_policies: std.ArrayListUnmanaged(types.AuthPolicyConfig) = .empty,
    auth_policy_epoch: u32 = 0,
    auth_policy_cur_epoch: u32 = 0,
    /// 静态重定向规则（[[redirects]]）
    redirects: std.ArrayListUnmanaged(types.RedirectConfig) = .empty,
    /// [[redirects]] 表边界计数：from 为表头；to/status 仅作用于本表已接受的 from。
    redirect_epoch: u32 = 0,
    redirect_cur_epoch: u32 = 0,
    /// 静态响应头注入规则（[[headers]]）
    headers: std.ArrayListUnmanaged(types.HeaderRuleConfig) = .empty,
    /// [[headers]] 表边界计数：match 为表头；name/value 仅作用于本表。
    header_epoch: u32 = 0,
    header_cur_epoch: u32 = 0,
    /// 路径重写规则（[[rewrites]]）
    rewrites: std.ArrayListUnmanaged(types.RewriteConfig) = .empty,
    /// [[rewrites]] 表边界计数：from 为表头；to 仅作用于本表。
    rewrite_epoch: u32 = 0,
    rewrite_cur_epoch: u32 = 0,
    /// 多站点规则（[[sites]]）
    sites: std.ArrayListUnmanaged(types.SiteConfig) = .empty,
    /// [[sites]] 表边界计数：host 为表头；root/proxy_prefix 仅作用于本表。
    site_epoch: u32 = 0,
    site_cur_epoch: u32 = 0,
    /// 运行期动态路由（[[routes]]）
    routes: std.ArrayListUnmanaged(types.RouteConfig) = .empty,
    route_epoch: u32 = 0,
    route_cur_epoch: u32 = 0,
    allocator: std.mem.Allocator,
    /// 是否启用 HTTP/3（QUIC），默认 false（需显式开启，开启时强校验 TLS 1.3）
    enable_http3: bool = false,
    /// QUIC 引擎实现：hybrid (ngtcp2) 或 native (纯 Zig 自研)；默认 native
    /// （hybrid 需构建时显式 -Dengine=hybrid/both 链接 ngtcp2，否则运行时回退 native）
    quic_engine_type: QuicEngineType = .native,
    /// QUIC 拥塞控制算法：cubic (默认) / reno / bbr / bbr2 / bbr3
    quic_congestion_control: QuicCongestionControl = .cubic,
    /// QUIC / HTTP/3 监听端口，默认 9443
    quic_port: u16 = types.default_quic_port,
    /// 最大并发 QUIC 流数，默认 16384
    max_concurrent_streams: u32 = 16384,
    /// 每个 Worker 的连接容量，默认 131072 (128K)
    worker_capacity: u32 = 131072,
    /// 每个 Worker 允许的最大连接数，默认 131072 (128K)
    max_conns_per_worker: u32 = 131072,
    /// HTTP Keep-Alive 配置
    keepalive: KeepAliveConfig = .{},
    /// 性能调优配置
    tuning: TuningConfig = .{},
    /// 阶段三：TLS 配置
    tls: TlsConfig = .{},
    /// 反向代理配置（P3）
    proxy: ProxyConfig = .{},
    /// 流量守卫配置（[guard] 段，默认关闭）
    guard: GuardConfig = .{},
    /// L3/L4 防火墙配置（[firewall] 段，默认关闭）
    firewall: FirewallConfig = .{},
    /// 访问日志配置（[access_log] 段，默认关闭）
    access_log: AccessLogConfig = .{},
    /// 日志配置（[logging] 段）
    logging: LoggingConfig = .{},
    /// 指标/超时快照配置（[metrics] 段）
    metrics: MetricsConfig = .{},
    /// HTTP 请求体字节上限（H1/H2 共用；此前硬编码在 parser 内）
    max_body_bytes: usize = types.default_max_body_bytes,
    /// HTTP/1 请求行 + 头部字节上限（此前硬编码在 parser 内）
    max_header_bytes: usize = types.default_max_header_bytes,
    /// 静态文件 Cache-Control max-age（秒）；仅 H1 静态响应生效，修改需重启
    static_max_age_secs: u32 = types.default_static_max_age_secs,
    /// 运行期静态资源 gzip 压缩：预压缩 sidecar 未命中时的兜底（默认关闭）
    static_runtime_compress: bool = false,
    /// 运行期压缩的实体字节区间（闭区间）
    static_runtime_compress_min_bytes: usize = types.default_runtime_compress_min_bytes,
    static_runtime_compress_max_bytes: usize = types.default_runtime_compress_max_bytes,
    /// Alt-Svc 的 ma（秒）与 persist 标志；HTTP/3 未启用时不下发该头
    alt_svc_max_age_secs: u32 = types.default_alt_svc_max_age_secs,
    alt_svc_persist: bool = types.default_alt_svc_persist,
    /// QUIC 传输参数（[quic] 段）
    quic: QuicParamsConfig = .{},
    /// 由解析器分配、由 deinit 统一释放的字符串（所有权追踪，避免指针比较误判）。
    owned_strings: std.ArrayListUnmanaged([]const u8) = .empty,

    /// 创建默认配置实例
    pub fn init(allocator: std.mem.Allocator) Config {
        return .{
            .upstreams = std.ArrayListUnmanaged(UpstreamConfig).empty,
            .allocator = allocator,
        };
    }

    /// 复制字符串并登记所有权；append 失败时回滚释放，防止泄漏。
    pub fn dupeOwned(self: *Config, val: []const u8) ![]const u8 {
        const copy = try self.allocator.dupe(u8, val);
        errdefer self.allocator.free(copy);
        try self.owned_strings.append(self.allocator, copy);
        return copy;
    }

    /// 释放动态分配的配置资源
    pub fn deinit(self: *Config) void {
        for (self.upstreams.items) |item| {
            self.allocator.free(item.host);
            if (item.group.len > 0) self.allocator.free(item.group);
        }
        self.upstreams.deinit(self.allocator);
        for (self.upstream_groups.items) |item| {
            if (item.name.len > 0) self.allocator.free(item.name);
            if (item.sticky_cookie) |sc| {
                if (sc.len > 0) self.allocator.free(sc);
            }
            if (item.hash_key) |hk| {
                if (hk.len > 0) self.allocator.free(hk);
            }
            if (item.health_check_path) |hp| {
                if (hp.len > 0) self.allocator.free(hp);
            }
        }
        self.upstream_groups.deinit(self.allocator);
        for (self.locations.items) |*item| {
            if (item.host.len > 0) self.allocator.free(item.host);
            if (item.match.len > 0) self.allocator.free(item.match);
            if (item.upstream_group.len > 0) self.allocator.free(item.upstream_group);
            if (item.auth.len > 0) self.allocator.free(item.auth);
            if (item.strip_prefix) |sp| {
                if (sp.len > 0) self.allocator.free(sp);
            }
            for (item.allow.items) |rule| self.allocator.free(rule);
            item.allow.deinit(self.allocator);
            for (item.deny.items) |rule| self.allocator.free(rule);
            item.deny.deinit(self.allocator);
            for (item.req_ops.items) |op| {
                if (op.name.len > 0) self.allocator.free(op.name);
                if (op.value.len > 0) self.allocator.free(op.value);
            }
            item.req_ops.deinit(self.allocator);
            for (item.resp_ops.items) |op| {
                if (op.name.len > 0) self.allocator.free(op.name);
                if (op.value.len > 0) self.allocator.free(op.value);
            }
            item.resp_ops.deinit(self.allocator);
        }
        self.locations.deinit(self.allocator);
        for (self.auth_policies.items) |item| {
            if (item.name.len > 0) self.allocator.free(item.name);
            if (item.realm.len > 0) self.allocator.free(item.realm);
            if (item.credentials.len > 0) self.allocator.free(item.credentials);
            if (item.tokens.len > 0) self.allocator.free(item.tokens);
            if (item.secret.len > 0) self.allocator.free(item.secret);
            if (item.issuer.len > 0) self.allocator.free(item.issuer);
            if (item.audience.len > 0) self.allocator.free(item.audience);
        }
        self.auth_policies.deinit(self.allocator);
        for (self.redirects.items) |item| {
            self.allocator.free(item.from);
            self.allocator.free(item.to);
        }
        self.redirects.deinit(self.allocator);
        for (self.headers.items) |item| {
            self.allocator.free(item.match);
            self.allocator.free(item.name);
            self.allocator.free(item.value);
        }
        self.headers.deinit(self.allocator);
        for (self.rewrites.items) |item| {
            self.allocator.free(item.from);
            self.allocator.free(item.to);
        }
        self.rewrites.deinit(self.allocator);
        for (self.sites.items) |item| {
            self.allocator.free(item.host);
            self.allocator.free(item.root);
            self.allocator.free(item.proxy_prefix);
            self.allocator.free(item.cert_file);
            self.allocator.free(item.key_file);
            self.allocator.free(item.ocsp_file);
        }
        self.sites.deinit(self.allocator);
        for (self.routes.items) |item| {
            self.allocator.free(item.path);
            self.allocator.free(item.body);
            self.allocator.free(item.content_type);
        }
        self.routes.deinit(self.allocator);
        for (self.owned_strings.items) |s| self.allocator.free(s);
        self.owned_strings.deinit(self.allocator);
    }

    /// TOML 段落状态（同一时刻最多一个为 true；实现见 config_parse.zig）。
    pub const SectionState = parser.SectionState;

    /// 从 TOML 文件加载配置
    pub fn load(self: *Config, path: []const u8) !void {
        const data = try self.readConfigFile(path);
        defer self.allocator.free(data);

        var sections = SectionState{};
        var line_it = std.mem.splitScalar(u8, data, '\n');
        while (line_it.next()) |line| {
            try self.parseLine(line, &sections);
        }
    }

    /// 读取配置文件内容（绝对路径循环读至 EOF，相对路径上限 1MB）。
    fn readConfigFile(self: *Config, path: []const u8) ![]u8 {
        if (std.fs.path.isAbsolute(path)) {
            // P2-fix: 循环读至 EOF。原实现单次 read 且缓冲固定 4096B，
            // 大于 4KB 的绝对路径配置文件会被静默截断（后半配置丢失）。
            const zpath = self.allocator.dupeZ(u8, path) catch return error.FileNotFound;
            defer self.allocator.free(zpath);
            const fd = std.os.linux.open(zpath.ptr, .{ .ACCMODE = .RDONLY }, 0);
            if (std.os.linux.errno(fd) != .SUCCESS) return error.FileNotFound;
            const sfd: i32 = @intCast(fd);
            defer _ = std.os.linux.close(sfd);
            var list = std.ArrayList(u8).empty;
            errdefer list.deinit(self.allocator);
            var rbuf: [4096]u8 = undefined;
            while (true) {
                const n = std.os.linux.read(sfd, &rbuf, rbuf.len);
                if (std.os.linux.errno(n) != .SUCCESS) return error.ReadError;
                if (n == 0) break;
                try list.appendSlice(self.allocator, rbuf[0..@intCast(n)]);
            }
            return list.toOwnedSlice(self.allocator) catch |e| return e;
        }

        const io = std.Io.Threaded.global_single_threaded.io();
        // P2-fix: 上限从 4096 提升到 1MB，避免稍大的相对路径配置文件被误判 FileNotFound
        return std.Io.Dir.cwd().readFileAlloc(io, path, self.allocator, .limited(1 << 20)) catch return error.FileNotFound;
    }

    /// 解析单行：段落头切换状态，键值行按当前段落分发（实现见 config_parse.zig）。
    pub fn parseLine(self: *Config, line: []const u8, sections: *SectionState) !void {
        return parser.parseLine(self, line, sections);
    }

    /// 严格配置合规性校验（Fail-Fast 阻断暗坑）:
    /// 1. HTTP/3 必须强依赖 TLS (RFC 9000/9001，QUIC 握手加密不可分割，无明文 h3c)。
    /// 2. 若开启 TLS，cert_file 与 key_file 必须非空且物理存在、具有读权限。
    /// 3. 若未开启 HTTP/3 且未开启 TLS，则允许作为明文 HTTP/1.1 与 HTTP/2 (h2c) 自由运行。
    pub fn validate(self: *const Config) !void {
        if (self.enable_http3) {
            if (!self.tls.enabled) {
                std.log.warn(
                    \\
                    \\================================================================================
                    \\ [CONFIG ERROR] HTTP/3 启动阻断: 未启用 TLS 传输层加密！
                    \\--------------------------------------------------------------------------------
                    \\ 协议规范说明 (RFC 9000 §5 / RFC 9001 §4):
                    \\   QUIC 传输协议与 TLS 1.3 握手深度耦合，数据帧全部要求线速加密保护。
                    \\   标准中不存在明文 HTTP/3（无 "h3c" 模式）。未开启 TLS 握手将彻底卡死。
                    \\
                    \\ 解决方案 (二选一):
                    \\   方案 A (使用安全 HTTP/3):
                    \\     在配置文件 [tls] 段中开启 TLS 并指定证书与私钥:
                    \\       [tls]
                    \\       enabled = true
                    \\       cert_file = "certs/server.crt"
                    \\       key_file  = "certs/server.key"
                    \\
                    \\   方案 B (使用纯明文 HTTP/1.1 与 HTTP/2 h2c):
                    \\     在配置文件中显式关闭 HTTP/3:
                    \\       enable_http3 = false
                    \\================================================================================
                    \\
                , .{});
                return error.Http3RequiresTls;
            }
        }

        if (self.tls.client_auth_required and !self.tls.enabled) return error.ClientAuthRequiresTls;
        if (self.tls.enabled) {
            if (self.tls.client_auth_required and self.enable_http3) {
                std.log.info("tls: client_auth=require 同时作用于 HTTP/3（QUIC 客户端证书认证）", .{});
            }
            if (self.tls.cert_file.len == 0 or self.tls.key_file.len == 0) {
                std.log.warn(
                    \\
                    \\================================================================================
                    \\ [CONFIG ERROR] TLS 配置缺失: 证书或私钥文件路径未指定！
                    \\--------------------------------------------------------------------------------
                    \\ 当前配置:
                    \\   cert_file = "{s}"
                    \\   key_file  = "{s}"
                    \\ 修复方式:
                    \\   请在 [tls] 段配置有效的 cert_file 与 key_file 路径。
                    \\================================================================================
                    \\
                , .{ self.tls.cert_file, self.tls.key_file });
                return error.TlsCertificateMissing;
            }

            if (!checkFileReadable(self.tls.cert_file)) {
                std.log.warn(
                    \\
                    \\================================================================================
                    \\ [CONFIG ERROR] TLS 证书文件不存在或无读取权限！
                    \\--------------------------------------------------------------------------------
                    \\ 探测路径: "{s}"
                    \\ 修复方式:
                    \\   请检查证书文件是否存在，或当前用户是否有读取权限。
                    \\================================================================================
                    \\
                , .{self.tls.cert_file});
                return error.TlsCertFileNotFound;
            }

            if (!checkFileReadable(self.tls.key_file)) {
                std.log.warn(
                    \\
                    \\================================================================================
                    \\ [CONFIG ERROR] TLS 私钥文件不存在或无读取权限！
                    \\--------------------------------------------------------------------------------
                    \\ 探测路径: "{s}"
                    \\ 修复方式:
                    \\   请检查私钥文件是否存在，或当前用户是否有读取权限。
                    \\================================================================================
                    \\
                , .{self.tls.key_file});
                return error.TlsKeyFileNotFound;
            }

            if (self.tls.ocsp_file.len > 0 and !checkFileReadable(self.tls.ocsp_file)) {
                std.log.warn(
                    \\
                    \\================================================================================
                    \\ [CONFIG ERROR] TLS OCSP 文件不存在或无读取权限！
                    \\--------------------------------------------------------------------------------
                    \\ 探测路径: "{s}"
                    \\ 修复方式:
                    \\   请检查 OCSP 文件是否存在，或留空 ocsp_file 关闭 stapling。
                    \\================================================================================
                    \\
                , .{self.tls.ocsp_file});
                return error.TlsOcspFileNotFound;
            }

            if (self.tls.client_auth_required) {
                if (self.tls.client_ca_file.len == 0) {
                    std.log.warn("tls: client_auth=require 需要 client_ca_file", .{});
                    return error.ClientCaFileMissing;
                }
                if (!checkFileReadable(self.tls.client_ca_file)) return error.ClientCaFileNotFound;
            }

            for (self.sites.items) |site| {
                if (site.cert_file.len == 0 and site.key_file.len == 0) continue;
                if (site.cert_file.len == 0 or site.key_file.len == 0) {
                    std.log.warn("sites: host={s} 的 cert_file/key_file 必须同时配置", .{site.host});
                    return error.TlsCertificateMissing;
                }
                if (!checkFileReadable(site.cert_file)) return error.TlsCertFileNotFound;
                if (!checkFileReadable(site.key_file)) return error.TlsKeyFileNotFound;
                if (site.ocsp_file.len > 0 and !checkFileReadable(site.ocsp_file)) return error.TlsOcspFileNotFound;
            }
        }

        for (self.routes.items, 0..) |route, i| {
            if (!types.validRoutePath(route.path)) return error.InvalidRoutePath;
            if (route.status < 100 or route.status > 599) return error.InvalidRouteStatus;
            if (route.content_type.len == 0) return error.InvalidRouteContentType;
            for (self.routes.items[0..i]) |previous| {
                if (std.mem.eql(u8, previous.path, route.path)) return error.DuplicateRoutePath;
            }
        }

        try self.validateRoutingTables();

        if (self.access_log.enabled) {
            const path = self.access_log.path;
            if (path.len == 0 or
                path.len >= std.fs.max_path_bytes or
                !std.fs.path.isAbsolute(path) or
                std.mem.indexOfScalar(u8, path, 0) != null)
            {
                std.log.warn("access_log: invalid path '{s}' (must be a non-empty absolute path)", .{path});
                return error.InvalidAccessLogPath;
            }
        }

        if (self.metrics.proc_dir.len > 0) {
            const dir = self.metrics.proc_dir;
            if (dir.len >= std.fs.max_path_bytes or
                !std.fs.path.isAbsolute(dir) or
                std.mem.indexOfScalar(u8, dir, 0) != null)
            {
                std.log.warn("metrics: invalid proc_dir '{s}' (must be an absolute path)", .{dir});
                return error.InvalidMetricsDir;
            }
        }

        // HTTP/1 头部上限：过小会误伤正常请求，过大则失去防御意义。
        if (self.max_header_bytes < 256 or self.max_header_bytes > 1024 * 1024) {
            std.log.warn("config: max_header_bytes={d} out of range [256, 1048576]", .{self.max_header_bytes});
            return error.InvalidMaxHeaderBytes;
        }

        // 运行期压缩区间：上限不得小于下限（上限在运行时另行钳制到每线程输出缓冲）。
        if (self.static_runtime_compress_max_bytes < self.static_runtime_compress_min_bytes) {
            std.log.warn("config: static_runtime_compress_max_bytes={d} < min_bytes={d}", .{
                self.static_runtime_compress_max_bytes, self.static_runtime_compress_min_bytes,
            });
            return error.InvalidRuntimeCompressRange;
        }

        // QUIC 传输参数与 zlquic QuicConfig.validate 的边界保持一致。
        if (self.quic.idle_timeout_ms >= (1 << 62) / std.time.ns_per_ms) {
            return error.InvalidQuicIdleTimeout;
        }
        if (self.quic.initial_rtt_ms == 0) return error.InvalidQuicInitialRtt;
        if (self.quic.max_ack_delay_ms >= (1 << 21)) return error.InvalidQuicAckDelay;
        if (self.quic.ack_frequency == 0 or self.quic.ack_frequency > 255) {
            return error.InvalidQuicAckFrequency;
        }
        if (self.quic.pacing_burst_packets == 0) return error.InvalidQuicPacingBurst;
        if (self.quic.initial_ptu < 1200 or
            self.quic.max_ptu < self.quic.initial_ptu or
            self.quic.max_ptu > 65527)
        {
            return error.InvalidQuicPtu;
        }
        // 出站槽位固定为 max_quic_tx_payload，initial_ptu 超过它会导致 pollTransmit 断流。
        if (self.quic.initial_ptu > types.max_quic_tx_payload) {
            std.log.warn("config: quic.initial_ptu={d} exceeds worker TX slot limit {d}", .{ self.quic.initial_ptu, types.max_quic_tx_payload });
            return error.InvalidQuicPtu;
        }

        if (self.proxy.dns_timeout_ms == 0 or self.proxy.dns_timeout_ms > 60_000) {
            std.log.warn("config: proxy.dns_timeout_ms={d} out of range [1, 60000]", .{self.proxy.dns_timeout_ms});
            return error.InvalidDnsTimeout;
        }
        for (self.upstreams.items) |u| {
            if (u.tls and u.proto != .tcp) return error.InvalidUpstreamTlsProtocol;
            if (u.tls and u.port == 0) return error.InvalidUpstreamTlsPort;
        }
        if (self.proxy.upstream_ca_file.len > 0 and !checkFileReadable(self.proxy.upstream_ca_file)) {
            return error.UpstreamCaFileNotFound;
        }
        const has_client_cert = self.proxy.upstream_client_cert_file.len > 0;
        const has_client_key = self.proxy.upstream_client_key_file.len > 0;
        if (has_client_cert != has_client_key) {
            std.log.warn("config: proxy.upstream_client_cert_file 与 upstream_client_key_file 需同时配置", .{});
            return error.IncompleteUpstreamClientCert;
        }
        if (has_client_cert and !checkFileReadable(self.proxy.upstream_client_cert_file)) {
            return error.UpstreamClientCertFileNotFound;
        }
        if (has_client_key and !checkFileReadable(self.proxy.upstream_client_key_file)) {
            return error.UpstreamClientKeyFileNotFound;
        }
        if (self.proxy.max_upstreams == 0 or self.proxy.max_upstreams > 64) {
            std.log.warn("config: proxy.max_upstreams={d} out of range [1, 64]", .{self.proxy.max_upstreams});
            return error.InvalidMaxUpstreams;
        }
        if (self.proxy.unhealthy_after == 0 or self.proxy.unhealthy_after > 100) {
            return error.InvalidUnhealthyAfter;
        }
        if (self.proxy.health_check_timeout_ms < 100 or self.proxy.health_check_timeout_ms > 60_000) { // allow-hardcoded: 校验边界
            return error.InvalidHealthCheckTimeout;
        }
        if (self.proxy.health_check_healthy_after == 0 or self.proxy.health_check_healthy_after > 100) {
            return error.InvalidHealthCheckHealthyAfter;
        }
        if (self.proxy.health_check_path.len > 0 and !types.validHealthCheckPath(self.proxy.health_check_path)) {
            return error.InvalidHealthCheckPath;
        }
        if (self.proxy.sticky_cookie.len > 0 and !types.validCookieName(self.proxy.sticky_cookie)) {
            return error.InvalidStickyCookie;
        }
        if (self.proxy.sticky_ttl_secs > 31_536_000) { // allow-hardcoded: 校验边界（最长一年）
            return error.InvalidStickyTtl;
        }
        if (!@import("../handler/proxy_hash.zig").validHashKeySpec(self.proxy.hash_key)) {
            std.log.warn("config: proxy.hash_key='{s}' invalid (uri|ip|header:<name>|cookie:<name>)", .{self.proxy.hash_key});
            return error.InvalidHashKey;
        }
        if (@import("../handler/proxy_retry.zig").parsePolicy(self.proxy.next_upstream_status) == null) {
            std.log.warn("config: proxy.next_upstream_status='{s}' invalid (comma separated 100..599, max 8)", .{self.proxy.next_upstream_status});
            return error.InvalidNextUpstreamStatus;
        }
        if (self.proxy.slow_start_secs > 3600) { // allow-hardcoded: 校验边界（最长一小时）
            return error.InvalidSlowStart;
        }
        if (self.proxy.dns_poll_interval_us < 50 or self.proxy.dns_poll_interval_us > 1_000_000) { // allow-hardcoded: 校验边界
            return error.InvalidDnsPollInterval;
        }
        if (self.proxy.dns_retry_interval_us < 50 or self.proxy.dns_retry_interval_us > 1_000_000) { // allow-hardcoded: 校验边界
            return error.InvalidDnsRetryInterval;
        }

        if (self.guard.per_ip_slots < 64 or self.guard.per_ip_slots > 4096 or // allow-hardcoded: 校验边界
            !std.math.isPowerOfTwo(self.guard.per_ip_slots))
        {
            std.log.warn("config: guard.per_ip_slots={d} must be a power of two in [64, 4096]", .{self.guard.per_ip_slots}); // allow-hardcoded: 提示文本
            return error.InvalidGuardPerIpSlots;
        }
        if (self.guard.per_ip_probe == 0 or self.guard.per_ip_probe > 128) {
            return error.InvalidGuardPerIpProbe;
        }
        if (self.firewall.max_entries == 0 or self.firewall.max_entries > 1024) { // allow-hardcoded: 校验边界
            return error.InvalidFirewallMaxEntries;
        }
        try validateFirewallCidrList(self.firewall.blacklist, "blacklist");
        try validateFirewallCidrList(self.firewall.allowlist, "allowlist");

        if (self.tuning.metrics_interval_ms < 100 or self.tuning.metrics_interval_ms > 60_000) { // allow-hardcoded: 校验边界
            return error.InvalidMetricsInterval;
        }
        if (self.tuning.malloc_trim_every_ticks == 0 or self.tuning.malloc_trim_every_ticks > 1000) { // allow-hardcoded: 校验边界
            return error.InvalidMallocTrimTicks;
        }
        if (self.tuning.drain_poll_interval_ms < 10 or self.tuning.drain_poll_interval_ms > 1000) { // allow-hardcoded: 校验边界
            return error.InvalidDrainPollInterval;
        }
        if (self.tuning.drain_timeout_secs > 3600) { // allow-hardcoded: 校验边界
            return error.InvalidDrainTimeout;
        }
        if (self.tuning.h2_max_headers < 16 or self.tuning.h2_max_headers > 128) {
            return error.InvalidH2MaxHeaders;
        }
        if (self.tuning.h2_max_header_block_bytes < 4096 or // allow-hardcoded: 校验边界
            self.tuning.h2_max_header_block_bytes > 1024 * 1024) // allow-hardcoded: 校验边界
        {
            return error.InvalidH2HeaderBlockBytes;
        }
        if (self.tuning.h3_max_request_headers < 8 or self.tuning.h3_max_request_headers > 64) {
            return error.InvalidH3RequestHeaders;
        }
        if (self.tuning.h3_max_response_headers < 4 or self.tuning.h3_max_response_headers > 32) {
            return error.InvalidH3ResponseHeaders;
        }

        if (self.tuning.tcp_cleanup_interval_ms == 0 or
            self.tuning.tcp_cleanup_interval_ms > 60 * std.time.ms_per_s)
        {
            return error.InvalidTcpCleanupInterval;
        }
        if (self.tuning.quic_cleanup_interval_ms == 0 or
            self.tuning.quic_cleanup_interval_ms > 60 * std.time.ms_per_s)
        {
            return error.InvalidQuicCleanupInterval;
        }
    }

    fn bareHost(h: []const u8) []const u8 {
        if (h.len == 0) return h;
        if (h[0] == '[') {
            if (std.mem.indexOfScalar(u8, h, ']')) |rb| return h[0 .. rb + 1];
            return h;
        }
        if (std.mem.lastIndexOfScalar(u8, h, ':')) |idx| {
            if (idx > 0) {
                var all_digits = true;
                for (h[idx + 1 ..]) |ch| {
                    if (!std.ascii.isDigit(ch)) {
                        all_digits = false;
                        break;
                    }
                }
                if (all_digits) return h[0..idx];
            }
        }
        return h;
    }

    fn groupExists(groups: []const types.UpstreamGroupConfig, name: []const u8) bool {
        for (groups) |g| {
            if (std.mem.eql(u8, g.name, name)) return true;
        }
        return false;
    }

    fn groupNodeCount(self: *const Config, name: []const u8) usize {
        var count: usize = 0;
        for (self.upstreams.items) |u| {
            const uname = if (u.group.len == 0) "default" else u.group;
            if (std.mem.eql(u8, uname, name)) count += 1;
        }
        return count;
    }

    /// [firewall] 黑白名单条目校验：非法 CIDR fail-closed（避免 allowlist 拼写错误导致静默失效）。
    fn validateFirewallCidrList(csv: []const u8, section: []const u8) !void {
        const ip_acl = @import("ip_acl.zig");
        var it = std.mem.splitScalar(u8, csv, ',');
        while (it.next()) |tok| {
            const trimmed = std.mem.trim(u8, tok, " \t\r");
            if (trimmed.len == 0) continue;
            if (ip_acl.parseCidr(trimmed) == null) {
                std.log.warn("config: firewall.{s} invalid CIDR '{s}'", .{ section, trimmed });
                return error.InvalidFirewallCidr;
            }
        }
    }

    fn authPolicyExists(policies: []const types.AuthPolicyConfig, name: []const u8) bool {
        for (policies) |p| {
            if (std.mem.eql(u8, p.name, name)) return true;
        }
        return false;
    }

    fn validateAuthPolicies(self: *const Config) !void {
        const auth_store = @import("auth_store.zig");
        if (self.auth_policies.items.len > auth_store.max_auth_policies) {
            return error.AuthPolicyCapacityExceeded;
        }
        for (self.auth_policies.items, 0..) |p, i| {
            if (p.invalid_type) return error.InvalidAuthPolicyType;
            if (!types.validAuthPolicyName(p.name)) return error.InvalidAuthPolicyName;
            if (!types.validAuthRealm(p.realm)) return error.InvalidAuthRealm;
            for (self.auth_policies.items[0..i]) |prev| {
                if (std.mem.eql(u8, prev.name, p.name)) return error.DuplicateAuthPolicy;
            }
            switch (p.kind) {
                .basic => {
                    if (p.credentials.len == 0) return error.EmptyAuthCredentials;
                    var it = std.mem.splitScalar(u8, p.credentials, ',');
                    var any = false;
                    while (it.next()) |raw| {
                        const cred = std.mem.trim(u8, raw, " \t");
                        if (cred.len == 0) continue;
                        const colon = std.mem.indexOfScalar(u8, cred, ':') orelse return error.InvalidAuthCredential;
                        if (colon == 0) return error.InvalidAuthCredential;
                        any = true;
                    }
                    if (!any) return error.EmptyAuthCredentials;
                },
                .bearer => {
                    if (p.tokens.len == 0) return error.EmptyAuthTokens;
                },
                .jwt => {
                    if (p.secret.len == 0) return error.EmptyJwtSecret;
                    if (p.leeway_secs > 86400) return error.InvalidJwtLeeway; // allow-hardcoded: 校验边界
                },
            }
        }
    }

    /// 路由表校验（[[upstream_groups]] / [[locations]] / [[auth_policies]]）：引用与格式 fail-closed。
    fn validateRoutingTables(self: *const Config) !void {
        try self.validateAuthPolicies();
        const ip_acl = @import("ip_acl.zig");
        var has_default = false;
        for (self.upstreams.items) |u| {
            if (u.group.len == 0 or std.mem.eql(u8, u.group, "default")) {
                has_default = true;
            } else if (!types.validGroupName(u.group)) {
                std.log.warn("config: upstreams.group '{s}' invalid", .{u.group});
                return error.InvalidUpstreamGroupName;
            } else if (!groupExists(self.upstream_groups.items, u.group)) {
                std.log.warn("config: upstreams.group '{s}' references undefined [[upstream_groups]]", .{u.group});
                return error.UnknownUpstreamGroup;
            }
        }
        for (self.upstream_groups.items, 0..) |g, i| {
            if (!types.validGroupName(g.name)) return error.InvalidUpstreamGroupName;
            if (std.mem.eql(u8, g.name, "default")) {
                std.log.warn("config: upstream_groups.name 'default' is reserved", .{});
                return error.ReservedUpstreamGroupName;
            }
            for (self.upstream_groups.items[0..i]) |prev| {
                if (std.mem.eql(u8, prev.name, g.name)) return error.DuplicateUpstreamGroup;
            }
            if (g.unhealthy_after) |ua| {
                if (ua == 0 or ua > 100) return error.InvalidUnhealthyAfter;
            }
            if (g.sticky_cookie) |sc| {
                if (sc.len > 0 and !types.validCookieName(sc)) return error.InvalidStickyCookie;
            }
            if (g.sticky_ttl_secs) |ttl| {
                if (ttl > 31_536_000) return error.InvalidStickyTtl; // allow-hardcoded: 校验边界（最长一年）
            }
            if (g.hash_key) |hk| {
                if (hk.len > 0 and !@import("../handler/proxy_hash.zig").validHashKeySpec(hk)) return error.InvalidHashKey;
            }
            if (g.health_check_path) |hp| {
                if (hp.len > 0 and !types.validHealthCheckPath(hp)) return error.InvalidHealthCheckPath;
            }
            if (g.health_check_timeout_ms) |t| {
                if (t < 100 or t > 60_000) return error.InvalidHealthCheckTimeout; // allow-hardcoded: 校验边界
            }
            if (g.health_check_healthy_after) |h| {
                if (h == 0 or h > 100) return error.InvalidHealthCheckHealthyAfter;
            }
            if (g.slow_start_secs) |s| {
                if (s > 3600) return error.InvalidSlowStart; // allow-hardcoded: 校验边界（最长一小时）
            }
        }
        const group_total = self.upstream_groups.items.len + @as(usize, if (has_default) 1 else 0);
        if (group_total > @import("../handler/proxy_types.zig").max_upstream_groups) {
            return error.UpstreamGroupCapacityExceeded;
        }
        if (self.locations.items.len > @import("../handler/proxy_types.zig").max_locations) {
            return error.LocationCapacityExceeded;
        }
        const header_ops = @import("../handler/header_ops.zig");
        for (self.locations.items, 0..) |loc, i| {
            if (!types.validLocationMatch(loc.match)) {
                std.log.warn("config: locations.match '{s}' invalid", .{loc.match});
                return error.InvalidLocationMatch;
            }
            if (!types.validLocationHost(loc.host)) {
                std.log.warn("config: locations.host '{s}' invalid", .{loc.host});
                return error.InvalidLocationHost;
            }
            if (loc.upstream_group.len == 0 or !types.validGroupName(loc.upstream_group)) {
                std.log.warn("config: locations.upstream_group '{s}' invalid", .{loc.upstream_group});
                return error.InvalidLocationUpstreamGroup;
            }
            if (!std.mem.eql(u8, loc.upstream_group, "default")) {
                if (!groupExists(self.upstream_groups.items, loc.upstream_group)) {
                    std.log.warn("config: locations.upstream_group '{s}' undefined", .{loc.upstream_group});
                    return error.UnknownUpstreamGroup;
                }
            }
            if (self.groupNodeCount(loc.upstream_group) == 0) {
                std.log.warn("config: locations.upstream_group '{s}' has no upstreams", .{loc.upstream_group});
                return error.EmptyUpstreamGroup;
            }
            if (loc.strip_prefix) |sp| {
                if (!types.validStripPrefix(sp)) return error.InvalidLocationStripPrefix;
            }
            if (loc.connect_timeout_ms) |v| {
                if (v == 0 or v > 60_000) return error.InvalidLocationTimeout; // allow-hardcoded: 校验边界
            }
            if (loc.bridge_idle_timeout_ms) |v| {
                if (v == 0 or v > 3_600_000) return error.InvalidLocationBridgeTimeout; // allow-hardcoded: 校验边界
            }
            if (loc.max_buffered_request) |v| {
                if (v < 256 or v > 16 * 1024 * 1024) return error.InvalidLocationBufferedRequest; // allow-hardcoded: 校验边界
            }
            if (loc.auth.len > 0) {
                if (!types.validAuthPolicyName(loc.auth) or !authPolicyExists(self.auth_policies.items, loc.auth)) {
                    std.log.warn("config: locations.auth '{s}' undefined or invalid", .{loc.auth});
                    return error.UnknownAuthPolicy;
                }
            }
            if (loc.allow.items.len > types.max_location_acl or loc.deny.items.len > types.max_location_acl) {
                return error.LocationAclCapacityExceeded;
            }
            for (loc.allow.items) |rule| {
                if (ip_acl.parseCidr(rule) == null) return error.InvalidLocationAcl;
            }
            for (loc.deny.items) |rule| {
                if (ip_acl.parseCidr(rule) == null) return error.InvalidLocationAcl;
            }
            if (loc.cache_ttl_secs) |v| {
                if (v > 86400) return error.InvalidLocationCacheTtl; // allow-hardcoded: 校验边界（最长 24h）
            }
            if (loc.req_ops.items.len > header_ops.max_ops_per_direction or
                loc.resp_ops.items.len > header_ops.max_ops_per_direction)
            {
                return error.TooManyLocationHeaderOps;
            }
            for (loc.req_ops.items) |op| {
                if (!header_ops.validateHeaderOp(op, true)) return error.InvalidLocationHeaderOp;
            }
            for (loc.resp_ops.items) |op| {
                if (!header_ops.validateHeaderOp(op, false)) return error.InvalidLocationHeaderOp;
            }
            const bare = bareHost(loc.host);
            for (self.locations.items[0..i]) |prev| {
                if (!std.mem.eql(u8, prev.match, loc.match)) continue;
                if (std.ascii.eqlIgnoreCase(bareHost(prev.host), bare)) return error.DuplicateLocation;
            }
        }
    }
};
