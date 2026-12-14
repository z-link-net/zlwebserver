//! 反向代理 DNS 解析。
// ============================================================================
// 反向代理 DNS 解析（Proxy DNS Resolution）
//
// 自 handler/proxy.zig 拆分（2026-12-05）：IP 字面量解析、双栈 DNS 解析与
// zlstack 用户态旁路解析全部集中在此；proxy.zig 保留门面 re-export。
// ============================================================================
const std = @import("std");
const build_options = @import("build_options");
const zlcore = @import("zlcore");
const time_util = @import("../utils/time.zig");
const swallowed = @import("../core/swallowed.zig");
const types = @import("proxy_types.zig");

const IpFamily = types.IpFamily;
const IpAddr = types.IpAddr;

/// DNS 运行时参数：超时与用户态轮询间隔（启动期由 [proxy] 配置覆盖）。
pub const DnsRuntime = struct {
    timeout_ms: u32 = types.default_dns_timeout_ms,
    poll_ns: u64 = std.time.ns_per_ms,
    retry_ns: u64 = std.time.ns_per_ms / 2,
};

pub var dns_runtime: DnsRuntime = .{};

/// 配置 DNS 解析超时；0 或非法值保留默认，避免把解析退化为必然超时。
pub fn configureDnsTimeout(timeout_ms: u32) void {
    if (timeout_ms > 0) dns_runtime.timeout_ms = timeout_ms;
}

/// 配置用户态 DNS 轮询/重试间隔（微秒，钳制到 [50, 1000000]）。
pub fn configureDnsPacing(poll_us: u32, retry_us: u32) void {
    const poll = @min(@max(poll_us, 50), 1_000_000); // allow-hardcoded: 校验边界
    const retry = @min(@max(retry_us, 50), 1_000_000); // allow-hardcoded: 校验边界
    dns_runtime.poll_ns = @as(u64, poll) * std.time.ns_per_us;
    dns_runtime.retry_ns = @as(u64, retry) * std.time.ns_per_us;
}

/// 纯 IPv4 点分十进制字符串解析为网络序 u32
pub fn parseIpv4(text: []const u8) ?u32 {
    var it = std.mem.splitScalar(u8, text, '.');
    var b: [4]u8 = undefined;
    var i: usize = 0;
    while (it.next()) |p| {
        if (i >= 4) return null;
        b[i] = std.fmt.parseUnsigned(u8, p, 10) catch return null;
        i += 1;
    }
    if (i != 4) return null;
    return (@as(u32, b[0]) << 24) | (@as(u32, b[1]) << 16) | (@as(u32, b[2]) << 8) | @as(u32, b[3]);
}

/// 纯 IPv6 字符串解析为 16 字节数组（支持 "::1"、"[::1]"、"2001:db8::1" 等格式）
pub fn parseIpv6(text: []const u8) ?[16]u8 {
    var clean = text;
    if (std.mem.startsWith(u8, clean, "[") and std.mem.endsWith(u8, clean, "]") and clean.len >= 2) {
        clean = clean[1 .. clean.len - 1];
    }
    if (clean.len == 0) return null;

    if (std.mem.eql(u8, clean, "localhost")) {
        var res: [16]u8 = [_]u8{0} ** 16;
        res[15] = 1;
        return res;
    }

    var result: [16]u8 = [_]u8{0} ** 16;
    const double_colon = std.mem.indexOf(u8, clean, "::");
    if (double_colon) |idx| {
        const left = clean[0..idx];
        const right = clean[idx + 2 ..];

        var left_groups: usize = 0;
        if (left.len > 0) {
            var left_it = std.mem.splitScalar(u8, left, ':');
            while (left_it.next()) |part| {
                if (part.len == 0 or left_groups >= 8) return null;
                const group = std.fmt.parseUnsigned(u16, part, 16) catch return null;
                result[left_groups * 2] = @intCast(group >> 8);
                result[left_groups * 2 + 1] = @intCast(group & 0xFF);
                left_groups += 1;
            }
        }

        var right_groups: usize = 0;
        var right_buf: [8]u16 = undefined;
        if (right.len > 0) {
            var right_it = std.mem.splitScalar(u8, right, ':');
            while (right_it.next()) |part| {
                if (part.len == 0 or right_groups >= 8) return null;
                right_buf[right_groups] = std.fmt.parseUnsigned(u16, part, 16) catch return null;
                right_groups += 1;
            }
        }

        if (left_groups + right_groups > 7) return null;
        var i: usize = 0;
        while (i < right_groups) : (i += 1) {
            const pos = 8 - right_groups + i;
            result[pos * 2] = @intCast(right_buf[i] >> 8);
            result[pos * 2 + 1] = @intCast(right_buf[i] & 0xFF);
        }
        return result;
    }

    var groups: usize = 0;
    var it = std.mem.splitScalar(u8, clean, ':');
    while (it.next()) |part| {
        if (part.len == 0 or groups >= 8) return null;
        const group = std.fmt.parseUnsigned(u16, part, 16) catch return null;
        result[groups * 2] = @intCast(group >> 8);
        result[groups * 2 + 1] = @intCast(group & 0xFF);
        groups += 1;
    }
    if (groups != 8) return null;
    return result;
}

const ZstackDnsResolveStartFn = *const fn (name: ?[*]const u8, name_len: usize, timeout_ms: u32, out_query: ?*?*anyopaque) callconv(.c) i32;
const ZstackDnsResolvePollFn = *const fn (query: ?*anyopaque, addresses: ?[*][4]u8, capacity: usize, out_count: ?*usize, out_status: ?*u32) callconv(.c) i32;
const ZstackDnsResolveAaaaStartFn = *const fn (name: ?[*]const u8, name_len: usize, timeout_ms: u32, out_query: ?*?*anyopaque) callconv(.c) i32;
const ZstackDnsResolveAaaaPollFn = *const fn (query: ?*anyopaque, addresses: ?[*][16]u8, capacity: usize, out_count: ?*usize, out_status: ?*u32) callconv(.c) i32;
const ZstackDnsResolveCloseFn = *const fn (query: ?*anyopaque) callconv(.c) i32;
const ZstackEngineCreateFn = *const fn (config: ?*anyopaque) callconv(.c) i32;
const ZstackPollOneFn = *const fn (timeout_ms: i32) callconv(.c) i32;

const ZlstackSdkResolver = struct {
    lib: ?std.DynLib = null,
    fn_start: ?ZstackDnsResolveStartFn = null,
    fn_poll: ?ZstackDnsResolvePollFn = null,
    fn_start_aaaa: ?ZstackDnsResolveAaaaStartFn = null,
    fn_poll_aaaa: ?ZstackDnsResolveAaaaPollFn = null,
    fn_close: ?ZstackDnsResolveCloseFn = null,
    fn_create: ?ZstackEngineCreateFn = null,
    fn_poll_one: ?ZstackPollOneFn = null,
    init_attempted: bool = false,
    ready: bool = false,

    fn ensureInitialized(self: *ZlstackSdkResolver) bool {
        if (self.init_attempted) return self.ready;
        self.init_attempted = true;
        const sdk_env = std.c.getenv("ZLSTACK_SDK_LIB");
        const sdk_path = if (sdk_env) |p| std.mem.span(p) else "libzlstack_sdk.so";
        var dyn = std.DynLib.open(sdk_path) catch return false;
        self.fn_start = dyn.lookup(ZstackDnsResolveStartFn, "zstack_dns_resolve_start") orelse {
            dyn.close();
            return false;
        };
        self.fn_poll = dyn.lookup(ZstackDnsResolvePollFn, "zstack_dns_resolve_poll") orelse {
            dyn.close();
            return false;
        };
        self.fn_start_aaaa = dyn.lookup(ZstackDnsResolveAaaaStartFn, "zstack_dns_resolve_aaaa_start");
        self.fn_poll_aaaa = dyn.lookup(ZstackDnsResolveAaaaPollFn, "zstack_dns_resolve_aaaa_poll");
        self.fn_close = dyn.lookup(ZstackDnsResolveCloseFn, "zstack_dns_resolve_close") orelse {
            dyn.close();
            return false;
        };
        self.fn_create = dyn.lookup(ZstackEngineCreateFn, "zstack_engine_create") orelse {
            dyn.close();
            return false;
        };
        self.fn_poll_one = dyn.lookup(ZstackPollOneFn, "zstack_poll_one") orelse {
            dyn.close();
            return false;
        };
        if (self.fn_create.?(null) != 0) {
            dyn.close();
            return false;
        }
        self.lib = dyn;
        self.ready = true;
        return true;
    }
};

var g_sdk_resolver = ZlstackSdkResolver{};

/// 经由 zlstack-sdk 动态库进行纯用户态 DNS 解析（完全旁路内核，通过 UDS+SHM 由 zlstackd 处理 UDP）
fn resolveDnsUserspaceSdk(host: []const u8, timeout_ms: u32) ?u32 {
    if (!g_sdk_resolver.ensureInitialized()) return null;

    var query: ?*anyopaque = null;
    const start_rc = g_sdk_resolver.fn_start.?(host.ptr, host.len, timeout_ms, &query);
    if (start_rc != 0 or query == null) return null;
    defer _ = g_sdk_resolver.fn_close.?(query);

    var addrs: [8][4]u8 = undefined;
    var count: usize = 0;
    var status: u32 = 0;
    const deadline_ns = time_util.monotonicNowNs() + @as(u64, timeout_ms) * std.time.ns_per_ms;
    while (time_util.monotonicNowNs() < deadline_ns) {
        _ = g_sdk_resolver.fn_poll_one.?(0);
        const poll_rc = g_sdk_resolver.fn_poll.?(query, &addrs, 8, &count, &status);
        if (poll_rc != 0) {
            std.log.err("resolveDnsUserspaceSdk: poll_rc={}", .{poll_rc});
            return null;
        }
        if (status == 1) {
            if (count > 0) {
                return (@as(u32, addrs[0][0]) << 24) | (@as(u32, addrs[0][1]) << 16) | (@as(u32, addrs[0][2]) << 8) | @as(u32, addrs[0][3]);
            }
            return null;
        }
        if (status != 0) {
            std.log.err("resolveDnsUserspaceSdk: status={}", .{status});
            return null;
        }
        const sleep_ts = std.os.linux.timespec{ .sec = 0, .nsec = @intCast(dns_runtime.poll_ns) };
        _ = std.os.linux.nanosleep(&sleep_ts, null);
    }
    std.log.err("resolveDnsUserspaceSdk: timed out, last status={}", .{status});
    return null;
}

/// 经由 zlcore 内置的用户态 socket/dns_client 解析（当编译为 zlstack 后端且运行时就绪时原生直连）
fn resolveDnsZlcoreNative(host: []const u8, timeout_ms: u32) ?u32 {
    if (comptime !build_options.enable_zlstack) return null;
    if (comptime !@hasDecl(zlcore.impl.socket, "runtime")) return null;
    if (!zlcore.impl.socket.runtime.isReady()) return null;
    if (comptime !@hasDecl(zlcore.impl.socket, "dns_client")) return null;
    const dns_client = zlcore.impl.socket.dns_client;

    var resolver = dns_client.Resolver.start(host, timeout_ms) catch return null;
    defer resolver.close() catch {
        swallowed.note(.close);
    };

    const deadline_ns = time_util.monotonicNowNs() + @as(u64, timeout_ms) * std.time.ns_per_ms;
    while (time_util.monotonicNowNs() < deadline_ns) {
        _ = resolver.poll() catch |err| {
            std.log.err("resolveDnsZlcoreNative: poll err={any}", .{err});
            return null;
        };
        switch (resolver.query.state) {
            .succeeded => {
                if (resolver.query.result.count > 0) {
                    const ip_bytes = resolver.query.result.addresses[0];
                    return (@as(u32, ip_bytes[0]) << 24) | (@as(u32, ip_bytes[1]) << 16) | (@as(u32, ip_bytes[2]) << 8) | @as(u32, ip_bytes[3]);
                }
                return null;
            },
            .active => {
                const sleep_ts = std.os.linux.timespec{ .sec = 0, .nsec = @intCast(dns_runtime.retry_ns) };
                _ = std.os.linux.nanosleep(&sleep_ts, null);
            },
            else => |st| {
                std.log.err("resolveDnsZlcoreNative: query state={any}", .{st});
                return null;
            },
        }
    }
    std.log.err("resolveDnsZlcoreNative: timed out", .{});
    return null;
}

/// 经由 zlstack-sdk 动态库进行纯用户态原生 AAAA DNS 解析（完全旁路内核，通过 UDS+SHM 由 zlstackd 处理 UDP）
fn resolveDnsUserspaceSdkIpv6(host: []const u8, timeout_ms: u32) ?[16]u8 {
    if (!g_sdk_resolver.ensureInitialized()) return null;
    const start_fn = g_sdk_resolver.fn_start_aaaa orelse return null;
    const poll_fn = g_sdk_resolver.fn_poll_aaaa orelse return null;

    var query: ?*anyopaque = null;
    const start_rc = start_fn(host.ptr, host.len, timeout_ms, &query);
    if (start_rc != 0 or query == null) return null;
    defer _ = g_sdk_resolver.fn_close.?(query);

    var addrs: [8][16]u8 = undefined;
    var count: usize = 0;
    var status: u32 = 0;
    const deadline_ns = time_util.monotonicNowNs() + @as(u64, timeout_ms) * std.time.ns_per_ms;
    while (time_util.monotonicNowNs() < deadline_ns) {
        _ = g_sdk_resolver.fn_poll_one.?(0);
        const poll_rc = poll_fn(query, &addrs, 8, &count, &status);
        if (poll_rc != 0) return null;
        if (status == 1) {
            if (count > 0) {
                return addrs[0];
            }
            return null;
        }
        if (status != 0) return null;
        const sleep_ts = std.os.linux.timespec{ .sec = 0, .nsec = @intCast(dns_runtime.poll_ns) };
        _ = std.os.linux.nanosleep(&sleep_ts, null);
    }
    return null;
}

/// 经由 zlcore 内置的用户态 socket/dns_client 解析原生 AAAA 记录
fn resolveDnsZlcoreNativeIpv6(host: []const u8, timeout_ms: u32) ?[16]u8 {
    if (comptime !build_options.enable_zlstack) return null;
    if (comptime !@hasDecl(zlcore.impl.socket, "runtime")) return null;
    if (!zlcore.impl.socket.runtime.isReady()) return null;
    if (comptime !@hasDecl(zlcore.impl.socket, "dns_client")) return null;
    const dns_client = zlcore.impl.socket.dns_client;
    if (comptime !@hasDecl(dns_client.Resolver, "startAaaa")) return null;

    var resolver = dns_client.Resolver.startAaaa(host, timeout_ms) catch return null;
    defer resolver.close() catch {
        swallowed.note(.close);
    };

    const deadline_ns = time_util.monotonicNowNs() + @as(u64, timeout_ms) * std.time.ns_per_ms;
    while (time_util.monotonicNowNs() < deadline_ns) {
        _ = resolver.poll() catch return null;
        switch (resolver.query.state) {
            .succeeded => {
                if (resolver.query.result6.count > 0) {
                    return resolver.query.result6.addresses[0];
                }
                return null;
            },
            .active => {
                const sleep_ts = std.os.linux.timespec{ .sec = 0, .nsec = @intCast(dns_runtime.retry_ns) };
                _ = std.os.linux.nanosleep(&sleep_ts, null);
            },
            else => return null,
        }
    }
    return null;
}

/// 系统内核 DNS 解析回退（读取系统 /etc/hosts 与 /etc/resolv.conf，纯 Zig 零 libc 依赖）
fn resolveDnsKernel(host: []const u8, port: u16) ?u32 {
    var threaded = std.Io.Threaded.init(std.heap.page_allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const hn = std.Io.net.HostName.init(host) catch return null;
    var res_buf: [16]std.Io.net.HostName.LookupResult = undefined;
    var queue = std.Io.Queue(std.Io.net.HostName.LookupResult).init(&res_buf);
    hn.lookup(io, &queue, .{ .port = port }) catch return null;
    while (queue.getOne(io)) |res| {
        switch (res) {
            .address => |addr| switch (addr) {
                .ip4 => |ip4| return std.mem.readInt(u32, &ip4.bytes, .big),
                .ip6 => {},
            },
            .canonical_name => {},
        }
    } else |_| {}
    return null;
}

/// 域名/主机名 DNS 解析
/// 支持三级解析策略：
/// 1. 本地字面量（"localhost" -> 0x7F000001，点分十进制 IPv4 直接转换）；
/// 2. zlstack 用户态旁路解析（优先尝试 zlstack-sdk 动态库接口或 zlcore 原生用户态适配器，完全不经过 Linux 内核栈）；
/// 3. 系统内核 DNS 解析回退（当未配置 ZLSTACK_DNS_USERSPACE_ONLY 时，通过系统 /etc/hosts 与 /etc/resolv.conf 兜底）。
pub fn resolveDnsIpv4(host: []const u8, port: u16) ?u32 {
    if (std.mem.eql(u8, host, "localhost")) return 0x7F000001;
    if (parseIpv4(host)) |ip| return ip;
    if (host.len == 0 or std.mem.indexOfScalar(u8, host, '.') == null) return null;

    // 优先尝试纯用户态旁路 DNS 解析（通过 zlstack-sdk 或 zlcore 用户态栈）
    const timeout_ms: u32 = dns_runtime.timeout_ms;
    if (resolveDnsUserspaceSdk(host, timeout_ms)) |ip| return ip;
    if (resolveDnsZlcoreNative(host, timeout_ms)) |ip| return ip;

    // 若环境变量显式要求仅限纯用户态旁路网络，严格禁止回退内核（Fail-Closed）
    const userspace_only_env = std.c.getenv("ZLSTACK_DNS_USERSPACE_ONLY");
    if (userspace_only_env) |val| {
        const s = std.mem.span(val);
        if (std.mem.eql(u8, s, "1") or std.mem.eql(u8, s, "true")) {
            return null;
        }
    }

    // 默认优雅回退至系统内核 DNS 解析
    return resolveDnsKernel(host, port);
}

/// 系统内核 DNS 解析 IPv6（读取系统 /etc/hosts 与 /etc/resolv.conf，提取 AAAA 记录）
fn resolveDnsKernelIpv6(host: []const u8, port: u16) ?[16]u8 {
    var clean = host;
    if (std.mem.startsWith(u8, clean, "[") and std.mem.endsWith(u8, clean, "]") and clean.len >= 2) {
        clean = clean[1 .. clean.len - 1];
    }
    var threaded = std.Io.Threaded.init(std.heap.page_allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const hn = std.Io.net.HostName.init(clean) catch return null;
    var res_buf: [16]std.Io.net.HostName.LookupResult = undefined;
    var queue = std.Io.Queue(std.Io.net.HostName.LookupResult).init(&res_buf);
    hn.lookup(io, &queue, .{ .port = port }) catch return null;
    while (queue.getOne(io)) |res| {
        switch (res) {
            .address => |addr| switch (addr) {
                .ip4 => {},
                .ip6 => |ip6| return ip6.bytes,
            },
            .canonical_name => {},
        }
    } else |_| {}
    return null;
}

/// 域名/主机名 IPv6 DNS 解析
/// 支持三级策略：
/// 1. 本地字面量（"[::1]", "::1", "2001:db8::1" 等直接转换）；
/// 2. zlstack 用户态旁路解析（优先尝试原生 AAAA 用户态解析，过渡期支持 IPv4-mapped 映射）；
/// 3. 系统内核 DNS AAAA 记录解析（通过 /etc/hosts 与 /etc/resolv.conf 兜底）。
pub fn resolveDnsIpv6(host: []const u8, port: u16) ?[16]u8 {
    if (parseIpv6(host)) |ip6| return ip6;
    if (host.len == 0) return null;

    var clean = host;
    if (std.mem.startsWith(u8, clean, "[") and std.mem.endsWith(u8, clean, "]") and clean.len >= 2) {
        clean = clean[1 .. clean.len - 1];
    }

    // 优先尝试纯用户态原生 AAAA 查询（通过 zlstack-sdk 或 zlcore 原生用户态适配器）
    const timeout_ms: u32 = dns_runtime.timeout_ms;
    if (resolveDnsUserspaceSdkIpv6(clean, timeout_ms)) |ip6| return ip6;
    if (resolveDnsZlcoreNativeIpv6(clean, timeout_ms)) |ip6| return ip6;

    // 若环境变量显式要求仅限纯用户态旁路网络，严格禁止回退内核（Fail-Closed）
    const userspace_only_env = std.c.getenv("ZLSTACK_DNS_USERSPACE_ONLY");
    if (userspace_only_env) |val| {
        const s = std.mem.span(val);
        if (std.mem.eql(u8, s, "1") or std.mem.eql(u8, s, "true")) {
            // 原生 AAAA 无结果时，作为过渡回退：用户态若解析出 IPv4，转为 IPv4-mapped IPv6 (::ffff:a.b.c.d)
            if (resolveDnsUserspaceSdk(clean, timeout_ms)) |v4| {
                var mapped: [16]u8 = [_]u8{0} ** 16;
                mapped[10] = 0xFF;
                mapped[11] = 0xFF;
                mapped[12] = @intCast((v4 >> 24) & 0xFF);
                mapped[13] = @intCast((v4 >> 16) & 0xFF);
                mapped[14] = @intCast((v4 >> 8) & 0xFF);
                mapped[15] = @intCast(v4 & 0xFF);
                return mapped;
            }
            return null;
        }
    }

    // 默认内核解析 AAAA 记录
    return resolveDnsKernelIpv6(clean, port);
}

/// 双栈自适应域名解析（支持根据偏好选择 IPv6 或 IPv4）
pub fn resolveDnsDual(host: []const u8, port: u16, prefer_ipv6: bool) ?IpAddr {
    if (prefer_ipv6) {
        if (resolveDnsIpv6(host, port)) |ip6| return .{ .ipv6 = ip6 };
        if (resolveDnsIpv4(host, port)) |ip4| return .{ .ipv4 = ip4 };
    } else {
        if (resolveDnsIpv4(host, port)) |ip4| return .{ .ipv4 = ip4 };
        if (resolveDnsIpv6(host, port)) |ip6| return .{ .ipv6 = ip6 };
    }
    return null;
}

test "proxy_dns: pacing intervals clamp to 50us" {
    const saved = dns_runtime;
    defer dns_runtime = saved;
    configureDnsPacing(1, 2);
    try std.testing.expectEqual(50 * std.time.ns_per_us, dns_runtime.poll_ns);
    try std.testing.expectEqual(50 * std.time.ns_per_us, dns_runtime.retry_ns);
    configureDnsPacing(2000, 750);
    try std.testing.expectEqual(2000 * std.time.ns_per_us, dns_runtime.poll_ns);
    try std.testing.expectEqual(750 * std.time.ns_per_us, dns_runtime.retry_ns);
}
