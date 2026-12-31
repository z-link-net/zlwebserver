//! L3/L4 防火墙过滤器（IPv4/IPv6 CIDR 黑白名单）。
// ============================================================================
// 接线现状：
// - 对端地址经 zlcore socket trait peerAddr(conn_id) → RequestContext.peer_*；
//   posix 后端支持 IPv4 与原生 IPv6；zlstack 经 daemon peer passthrough v2 提供 IPv4
//   （旧 daemon 或 IPv6 连接仍返回 null → 身份未知）。
// - pipeline / H2 / H3 统一走 filter/preflight.zig 的前置判定。
// - 规则语义：deny 命中即拒绝；allowlist 非空时仅允许命中项（未知身份一律拒绝）；
//   allowlist 为空时未知身份按 unknown_peer 策略处理。
// - 黑名单/白名单由主线程热更新，读写锁保护同一快照；数据面只读。
// ============================================================================
const std = @import("std");
const server_context = @import("../core/server_context.zig");
const ctx_mod = @import("../pipeline/context.zig");
const http_error = @import("../core/http_error.zig");
const ip_acl = @import("../core/ip_acl.zig");

pub const IpAddr = ip_acl.IpAddr;
pub const Cidr = ip_acl.Cidr;

/// IPv4 点分十进制 → 网络序 u32（历史入口，转交统一解析器）。
pub fn parseIp4(text: []const u8) ?u32 {
    return ip_acl.parseIpv4(text);
}

pub const max_blacklist: usize = 1024;
const writer_bit: u32 = 1 << 31;

pub const UnknownPeerPolicy = enum { allow, reject };

/// L3/L4 防火墙（A: 生产级身份防御雏形）。
pub const Firewall = struct {
    /// 高位标记写入中，低位为读者数；热更新由主线程串行执行。
    readers: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
    /// 默认关闭时跳过读锁；写入完成后发布，允许切换期间请求按旧策略完成。
    active: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    /// 总开关：false（默认）→ 恒允许、零开销
    enabled: bool = false,
    /// 拒绝名单（IPv4/IPv6 CIDR），启动期加载的只读快照
    deny: [max_blacklist]Cidr = [_]Cidr{.{}} ** max_blacklist,
    deny_count: usize = 0,
    /// 允许名单（IPv4/IPv6 CIDR）；非空时仅允许命中项
    allow: [max_blacklist]Cidr = [_]Cidr{.{}} ** max_blacklist,
    allow_count: usize = 0,
    /// 运行时有效容量（<= 编译期容量，分别作用于两个名单）
    capacity: usize = max_blacklist,
    unknown_peer: UnknownPeerPolicy = .reject,
    /// 命中拦截计数（观测）
    blocked: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),

    pub fn reset(self: *Firewall) void {
        self.configure(false, "", .allow);
    }

    fn lockRead(self: *Firewall) void {
        while (true) {
            const state = self.readers.load(.acquire);
            if (state & writer_bit == 0 and self.readers.cmpxchgWeak(state, state + 1, .acquire, .monotonic) == null) return;
            std.atomic.spinLoopHint();
        }
    }

    fn unlockRead(self: *Firewall) void {
        _ = self.readers.fetchSub(1, .release);
    }

    fn lockWrite(self: *Firewall) void {
        // configure/reset 仅由主线程串行调用；先挡住新读者，再等待旧读者退出。
        _ = self.readers.fetchOr(writer_bit, .acq_rel);
        while (self.readers.load(.acquire) != writer_bit) std.atomic.spinLoopHint();
    }

    fn unlockWrite(self: *Firewall) void {
        self.readers.store(0, .release);
    }

    /// 配置名单运行时容量（[firewall].max_entries）；需在 configure 前调用。
    pub fn setMaxEntries(self: *Firewall, entries: usize) void {
        self.capacity = @min(@max(entries, 1), max_blacklist);
    }

    /// 从逗号分隔黑名单加载；非空有效条目使 enabled=true，未知对端默认拒绝。
    pub fn loadList(self: *Firewall, csv: []const u8) void {
        self.configure(true, csv, .reject);
    }

    /// 兼容入口：仅配置黑名单（allowlist 置空）。
    pub fn configure(self: *Firewall, enabled: bool, csv: []const u8, unknown_peer: UnknownPeerPolicy) void {
        self.configureRules(enabled, csv, "", unknown_peer);
    }

    fn parseRuleList(self: *Firewall, csv: []const u8, out: *[max_blacklist]Cidr, section: []const u8) usize {
        var count: usize = 0;
        var it = std.mem.splitScalar(u8, csv, ',');
        while (it.next()) |tok| {
            const trimmed = std.mem.trim(u8, tok, " \t\r");
            if (trimmed.len == 0) continue;
            if (ip_acl.parseCidr(trimmed)) |rule| {
                if (count < self.capacity) {
                    out[count] = rule;
                    count += 1;
                } else {
                    std.log.warn("[FIREWALL] {s} capacity {d} exceeded, skip: {s}", .{ section, self.capacity, trimmed });
                }
            } else {
                std.log.warn("[FIREWALL] invalid {s} CIDR (skipped): {s}", .{ section, trimmed });
            }
        }
        return count;
    }

    /// 原子替换黑/白名单快照（主线程热加载与启动期共用）。
    pub fn configureRules(
        self: *Firewall,
        enabled: bool,
        blacklist_csv: []const u8,
        allowlist_csv: []const u8,
        unknown_peer: UnknownPeerPolicy,
    ) void {
        var parsed_deny: [max_blacklist]Cidr = undefined;
        var parsed_allow: [max_blacklist]Cidr = undefined;
        var deny_count: usize = 0;
        var allow_count: usize = 0;
        if (enabled) {
            deny_count = self.parseRuleList(blacklist_csv, &parsed_deny, "blacklist");
            allow_count = self.parseRuleList(allowlist_csv, &parsed_allow, "allowlist");
        }
        self.lockWrite();
        defer self.unlockWrite();
        self.enabled = enabled and (deny_count > 0 or allow_count > 0 or unknown_peer == .reject);
        self.deny_count = deny_count;
        self.allow_count = allow_count;
        self.unknown_peer = if (enabled) unknown_peer else .allow;
        @memcpy(self.deny[0..deny_count], parsed_deny[0..deny_count]);
        @memcpy(self.allow[0..allow_count], parsed_allow[0..allow_count]);
        self.active.store(self.enabled, .release);
    }

    pub fn isBlockedIp4(self: *Firewall, ip4: u32) bool {
        if (!self.active.load(.acquire)) return false;
        self.lockRead();
        defer self.unlockRead();
        return self.isBlockedLocked(.{ .v4 = ip4 });
    }

    fn isBlockedLocked(self: *const Firewall, addr: IpAddr) bool {
        if (!self.enabled) return false;
        if (ip_acl.anyCidrMatches(self.deny[0..self.deny_count], addr)) return true;
        if (self.allow_count > 0 and !ip_acl.anyCidrMatches(self.allow[0..self.allow_count], addr)) return true;
        return false;
    }

    /// 统一地址判定：未知身份在 allowlist 非空或 unknown_peer=reject 时拒绝。
    pub fn allowAddr(self: *Firewall, addr: IpAddr, known: bool) bool {
        if (!self.active.load(.acquire)) return true;
        self.lockRead();
        const denied = blk: {
            if (!self.enabled) break :blk false;
            if (!known) break :blk (self.unknown_peer == .reject or self.allow_count > 0);
            break :blk self.isBlockedLocked(addr);
        };
        self.unlockRead();
        if (denied) {
            _ = self.blocked.fetchAdd(1, .monotonic);
            if (known) {
                var buf: [64]u8 = undefined;
                const text = ip_acl.formatAddr(&buf, addr);
                std.log.warn("[FIREWALL] 拦截对端 {s}", .{text});
            }
            return false;
        }
        return true;
    }

    /// 兼容入口：IPv4 判定。
    pub fn allowPeer(self: *Firewall, ip4: u32, known: bool) bool {
        return self.allowAddr(.{ .v4 = ip4 }, known);
    }

    /// 请求级检查（H1 pipeline / H2 session 走 RequestContext）。
    pub fn allowCtx(self: *Firewall, ctx: *ctx_mod.RequestContext) bool {
        if (ctx.peerAddr()) |addr| return self.allowAddr(addr, true);
        return self.allowAddr(.{ .v4 = 0 }, false);
    }
};

/// 进程级全局防火墙（workers 只读快照，无锁）
pub var global: Firewall = .{};

/// 指定上下文的 Firewall；未注入时回退进程级实例。
pub fn forContext(server_ctx: *server_context.ServerContext) *Firewall {
    if (server_ctx.firewall_state) |raw| return @ptrCast(@alignCast(raw));
    return &global;
}

/// 拒绝响应（仅 H1 明文路径）：回 403 + Connection: close 进 tx；
/// H2/TLS 不能安全插入 HTTP/1 文本（破坏二进制帧/加密边界）→ 关连接。
pub fn reject(ctx: *ctx_mod.RequestContext) void {
    if (ctx.is_http2 or ctx.is_tls) {
        ctx.close_reason = .pipeline_close;
        ctx.state = .Close;
        return;
    }
    if (http_error.write(ctx, .{ .status = 403, .body = "forbidden", .close = true }) > 0) {
        ctx.state = .WriteTxBuffer;
    } else {
        ctx.close_reason = .pipeline_close;
        ctx.state = .Close;
    }
}

test "firewall: Firewall parses IPv4 in network byte order" {
    const ip = parseIp4("192.168.1.100").?;
    // 小端下 a=192 落在最低字节，与 sockaddr_in.addr 一致
    try std.testing.expectEqual(@as(u32, 192), ip & 0xFF);
    try std.testing.expectEqual(@as(u32, 100), (ip >> 24) & 0xFF);
    try std.testing.expectEqual(@as(?u32, null), parseIp4("192.168.1"));
    try std.testing.expectEqual(@as(?u32, null), parseIp4("256.0.0.1"));
}

test "firewall: Firewall blocks blacklisted IPv4 and unknown identity by default" {
    var fw = Firewall{};
    fw.loadList("192.168.1.100, 10.0.0.1");
    try std.testing.expect(fw.enabled);
    const ip = parseIp4("192.168.1.100").?;
    try std.testing.expect(fw.isBlockedIp4(ip));
    try std.testing.expect(!fw.isBlockedIp4(parseIp4("192.168.1.101").?));

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var rx: [64]u8 = undefined;
    var tx: [128]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 1,
        .arena = arena,
        .rx_buffer = rx[0..],
        .tx_buffer = tx[0..],
    };
    // 身份未知默认拒绝，避免黑名单被未知身份绕过
    ctx.peer_known = false;
    try std.testing.expect(!fw.allowCtx(&ctx));
    // 已知且在黑名单 → 拒绝
    ctx.peer_known = true;
    ctx.peer_ip4 = ip;
    try std.testing.expect(!fw.allowCtx(&ctx));
    try std.testing.expectEqual(@as(u64, 2), fw.blocked.load(.monotonic));
}

test "firewall: Firewall disabled by default allows all" {
    var fw = Firewall{};
    try std.testing.expect(!fw.enabled);
    try std.testing.expect(!fw.isBlockedIp4(parseIp4("8.8.8.8").?));
}

test "firewall: unknown peer policy rejects only when explicitly enabled" {
    var fw = Firewall{};
    const known_ip = parseIp4("10.2.3.4").?;
    try std.testing.expect(fw.allowPeer(0, false));
    fw.configure(true, "", .reject);
    try std.testing.expect(!fw.allowPeer(0, false));
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var rx: [64]u8 = undefined;
    var tx: [128]u8 = undefined;
    var ctx = ctx_mod.RequestContext{
        .id = 2,
        .arena = arena,
        .rx_buffer = rx[0..],
        .tx_buffer = tx[0..],
    };
    try std.testing.expect(!fw.allowCtx(&ctx));
    reject(&ctx);
    try std.testing.expect(std.mem.startsWith(u8, ctx.tx_buffer[0..ctx.tx_len], "HTTP/1.1 403 Forbidden"));
    try std.testing.expect(fw.allowPeer(known_ip, true));
    fw.configure(true, "10.2.3.4", .allow);
    try std.testing.expect(fw.allowPeer(0, false));
    try std.testing.expect(!fw.allowPeer(known_ip, true));
    fw.configure(false, "10.2.3.4", .reject);
    try std.testing.expect(fw.allowPeer(0, false));
    try std.testing.expect(fw.allowPeer(known_ip, true));
    try std.testing.expectEqual(@as(u64, 3), fw.blocked.load(.monotonic));
}

test "firewall: CIDR IPv4/IPv6 allow and deny rules" {
    var fw = Firewall{};
    fw.configureRules(true, "10.1.0.0/16, 2001:db8:2::/48", "10.0.0.0/8, 2001:db8::/32", .allow);
    try std.testing.expect(fw.enabled);
    const allowed_v4 = ip_acl.IpAddr{ .v4 = parseIp4("10.9.8.7").? };
    const denied_v4 = ip_acl.IpAddr{ .v4 = parseIp4("10.1.2.3").? };
    const outside_v4 = ip_acl.IpAddr{ .v4 = parseIp4("192.168.1.1").? };
    try std.testing.expect(fw.allowAddr(allowed_v4, true));
    try std.testing.expect(!fw.allowAddr(denied_v4, true));
    try std.testing.expect(!fw.allowAddr(outside_v4, true));
    // allowlist 非空时未知身份一律拒绝。
    try std.testing.expect(!fw.allowAddr(.{ .v4 = 0 }, false));

    const v6_ok = ip_acl.IpAddr{ .v6 = ip_acl.parseIpv6("2001:db8:1::5").? };
    const v6_deny = ip_acl.IpAddr{ .v6 = ip_acl.parseIpv6("2001:db8:2::5").? };
    const v6_out = ip_acl.IpAddr{ .v6 = ip_acl.parseIpv6("2001:db9::1").? };
    try std.testing.expect(fw.allowAddr(v6_ok, true));
    try std.testing.expect(!fw.allowAddr(v6_deny, true));
    try std.testing.expect(!fw.allowAddr(v6_out, true));
    try std.testing.expect(fw.isBlockedIp4(parseIp4("10.1.9.9").?));
}

test "firewall: concurrent policy reload and peer checks complete" {
    var fw = Firewall{};
    var stop = std.atomic.Value(bool).init(false);
    var started = std.atomic.Value(u32).init(0);
    var checks = std.atomic.Value(u64).init(0);
    const Reader = struct {
        fn run(firewall: *Firewall, done: *std.atomic.Value(bool), ready: *std.atomic.Value(u32), total: *std.atomic.Value(u64)) void {
            _ = ready.fetchAdd(1, .release);
            while (!done.load(.acquire)) {
                _ = firewall.allowPeer(0, false);
                _ = firewall.allowPeer(parseIp4("10.2.3.5").?, true);
                _ = total.fetchAdd(1, .monotonic);
            }
        }
    };
    var threads: [4]std.Thread = undefined;
    for (&threads) |*thread| thread.* = try std.Thread.spawn(.{}, Reader.run, .{ &fw, &stop, &started, &checks });
    while (started.load(.acquire) != threads.len) std.atomic.spinLoopHint();
    for (0..200) |i| {
        if (i % 2 == 0) {
            fw.configure(true, "10.2.3.4", .reject);
        } else {
            fw.configure(false, "", .allow);
        }
    }
    stop.store(true, .release);
    for (threads) |thread| thread.join();
    try std.testing.expect(checks.load(.monotonic) > 0);
    try std.testing.expect(fw.allowPeer(0, false));
}

test "firewall: runtime max entries limits parsed blacklist" {
    var fw = Firewall{};
    try std.testing.expectEqual(max_blacklist, fw.capacity);
    fw.setMaxEntries(2);
    fw.loadList("10.0.0.1, 10.0.0.2, 10.0.0.3");
    try std.testing.expectEqual(@as(usize, 2), fw.deny_count);
    try std.testing.expect(fw.isBlockedIp4(parseIp4("10.0.0.1").?));
    try std.testing.expect(!fw.isBlockedIp4(parseIp4("10.0.0.3").?));

    fw.setMaxEntries(0);
    try std.testing.expectEqual(@as(usize, 1), fw.capacity);
    fw.setMaxEntries(99999);
    try std.testing.expectEqual(max_blacklist, fw.capacity);
}
