//! L3/L4 防火墙过滤器。
// ============================================================================
// (traits/socket.zig SocketEvent) 已补齐 peerAddr：posix 后端透传真实对端 IPv4，
// zlstack（AF_XDP）后端一期桩返回 null → 身份未知 → 放行（见下 allowCtx）。
// ============================================================================
// L3/L4 防火墙过滤器 (Firewall Filter) — WAF A 层防御：IP 身份维度
//
// 接线现状（B 一期）：
// - 对端 IPv4 经 zlcore socket trait peerAddr(conn_id) → RequestContext.peer_ip4/
//   peer_known（core/worker.zig acceptNewConnection）。
// - pipeline.stepProcessHandler 前置 firewall.global.allowCtx(ctx) 检查。
// - 黑名单和未知身份策略由请求线程读取、主线程热更新；读写锁保护同一快照。
// - zlstack 二期需 daemon + ABI v2 供数，见
//   zlstack/docs/waf-peer-passthrough-abii-plan.md。
// ============================================================================
const std = @import("std");
const server_context = @import("../core/server_context.zig");
const ctx_mod = @import("../pipeline/context.zig");
const http_error = @import("../core/http_error.zig");

/// IPv4 点分十进制 → 网络序 u32（与 sockaddr_in.addr 同字节序：小端下 a 在最低字节）。
pub fn parseIp4(text: []const u8) ?u32 {
    const t = std.mem.trim(u8, text, " \t\r");
    var it = std.mem.splitScalar(u8, t, '.');
    var bytes: [4]u8 = undefined;
    var i: usize = 0;
    while (it.next()) |part| : (i += 1) {
        if (i >= 4) return null;
        const v = std.fmt.parseUnsigned(u8, part, 10) catch return null;
        bytes[i] = v;
    }
    if (i != 4) return null;
    return std.mem.readInt(u32, &bytes, .little);
}

pub const max_blacklist: usize = 1024;
const writer_bit: u32 = 1 << 31;

pub const UnknownPeerPolicy = enum { allow, reject };

/// L3/L4 防火墙（A: 生产级身份防御雏形）
pub const Firewall = struct {
    /// 高位标记写入中，低位为读者数；热更新由主线程串行执行。
    readers: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
    /// 默认关闭时跳过读锁；写入完成后发布，允许切换期间请求按旧策略完成。
    active: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    /// 总开关：false（默认）→ 恒允许、零开销
    enabled: bool = false,
    /// 黑名单 IPv4（网络序），启动期加载的只读快照
    list: [max_blacklist]u32 = [_]u32{0} ** max_blacklist,
    count: usize = 0,
    /// 运行时有效容量（<= 编译期容量）
    capacity: usize = max_blacklist,
    unknown_peer: UnknownPeerPolicy = .allow,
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

    /// 配置黑名单运行时容量（[firewall].max_entries）；需在 configure/loadList 前调用。
    pub fn setMaxEntries(self: *Firewall, entries: usize) void {
        self.capacity = @min(@max(entries, 1), max_blacklist);
    }

    /// 从逗号分隔字符串加载黑名单；非空有效条目使 enabled=true。
    pub fn loadList(self: *Firewall, csv: []const u8) void {
        self.configure(true, csv, .allow);
    }

    pub fn configure(self: *Firewall, enabled: bool, csv: []const u8, unknown_peer: UnknownPeerPolicy) void {
        var parsed: [max_blacklist]u32 = undefined;
        var parsed_count: usize = 0;
        if (enabled) {
            var it = std.mem.splitScalar(u8, csv, ',');
            while (it.next()) |tok| {
                const trimmed = std.mem.trim(u8, tok, " \t\r");
                if (trimmed.len == 0) continue;
                if (parseIp4(trimmed)) |ip| {
                    if (parsed_count < self.capacity) {
                        parsed[parsed_count] = ip;
                        parsed_count += 1;
                    } else {
                        std.log.warn("[FIREWALL] blacklist capacity {d} exceeded, skip: {s}", .{ self.capacity, trimmed });
                    }
                } else {
                    std.log.warn("[FIREWALL] invalid blacklist IPv4 (skipped): {s}", .{trimmed});
                }
            }
        }
        self.lockWrite();
        defer self.unlockWrite();
        self.enabled = enabled and (parsed_count > 0 or unknown_peer == .reject);
        self.count = parsed_count;
        self.unknown_peer = if (enabled) unknown_peer else .allow;
        @memcpy(self.list[0..parsed_count], parsed[0..parsed_count]);
        self.active.store(self.enabled, .release);
    }

    pub fn isBlockedIp4(self: *Firewall, ip4: u32) bool {
        if (!self.active.load(.acquire)) return false;
        self.lockRead();
        defer self.unlockRead();
        return self.isBlockedIp4Locked(ip4);
    }

    fn isBlockedIp4Locked(self: *const Firewall, ip4: u32) bool {
        if (!self.enabled) return false;
        var i: usize = 0;
        while (i < self.count) : (i += 1) {
            if (self.list[i] == ip4) return true;
        }
        return false;
    }

    /// 裸值判定：身份未知默认放行，也可显式拒绝；
    /// 命中黑名单 → 计数 + 拒绝。H1/H2（RequestContext）与 H3（adapter 直取
    /// Request.peer_*）共用此逻辑，避免为 H3 伪造 RequestContext。
    pub fn allowPeer(self: *Firewall, ip4: u32, known: bool) bool {
        if (!self.active.load(.acquire)) return true;
        self.lockRead();
        const denied = if (!self.enabled) false else if (!known) self.unknown_peer == .reject else self.isBlockedIp4Locked(ip4);
        self.unlockRead();
        if (denied) {
            _ = self.blocked.fetchAdd(1, .monotonic);
            // 未知来源可能覆盖整个 zlstack 后端；用 blocked 计数观测，避免逐请求日志风暴。
            if (known) std.log.warn("[FIREWALL] 拦截黑名单对端 ip4=0x{x:0>8}", .{ip4});
            return false;
        }
        return true;
    }

    /// 请求级检查（H1 pipeline / H2 session 走 RequestContext）。
    pub fn allowCtx(self: *Firewall, ctx: *ctx_mod.RequestContext) bool {
        return self.allowPeer(ctx.peer_ip4, ctx.peer_known);
    }
};

/// 进程级全局防火墙（workers 只读快照，无锁）
pub var global: Firewall = .{};

/// 指定上下文的Firewall；未注入时回退进程级实例。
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

test "firewall: Firewall blocks blacklisted IPv4 and allows unknown identity" {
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
    // 身份未知（zlstack 一期）→ 放行
    ctx.peer_known = false;
    try std.testing.expect(fw.allowCtx(&ctx));
    // 已知且在黑名单 → 拒绝
    ctx.peer_known = true;
    ctx.peer_ip4 = ip;
    try std.testing.expect(!fw.allowCtx(&ctx));
    try std.testing.expectEqual(@as(u64, 1), fw.blocked.load(.monotonic));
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
    try std.testing.expectEqual(@as(usize, 2), fw.count);
    try std.testing.expect(fw.isBlockedIp4(parseIp4("10.0.0.1").?));
    try std.testing.expect(!fw.isBlockedIp4(parseIp4("10.0.0.3").?));

    fw.setMaxEntries(0);
    try std.testing.expectEqual(@as(usize, 1), fw.capacity);
    fw.setMaxEntries(99999);
    try std.testing.expectEqual(max_blacklist, fw.capacity);
}
