//! IP 地址与 CIDR 规则解析/匹配（IPv4/IPv6 访问控制共用）。
// ============================================================================
// 设计约束：
// - IPv4 沿用既有网络序 u32 口径（低字节为首段，与 sockaddr_in.addr 同内存布局）；
// - IPv6 使用 16 字节网络序数组；IPv4-mapped（::ffff:a.b.c.d）在入站对端识别处
//   归一为 IPv4，不进入 IPv6 规则匹配；
// - CIDR 文本支持裸地址（视为 /32 或 /128）与 a.b.c.d/len、v6/len；
// - 解析失败返回 null，由配置校验期 fail-closed 拒绝。
// ============================================================================
const std = @import("std");

/// IPv4/IPv6 统一地址表示。
pub const IpAddr = union(enum) {
    v4: u32,
    v6: [16]u8,
};

/// 地址族标记（与 CIDR 规则匹配）。
pub const AddrFamily = enum(u8) { v4 = 4, v6 = 6 };

/// 单个 location 允许/拒绝 CIDR 规则条数上限（配置校验与运行时共享）。
pub const location_acl_capacity: usize = 16; // allow-hardcoded: location ACL 容量上限

/// 单条 CIDR 规则：family + 前缀长度 + 规整后的网络字节。
pub const Cidr = struct {
    family: AddrFamily = .v4,
    prefix_len: u8 = 0,
    bytes: [16]u8 = [_]u8{0} ** 16,
};

/// IPv4 u32（低字节第一节）→ 4 字节规范序。
pub fn ip4ToBytes(ip4: u32) [4]u8 {
    return .{
        @truncate(ip4),
        @truncate(ip4 >> 8),
        @truncate(ip4 >> 16),
        @truncate(ip4 >> 24),
    };
}

/// 4 字节规范序 → IPv4 u32（与 sockaddr_in.addr 同字节序口径）。
pub fn bytesToIp4(bytes: [4]u8) u32 {
    return @as(u32, bytes[0]) |
        (@as(u32, bytes[1]) << 8) |
        (@as(u32, bytes[2]) << 16) |
        (@as(u32, bytes[3]) << 24);
}

/// 解析 IPv4 点分十进制；非法返回 null。
pub fn parseIpv4(text: []const u8) ?u32 {
    const t = std.mem.trim(u8, text, " \t\r");
    if (t.len == 0) return null;
    var it = std.mem.splitScalar(u8, t, '.');
    var bytes: [4]u8 = undefined;
    var i: usize = 0;
    while (it.next()) |part| : (i += 1) {
        if (i >= 4 or part.len == 0 or part.len > 3) return null;
        const v = std.fmt.parseUnsigned(u8, part, 10) catch return null;
        bytes[i] = v;
    }
    if (i != 4) return null;
    return bytesToIp4(bytes);
}

/// 解析 IPv6 文本（支持 `::` 压缩、方括号包裹）；非法返回 null。
pub fn parseIpv6(text: []const u8) ?[16]u8 {
    var clean = std.mem.trim(u8, text, " \t\r");
    if (clean.len >= 2 and clean[0] == '[' and clean[clean.len - 1] == ']') {
        clean = clean[1 .. clean.len - 1];
    }
    if (clean.len == 0) return null;
    var result: [16]u8 = [_]u8{0} ** 16;
    if (std.mem.indexOf(u8, clean, "::")) |dc| {
        // 只允许出现一次 "::"，否则非法。
        if (std.mem.indexOf(u8, clean[dc + 2 ..], "::") != null) return null;
        const left = clean[0..dc];
        const right = clean[dc + 2 ..];
        var left_groups: usize = 0;
        if (left.len > 0) {
            var it = std.mem.splitScalar(u8, left, ':');
            while (it.next()) |part| {
                if (part.len == 0 or part.len > 4 or left_groups >= 8) return null;
                const g = std.fmt.parseUnsigned(u16, part, 16) catch return null;
                result[left_groups * 2] = @intCast(g >> 8);
                result[left_groups * 2 + 1] = @intCast(g & 0xff);
                left_groups += 1;
            }
        }
        var right_buf: [8]u16 = undefined;
        var right_groups: usize = 0;
        if (right.len > 0) {
            var it = std.mem.splitScalar(u8, right, ':');
            while (it.next()) |part| {
                if (part.len == 0 or part.len > 4 or right_groups >= 8) return null;
                right_buf[right_groups] = std.fmt.parseUnsigned(u16, part, 16) catch return null;
                right_groups += 1;
            }
        }
        if (left_groups + right_groups > 7) return null;
        var i: usize = 0;
        while (i < right_groups) : (i += 1) {
            const pos = 8 - right_groups + i;
            result[pos * 2] = @intCast(right_buf[i] >> 8);
            result[pos * 2 + 1] = @intCast(right_buf[i] & 0xff);
        }
        return result;
    }
    var groups: usize = 0;
    var it = std.mem.splitScalar(u8, clean, ':');
    while (it.next()) |part| {
        if (part.len == 0 or part.len > 4 or groups >= 8) return null;
        const g = std.fmt.parseUnsigned(u16, part, 16) catch return null;
        result[groups * 2] = @intCast(g >> 8);
        result[groups * 2 + 1] = @intCast(g & 0xff);
        groups += 1;
    }
    if (groups != 8) return null;
    return result;
}

/// 解析裸地址（IPv4 优先，其次 IPv6）。
pub fn parseAddr(text: []const u8) ?IpAddr {
    if (parseIpv4(text)) |ip| return .{ .v4 = ip };
    if (parseIpv6(text)) |b| return .{ .v6 = b };
    return null;
}

/// 解析 CIDR 或裸地址；前缀越界或字符非法返回 null。
pub fn parseCidr(text: []const u8) ?Cidr {
    const t = std.mem.trim(u8, text, " \t\r");
    if (t.len == 0) return null;
    var addr_part = t;
    var prefix_opt: ?u8 = null;
    if (std.mem.indexOfScalar(u8, t, '/')) |slash| {
        addr_part = std.mem.trim(u8, t[0..slash], " \t");
        const prefix_text = std.mem.trim(u8, t[slash + 1 ..], " \t");
        if (prefix_text.len == 0) return null;
        prefix_opt = std.fmt.parseUnsigned(u8, prefix_text, 10) catch return null;
    }
    if (parseIpv4(addr_part)) |ip4| {
        const prefix = prefix_opt orelse 32;
        if (prefix > 32) return null;
        var bytes = [_]u8{0} ** 16;
        bytes[0..4].* = ip4ToBytes(ip4);
        maskBytes(bytes[0..4], prefix);
        return .{ .family = .v4, .prefix_len = prefix, .bytes = bytes };
    }
    if (parseIpv6(addr_part)) |ip6| {
        const prefix = prefix_opt orelse 128;
        if (prefix > 128) return null;
        var bytes = [_]u8{0} ** 16;
        bytes[0..16].* = ip6;
        maskBytes(bytes[0..16], prefix);
        return .{ .family = .v6, .prefix_len = prefix, .bytes = bytes };
    }
    return null;
}

fn maskBytes(bytes: []u8, prefix: u8) void {
    const full = @as(usize, prefix / 8);
    const rem: u8 = prefix % 8;
    if (full < bytes.len) {
        if (rem > 0) {
            const keep: u8 = @as(u8, 0xff) << @intCast(8 - rem);
            bytes[full] &= keep;
            var i = full + 1;
            while (i < bytes.len) : (i += 1) bytes[i] = 0;
        } else {
            var i = full;
            while (i < bytes.len) : (i += 1) bytes[i] = 0;
        }
    }
}

fn matchBits(a: []const u8, b: []const u8, prefix: u8) bool {
    const full = @as(usize, prefix / 8);
    const rem: u8 = prefix % 8;
    var i: usize = 0;
    while (i < full and i < a.len and i < b.len) : (i += 1) {
        if (a[i] != b[i]) return false;
    }
    if (rem > 0 and full < a.len and full < b.len) {
        const mask: u8 = @as(u8, 0xff) << @intCast(8 - rem);
        if ((a[full] & mask) != (b[full] & mask)) return false;
    }
    return true;
}

/// CIDR 是否匹配地址；地址族不同直接不匹配。
pub fn cidrMatches(cidr: Cidr, addr: IpAddr) bool {
    switch (addr) {
        .v4 => |ip4| {
            if (cidr.family != .v4) return false;
            var buf: [4]u8 = ip4ToBytes(ip4);
            return matchBits(cidr.bytes[0..4], buf[0..4], cidr.prefix_len);
        },
        .v6 => |ip6| {
            if (cidr.family != .v6) return false;
            return matchBits(cidr.bytes[0..16], ip6[0..16], cidr.prefix_len);
        },
    }
}

/// 判定地址是否落在任一规则内。
pub fn anyCidrMatches(rules: []const Cidr, addr: IpAddr) bool {
    for (rules) |c| {
        if (cidrMatches(c, addr)) return true;
    }
    return false;
}

/// IPv4 点分文本格式化（与历史日志/转发头口径一致）。
pub fn formatIpv4(buf: *[16]u8, ip4: u32) []const u8 {
    return std.fmt.bufPrint(buf, "{d}.{d}.{d}.{d}", .{
        @as(u8, @truncate(ip4)),
        @as(u8, @truncate(ip4 >> 8)),
        @as(u8, @truncate(ip4 >> 16)),
        @as(u8, @truncate(ip4 >> 24)),
    }) catch "";
}

/// IPv6 文本格式化（固定 16 字节规范序，返回不含方括号的文本）。
pub fn formatIpv6(buf: *[64]u8, ip6: [16]u8) []const u8 {
    return std.fmt.bufPrint(buf, "{x}:{x}:{x}:{x}:{x}:{x}:{x}:{x}", .{
        std.mem.readInt(u16, ip6[0..2], .big),
        std.mem.readInt(u16, ip6[2..4], .big),
        std.mem.readInt(u16, ip6[4..6], .big),
        std.mem.readInt(u16, ip6[6..8], .big),
        std.mem.readInt(u16, ip6[8..10], .big),
        std.mem.readInt(u16, ip6[10..12], .big),
        std.mem.readInt(u16, ip6[12..14], .big),
        std.mem.readInt(u16, ip6[14..16], .big),
    }) catch "";
}

/// 统一格式化任意地址到调用方缓冲。
pub fn formatAddr(buf: *[64]u8, addr: IpAddr) []const u8 {
    switch (addr) {
        .v4 => |ip4| {
            var small: [16]u8 = undefined;
            const text = formatIpv4(&small, ip4);
            @memcpy(buf[0..text.len], text);
            return buf[0..text.len];
        },
        .v6 => |ip6| return formatIpv6(buf, ip6),
    }
}

const testing = std.testing;

test "ip_acl: parses IPv4 CIDR and prefix boundary" {
    const c = parseCidr("10.0.0.0/8").?;
    try testing.expectEqual(AddrFamily.v4, c.family);
    try testing.expectEqual(@as(u8, 8), c.prefix_len);
    try testing.expect(cidrMatches(c, .{ .v4 = parseIpv4("10.1.2.3").? }));
    try testing.expect(!cidrMatches(c, .{ .v4 = parseIpv4("11.0.0.1").? }));
    try testing.expect(parseCidr("10.0.0.0/33") == null);
    try testing.expect(parseCidr("10.0.0.256") == null);
}

test "ip_acl: matches IPv6 prefix and rejects cross-family" {
    const c = parseCidr("2001:db8::/32").?;
    try testing.expectEqual(AddrFamily.v6, c.family);
    try testing.expect(cidrMatches(c, .{ .v6 = parseIpv6("2001:db8:1::9").? }));
    try testing.expect(!cidrMatches(c, .{ .v6 = parseIpv6("2001:db9::1").? }));
    try testing.expect(!cidrMatches(c, .{ .v4 = parseIpv4("192.0.2.1").? }));
    const single = parseCidr("::1").?;
    try testing.expect(cidrMatches(single, .{ .v6 = parseIpv6("::1").? }));
    try testing.expect(!cidrMatches(single, .{ .v6 = parseIpv6("::2").? }));
}

test "ip_acl: formats addresses without leaking brackets" {
    var buf: [64]u8 = undefined;
    const v4_text = formatAddr(&buf, .{ .v4 = parseIpv4("192.168.1.100").? });
    try testing.expectEqualStrings("192.168.1.100", v4_text);
    const v6_text = formatAddr(&buf, .{ .v6 = parseIpv6("2001:db8::1").? });
    try testing.expectEqualStrings("2001:db8:0:0:0:0:0:1", v6_text);
}
