//! 反向代理 DNS 解析手工验证工具入口。
const std = @import("std");
const proxy = @import("handler/proxy.zig");
const port_defaults = @import("core/port_defaults.zig");

pub fn main(init: std.process.Init.Minimal) !void {
    const allocator = std.heap.c_allocator;
    const args = try init.args.toSlice(allocator);
    defer allocator.free(args);

    var is_ipv6_req = false;
    var target_domain: []const u8 = "upstream.test";
    var port: u16 = port_defaults.default_http_port;

    var idx: usize = 1;
    while (idx < args.len) : (idx += 1) {
        if (std.mem.eql(u8, args[idx], "--ipv6")) {
            is_ipv6_req = true;
        } else if (std.mem.indexOfScalar(u8, args[idx], '.') != null or std.mem.indexOfScalar(u8, args[idx], ':') != null) {
            target_domain = args[idx];
        } else if (std.fmt.parseUnsigned(u16, args[idx], 10)) |p| {
            port = p;
        } else |_| {}
    }

    if (std.mem.indexOfScalar(u8, target_domain, ':') != null) {
        is_ipv6_req = true;
    }

    if (is_ipv6_req) {
        std.log.info("Resolving domain '{s}:{d}' via proxy.resolveDnsIpv6...", .{ target_domain, port });
        const resolved6 = proxy.resolveDnsIpv6(target_domain, port);
        if (resolved6) |ip6| {
            std.log.info("SUCCESS: Resolved IPv6 {s} -> {X:0>2}{X:0>2}:{X:0>2}{X:0>2}:{X:0>2}{X:0>2}:{X:0>2}{X:0>2}:{X:0>2}{X:0>2}:{X:0>2}{X:0>2}:{X:0>2}{X:0>2}:{X:0>2}{X:0>2}", .{
                target_domain,
                ip6[0],
                ip6[1],
                ip6[2],
                ip6[3],
                ip6[4],
                ip6[5],
                ip6[6],
                ip6[7],
                ip6[8],
                ip6[9],
                ip6[10],
                ip6[11],
                ip6[12],
                ip6[13],
                ip6[14],
                ip6[15],
            });
            proxy.resetUpstreamsForTest();
            const ok = proxy.addUpstreamWithProtoAndFamily(.tcp, target_domain, port, true);
            if (!ok) {
                std.log.err("addUpstreamWithProto failed for IPv6", .{});
                std.process.exit(2);
            }
            const node = proxy.upstreamAt(0) orelse {
                std.log.err("upstreamAt(0) returned null", .{});
                std.process.exit(3);
            };
            if (!node.isIpv6()) {
                std.log.err("node.isIpv6() expected true, got false", .{});
                std.process.exit(4);
            }
            if (!std.mem.eql(u8, &node.resolved_ip6, &ip6)) {
                std.log.err("node.resolved_ip6 mismatch", .{});
                std.process.exit(5);
            }
            std.log.info("SUCCESS: UpstreamNode resolved_ip6 verified", .{});
            std.process.exit(0);
        } else {
            std.log.err("FAILED: resolveDnsIpv6 returned null for {s}", .{target_domain});
            std.process.exit(1);
        }
    } else {
        std.log.info("Resolving domain '{s}:{d}' via proxy.resolveDnsIpv4...", .{ target_domain, port });
        const resolved = proxy.resolveDnsIpv4(target_domain, port);
        if (resolved) |ip| {
            std.log.info("SUCCESS: Resolved IPv4 {s} -> 0x{X:0>8} ({d}.{d}.{d}.{d})", .{
                target_domain,
                ip,
                (ip >> 24) & 0xFF,
                (ip >> 16) & 0xFF,
                (ip >> 8) & 0xFF,
                ip & 0xFF,
            });
            proxy.resetUpstreamsForTest();
            const ok = proxy.addUpstreamWithProtoAndFamily(.tcp, target_domain, port, false);
            if (!ok) {
                std.log.err("addUpstreamWithProtoAndFamily returned false", .{});
                std.process.exit(2);
            }
            const node = proxy.upstreamAt(0) orelse {
                std.log.err("upstreamAt(0) returned null", .{});
                std.process.exit(3);
            };
            const node_ip = node.resolved_ip.load(.acquire);
            if (node_ip != ip) {
                std.log.err("node.resolved_ip mismatch: got 0x{X}, expected 0x{X}", .{ node_ip, ip });
                std.process.exit(4);
            }
            std.log.info("SUCCESS: UpstreamNode resolved_ip verified: 0x{X:0>8}", .{node_ip});
            std.process.exit(0);
        } else {
            std.log.err("FAILED: resolveDnsIpv4 returned null for {s}", .{target_domain});
            std.process.exit(1);
        }
    }
}
