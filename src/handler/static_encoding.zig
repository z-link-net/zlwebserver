//! 静态资源内容编码协商（预压缩 sidecar）。
// ============================================================================
// 预压缩静态资源编码协商（Static Encoding Negotiation）
//
// P1 压缩（静态预压缩缓存路径）：运维旁路生成 `<file>.gz`/`.br`/`.zst`，本模块
// 负责解析 `Accept-Encoding`（含 `q=`）并选择编码。运行期压缩（br/zstd/gzip）由
// runtime_compress.zig 在 sidecar 未命中时按配置兜底。
// ============================================================================
const std = @import("std");

pub const Encoding = enum {
    identity,
    gzip,
    br,
    zstd,
};

/// 优先级：gzip 兼容性最广在前，其次 brotli、zstd。
/// 协商优先级（外部可见，供变体探测按序尝试）。
pub const preference = [_]Encoding{ .gzip, .br, .zstd };

pub fn coding(enc: Encoding) []const u8 {
    return switch (enc) {
        .identity => "",
        .gzip => "gzip",
        .br => "br",
        .zstd => "zstd",
    };
}

pub fn suffix(enc: Encoding) []const u8 {
    return switch (enc) {
        .identity => "",
        .gzip => ".gz",
        .br => ".br",
        .zstd => ".zst",
    };
}

fn qAcceptable(part: []const u8) bool {
    var it = std.mem.splitScalar(u8, part, ';');
    _ = it.next(); // 编码名
    while (it.next()) |raw| {
        const kv = std.mem.trim(u8, raw, " \t");
        if (kv.len >= 2 and (kv[0] == 'q' or kv[0] == 'Q') and kv[1] == '=') {
            const q = std.fmt.parseFloat(f64, std.mem.trim(u8, kv[2..], " \t")) catch return true;
            if (q <= 0) return false;
        }
    }
    return true;
}

/// `Accept-Encoding` 是否接受某编码（大小写不敏感；支持通配 `*` 与 `q=0`）。
pub fn accepts(header: []const u8, name: []const u8) bool {
    var it = std.mem.splitScalar(u8, header, ',');
    while (it.next()) |raw| {
        const part = std.mem.trim(u8, raw, " \t");
        if (part.len == 0) continue;
        const semi = std.mem.indexOfScalar(u8, part, ';') orelse part.len;
        const tok = std.mem.trim(u8, part[0..semi], " \t");
        if ((std.ascii.eqlIgnoreCase(tok, name) or std.mem.eql(u8, tok, "*")) and qAcceptable(part)) return true;
    }
    return false;
}

/// 选择首选编码；客户端不接受任何可压缩编码时返回 `.identity`。
pub fn pick(header: []const u8) Encoding {
    for (preference) |enc| {
        if (accepts(header, coding(enc))) return enc;
    }
    return .identity;
}

// ============================================================================
// 单元测试
// ============================================================================

test "static_encoding: accepts honours tokens, wildcard and q=0" {
    try std.testing.expect(accepts("gzip, deflate, br", "gzip"));
    try std.testing.expect(accepts("gzip, deflate, br", "br"));
    try std.testing.expect(!accepts("gzip", "br"));
    try std.testing.expect(accepts("*", "zstd"));
    try std.testing.expect(accepts("gzip;q=0.5", "gzip"));
    try std.testing.expect(!accepts("gzip;q=0", "gzip"));
    try std.testing.expect(!accepts("gzip;q=0.0", "gzip"));
    try std.testing.expect(!accepts("", "gzip"));
    try std.testing.expect(accepts("GZIP", "gzip"));
}

test "static_encoding: pick prefers gzip then br then zstd" {
    try std.testing.expectEqual(Encoding.gzip, pick("br, gzip"));
    try std.testing.expectEqual(Encoding.br, pick("br, zstd"));
    try std.testing.expectEqual(Encoding.zstd, pick("zstd"));
    try std.testing.expectEqual(Encoding.identity, pick("deflate"));
    try std.testing.expectEqual(Encoding.identity, pick("gzip;q=0"));
}

test "static_encoding: suffix and coding mapping" {
    try std.testing.expectEqualStrings(".gz", suffix(.gzip));
    try std.testing.expectEqualStrings(".br", suffix(.br));
    try std.testing.expectEqualStrings(".zst", suffix(.zstd));
    try std.testing.expectEqualStrings("gzip", coding(.gzip));
    try std.testing.expectEqualStrings("", coding(.identity));
}
