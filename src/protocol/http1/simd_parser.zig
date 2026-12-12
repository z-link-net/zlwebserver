//! HTTP/1 头部边界的 SIMD 搜索。
const std = @import("std");

/// C 层极致特化：SIMD @Vector 搜索 \r\n\r\n 头部边界
/// 使用 32 字节 SIMD 向量批量比较查找 \r 字符，缩小搜索范围后做标量精确匹配
pub const SimdParser = struct {
    /// 使用 SIMD 向量化搜索查找 HTTP 头部结束位置 (\r\n\r\n)
    /// 每次处理 32 字节，先粗筛含 \r 的块，再标量精确匹配
    /// 返回头部结束后的偏移量（即 body 起始位置），未找到返回 null
    /// 查找 \r\n\r\n 的起始偏移（即首个 \r 所在索引），未找到返回 null
    /// 使用标准库向量加速模式匹配，消除逐行单字符 \r 伪命中的标量循环回退
    pub fn findHeaderDelim(data: []const u8) ?usize {
        if (data.len < 4) return null;
        return std.mem.indexOf(u8, data, "\r\n\r\n");
    }

    /// 使用 SIMD 向量化搜索查找 HTTP 头部结束位置 (\r\n\r\n)
    /// 返回头部结束后的偏移量（即 body 起始位置），未找到返回 null
    pub fn findHeaderEnd(data: []const u8) ?usize {
        if (findHeaderDelim(data)) |delim| {
            return delim + 4;
        }
        return null;
    }
};

test "simd_parser: simd parser findHeaderDelim and findHeaderEnd" {
    // 短头部 (< 32 bytes)
    const short_req = "GET / HTTP/1.1\r\n\r\n";
    try std.testing.expectEqual(@as(?usize, 14), SimdParser.findHeaderDelim(short_req));
    try std.testing.expectEqual(@as(?usize, 18), SimdParser.findHeaderEnd(short_req));

    // 跨 32 字节边界的长头部
    const long_req = "GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\nConnection: keep-alive\r\n\r\nhello";
    const expected_delim = std.mem.indexOf(u8, long_req, "\r\n\r\n").?;
    try std.testing.expectEqual(@as(?usize, expected_delim), SimdParser.findHeaderDelim(long_req));
    try std.testing.expectEqual(@as(?usize, expected_delim + 4), SimdParser.findHeaderEnd(long_req));

    // 无完整头部
    const incomplete = "GET / HTTP/1.1\r\nHost: test";
    try std.testing.expectEqual(@as(?usize, null), SimdParser.findHeaderDelim(incomplete));
    try std.testing.expectEqual(@as(?usize, null), SimdParser.findHeaderEnd(incomplete));
}
