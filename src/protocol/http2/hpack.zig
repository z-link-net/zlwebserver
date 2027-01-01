//! HPACK 头部压缩编解码。
const std = @import("std");
const huffman = @import("huffman.zig");

/// HPACK 解码器 (RFC 7541)
/// 负责 HTTP/2 头部块的解码，支持：
/// - 索引引用 (Indexed Header Field, §6.1)
/// - 字面值头部 (Literal Header Field, §6.2) — 含/不含索引
/// - 动态表更新 (Dynamic Table Size Update, §6.3)
/// - HPACK 整数解码 (§5.1)
/// - HPACK 字符串解码 (§5.2) — 含 Huffman 解码
/// HPACK 静态表 (RFC 7541 Appendix A)
/// 共 61 项，索引 0 保留
pub const static_table = [_]struct { name: []const u8, value: []const u8 }{
    .{ .name = "", .value = "" }, // [0] 保留（不使用）
    .{ .name = ":authority", .value = "" }, // [1]
    .{ .name = ":method", .value = "GET" }, // [2]
    .{ .name = ":method", .value = "POST" }, // [3]
    .{ .name = ":path", .value = "/" }, // [4]
    .{ .name = ":path", .value = "/index.html" }, // [5]
    .{ .name = ":scheme", .value = "http" }, // [6]
    .{ .name = ":scheme", .value = "https" }, // [7]
    .{ .name = ":status", .value = "200" }, // [8]
    .{ .name = ":status", .value = "204" }, // [9]
    .{ .name = ":status", .value = "206" }, // [10]
    .{ .name = ":status", .value = "304" }, // [11]
    .{ .name = ":status", .value = "400" }, // [12]
    .{ .name = ":status", .value = "404" }, // [13]
    .{ .name = ":status", .value = "500" }, // [14]
    .{ .name = "accept-charset", .value = "" }, // [15]
    .{ .name = "accept-encoding", .value = "gzip, deflate" }, // [16]
    .{ .name = "accept-language", .value = "" }, // [17]
    .{ .name = "accept-ranges", .value = "" }, // [18]
    .{ .name = "accept", .value = "" }, // [19]
    .{ .name = "access-control-allow-origin", .value = "" }, // [20]
    .{ .name = "age", .value = "" }, // [21]
    .{ .name = "allow", .value = "" }, // [22]
    .{ .name = "authorization", .value = "" }, // [23]
    .{ .name = "cache-control", .value = "" }, // [24]
    .{ .name = "content-disposition", .value = "" }, // [25]
    .{ .name = "content-encoding", .value = "" }, // [26]
    .{ .name = "content-language", .value = "" }, // [27]
    .{ .name = "content-length", .value = "" }, // [28]
    .{ .name = "content-location", .value = "" }, // [29]
    .{ .name = "content-range", .value = "" }, // [30]
    .{ .name = "content-type", .value = "" }, // [31]
    .{ .name = "cookie", .value = "" }, // [32]
    .{ .name = "date", .value = "" }, // [33]
    .{ .name = "etag", .value = "" }, // [34]
    .{ .name = "expect", .value = "" }, // [35]
    .{ .name = "expires", .value = "" }, // [36]
    .{ .name = "from", .value = "" }, // [37]
    .{ .name = "host", .value = "" }, // [38]
    .{ .name = "if-match", .value = "" }, // [39]
    .{ .name = "if-modified-since", .value = "" }, // [40]
    .{ .name = "if-none-match", .value = "" }, // [41]
    .{ .name = "if-range", .value = "" }, // [42]
    .{ .name = "if-unmodified-since", .value = "" }, // [43]
    .{ .name = "last-modified", .value = "" }, // [44]
    .{ .name = "link", .value = "" }, // [45]
    .{ .name = "location", .value = "" }, // [46]
    .{ .name = "max-forwards", .value = "" }, // [47]
    .{ .name = "proxy-authenticate", .value = "" }, // [48]
    .{ .name = "proxy-authorization", .value = "" }, // [49]
    .{ .name = "range", .value = "" }, // [50]
    .{ .name = "referer", .value = "" }, // [51]
    .{ .name = "refresh", .value = "" }, // [52]
    .{ .name = "retry-after", .value = "" }, // [53]
    .{ .name = "server", .value = "" }, // [54]
    .{ .name = "set-cookie", .value = "" }, // [55]
    .{ .name = "strict-transport-security", .value = "" }, // [56]
    .{ .name = "transfer-encoding", .value = "" }, // [57]
    .{ .name = "user-agent", .value = "" }, // [58]
    .{ .name = "vary", .value = "" }, // [59]
    .{ .name = "via", .value = "" }, // [60]
    .{ .name = "www-authenticate", .value = "" }, // [61]
};

/// 静态表条目数（含索引 0 保留项）
pub const STATIC_TABLE_SIZE: usize = 62; // 索引 0-61

/// HPACK 解码后的头部条目
pub const HeaderField = struct {
    name: []const u8,
    value: []const u8,
};

/// 查找静态表条目（索引 1-61）
fn getStatic(index: usize) ?HeaderField {
    if (index >= 1 and index < STATIC_TABLE_SIZE) {
        return .{
            .name = static_table[index].name,
            .value = static_table[index].value,
        };
    }
    return null;
}

/// 本地动态表上限（等价于本端通告的 SETTINGS_HEADER_TABLE_SIZE，默认 4096）。
/// RFC 7541 §4.2：对端的 §6.3 大小更新指令不得超出此值，否则视为连接级 COMPRESSION_ERROR。
pub const max_table_size: usize = 4096;

/// HPACK 解码上下文（含动态表）。
/// 动态表是【连接级】状态（RFC 7541 §2.3.2）：须在整条连接的多个 header 块之间保持。
/// 因此 Decoder 实例由 RequestContext 持有并复用（见 session.dispatchHeaderBlock 惰性创建），
/// 而非每请求新建——旧实现每块新建空表，真实客户端在第 2 个请求用动态索引引用其编码器
/// 插入的条目时会解析失败并触发 GOAWAY，误拆合法长连接。
/// 表条目 name/value 为 conn_gpa(allocator) 上的 owned 副本（淘汰/连接关闭即释放）；
/// 解码输出与 Huffman 临时串走 per-request scratch（arena，随请求 reset 释放）。
pub const Decoder = struct {
    /// 动态表（固定 64 项 ring buffer，逻辑索引 0 = 最新条目）
    dyn_entries: [64]HeaderField = undefined,
    /// 逻辑索引 0 所在物理槽；逻辑索引 i 位于 (dyn_head + i) % 64
    dyn_head: usize = 0,
    dyn_count: usize = 0,
    dyn_max_size: usize = max_table_size,
    dyn_current_size: usize = 0,
    /// 连接级分配器：动态表 owned 副本（淘汰即释放）
    allocator: std.mem.Allocator,
    /// 每请求 scratch 分配器：Huffman 输出 + 动态查表结果拷贝（默认同 allocator，便于单测）
    scratch: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator) Decoder {
        return .{ .allocator = allocator, .scratch = allocator };
    }

    /// 每个 header 块解码前设置本次请求的 scratch（真实连接传 per-request arena）。
    pub fn beginRequest(self: *Decoder, scratch: std.mem.Allocator) void {
        self.scratch = scratch;
    }

    /// owned 副本：空串不分配（返回入参静态空串），避免 arena.free 对 0 长度断言。
    fn own(self: *Decoder, s: []const u8) ![]const u8 {
        if (s.len == 0) return s;
        return self.allocator.dupe(u8, s);
    }

    fn release(self: *Decoder, s: []const u8) void {
        if (s.len > 0) self.allocator.free(s);
    }

    inline fn dynCap(self: *const Decoder) usize {
        return self.dyn_entries.len;
    }

    inline fn dynPhys(self: *const Decoder, logical: usize) usize {
        return (self.dyn_head + logical) & (self.dynCap() - 1);
    }

    inline fn dynTail(self: *const Decoder) HeaderField {
        return self.dyn_entries[self.dynPhys(self.dyn_count - 1)];
    }

    fn evictDynTail(self: *Decoder) void {
        const tail = self.dynTail();
        self.release(tail.name);
        self.release(tail.value);
        self.dyn_current_size -= entrySize(tail.name, tail.value);
        self.dyn_count -= 1;
    }

    /// 释放动态表全部 owned 条目（连接关闭 / 超上限清空时调用）。
    pub fn reset(self: *Decoder) void {
        for (0..self.dyn_count) |i| {
            const e = self.dyn_entries[self.dynPhys(i)];
            self.release(e.name);
            self.release(e.value);
        }
        self.dyn_count = 0;
        self.dyn_current_size = 0;
        self.dyn_head = 0;
    }

    /// 查找动态表条目（索引从 62 开始）
    fn getDynamic(self: *const Decoder, index: usize) ?HeaderField {
        const dyn_index = index -| STATIC_TABLE_SIZE;
        if (dyn_index < self.dyn_count) {
            return self.dyn_entries[self.dynPhys(dyn_index)];
        }
        return null;
    }

    /// 计算动态表条目占用的字节数 (RFC 7541 §4.2)
    /// 条目大小 = name.len + value.len + 32 (开销：条目指针+引用计数等)
    fn entrySize(name: []const u8, value: []const u8) usize {
        return name.len + value.len + 32;
    }

    /// 向动态表添加条目 (RFC 7541 §4.2)
    /// 插入头部，按字节容量淘汰尾部条目直到有足够空间
    fn addToDynamic(self: *Decoder, name: []const u8, value: []const u8) void {
        const new_entry_size = entrySize(name, value);

        // 如果新条目本身超过 max_size，清空整个表（RFC 7541 §4.4）并释放 owned 副本
        if (new_entry_size > self.dyn_max_size) {
            self.reset();
            return;
        }

        // 按字节容量淘汰尾部条目（释放其 owned 副本），直到有足够空间插入新条目
        while (self.dyn_count > 0 and self.dyn_current_size + new_entry_size > self.dyn_max_size) {
            self.evictDynTail();
        }

        // 条目数硬上限保护（固定数组大小）
        if (self.dyn_count >= self.dynCap()) {
            self.evictDynTail();
        }

        // 存 owned 副本（不引用 block/scratch，保证跨请求有效）；分配失败则跳过插入（OOM 降级）
        const owned_name = self.own(name) catch return;
        const owned_value = self.own(value) catch {
            self.release(owned_name);
            return;
        };

        // 新条目插入逻辑头部（仅移动 head 指针，不搬移既有条目）
        self.dyn_head = (self.dyn_head + self.dynCap() - 1) & (self.dynCap() - 1);
        self.dyn_entries[self.dyn_head] = .{ .name = owned_name, .value = owned_value };
        self.dyn_count += 1;
        self.dyn_current_size += new_entry_size;
    }

    /// 解码 HPACK 整数 (RFC 7541 §5.1)
    /// 返回解码后的整数值和消耗的字节数
    pub fn decodeInt(buf: []const u8, prefix_bits: u3) !struct { value: u64, consumed: usize } {
        if (buf.len == 0) return error.HpackIncomplete;

        const max_first: u8 = @as(u8, (@as(u8, 1) << prefix_bits) - 1);
        var value: u64 = buf[0] & max_first;
        var pos: usize = 1;

        if (value < max_first) {
            return .{ .value = value, .consumed = pos };
        }

        // 多字节编码（使用 usize 计数，避免 u6 自增回绕）。
        var shift: usize = 0;
        while (pos < buf.len) {
            if (shift >= 64) return error.HpackIntegerOverflow;
            const byte = buf[pos];
            pos += 1;
            const chunk: u64 = byte & 0x7F;
            if (shift == 63 and chunk > 1) return error.HpackIntegerOverflow;
            const part: u64 = chunk << @intCast(shift);
            value = std.math.add(u64, value, part) catch return error.HpackIntegerOverflow;

            if ((byte & 0x80) == 0) {
                return .{ .value = value, .consumed = pos };
            }
            shift += 7;
            if (shift >= 64) return error.HpackIntegerOverflow;
        }

        return error.HpackIncomplete;
    }

    /// 解码 HPACK 字符串 (RFC 7541 §5.2)
    /// 返回解码后的字符串和消耗的字节数
    /// 优化：非 Huffman 字符串直接返回对输入缓冲区的零拷贝引用
    fn decodeString(self: *Decoder, buf: []const u8) !struct { str: []const u8, consumed: usize } {
        if (buf.len == 0) return error.HpackIncomplete;

        const huffman_encoded = (buf[0] & 0x80) != 0;
        const len_result = try decodeInt(buf, 7);
        if (len_result.value > buf.len) return error.HpackIncomplete;
        const str_len: usize = @intCast(len_result.value);
        const data_start = len_result.consumed;
        if (data_start > buf.len or str_len > buf.len - data_start) return error.HpackIncomplete;

        const str_data = buf[data_start .. data_start + str_len];

        if (huffman_encoded) {
            // Huffman 解码：必须分配内存
            const decoded_len = try huffman.decodedLen(str_data);
            const dest = try self.scratch.alloc(u8, decoded_len);
            const actual_len = try huffman.decode(str_data, dest);
            return .{ .str = dest[0..actual_len], .consumed = data_start + str_len };
        } else {
            // 非 Huffman：零拷贝返回对输入缓冲区的引用
            // HPACK 块在 rx_buffer 中，请求处理期间不会被释放
            return .{ .str = str_data, .consumed = data_start + str_len };
        }
    }

    /// 解码 HPACK 头部块 (RFC 7541 §6)
    /// 返回解码后的头部列表
    pub fn decode(self: *Decoder, block: []const u8, headers: []HeaderField) !usize {
        var pos: usize = 0;
        var header_count: usize = 0;
        var saw_field = false;

        while (pos < block.len) {
            const b = block[pos];
            if (b & 0x80 != 0) {
                // §6.1 索引头部字段
                const r = try decodeIndexedField(self, block, pos, headers, header_count);
                pos = r.pos;
                header_count = r.header_count;
                saw_field = true;
            } else if (b & 0x40 != 0) {
                // §6.2.1 带增量索引的字面值头部字段
                const r = try decodeLiteralIncremental(self, block, pos, headers, header_count);
                pos = r.pos;
                header_count = r.header_count;
                saw_field = true;
            } else if (b & 0x20 != 0) {
                // §6.3 动态表大小更新：RFC 7541 §4.2 仅允许出现在 header block 开头
                if (saw_field) return error.HpackInvalidTableUpdate;
                pos = try decodeTableSizeUpdate(self, block, pos);
            } else {
                // §6.2.2/§6.2.3 不带索引/永不索引的字面值头部字段
                const r = try decodeLiteralNoIndex(self, block, pos, headers, header_count);
                pos = r.pos;
                header_count = r.header_count;
                saw_field = true;
            }
        }

        return header_count;
    }

    /// 单条头部表示解码后的偏移与计数。
    const FieldResult = struct {
        pos: usize,
        header_count: usize,
    };

    /// §6.1 索引头部字段（1xxxxxxx）。
    fn decodeIndexedField(self: *Decoder, block: []const u8, start: usize, headers: []HeaderField, count: usize) !FieldResult {
        var pos = start;
        var header_count = count;

        const idx_result = try decodeInt(block[pos..], 7);
        const idx: usize = @intCast(idx_result.value);
        pos += idx_result.consumed;

        if (idx == 0) return error.HpackInvalidIndex;

        if (idx < STATIC_TABLE_SIZE) {
            // 静态表
            if (header_count >= headers.len) return error.HpackTooManyHeaders;
            headers[header_count] = getStatic(idx).?;
            header_count += 1;
        } else {
            // 动态表：拷贝到 scratch（本块后续插入可能淘汰该条目，避免输出悬垂）
            if (self.getDynamic(idx)) |entry| {
                if (header_count >= headers.len) return error.HpackTooManyHeaders;
                headers[header_count] = .{
                    .name = try self.scratch.dupe(u8, entry.name),
                    .value = try self.scratch.dupe(u8, entry.value),
                };
                header_count += 1;
            } else {
                return error.HpackInvalidIndex;
            }
        }
        return .{ .pos = pos, .header_count = header_count };
    }

    /// §6.2.1 带增量索引的字面值头部字段（01xxxxxx）。
    fn decodeLiteralIncremental(self: *Decoder, block: []const u8, start: usize, headers: []HeaderField, count: usize) !FieldResult {
        var pos = start;
        var header_count = count;

        const idx_result = try decodeInt(block[pos..], 6);
        const name_idx: usize = @intCast(idx_result.value);
        pos += idx_result.consumed;

        var name: []const u8 = undefined;
        var value: []const u8 = undefined;

        if (name_idx == 0) {
            // 名称也在头部块中
            const name_result = try self.decodeString(block[pos..]);
            name = name_result.str;
            pos += name_result.consumed;
        } else if (name_idx < STATIC_TABLE_SIZE) {
            name = getStatic(name_idx).?.name;
        } else {
            if (self.getDynamic(name_idx)) |entry| {
                name = try self.scratch.dupe(u8, entry.name);
            } else {
                return error.HpackInvalidIndex;
            }
        }

        const value_result = try self.decodeString(block[pos..]);
        value = value_result.str;
        pos += value_result.consumed;

        if (header_count >= headers.len) return error.HpackTooManyHeaders;
        headers[header_count] = .{ .name = name, .value = value };
        header_count += 1;

        // 添加到动态表
        self.addToDynamic(name, value);
        return .{ .pos = pos, .header_count = header_count };
    }

    /// §6.3 动态表大小更新（001xxxxx）。
    fn decodeTableSizeUpdate(self: *Decoder, block: []const u8, start: usize) !usize {
        var pos = start;

        const size_result = try decodeInt(block[pos..], 5);
        const new_max: usize = @intCast(size_result.value);
        pos += size_result.consumed;
        // RFC 7541 §4.2：对端不得把动态表设得大于本端 SETTINGS_HEADER_TABLE_SIZE。
        // 超限 → 连接级 COMPRESSION_ERROR（防内存 DoS：恶意超大 size update + 灌注插入）。
        if (new_max > max_table_size) return error.HpackTableSize;
        self.dyn_max_size = new_max;
        // 缩小：立即淘汰超额尾部并释放 owned 副本。
        while (self.dyn_count > 0 and self.dyn_current_size > self.dyn_max_size) {
            self.evictDynTail();
        }
        return pos;
    }

    /// §6.2.2/§6.2.3 不带索引/永不索引的字面值头部字段（0000xxxx / 0001xxxx）。
    fn decodeLiteralNoIndex(self: *Decoder, block: []const u8, start: usize, headers: []HeaderField, count: usize) !FieldResult {
        var pos = start;
        var header_count = count;

        const idx_result = try decodeInt(block[pos..], 4);
        const name_idx: usize = @intCast(idx_result.value);
        pos += idx_result.consumed;

        var name: []const u8 = undefined;
        var value: []const u8 = undefined;

        if (name_idx == 0) {
            const name_result = try self.decodeString(block[pos..]);
            name = name_result.str;
            pos += name_result.consumed;
        } else if (name_idx < STATIC_TABLE_SIZE) {
            name = getStatic(name_idx).?.name;
        } else {
            if (self.getDynamic(name_idx)) |entry| {
                name = try self.scratch.dupe(u8, entry.name);
            } else {
                return error.HpackInvalidIndex;
            }
        }

        const value_result = try self.decodeString(block[pos..]);
        value = value_result.str;
        pos += value_result.consumed;

        if (header_count >= headers.len) return error.HpackTooManyHeaders;
        headers[header_count] = .{ .name = name, .value = value };
        header_count += 1;
        // 不添加到动态表
        return .{ .pos = pos, .header_count = header_count };
    }
};

/// 便捷函数：从 HPACK 头部块中提取伪头 :path 和 :method
/// 返回 path 和 method 的值（如果找到）
pub fn extractPseudoHeaders(
    allocator: std.mem.Allocator,
    block: []const u8,
) !struct { path: []const u8, method: []const u8 } {
    var decoder = Decoder.init(allocator);
    var headers: [64]HeaderField = undefined;
    const count = try decoder.decode(block, &headers);

    var path: []const u8 = "/";
    var method: []const u8 = "GET";

    for (headers[0..count]) |h| {
        if (std.mem.eql(u8, h.name, ":path")) {
            path = h.value;
        } else if (std.mem.eql(u8, h.name, ":method")) {
            method = h.value;
        }
    }

    return .{ .path = path, .method = method };
}

// ============================================================================
// 单元测试
// ============================================================================

test "HPACK decode indexed header: GET /" {
    // 0x82 = :method GET（索引 2）
    // 0x84 = :path /（索引 4）
    // 0x86 = :scheme http（索引 6）
    const block = [_]u8{ 0x82, 0x84, 0x86 };
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var decoder = Decoder.init(arena.allocator());
    var headers: [16]HeaderField = undefined;
    const count = try decoder.decode(&block, &headers);
    try std.testing.expectEqual(@as(usize, 3), count);
    try std.testing.expectEqualStrings(":method", headers[0].name);
    try std.testing.expectEqualStrings("GET", headers[0].value);
    try std.testing.expectEqualStrings(":path", headers[1].name);
    try std.testing.expectEqualStrings("/", headers[1].value);
}

test "HPACK decode indexed header: POST" {
    // 0x83 = :method POST（索引 3）
    const block = [_]u8{0x83};
    var decoder = Decoder.init(std.testing.allocator);
    var headers: [16]HeaderField = undefined;
    const count = try decoder.decode(&block, &headers);
    try std.testing.expectEqual(@as(usize, 1), count);
    try std.testing.expectEqualStrings(":method", headers[0].name);
    try std.testing.expectEqualStrings("POST", headers[0].value);
}

test "HPACK decode literal header: :path /api/status" {
    // 0x44 = :path 采用增量索引，name 索引 4（:path）
    // 0x0b = 字面值字符串，长度 11，不使用 Huffman
    // "/api/status"
    const block = [_]u8{ 0x44, 0x0b, '/', 'a', 'p', 'i', '/', 's', 't', 'a', 't', 'u', 's' };
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var decoder = Decoder.init(arena.allocator());
    var headers: [16]HeaderField = undefined;
    const count = try decoder.decode(&block, &headers);
    try std.testing.expectEqual(@as(usize, 1), count);
    try std.testing.expectEqualStrings(":path", headers[0].name);
    try std.testing.expectEqualStrings("/api/status", headers[0].value);
}

test "HPACK decode literal header with Huffman: /api/status" {
    const block = [_]u8{ 0x44, 0x88, 0x60, 0x75, 0x99, 0x84, 0x24, 0x69, 0xb5, 0x1f };
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var decoder = Decoder.init(arena.allocator());
    var headers: [16]HeaderField = undefined;
    const count = try decoder.decode(&block, &headers);
    try std.testing.expectEqual(@as(usize, 1), count);
    try std.testing.expectEqualStrings(":path", headers[0].name);
    try std.testing.expectEqualStrings("/api/status", headers[0].value);
}

test "hpack: HPACK extractPseudoHeaders /api/status" {
    // 0x82 = :method GET
    // 0x44 0x0b "/api/status" = :path /api/status（字面值，增量索引）
    const block = [_]u8{ 0x82, 0x44, 0x0b, '/', 'a', 'p', 'i', '/', 's', 't', 'a', 't', 'u', 's' };
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const result = try extractPseudoHeaders(arena.allocator(), &block);
    try std.testing.expectEqualStrings("GET", result.method);
    try std.testing.expectEqualStrings("/api/status", result.path);
}

test "hpack: HPACK decode full request headers" {
    // 模拟 curl 发送的 HTTP/2 请求头部块
    // 0x82 = :method GET
    // 0x84 = :path /
    // 0x87 = :scheme https
    // 0x41 0x0e "127.0.0.1:8443" = :authority（字面值，增量索引，name 索引 1，len=14）
    const block = [_]u8{
        0x82, 0x84, 0x87,
        0x41, 0x0e, '1',
        '2',  '7',  '.',
        '0',  '.',  '0',
        '.',  '1',  ':',
        '8',  '4',  '4',
        '3',
    };
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var decoder = Decoder.init(arena.allocator());
    var headers: [16]HeaderField = undefined;
    const count = try decoder.decode(&block, &headers);
    try std.testing.expectEqual(@as(usize, 4), count);
    try std.testing.expectEqualStrings(":authority", headers[3].name);
    try std.testing.expectEqualStrings("127.0.0.1:8443", headers[3].value);
}

test "hpack: HPACK decodeInt single byte" {
    const buf = [_]u8{0x0A};
    const result = try Decoder.decodeInt(&buf, 5);
    try std.testing.expectEqual(@as(u64, 0x0A), result.value);
    try std.testing.expectEqual(@as(usize, 1), result.consumed);
}

test "hpack: HPACK decodeInt multi byte" {
    // 3 位前缀，最大值 = 7
    // 首字节 = 0x07（7），续字节：0x1E（30 → 值 = 7 + 30 = 37）
    const buf = [_]u8{ 0x07, 0x1E };
    const result = try Decoder.decodeInt(&buf, 3);
    try std.testing.expectEqual(@as(u64, 37), result.value);
    try std.testing.expectEqual(@as(usize, 2), result.consumed);
}

test "hpack: HPACK dynamic table byte-size eviction" {
    // 测试 RFC 7541 §4.2 字节容量淘汰
    // 默认 max_size=4096，条目开销=32字节
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var decoder = Decoder.init(arena.allocator());

    // 添加一个大条目（name=100字节 + value=100字节 + 32开销 = 232字节）
    const big_name = [_]u8{'X'} ** 100;
    const big_value = [_]u8{'Y'} ** 100;

    // 添加 20 个条目：20 × 232 = 4640 > 4096，应该淘汰尾部
    var i: usize = 0;
    while (i < 20) : (i += 1) {
        decoder.addToDynamic(&big_name, &big_value);
    }

    // 验证 dyn_current_size 不超过 dyn_max_size
    try std.testing.expect(decoder.dyn_current_size <= decoder.dyn_max_size);
    // 4096 / 232 ≈ 17.6，所以最多保留 17 个条目
    try std.testing.expect(decoder.dyn_count <= 18);
    try std.testing.expect(decoder.dyn_count > 0);
}

test "hpack: HPACK dynamic table oversized entry clears table" {
    // RFC 7541 §4.4: 条目大小超过 max_size 时清空整个表
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var decoder = Decoder.init(arena.allocator());

    // 先添加一个小条目
    decoder.addToDynamic("x-key", "val");
    try std.testing.expectEqual(@as(usize, 1), decoder.dyn_count);

    // 添加一个超大条目（5000字节 > 4096 max_size）
    const huge_name = [_]u8{'Z'} ** 2500;
    const huge_value = [_]u8{'W'} ** 2500;
    decoder.addToDynamic(&huge_name, &huge_value);

    // 表应被清空
    try std.testing.expectEqual(@as(usize, 0), decoder.dyn_count);
    try std.testing.expectEqual(@as(usize, 0), decoder.dyn_current_size);
}

// ============================================================================
// 2026-10-27 评估修复回归测试
// ============================================================================
test "hpack: HPACK dynamic table persists across header blocks (connection-scoped)" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var dec = Decoder.init(arena.allocator());

    // 块1：§6.2.1 字面量 + 增量索引，插入自定义头 → 动态表 top = (x-custom, abc)
    // 0x40=增量索引（新 name），0x08 长度 "x-custom"，0x03 长度 "abc"
    const b1 = [_]u8{ 0x40, 0x08, 'x', '-', 'c', 'u', 's', 't', 'o', 'm', 0x03, 'a', 'b', 'c' };
    var h1: [8]HeaderField = undefined;
    const n1 = try dec.decode(&b1, &h1);
    try std.testing.expectEqual(@as(usize, 1), n1);
    try std.testing.expectEqualStrings("x-custom", h1[0].name);

    // 块2：§6.1 索引引用动态表条目 62(=STATIC_TABLE_SIZE)。若表未跨块保持 → HpackInvalidIndex。
    const b2 = [_]u8{0xBE}; // 1_0111110 → index 62
    var h2: [8]HeaderField = undefined;
    const n2 = try dec.decode(&b2, &h2);
    try std.testing.expectEqual(@as(usize, 1), n2);
    try std.testing.expectEqualStrings("x-custom", h2[0].name);
    try std.testing.expectEqualStrings("abc", h2[0].value);
    dec.reset();
}

test "hpack: HPACK size update beyond max_table_size is rejected (mem-DoS guard)" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var dec = Decoder.init(arena.allocator());
    // §6.3 size update 编码值 5000 > 4096(本地 SETTINGS_HEADER_TABLE_SIZE)
    const block = [_]u8{ 0x3F, 0xE9, 0x26 };
    var hs: [8]HeaderField = undefined;
    try std.testing.expectError(error.HpackTableSize, dec.decode(&block, &hs));
}

test "hpack: HPACK size update within limit shrinks and evicts" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var dec = Decoder.init(arena.allocator());
    // 插入若干条目后再缩小表，确认不越界且 current_size<=max
    const b1 = [_]u8{ 0x40, 0x03, 'a', 'b', 'c', 0x03, 'x', 'y', 'z' };
    var h1: [8]HeaderField = undefined;
    _ = try dec.decode(&b1, &h1);
    const shrink = [_]u8{0x20 | 0x10}; // 001 prefix, value=16 (≤4096)
    var h2: [8]HeaderField = undefined;
    _ = try dec.decode(&shrink, &h2);
    try std.testing.expect(dec.dyn_max_size <= max_table_size);
    try std.testing.expect(dec.dyn_current_size <= dec.dyn_max_size);
    dec.reset();
}

test "hpack: dynamic table size update only allowed at block start" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var dec = Decoder.init(arena.allocator());
    var headers: [8]HeaderField = undefined;

    try std.testing.expectEqual(@as(usize, 1), try dec.decode(&[_]u8{ 0x20, 0x82 }, &headers));
    try std.testing.expectError(error.HpackInvalidTableUpdate, dec.decode(&[_]u8{ 0x82, 0x20 }, &headers));
}

test "hpack: dynamic ring table wrap preserves logical index order" {
    const testing = std.testing;
    var dec = Decoder.init(testing.allocator);
    defer dec.reset();

    var name_buf: [16]u8 = undefined;
    var value_buf: [16]u8 = undefined;
    for (0..100) |i| {
        const name = try std.fmt.bufPrint(&name_buf, "n{d}", .{i});
        const value = try std.fmt.bufPrint(&value_buf, "v{d}", .{i});
        dec.addToDynamic(name, value);
        try testing.expect(dec.dyn_count <= 64);
        try testing.expect(dec.dyn_current_size <= dec.dyn_max_size);
    }
    try testing.expectEqual(@as(usize, 64), dec.dyn_count);

    // 逻辑索引 0 是最新插入（99），索引 i 是 99-i。
    for (0..dec.dyn_count) |i| {
        const entry = dec.getDynamic(STATIC_TABLE_SIZE + i) orelse return error.TestUnexpectedResult;
        const expected_idx = 99 - i;
        const expected_name = try std.fmt.bufPrint(&name_buf, "n{d}", .{expected_idx});
        const expected_value = try std.fmt.bufPrint(&value_buf, "v{d}", .{expected_idx});
        try testing.expectEqualStrings(expected_name, entry.name);
        try testing.expectEqualStrings(expected_value, entry.value);
    }
}

test "hpack: decoded dynamic header survives later eviction in same block" {
    const testing = std.testing;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var dec = Decoder.init(testing.allocator);
    defer dec.reset();
    dec.beginRequest(arena.allocator());
    dec.dyn_max_size = 128;
    dec.addToDynamic("x-a", "old-value"); // 3+9+32 = 44B

    var block: [256]u8 = undefined;
    var p: usize = 0;
    // indexed dynamic entry 62
    block[p] = 0x80 | 62;
    p += 1;
    // literal incremental, name_idx=0, raw name/value
    block[p] = 0x40;
    p += 1;
    const new_name = "x-big-header";
    const new_value = "v" ** 64;
    block[p] = @intCast(new_name.len);
    p += 1;
    @memcpy(block[p .. p + new_name.len], new_name);
    p += new_name.len;
    block[p] = @intCast(new_value.len);
    p += 1;
    @memcpy(block[p .. p + new_value.len], new_value);
    p += new_value.len;

    var headers: [8]HeaderField = undefined;
    const count = try dec.decode(block[0..p], &headers);
    try testing.expectEqual(@as(usize, 2), count);
    try testing.expectEqualStrings("x-a", headers[0].name);
    try testing.expectEqualStrings("old-value", headers[0].value);
    try testing.expectEqualStrings(new_name, headers[1].name);
    try testing.expectEqualStrings(new_value, headers[1].value);
    // 新条目 12+64+32=108B 超过 128-44，旧条目被淘汰；旧 header 输出必须仍有效
    try testing.expectEqualStrings(new_name, dec.getDynamic(62).?.name);
    try testing.expectEqual(@as(usize, 1), dec.dyn_count);
}
