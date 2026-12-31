//! 代理缓存：每 Worker 有界内存 LRU（无跨核锁）。
// ============================================================================
// 设计约束：
// - 仅缓存 GET 200 且带 Content-Length 的响应；带 Transfer-Encoding/Set-Cookie/
//   Cache-Control no-store|private|no-cache、或 Vary 含 Accept-Encoding 之外字段
//   的响应一律不缓存；
// - 键 = 表代际 + location 索引 + 方法 + Host + 路径/查询 + Accept-Encoding；
// - 响应字节在 resp_ops 之后捕获（与下游实际收到的表示一致），存入缓存前拷贝，
//   与请求 arena 生命周期解耦；
// - 命中时重建响应头（剔除旧 Connection/Age，补 Age 与正确 Connection），正文
//   拷贝进请求 arena 后经 tx_file_data 流式发送；
// - 带鉴权绑定的 location 不缓存，避免跨用户内容泄漏。
// ============================================================================
const std = @import("std");
const ctx_mod = @import("../pipeline/context.zig");
const time_util = @import("../utils/time.zig");

pub const max_entries: usize = 256; // allow-hardcoded: 单 Worker 缓存条目上限
pub const max_total_bytes: usize = 8 * 1024 * 1024; // allow-hardcoded: 单 Worker 缓存正文总上限
pub const max_entry_bytes: usize = 512 * 1024; // allow-hardcoded: 单条缓存响应上限
pub const max_key_len: usize = 1024; // allow-hardcoded: 缓存键长度上限
const max_cache_control_len: usize = 256; // allow-hardcoded: Cache-Control 扫描上限

const Entry = struct {
    key: []u8,
    key_hash: u64,
    response: []u8,
    stored_ms: i64,
    expires_ms: i64,
    prev: ?*Entry = null,
    next: ?*Entry = null,
};

/// 每 Worker 独占的有界 LRU 缓存；仅 worker 线程访问，无需锁。
pub const WorkerCache = struct {
    allocator: std.mem.Allocator,
    head: ?*Entry = null,
    tail: ?*Entry = null,
    count: usize = 0,
    bytes: usize = 0,
    hits: u64 = 0,
    misses: u64 = 0,

    /// 创建缓存实例（失败返回 error.OutOfMemory，由调用方降级为不缓存）。
    pub fn init(allocator: std.mem.Allocator) !*WorkerCache {
        const self = try allocator.create(WorkerCache);
        self.* = .{ .allocator = allocator };
        return self;
    }

    /// 释放全部缓存条目与实例。
    pub fn deinit(self: *WorkerCache) void {
        var cur = self.head;
        while (cur) |e| {
            const nxt = e.next;
            self.destroyEntry(e);
            cur = nxt;
        }
        self.allocator.destroy(self);
    }

    fn destroyEntry(self: *WorkerCache, e: *Entry) void {
        self.allocator.free(e.key);
        self.allocator.free(e.response);
        self.allocator.destroy(e);
    }

    fn unlink(self: *WorkerCache, e: *Entry) void {
        if (e.prev) |p| p.next = e.next else self.head = e.next;
        if (e.next) |n| n.prev = e.prev else self.tail = e.prev;
        e.prev = null;
        e.next = null;
    }

    fn pushFront(self: *WorkerCache, e: *Entry) void {
        e.prev = null;
        e.next = self.head;
        if (self.head) |h| h.prev = e else self.tail = e;
        self.head = e;
    }

    fn removeEntry(self: *WorkerCache, e: *Entry) void {
        self.unlink(e);
        if (self.count > 0) self.count -= 1;
        self.bytes -|= e.response.len;
        self.destroyEntry(e);
    }

    /// 查询缓存；过期条目就地淘汰；命中后移动到 LRU 头部。
    pub fn lookup(self: *WorkerCache, key: []const u8, now_ms: i64) ?*const Entry {
        const h = std.hash.Wyhash.hash(0, key);
        var cur = self.head;
        while (cur) |e| {
            const nxt = e.next;
            if (e.expires_ms <= now_ms) {
                self.removeEntry(e);
                cur = nxt;
                continue;
            }
            if (e.key_hash == h and std.mem.eql(u8, e.key, key)) {
                self.unlink(e);
                self.pushFront(e);
                self.hits += 1;
                return e;
            }
            cur = nxt;
        }
        self.misses += 1;
        return null;
    }

    fn evictToFit(self: *WorkerCache, need_bytes: usize) void {
        while (self.tail) |t| {
            if (self.count < max_entries and self.bytes + need_bytes <= max_total_bytes) break;
            self.removeEntry(t);
        }
    }

    /// 写入缓存（覆盖同键旧条目）；超限或分配失败静默跳过，不影响请求路径。
    pub fn put(self: *WorkerCache, key: []const u8, response: []const u8, ttl_secs: u32, now_ms: i64) void {
        if (ttl_secs == 0 or response.len == 0 or response.len > max_entry_bytes) return;
        const key_copy = self.allocator.dupe(u8, key) catch return;
        const resp_copy = self.allocator.dupe(u8, response) catch {
            self.allocator.free(key_copy);
            return;
        };
        const e = self.allocator.create(Entry) catch {
            self.allocator.free(key_copy);
            self.allocator.free(resp_copy);
            return;
        };
        // 替换同键旧条目。
        var cur = self.head;
        while (cur) |old| {
            const nxt = old.next;
            if (std.mem.eql(u8, old.key, key)) self.removeEntry(old);
            cur = nxt;
        }
        self.evictToFit(resp_copy.len);
        e.* = .{
            .key = key_copy,
            .key_hash = std.hash.Wyhash.hash(0, key_copy),
            .response = resp_copy,
            .stored_ms = now_ms,
            .expires_ms = now_ms + @as(i64, ttl_secs) * @as(i64, std.time.ms_per_s),
        };
        self.pushFront(e);
        self.count += 1;
        self.bytes += resp_copy.len;
    }

    /// 清空全部缓存（热加载换代/测试用）。
    pub fn clear(self: *WorkerCache) void {
        while (self.head) |e| self.removeEntry(e);
    }
};

/// 构造缓存键（含表代际与 location 身份）；超长返回 null。
pub fn buildKey(
    buf: *[max_key_len]u8,
    table_gen: u64,
    location_idx: u16,
    method: []const u8,
    host: []const u8,
    target: []const u8,
    accept_encoding: []const u8,
) ?[]const u8 {
    return std.fmt.bufPrint(buf, "g{d}|l{d}|{s}|{s}|{s}|{s}", .{
        table_gen, location_idx, method, host, target, accept_encoding,
    }) catch null;
}

/// 从 location 的响应头判定是否可缓存（Cache-Control / Vary 约束）。
fn headersAllowCache(head: []const u8) bool {
    var lines = std.mem.splitSequence(u8, head, "\r\n");
    const status_line = lines.next() orelse return false;
    if (!std.mem.startsWith(u8, status_line, "HTTP/1.1 200 ") and !std.mem.startsWith(u8, status_line, "HTTP/1.0 200 ")) return false;
    var has_len = false;
    while (lines.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (std.ascii.eqlIgnoreCase(name, "content-length")) {
            if (std.fmt.parseUnsigned(usize, value, 10)) |_| {
                has_len = true;
            } else |_| {
                return false;
            }
        } else if (std.ascii.eqlIgnoreCase(name, "transfer-encoding")) {
            return false;
        } else if (std.ascii.eqlIgnoreCase(name, "set-cookie")) {
            return false;
        } else if (std.ascii.eqlIgnoreCase(name, "cache-control")) {
            if (value.len > max_cache_control_len) return false;
            if (containsNoCacheDirective(value)) return false;
        } else if (std.ascii.eqlIgnoreCase(name, "vary")) {
            var it = std.mem.splitScalar(u8, value, ',');
            while (it.next()) |tok| {
                const tok_trim = std.mem.trim(u8, tok, " \t");
                if (tok_trim.len == 0) continue;
                if (std.ascii.eqlIgnoreCase(tok_trim, "*")) return false;
                if (std.ascii.eqlIgnoreCase(tok_trim, "accept-encoding")) continue;
                return false;
            }
        }
    }
    return has_len;
}

fn containsNoCacheDirective(value: []const u8) bool {
    var it = std.mem.splitScalar(u8, value, ',');
    while (it.next()) |raw| {
        const tok = std.mem.trim(u8, raw, " \t");
        if (tok.len == 0) continue;
        if (std.ascii.eqlIgnoreCase(tok, "no-store") or std.ascii.eqlIgnoreCase(tok, "private") or std.ascii.eqlIgnoreCase(tok, "no-cache")) return true;
        if (std.ascii.startsWithIgnoreCase(tok, "max-age=")) {
            const v = std.fmt.parseUnsigned(u32, tok["max-age=".len..], 10) catch return true;
            if (v == 0) return true;
        }
    }
    return false;
}

/// 提取 Cache-Control 的 max-age 上限（多条取最严格）；无 max-age 返回 null。
fn responseMaxAgeSeconds(head: []const u8) ?u32 {
    var result: ?u32 = null;
    var lines = std.mem.splitSequence(u8, head, "\r\n");
    _ = lines.next();
    while (lines.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        if (!std.ascii.eqlIgnoreCase(name, "cache-control")) continue;
        const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
        var it = std.mem.splitScalar(u8, value, ',');
        while (it.next()) |raw| {
            const tok = std.mem.trim(u8, raw, " \t");
            if (!std.ascii.startsWithIgnoreCase(tok, "max-age=")) continue;
            const v = std.fmt.parseUnsigned(u32, tok["max-age=".len..], 10) catch return 0;
            result = if (result) |cur| @min(cur, v) else v;
        }
    }
    return result;
}

fn parseContentLength(head: []const u8) ?usize {
    var lines = std.mem.splitSequence(u8, head, "\r\n");
    _ = lines.next();
    while (lines.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        if (!std.ascii.eqlIgnoreCase(name, "content-length")) continue;
        return std.fmt.parseUnsigned(usize, std.mem.trim(u8, line[colon + 1 ..], " \t"), 10) catch null;
    }
    return null;
}

/// 响应捕获器：累计经 resp_ops 后的完整 H1 响应，满足固定长度 200 时写入缓存。
pub const Capture = struct {
    cache: *WorkerCache,
    allocator: std.mem.Allocator,
    key: []const u8,
    ttl_secs: u32,
    buf: std.ArrayListUnmanaged(u8) = .empty,
    expected_total: usize = 0,
    active: bool = true,
    stored: bool = false,

    /// 为可缓存请求创建捕获器；不可缓存返回 null（不占用资源）。
    pub fn createFromCtx(allocator: std.mem.Allocator, cache: *WorkerCache, ctx: *const ctx_mod.RequestContext) ?*Capture {
        if (ctx.auth_present or ctx.cookie_present) return null;
        return createForRequest(allocator, cache, ctx.table_gen, ctx.location_idx, ctx.method, ctx.host, ctx.path, ctx.accept_encoding, ctx.cache_ttl_secs);
    }

    /// 按显式请求元数据创建捕获器（H2/H3 等无 ctx.cache_ttl 字段的协议使用）。
    pub fn createForRequest(
        allocator: std.mem.Allocator,
        cache: *WorkerCache,
        table_gen: u64,
        location_idx: u16,
        method: []const u8,
        host: []const u8,
        target: []const u8,
        accept_encoding: []const u8,
        ttl_secs: u32,
    ) ?*Capture {
        if (ttl_secs == 0 or location_idx == ctx_mod.no_location) return null;
        if (!std.mem.eql(u8, method, "GET")) return null;
        var key_buf: [max_key_len]u8 = undefined;
        const key = buildKey(&key_buf, table_gen, location_idx, method, host, target, accept_encoding) orelse return null;
        const cap = allocator.create(Capture) catch return null;
        cap.* = .{
            .cache = cache,
            .allocator = allocator,
            .key = allocator.dupe(u8, key) catch {
                allocator.destroy(cap);
                return null;
            },
            .ttl_secs = ttl_secs,
        };
        return cap;
    }

    fn deactivate(self: *Capture) void {
        self.active = false;
        self.buf.clearRetainingCapacity();
    }

    /// 显式销毁（供非 arena 分配所有者的 Link 回收路径使用）。
    pub fn destroy(self: *Capture) void {
        const alloc = self.allocator;
        self.buf.deinit(alloc);
        alloc.free(self.key);
        alloc.destroy(self);
    }

    /// 喂入一段响应字节；凑齐完整响应后写入缓存。
    pub fn feed(self: *Capture, data: []const u8) void {
        if (!self.active or self.stored or data.len == 0) return;
        if (self.buf.items.len + data.len > max_entry_bytes) {
            self.deactivate();
            return;
        }
        self.buf.appendSlice(self.allocator, data) catch {
            self.deactivate();
            return;
        };
        if (self.expected_total == 0) {
            const head_rel = std.mem.indexOf(u8, self.buf.items, "\r\n\r\n") orelse {
                if (self.buf.items.len > 16 * 1024) self.deactivate(); // allow-hardcoded: 缓存响应头上限
                return;
            };
            const head = self.buf.items[0..head_rel];
            if (!headersAllowCache(head)) {
                self.deactivate();
                return;
            }
            // 源站 max-age 短于 location TTL 时按更短者缓存，避免违反源站缓存策略。
            if (responseMaxAgeSeconds(head)) |origin_max_age| {
                if (origin_max_age == 0) {
                    self.deactivate();
                    return;
                }
                if (origin_max_age < self.ttl_secs) self.ttl_secs = origin_max_age;
            }
            const cl = parseContentLength(head) orelse {
                self.deactivate();
                return;
            };
            const total = head_rel + 4 + cl;
            if (total > max_entry_bytes) {
                self.deactivate();
                return;
            }
            self.expected_total = total;
        }
        if (self.buf.items.len > self.expected_total) {
            self.deactivate();
            return;
        }
        if (self.buf.items.len == self.expected_total) {
            const now_ms: i64 = @intCast(@divFloor(time_util.nanoTimestamp(), std.time.ns_per_ms));
            self.cache.put(self.key, self.buf.items, self.ttl_secs, now_ms);
            self.stored = true;
            self.buf.clearRetainingCapacity();
        }
    }
};

/// 将缓存命中写入 H1 上下文（头部进 tx_buffer，正文拷贝进 arena 后走 tx_file_data）。
/// 返回 false 表示缓存响应无法安全发送（调用方回退上游。
pub fn serveHitToH1(ctx: *ctx_mod.RequestContext, entry: *const Entry) bool {
    const resp = entry.response;
    const head_rel = std.mem.indexOf(u8, resp, "\r\n\r\n") orelse return false;
    const head_end = head_rel + 4;
    const body = resp[head_end..];
    const arena = ctx.arena.allocator();
    const body_copy = arena.dupe(u8, body) catch return false;

    const tx = ctx.tx_buffer;
    var w: usize = 0;
    // 状态行
    const first_eol = std.mem.indexOf(u8, resp[0..head_rel], "\r\n") orelse head_rel;
    if (first_eol + 2 > tx.len) return false;
    @memcpy(tx[0..first_eol], resp[0..first_eol]);
    w = first_eol;
    tx[w] = '\r';
    tx[w + 1] = '\n';
    w += 2;
    // 过滤 Connection/Keep-Alive/Age/Content-Length 后原样复制其余头。
    var lines = std.mem.splitSequence(u8, resp[first_eol + 2 .. head_rel], "\r\n");
    var has_len = false;
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        if (std.ascii.eqlIgnoreCase(name, "connection") or
            std.ascii.eqlIgnoreCase(name, "keep-alive") or
            std.ascii.eqlIgnoreCase(name, "age"))
        {
            continue;
        }
        if (std.ascii.eqlIgnoreCase(name, "content-length")) {
            has_len = true;
            continue;
        }
        if (w + line.len + 2 > tx.len) return false;
        @memcpy(tx[w..][0..line.len], line);
        w += line.len;
        tx[w] = '\r';
        tx[w + 1] = '\n';
        w += 2;
    }
    if (!has_len) return false;
    // Content-Length + Age + Connection
    var hdr_buf: [160]u8 = undefined;
    const now_ms: i64 = @intCast(@divFloor(time_util.nanoTimestamp(), std.time.ns_per_ms));
    const age_secs: i64 = @max(0, @divFloor(now_ms - entry.stored_ms, @as(i64, std.time.ms_per_s)));
    const extra = std.fmt.bufPrint(&hdr_buf, "Content-Length: {d}\r\nAge: {d}\r\nConnection: {s}\r\n\r\n", .{
        body_copy.len, age_secs, if (ctx.keep_alive) "keep-alive" else "close",
    }) catch return false;
    if (w + extra.len > tx.len) return false;
    @memcpy(tx[w..][0..extra.len], extra);
    w += extra.len;
    ctx.tx_len = w;
    ctx.tx_off = 0;
    ctx.tx_file_data = body_copy;
    ctx.tx_file_off = 0;
    ctx.cache_hit = true;
    return true;
}

/// 缓存命中视图：供 H2/H3 帧编码层解析复用（指针指向缓存条目内存，需在本次操作内消费）。
pub const CachedView = struct {
    status: u16,
    head: []const u8,
    body: []const u8,
    age_secs: i64,
};

/// 查询缓存并解析为状态/头块/正文视图。
pub fn lookupView(cache: *WorkerCache, key: []const u8, now_ms: i64) ?CachedView {
    const e = cache.lookup(key, now_ms) orelse return null;
    const head_rel = std.mem.indexOf(u8, e.response, "\r\n\r\n") orelse return null;
    const head = e.response[0..head_rel];
    const first_eol = std.mem.indexOf(u8, head, "\r\n") orelse head.len;
    const status_line = head[0..first_eol];
    const sp = std.mem.indexOfScalar(u8, status_line, ' ') orelse return null;
    const code_text = std.mem.trim(u8, status_line[sp + 1 ..], " ");
    const code_end = std.mem.indexOfScalar(u8, code_text, ' ') orelse code_text.len;
    const status = std.fmt.parseUnsigned(u16, code_text[0..code_end], 10) catch return null;
    return .{
        .status = status,
        .head = head,
        .body = e.response[head_rel + 4 ..],
        .age_secs = @max(0, @divFloor(now_ms - e.stored_ms, @as(i64, std.time.ms_per_s))),
    };
}

/// 取 location 的缓存 TTL：无缓存/绑定鉴权/代际越界返回 0。
pub fn locationTtl(server_ctx: *const @import("../core/server_context.zig").ServerContext, table_gen: u64, location_idx: u16) u32 {
    if (location_idx == ctx_mod.no_location) return 0;
    const tables = server_ctx.tablesForGen(table_gen);
    if (@as(usize, location_idx) >= tables.locations.count) return 0;
    const loc = &tables.locations.entries[location_idx];
    if (loc.auth_policy != @import("../core/auth_store.zig").no_policy) return 0;
    return loc.cache_ttl_secs;
}

/// 派生 WorkerCache 指针；未注入返回 null。
pub fn cacheFromCtx(ctx: *const ctx_mod.RequestContext) ?*WorkerCache {
    const raw = ctx.proxy_cache orelse return null;
    return @ptrCast(@alignCast(raw));
}

/// 取当前 Worker 线程缓存：由 core/h3_proxy_hook.zig 的线程本地 Host 携带
/// （供无 RequestContext 的 H3 适配器使用）；未安装/未启用返回 null。
pub fn threadCache() ?*WorkerCache {
    const host = @import("../core/h3_proxy_hook.zig").active() orelse return null;
    const raw = host.proxy_cache orelse return null;
    return @ptrCast(@alignCast(raw));
}

/// 请求侧缓存旁路：Cache-Control 含 no-cache/no-store/max-age=0，或 Pragma: no-cache。
pub fn cacheBypassValues(cache_control: ?[]const u8, pragma: ?[]const u8) bool {
    if (pragma) |p| {
        var it = std.mem.splitScalar(u8, p, ',');
        while (it.next()) |raw| {
            if (std.ascii.eqlIgnoreCase(std.mem.trim(u8, raw, " \t"), "no-cache")) return true;
        }
    }
    const cc = cache_control orelse return false;
    var it = std.mem.splitScalar(u8, cc, ',');
    while (it.next()) |raw| {
        const tok = std.mem.trim(u8, raw, " \t");
        if (std.ascii.eqlIgnoreCase(tok, "no-cache") or std.ascii.eqlIgnoreCase(tok, "no-store")) return true;
        if (std.ascii.startsWithIgnoreCase(tok, "max-age=")) {
            const v = std.fmt.parseUnsigned(u32, tok["max-age=".len..], 10) catch continue;
            if (v == 0) return true;
        }
    }
    return false;
}

fn rawHasHeader(raw: []const u8, name: []const u8) bool {
    const head_end = std.mem.indexOf(u8, raw, "\r\n\r\n") orelse raw.len;
    var lines = std.mem.splitSequence(u8, raw[0..head_end], "\r\n");
    _ = lines.next();
    while (lines.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        if (std.ascii.eqlIgnoreCase(std.mem.trim(u8, line[0..colon], " \t"), name)) return true;
    }
    return false;
}

/// 向请求绑定的捕获器喂入响应字节（未启用捕获器时零开销）。
pub fn feedCtx(ctx: *ctx_mod.RequestContext, data: []const u8) void {
    const raw = ctx.cache_fill orelse return;
    const cap: *Capture = @ptrCast(@alignCast(raw));
    cap.feed(data);
}

/// H1 缓存命中尝试：命中则把响应写入 ctx（头部/正文）并返回 true。
pub fn tryServeHit(ctx: *ctx_mod.RequestContext) bool {
    if (ctx.cache_ttl_secs == 0 or ctx.proxy_cache == null or ctx.location_idx == ctx_mod.no_location) return false;
    if (!std.mem.eql(u8, ctx.method, "GET") or ctx.range.len > 0) return false;
    if (ctx.upgrade_present or ctx.auth_present or ctx.cookie_present or ctx.cache_request_bypass) return false;
    const cache: *WorkerCache = @ptrCast(@alignCast(ctx.proxy_cache.?));
    var key_buf: [max_key_len]u8 = undefined;
    const key = buildKey(&key_buf, ctx.table_gen, ctx.location_idx, ctx.method, ctx.host, ctx.path, ctx.accept_encoding) orelse return false;
    const now_ms: i64 = @intCast(@divFloor(time_util.nanoTimestamp(), std.time.ns_per_ms));
    const entry = cache.lookup(key, now_ms) orelse return false;
    if (!serveHitToH1(ctx, entry)) return false;
    return true;
}

const testing = std.testing;

test "proxy_cache: request cache-control and pragma bypass detection" {
    try testing.expect(!cacheBypassValues(null, null));
    try testing.expect(!cacheBypassValues("public, max-age=30", null));
    try testing.expect(cacheBypassValues("no-cache", null));
    try testing.expect(cacheBypassValues("public, no-store", null));
    try testing.expect(cacheBypassValues("max-age=0", null));
    try testing.expect(cacheBypassValues(null, "no-cache"));
    try testing.expect(!cacheBypassValues("public", "max-age=10"));
}

test "proxy_cache: builds bounded lru key and enforces ttl" {
    var buf: [max_key_len]u8 = undefined;
    const key = buildKey(&buf, 3, 1, "GET", "example.com", "/a?x=1", "gzip").?;
    try testing.expectEqualStrings("g3|l1|GET|example.com|/a?x=1|gzip", key);
    var cache = try WorkerCache.init(testing.allocator);
    defer cache.deinit();
    try testing.expect(cache.lookup(key, 1000) == null);
    cache.put(key, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", 10, 1000);
    try testing.expect(cache.lookup(key, 2000) != null);
    try testing.expect(cache.lookup(key, 12000) == null);
    try testing.expectEqual(@as(usize, 0), cache.count);
}

test "proxy_cache: capture caches fixed 200 and rejects private or chunked" {
    var cache = try WorkerCache.init(testing.allocator);
    defer cache.deinit();
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var ctx = ctx_mod.RequestContext{
        .id = 1,
        .arena = arena,
        .rx_buffer = &.{},
        .tx_buffer = &.{},
    };
    // 默认 ttl=0 不创建捕获器。
    try testing.expect(Capture.createFromCtx(arena.allocator(), cache, &ctx) == null);
    ctx.cache_ttl_secs = 30;
    ctx.location_idx = 0;
    ctx.method = "GET";
    ctx.host = "example.com";
    ctx.path = "/x";
    ctx.accept_encoding = "gzip";
    ctx.cookie_present = true;
    try testing.expect(Capture.createFromCtx(arena.allocator(), cache, &ctx) == null);
    ctx.cookie_present = false;
    const cap = Capture.createFromCtx(arena.allocator(), cache, &ctx).?;
    cap.feed("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n");
    cap.feed("ok");
    var key_buf: [max_key_len]u8 = undefined;
    const key = buildKey(&key_buf, 0, 0, "GET", "example.com", "/x", "gzip").?;
    const hit = cache.lookup(key, @intCast(@divFloor(time_util.nanoTimestamp(), std.time.ns_per_ms))).?;
    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", hit.response);

    // 带 Cache-Control: private 的响应不缓存。
    const cap2 = Capture.createFromCtx(arena.allocator(), cache, &ctx).?;
    cap2.feed("HTTP/1.1 200 OK\r\nCache-Control: private\r\nContent-Length: 2\r\n\r\nok");
    try testing.expect(cap2.stored == false);
    // 带 Set-Cookie 的响应不缓存。
    const cap3 = Capture.createFromCtx(arena.allocator(), cache, &ctx).?;
    cap3.feed("HTTP/1.1 200 OK\r\nSet-Cookie: a=b\r\nContent-Length: 2\r\n\r\nok");
    try testing.expect(cap3.stored == false);
    // 源站 max-age 小于 location TTL 时按源站上限缓存。
    const cap4 = Capture.createFromCtx(arena.allocator(), cache, &ctx).?;
    cap4.feed("HTTP/1.1 200 OK\r\nCache-Control: public, max-age=1\r\nContent-Length: 2\r\n\r\nok");
    try testing.expectEqual(@as(u32, 1), cap4.ttl_secs);
    try testing.expect(cap4.stored);
}

test "proxy_cache: serveHitToH1 rebuilds headers with Age and body" {
    var cache = try WorkerCache.init(testing.allocator);
    defer cache.deinit();
    const key = "k";
    cache.put(key, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok", 30, @intCast(@divFloor(time_util.nanoTimestamp(), std.time.ns_per_ms)));
    const hit = cache.lookup(key, @intCast(@divFloor(time_util.nanoTimestamp(), std.time.ns_per_ms))).?;
    const arena = std.heap.ArenaAllocator.init(testing.allocator);
    var tx_buf: [1024]u8 = undefined;
    var ctx = ctx_mod.RequestContext{ .id = 2, .arena = arena, .rx_buffer = &.{}, .tx_buffer = tx_buf[0..] };
    defer ctx.deinit();
    ctx.keep_alive = true;
    try testing.expect(serveHitToH1(&ctx, hit));
    const text = tx_buf[0..ctx.tx_len];
    try testing.expect(std.mem.startsWith(u8, text, "HTTP/1.1 200 OK\r\n"));
    try testing.expect(std.mem.indexOf(u8, text, "Connection: keep-alive") != null);
    try testing.expect(std.mem.indexOf(u8, text, "Connection: close") == null);
    try testing.expect(std.mem.indexOf(u8, text, "Age: ") != null);
    try testing.expectEqualStrings("ok", ctx.tx_file_data);
    try testing.expect(ctx.cache_hit);
}
