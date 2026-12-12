//! 配置热加载管理器。
// ============================================================================
// 配置热加载管理器 (Config Manager)
//
// A 层核心服务：支持 SIGHUP 信号触发的配置热加载。
// 通过原子指针交换实现无锁配置切换。
//
// P0-fix: 旧配置采用「延迟一代回收」(grace reclamation)：swap 后不立即 free，
// 而是保留到下一次 reload 时再回收，规避读线程持有旧指针窗口内的 use-after-free。
// reload 由主循环（非信号上下文）调用，保证 async-signal-safe 与串行化。
// ============================================================================
const std = @import("std");
const config_mod = @import("config.zig");

/// 配置管理器
pub const ConfigManager = struct {
    allocator: std.mem.Allocator,
    /// 当前生效的配置（原子指针，无锁读取）
    current_config: std.atomic.Value(*config_mod.Config),
    /// 配置文件路径
    path: []const u8,
    /// 配置版本代数，每次成功 reload 时递增
    generation: std.atomic.Value(u64) = std.atomic.Value(u64).init(1),
    /// 上一代已退役但尚未回收的配置（延迟一代回收，规避 UAF）
    retired: std.atomic.Value(?*config_mod.Config) = std.atomic.Value(?*config_mod.Config).init(null),

    /// 初始化配置管理器，加载配置文件
    pub fn init(allocator: std.mem.Allocator, path: []const u8) !*ConfigManager {
        const self = try allocator.create(ConfigManager);
        errdefer allocator.destroy(self);
        const cfg = try allocator.create(config_mod.Config);
        errdefer allocator.destroy(cfg);
        cfg.* = config_mod.Config.init(allocator);
        errdefer cfg.deinit();
        try cfg.load(path);

        const duped_path = try allocator.dupe(u8, path);
        errdefer allocator.free(duped_path);

        self.* = .{
            .allocator = allocator,
            .current_config = std.atomic.Value(*config_mod.Config).init(cfg),
            .path = duped_path,
            .generation = std.atomic.Value(u64).init(1),
            .retired = std.atomic.Value(?*config_mod.Config).init(null),
        };
        return self;
    }

    /// 释放配置管理器
    pub fn deinit(self: *ConfigManager) void {
        const cfg = self.current_config.load(.acquire);
        cfg.deinit();
        self.allocator.destroy(cfg);
        if (self.retired.swap(null, .acq_rel)) |old| {
            old.deinit();
            self.allocator.destroy(old);
        }
        self.allocator.free(self.path);
        self.allocator.destroy(self);
    }

    /// 热加载配置（由 SIGHUP 信号处理函数触发）
    pub fn reload(self: *ConfigManager) !void {
        std.log.info("[CONFIG] 正在重新加载配置文件: {s}...", .{self.path});

        // 1. 在新内存中加载配置，避免加载过程中断服务
        const new_cfg = try self.allocator.create(config_mod.Config);
        new_cfg.* = config_mod.Config.init(self.allocator);
        new_cfg.load(self.path) catch |err| {
            new_cfg.deinit();
            self.allocator.destroy(new_cfg);
            return err;
        };

        // 2. 校验配置合规性（Fail-Fast 阻断非法配置热加载，保护现有运行服务）
        new_cfg.validate() catch |err| {
            std.log.err("[CONFIG] 热加载配置校验不通过: {s}，拒绝应用并保持原有配置继续运行！", .{@errorName(err)});
            new_cfg.deinit();
            self.allocator.destroy(new_cfg);
            return err;
        };

        // 3. 原子替换指针，后续 get() 调用立即看到新配置
        const old_cfg = self.current_config.swap(new_cfg, .release);
        _ = self.generation.fetchAdd(1, .release);

        // 4. 延迟一代回收：回收上一次退役配置，把本次旧配置转入退役槽
        if (self.retired.swap(old_cfg, .acq_rel)) |prev_retired| {
            prev_retired.deinit();
            self.allocator.destroy(prev_retired);
        }
        std.log.info("[CONFIG] 热加载完成！版本号={d}", .{self.generation.load(.monotonic)});
    }

    /// 获取当前生效的配置（原子读取，无锁）
    pub fn get(self: *ConfigManager) *config_mod.Config {
        return self.current_config.load(.acquire);
    }

    /// 获取当前配置代数
    pub fn getGeneration(self: *ConfigManager) u64 {
        return self.generation.load(.acquire);
    }
};

test "config_manager: ConfigManager load and reload lifecycle" {
    const cfg_path = config_mod.detectConfigPath();
    var mgr = try ConfigManager.init(std.testing.allocator, cfg_path);
    defer mgr.deinit();

    const cfg = mgr.get();
    try std.testing.expect(cfg.port > 0);
    try std.testing.expectEqual(@as(u64, 1), mgr.getGeneration());

    try mgr.reload();
    try std.testing.expectEqual(@as(u64, 2), mgr.getGeneration());
    const reloaded_cfg = mgr.get();
    try std.testing.expect(reloaded_cfg.port > 0);
}

test "config_manager: ConfigManager multi-reload grace reclamation leaks nothing" {
    // std.testing.allocator 在 deinit 时检测泄漏：延迟一代回收的退役配置
    // 必须在下一次 reload 或 mgr.deinit() 时被完整释放。
    const cfg_path = config_mod.detectConfigPath();
    var mgr = try ConfigManager.init(std.testing.allocator, cfg_path);
    defer mgr.deinit();
    try mgr.reload();
    try mgr.reload();
    try mgr.reload();
    try std.testing.expectEqual(@as(u64, 4), mgr.getGeneration());
    try std.testing.expect(mgr.get().port > 0);
}
