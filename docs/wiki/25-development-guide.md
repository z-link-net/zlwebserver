# 25 — 开发指南与代码规范

> 读者：二次开发者 / 贡献者。本文汇总代码中的设计规范、拆分约定、标记体系和提交检查清单。
> 相关页面：[13-开发者接口与扩展契约](13-api-extension.md)、[11-测试与验证](11-testing-validation.md)、[12-源码地图](12-source-map-glossary.md)。
> 通用命名/注释/错误处理/日志/测试写法见跨仓基线 [coding-conventions-recovered-excerpt.md](../../../docs/coding-conventions-recovered-excerpt.md)（冻结原文缺失后的恢复摘录）；本页只保留 zlwebserver 特有约定。

## 1. 代码标记体系

### 1.1 P0/P1/P2-fix 标记

源码注释中的缺陷等级与修复溯源标记：

| 标记 | 含义 | 示例 |
|------|------|------|
| `P0-fix` | 紧急正确性/性能修复 | `P0-fix: 原值 .debug 导致每个 HTTP 请求的 info/debug 日志严重拖慢 QPS` |
| `P1-fix` | 重要修复（功能/可靠性） | `P1-fix: 旧实现整段一次性交给固定缓冲，明文 >16384B 时 encryptRecord 失败` |
| `P2-fix` | 工程性改善 | `P2-fix: 绝对路径循环读至 EOF、相对路径上限 1MB` |
| `P3-MEM` | 内存优化 | `P3-MEM 2026-10-06: 从 131072 降至 65536` |
| `P0-PERF` | 性能关键修复 | `P0-PERF 修复：事件密集时 waitOn 从不执行导致新连接建不了的活锁` |
| `P0-3 CPU-OPT` | CPU 优化 | `P0-3 CPU-OPT: 跨 worker 事件必须写目标 worker 的 queue_eventfd 唤醒 epoll` |

### 1.2 Phase 拆分标记

```
Phase 1 拆分（2026-10-29）：不依赖 Worker 实例的纯函数 / DTO / 全局状态
  已外提为独立模块，此处以 pub re-export 保持既有引用路径不变
Phase 2 拆分（2026-10-29）：Worker 生命周期/超时/CPU 亲和操作群外提
```

### 1.3 TODO / FIXME 约定

- 代码中 `TODO` 标注的函数/功能属于**未接线能力**，不得在文档中宣称可用（[15-限制与路线图](15-limitations-roadmap.md)）
- `FIXME` 标注已知缺陷，应优先修复

## 2. Phase 拆分规范

### 2.1 巨石文件拆分原则

worker.zig（当前 616 行）拆分为 6 个 ops 模块 + 5 个 DTO/纯函数模块，以及 Phase 4 的 3 个数据面职责模块：

| 拆分文件 | 行数 | 职责 | 拆分规则 |
|----------|------|------|----------|
| `worker_ops_accept.zig` | 367 | accept 操作群 | 不依赖 Worker 实例的 accept 逻辑 |
| `worker_ops_proxy.zig` | 297 | 代理建桥/502/diag | 不依赖 Worker 实例的代理逻辑 |
| `worker_ops_send.zig` | 269 | 发送/flush/完成 | 不依赖 Worker 实例的发送逻辑 |
| `worker_ops_init.zig` | 366 | 初始化/NUMA/env/readStats | 不依赖 Worker 实例的初始化逻辑 |
| `worker_ops_udp.zig` | 577 | UDP/QUIC 入站/DCID 路由/出站 | 不依赖 Worker 实例的 UDP 数据面逻辑 |
| `worker_ops_lifecycle.zig` | 212 | 超时清理/pipeline 辅助/CPU 亲和 | 不依赖 Worker 实例的生命周期逻辑 |
| `worker_stats.zig` | 141 | LocalStats / WorkerPathDiag | 纯数据结构 |
| `worker_bridge.zig` | 72 | bridgeForward/effectiveIdleNs | 纯函数 |
| `worker_proxy_types.zig` | 33 | ProxySlot/Pending | DTO + 常量 |
| `accept_dispatch.zig` | 74 | accept 归属/闩锁/热轮 | 纯函数 |
| `worker_base.zig` | 54 | 共享常量/线程标识/诊断结构（叶子模块） | 纯定义 |
| `worker_dispatch.zig` | 500 | 跨 Worker 任务队列/事件批分发/TCP-UDP-桥接路由 | `self: anytype` + `comptime Net: type` |
| `worker_wait.zig` | 187 | 空闲自适应退避/QUIC deadline/busy 控制面节拍 | `self: anytype` + `comptime Net: type` |
| `worker_quic.zig` | 211 | TCP 超时清理节拍/代理诊断/QUIC 排空与到期驱动 | `self: anytype` + `comptime Net: type` |

### 2.2 拆分后契约

- `worker.zig` 保留同名薄转发 + `pub re-export`，调用点（main.zig / metrics.zig / worker_test.zig）不变
- 各 ops 文件头注释记录机械改写规则；生产 import 图已无环（ops 用 `self: anytype` + 叶子模块引用）
- 依赖真实 Worker 类型的操作群测试集中在 `worker_ops_test.zig`，避免 ops 反向 import worker.zig
- 内层循环的 `break`/`continue` 未经触碰，行为与原单体函数严格等价

### 2.3 pipeline.zig 拆分

pipeline.zig（原 668 行单体函数）拆分为 `stateXxx` 函数：

```zig
pub fn step(comptime Net: type, ctx: *RequestContext) anyerror!void {
    while (true) {
        const flow: StateFlow = switch (ctx.state) {
            .ReadRxBuffer => stateReadRxBuffer(Net, ctx),
            .ParseComptime => stateParseComptime(Net, ctx),
            // ...
        };
        switch (flow) { .loop => continue, .stop => return }
    }
}
```

- 数据面热路径不跨文件（约定）
- `StateFlow = enum { loop, stop }` 替代原 while(true) 中的 continue/return

## 3. Fail-safe 设计原则

### 3.1 默认关闭原则

新能力段（`[proxy]`、`[guard]`、`[firewall]`）默认 `enabled=false`：

```zig
// config.zig 默认值
proxy.enabled = false;
guard.enabled = false;
firewall.enabled = false;
```

**验证**：`config_test.zig` 的 `[proxy]`/`[guard]` 用例断言「未配置时零影响」。

### 3.2 新配置字段五步接线

| 步骤 | 位置 | 检查点 |
|------|------|--------|
| 1. 定义字段与默认值 | `Config` / 子结构（config.zig `Config`） | 默认值必须等于「接线前行为」 |
| 2. 增加 `[section]` 解析 | `Config.parseLine` 与各 `parseXxxSection` 分支 | 新增段必须同时置位/清零 |
| 3. 环境变量覆盖 | `applyEnvOverrides`（main.zig） | env 优先级高于 TOML |
| 4. **消费点** | 模块全局单例 `configure(...)` 或 worker 字段 | **必须有读取方，否则就是死配置** |
| 5. 测试红线 | `config.zig` 解析测试 | 断言「未配置时零影响」 |

缺第 4 步即产生死配置（[15-限制与路线图](15-limitations-roadmap.md) §2 有完整反例清单）。

## 4. 三协议一致性规范

### 4.1 路由一致性

新增路由必须同时改三处：

1. `route_table`（Wyhash 编译期表）
2. `matchRoute`（comptime switch）
3. `dispatchUnified`（H2/H3 运行时 switch）

不一致会被测试 `matchRouteByPath matches comptime matchRoute` 捕获；但 `dispatchUnified` 不一致**不会被测试捕获**，该路由只在 H1 可见、H2/H3 返回 404。

### 4.2 拒绝响应范式

| 协议 | 拒绝方式 |
|------|----------|
| H1 明文 | 写 403/429/411/413/400 明文 + `Connection: close` |
| H2 | 帧内 403/429（`emitResponseHeaders` 保持分帧正确） |
| H3 | 帧内 403/429（adapter 生成结构化响应） |

**红线**：H2/H3 不能把 H1 文本塞进流/帧（pipeline.zig `rejectParseError` 注释）。

## 5. 双后端验证规范

任何数据面改动必须在两个后端分别构建+测试：

```bash
# zlstack 用户态
zig build -Denable-zlstack=true  -Doptimize=Debug && zig build test -Denable-zlstack=true

# posix 内核栈
zig build -Denable-zlstack=false -Doptimize=Debug && zig build test -Denable-zlstack=false
```

- posix 后端同时是 firewall/per-IP 身份维度的完整生效路径
- 安全相关用例应在 posix 后端跑主验证（zlstack 一期 peer 地址不可得）

## 6. 日志纪律

### 6.1 日志级别选择

| 场景 | 级别 | 理由 |
|------|------|------|
| 启动成功/配置加载/监听 | `info` | 默认不可见，避免每请求拖 QPS |
| 每秒指标/LIFECYCLE | `info` | 默认不可见，取证读 proc 文件 |
| 运维信号（queue 满/节点不健康/绑核） | `warn` | 默认可见，关键运维信号 |
| 代理诊断 | `err` | 确保 `.warn` 纪律下仍可见 |
| 逐连接调试 | `debug` | 默认不可见 |
| backpressure 详情 | `debug` | 默认不可见，改用 proc 判断 |

### 6.2 热路径日志禁令

Worker 事件循环内禁止每请求 `info`/`debug` 日志（P0-fix 教训：每请求 stderr write 曾占 ~19% CPU）。

### 6.3 时间戳优化

`now` 每 128 轮才刷新一次 `clock_gettime`（perf 实测曾占 Worker.run ~19% CPU）。

## 7. 模块边界纪律

### 7.1 跨层访问规则

```
zlwebserver (业务层) → 经 zlcore 门面 → zlstack (平台层)
  ❌ 不得直接 @import zlstack 守护进程内部源码
  ✅ 经 zlcore socket trait / zabi / utils
```

### 7.2 追踪门面

`core/trace.zig` 为应用层追踪门面，解除对 zlstack 内部 `observability.trace` 的反向依赖。

## 8. 提交检查清单

### 8.1 新增路由

- [ ] 同时改了 `route_table`、`matchRoute`、`dispatchUnified` 三处？
- [ ] Handler 写了 `tx_buffer` 越界守卫（`total <= ctx.tx_buffer.len`）？
- [ ] `dispatchUnified` 的 switch 追加了等价分支？

### 8.2 新增过滤器

- [ ] 遵守三协议拒绝范式（H1 明文 / H2/H3 帧内）？
- [ ] 默认 `enabled=false`？
- [ ] 有消费点（不是死配置）？

### 8.3 新增配置字段

- [ ] 默认值等于接线前行为（fail-safe）？
- [ ] 有真实读取方（不是死配置）？
- [ ] 测试断言「未配置时零影响」？
- [ ] env 覆盖在 `applyEnvOverrides` 中添加？

### 8.4 数据面改动

- [ ] 双后端（zlstack + posix）构建与测试均通过？
- [ ] 热路径无每请求日志？
- [ ] 时间戳优化未回退（128 轮刷新）？

### 8.5 文档更新

- [ ] 接线状态更新（[12-源码地图](12-source-map-glossary.md) 与 [01-概览](01-overview.md) §3）？
- [ ] 死配置清单更新（[15-限制](15-limitations-roadmap.md) §2）？
- [ ] 配置有效性审计表更新（[08-配置参考](08-configuration.md) §12）？

## 9. Zig 0.16 注意事项

| 问题 | 正确写法 | 错误写法 |
|------|----------|----------|
| `std.crypto.Ghash` | `std.crypto.Ghash` | `std.crypto.ghash.Ghash` |
| CTR 模式 | `std.crypto.core.modes.ctr` | `modes` |
| Timing-safe compare | `std.crypto.timing_safe.eql` | `std.crypto.utils.timingSafeEql` |
| `Sha256.digest()` | `Sha256.hash()` | `Sha256.digest()` |
| AEAD key/tag 参数 | 值类型 `[N]u8.*` 解引用 | 指针 |
| `hkdfExpandLabel` len 参数 | comptime | runtime |
| `X25519.KeyPair.generate` | `generateDeterministic` (with std.Io) | `generate` |
| `pub usingnamespace` 文件顶层 | 不可用 → `pub const` 逐个 re-export | `pub usingnamespace` |

## 相关页面

[Home](Home.md) ｜ [01-项目概览](01-overview.md) ｜ [11-测试与验证](11-testing-validation.md) ｜ [13-开发者接口与扩展契约](13-api-extension.md) ｜ [15-限制与路线图](15-limitations-roadmap.md) ｜ [19-升级迁移](19-migration-compatibility.md)
