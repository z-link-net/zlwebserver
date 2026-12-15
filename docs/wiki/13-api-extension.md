# 13 — 开发者接口与扩展契约

> 核对源：[router/router_gen.zig](../../src/router/router_gen.zig)、[pipeline/pipeline.zig](../../src/pipeline/pipeline.zig)、[filter/](../../src/filter/)、[main.zig](../../src/main.zig)、[core/config.zig](../../src/core/config.zig)、[zlcore/src/traits/socket.zig](../../../zlcore/src/traits/socket.zig)。
> 本文只描述**代码中真实存在的接口**；已实现但无生产调用方的扩展点单独标注，不得按「可用」宣传。

## 1. 扩展点全景

| 扩展类型 | 入口 | 生效期 | 契约形式 |
|----------|------|--------|----------|
| 业务 Handler | `route_table` + `dispatchUnified` | 编译期（Wyhash 常量）/ 运行期 switch | 函数指针 |
| 过滤器 Filter | [pipeline.zig](../../src/pipeline/pipeline.zig) 固定接线点 | 编译期（直接调用，无动态注册） | struct 静态方法 |
| 网络后端 Net | `Worker(comptime Net)` 泛型 | 编译期单态化 | 鸭子类型 + 编译期签名断言 |
| 配置字段 | [config.zig](../../src/core/config.zig) TOML 解析器 | 启动期（部分支持 SIGHUP 热更） | struct 字段 + 解析分支 |
| 路由树（参数捕获） | [radix_router.zig](../../src/router/radix_router.zig) | ✅ 已接线 | `[[routes]]` → `addRouteWithData` / `matchData` |

关键结论：本仓库的 A 层（Filter/Handler）**没有运行时插件注册表**。过滤器与处理器都是编译期硬接线（`@import` + 直接调用），新增能力必须改源码并重编；[filter/plugins.zig](../../src/filter/plugins.zig) 的 Auth/Compression 只是演示，无任何生产调用方。

## 2. Handler 契约

### 2.1 两套签名

```zig
// H1 路径（直接产出完整 HTTP/1.1 报文）
pub const HandlerFn = *const fn (ctx: *ctx_mod.RequestContext) void;

// H2/H3 统一路径（填充响应抽象）
pub const UnifiedHandlerFn = *const fn (req: *const http_types.HttpRequest, resp: *http_types.HttpResponse) void;
```

| 签名 | 定义位置 | 调用方 | 产出方式 |
|------|----------|--------|----------|
| `HandlerFn` | [router_gen.zig](../../src/router/router_gen.zig) `HandlerFn` 类型别名 | `matchRouteByPath(ctx.path)(&ctx)`（H1） | 自写 `ctx.tx_buffer` + `ctx.tx_len`（完整报文含状态行） |
| `UnifiedHandlerFn` | [router_gen.zig](../../src/router/router_gen.zig) `UnifiedHandlerFn` | [session.zig](../../src/protocol/http2/session.zig) `respondStream`（H2）、[adapter.zig](../../src/protocol/http3/adapter.zig) `dispatch`（H3） | 填 `resp.status` / `resp.body` |

### 2.2 新增一条业务路由的完整步骤

1. 在 [router_gen.zig](../../src/router/router_gen.zig) 实现 `fn xxxHandler(ctx: *RequestContext) void`，向 `ctx.tx_buffer` 写入完整报文并设置 `ctx.tx_len`；容量不足须自行判断（参考 `echoHandler` 的 `total <= ctx.tx_buffer.len` 守卫）。
2. 在 `route_table` 追加 `.{ .hash = std.hash.Wyhash.hash(0, "/path"), .handler = &xxxHandler }`。
3. **同步**在 `matchRoute` 的 comptime switch 追加同一分支——两处不一致会被测试 `matchRouteByPath matches comptime matchRoute` 捕获。
4. 在 `dispatchUnified` 的 switch 追加等价分支，否则该路由**只在 HTTP/1.1 可见，H2/H3 返回 404**。
5. 若需代理/静态回退语义，注意 `notFoundHandler` 的分发顺序红线：精确路由 → `proxy.routeMatch` 前缀（段边界） → `StaticHandler` → 404。

### 2.3 三协议一致性红线

| 维度 | HTTP/1.1 | HTTP/2 / HTTP/3 | 一致性要求 |
|------|----------|------------------|------------|
| 路由匹配 | `matchRouteByPath` | `dispatchUnified` 的 switch | 同一路径必须同时存在于两处 |
| `/echo` 空体 | 回 `"echo"`（`echoHandler`） | 回 `"echo"`（`dispatchUnified`） | 语义已对齐，改动需双改 |
| 响应头 | Handler 手写报文 | 由框架编码 | 新增头字段需在框架侧实现 |
| 拒绝响应 | 明文 403/429 + close | 帧内 403/429（不能塞 H1 文本） | 见 [pipeline.zig](../../src/pipeline/pipeline.zig) `rejectParseError` 注释 |

## 3. Filter 契约与接线点

| 过滤器 | 接口 | 接线位置 | 语义 |
|--------|------|----------|------|
| `MetricsFilter` | `preHandle(ctx) bool`、`postHandle(ctx) void` | pipeline `applyRequestGates`（pre）/ `markResponseComplete`（post） | `preHandle` 签名可拒绝但**当前实现恒返回 true**，只做计数；字节统计走 threadlocal 批量汇总 |
| `TokenBucketFilter` | `init(rate, capacity)`、`tryAcquire()`、`preHandle(ctx) bool` | **不直接接线**，由 `guard.forContext(server_ctx)` 内部持有 | CAS 打包 `(tokens, last_fill_ms)`，令牌 ×1000 整型化 |
| `Guard` | `configure`、`configurePerIp`、`allowGlobal`、`allowPerIp`、`allowRequest`、`reject` | H1 pipeline `applyRequestGates`；H2 session `respondStream`；H3 adapter `dispatch` | 全局 + per-IP 令牌桶；默认 `enabled=false` → 恒允许 |
| `Firewall` | `parseIp4`、`configure`、`reset`、`loadList`、`isBlockedIp4`、`allowPeer`、`allowCtx`、`reject` | 同 Guard 三处 | IPv4 黑名单 ≤1024；`peer_known=false` 默认放行，可配置拒绝 |
| `AccessLogFilter` | `logIngress(ctx)`、`logComplete(ctx)` | worker_dispatch.zig（ingress）、worker_ops_send.zig（complete） | ingress 只记请求行，complete 记状态码与耗时 |

拒绝响应范式（新增安全过滤器必须遵守）：

- H1 明文连接：`firewall_mod.reject(ctx)` / `guard_mod.reject(ctx)` 写 403/429 明文并置关闭。
- H2/H3：不能把 H1 文本塞进流/帧，由 session/adapter 各自生成帧内错误响应（[06](06-protocols.md) §3.4）。
- 过滤器若要真正拒绝，`preHandle` 必须返回 `false` 且由调用方处理；pipeline 的 `applyRequestGates` 虽有 `if (!MetricsFilter.preHandle(ctx))` 分支，但当前实现恒返回 true，因此指标过滤器实际不会拒绝请求。

## 4. Socket 后端契约（`Net` 泛型）

### 4.1 最小契约：`isSocketApi` 23 项签名校验

[zlcore/src/traits/socket.zig](../../../zlcore/src/traits/socket.zig) 的 `isSocketApi(comptime T)` 逐参数比对类型与返回形态，签名漂移直接编译失败（非仅名字检查）。

| 类别 | 方法（参数 → 返回） |
|------|---------------------|
| 运行时 | `initRuntime() void/!void`、`registerWorker(WorkerConfig) !u32`、`unregisterWorker(u32) void` |
| 容量 | `getWorkersCount(Allocator) usize`、`getQueueCount(Allocator) usize` |
| 连接 | `listen(u16) !u64`、`accept(u64) !u64`、`connect([]const u8, u16) !u64`、`close(u64) !void` |
| 收发 | `send(u64, []const u8) !usize`、`recv(u64, []u8) !usize`、`sendBatchMulti([]const SendRequest) !usize` |
| 驱动 | `waitOn(u16, i32) !usize`、`driveOnce() !usize`、`driveAndPublish() !usize`、`reapOn(u16) ?SocketEvent` |
| UDP | `udpOpen(u16) !UdpHandle`、`udpClose(UdpHandle) !void`、`udpSendTo(UdpHandle, u32, u16, []const u8) !usize`、`udpRecv(UdpHandle, []u8) !<自定义>` |
| 零拷贝 | `recvZc(UdpHandle) !<自定义>`、`recvUdpZc(UdpHandle) !UdpDatagramView`、`releaseZcBuffer(*anyopaque) void` |

`udpRecv` / `recvZc` 只强制「可失败 + 参数正确」，payload 由后端自定义（posix 与 zlstack 结构不同），避免为对齐契约复制类型。

### 4.2 可选能力：`comptime @hasDecl(Net, "...")` 探测

后端可以只实现最小契约，高级能力靠编译期探测按需启用。源码实测共 **29 个**探测名：

| 用途 | 探测名 | 缺失时的降级行为 |
|------|--------|------------------|
| 运行时/线程 | `initRuntime`、`setThreadTag`、`serviceConnects` | 跳过初始化/线程命名/连接推进 |
| 监听/接管 | `listenOnAllShards`、`handoffTakeover` | 退回单 listener / 不支持滚动接管 |
| 发送 | `setZeroCopyTx`、`flushPendingTxNotify`、`maxSendPayload` | 普通拷贝发送 / 不主动 flush / 默认分片上限 |
| 零拷贝收 | `recvZc`、`recvZcTcp` | 退回 `recv` 拷贝路径 |
| 建连/代理 | `connectAsync`、`adoptOutgoingConn`、`rearm` | 同步 `connect` 或禁用异步建桥 |
| accept 归属 | `acceptBatch`、`acceptOn`、`setConnWorker`、`wakeWorker`、`getConnWorker`、`pushIncomingEvent`、`getStateById` | 逐连接 accept / 不跨 Worker 路由 |
| 事件驱动 | `driveAndPublishOn`、`driveAndPublish`、`reapOnBatch`、`driveOnce`、`eventQueueProjection` | 依 `accept_dispatch.zig` 的逐级回退 |
| 统计 | `globalStageStats` | 四阶段原子计数不采集（[path_stage_export](../../src/observability/path_stage_export.zig) 仍可独立工作） |
| 身份 | `peerAddr` | `peer_known=false` → firewall 按 `unknown_peer` 决策（默认放行）、per-IP 限流失效 |
| UDP 唤醒 | `udpWorkerSubRingHasPending` | 退化为定时轮询 |

注：`initRuntime` 既在最小契约中（允许 `void` 或 `!void`），也会被 `@hasDecl` 探测后显式调用（[main_boot.zig](../../src/main_boot.zig)），两者不矛盾。

### 4.3 数据结构

| 类型 | 关键字段 | 说明 |
|------|----------|------|
| `SocketEvent` | `typ`、`conn_id`、`listener_id`、`data`、`data_len` | `typ` 直接用 `zabi.EventType`（v1 ABI 唯一真相源） |
| `PeerAddr` | `ip4`、`port`、`family`、`generation` | 一期仅 IPv4；`generation` 防 conn_id 复用 ABA，后端恒 0 |
| `SendRequest` | `conn_id`、`buf` | 批量发送入参 |
| `Handle` / `HandleCodec` | `KIND_SHIFT=56`、`KIND_MASK`、`PAYLOAD_MASK` | 高 8 位 tag（posix_fd=1 / zlstack_conn=2），低 56 位载荷 |
| `BufferView` / `UdpDatagramView` | `lease_handle`、`release()` | `lease_handle != null` 即零拷贝，必须 `release` 归还 |

### 4.4 新增后端步骤

1. 实现 23 项最小契约方法（返回形态必须精确匹配），按需追加可选能力；
2. 在 [main.zig](../../src/main.zig) 的驱动分发中注册新名字，并同步 `core/config_types.zig` 的 `NetworkDriver` 枚举报文（配置文件 `driver` 键优先，env 仅兜底）;
3. 加 `comptime std.debug.assert(isSocketApi(NewBackend))` 让契约漂移在编译期暴露；
4. 按 [11](11-testing-validation.md) §4 双后端构建 + 测试（数据面改动不得只测一侧）。

## 5. 新增配置字段的接线全流程

| 步骤 | 位置 | 检查点 |
|------|------|--------|
| 1. 定义字段与默认值 | `Config` / 子结构（config.zig `Config`） | 默认值必须等于「接线前行为」（fail-safe） |
| 2. 增加 `[section]` 解析 | `Config.parseLine` 与各 `parseXxxSection` 分支 | 新增段必须同时置位/清零，否则会串段 |
| 3. 环境变量覆盖 | `applyEnvOverrides`（[main_env.zig](../../src/main_env.zig)） | env 优先级高于 TOML；`driver` 例外（配置优先，env 仅兜底） |
| 4. 消费点 | 模块全局单例 `configure(...)` 或 worker 字段 | **必须有读取方**，否则就是死配置 |
| 5. 测试红线 | `config_test.zig` 的解析测试（如 `[proxy]`、`[guard]` 用例） | 断言「未配置时零影响」 |

已证实的反例（详见 [15](15-limitations-roadmap.md)）：

- `tuning.tcp_cleanup_interval_ms` / `quic_cleanup_interval_ms`：于 [worker_ops_init.zig](../../src/core/worker_ops_init.zig) 写入 `cleanup_interval_ns` / `quic_cleanup_interval_ns`，由 [worker_quic.zig](../../src/core/worker_quic.zig) `cleanupTcpIfDue` 读取；历史 env `ZLWEBSERVER_CLEANUP_INTERVAL_SECS` 已废弃，仅在启动时告警一次。
- `[logging]` 段：TOML 样例存在，config.zig 解析器无该分支；日志级别在 main.zig 编译期固定 `.warn`。
- `driver` 键：已接入解析，配置优先；未配置时才回退 `ZLWEBSERVER_DRIVER`（[config_parse.zig](../../src/core/config_parse.zig) `setDriver`、[main_env.zig](../../src/main_env.zig) `resolveDriver`）。

## 6. 未接线扩展点（保留，禁止宣称可用）

| 模块 | 接口 | 实测状态 |
|------|------|----------|
| [radix_router.zig](../../src/router/radix_router.zig) | `init(Allocator)`、`deinit()`、`addRoute(path, HandlerFn)`、`addRouteWithData(...)`、`matchData(path)` | 生产动态路由：`[[routes]]` → [dynamic_routes.zig](../../src/router/dynamic_routes.zig) |
| [plugins.zig](../../src/filter/plugins.zig) | Auth / Compression 插件演示 | 无生产调用方 |
| [task_pool.zig](../../src/core/task_pool.zig) | 任务池骨架 | 功能单薄，未承接慢路径 |

## 7. 扩展提交检查清单

- [ ] 新路由同时改了 `route_table`、`matchRoute`、`dispatchUnified` 三处？
- [ ] Handler 写了 `tx_buffer` 越界守卫（`total <= ctx.tx_buffer.len`）？
- [ ] 新过滤器遵守三协议拒绝范式（H1 明文 / H2/H3 帧内）？
- [ ] 新配置字段有真实读取方，且默认值保持零行为变化？
- [ ] 若涉及数据面，双后端（zlstack + posix）构建与测试均通过？
- [ ] 文档是否更新接线状态（[12](12-source-map-glossary.md) 与 [01](01-overview.md) §3）？

## 相关页面

[Home](Home.md) ｜ [05-请求流水线](05-request-pipeline.md) ｜ [07-路由与业务处理器](07-routing-handlers.md) ｜ [14-协议合规矩阵](14-protocol-compliance.md) ｜ [15-限制与路线图](15-limitations-roadmap.md)
