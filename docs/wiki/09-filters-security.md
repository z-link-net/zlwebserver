# 09 — 过滤器与安全

> 核对源：[filter/](../../src/filter/)（6 文件，约 1,170 行）。三条协议路径（H1 管线 / H2 会话 / H3 适配器）共享同一套全局守卫实例。

## 1. Guard 流量守卫（[filter/guard.zig](../../src/filter/guard.zig)，188 行）

rate_limit 令牌桶的**接线层**（P1 修复：TokenBucketFilter 此前造而未装）。`guard.forContext(server_ctx)` 默认返回进程级实例，`ServerInstance` 可注入独立实例：

- **全局桶**：`configure(enabled, rate, burst)`；`enabled=false` 或 `rate<=0` → 桶置 null（恒允许、零开销）。
- **per-IP 桶**：默认 4096 槽开放定址 + 线性探测（`[guard].per_ip_slots`/`per_ip_probe` 可配），条目全原子（`ip4` + packed `state`：低 32 位 tokens×1000、高 32 位 last_fill_ms），无锁；`per_ip_rate<=0` 关闭。
- **观测计数**：`allowed / rejected / per_ip_allowed / per_ip_rejected`（monotonic 原子）。
- **三路径接线**（头注释实测）：
  - H1：pipeline ProcessHandler 前置 `allowRequest(ctx)` → 拒绝回 `429 Too Many Requests`（文本 + Connection: close；H2/TLS 上下文则直接关连接，见 `guard.reject`）；
  - H2：`session.respondStream` 用 `allowGlobal + allowPerIp` → **帧内 429**（保持分帧正确）；
  - H3：`Http3Adapter.dispatch` 同 H2 组合 → 429。

## 2. 令牌桶算法（[filter/rate_limit.zig](../../src/filter/rate_limit.zig)，119 行）

`TokenBucketFilter`：CAS 循环无锁（修复旧版竞态）；令牌数量**放大 1000 倍整型存储**避免浮点精度丢失；每次请求按时间差回填令牌，`>= 1000`（1 个令牌）才消耗放行。支持运行期重配置（热加载路径）。

## 3. Firewall L3/L4（[filter/firewall.zig](../../src/filter/firewall.zig)）

- 对端 **IPv4 黑名单**（一期仅 IPv4），上限 `max_blacklist = 1024`，`parseIp4` 点分解析。
- 判定接口：`allowCtx(ctx)`（H1/H2）、`allowPeer(ip4, peer_known)`（H3）；`[firewall] enabled=false`（默认）时全部放行；`enabled=true` 时身份未知（`peer_known=false`）按 `unknown_peer` 处理（默认 `"reject"`，显式 `"allow"` 才放行）。zlstack 后端在 daemon peer passthrough v2 下 IPv4/IPv6 对端可用；仅旧 daemon 连接为身份未知（blacklist 不生效，默认 `unknown_peer=reject`/非空 `allowlist` 会拒绝并打印 `[WARN]`）；无法表示为 IPv4/IPv6 的来源亦同。
- 拒绝响应：H1 明文 `403 Forbidden` + close；H2/H3 帧内/结构化 403。
- 默认 `enabled=false` 空表 → 恒允许。

## 4. 访问日志（[filter/access_log.zig](../../src/filter/access_log.zig)，160 行）

- 落盘路径默认 `/tmp/zlwebserver_access.log`，由 `[access_log].path` 或 `ZLWEBSERVER_ACCESS_LOG_PATH` 覆盖；全局互斥锁串行化多 Worker 写入，直接 Linux syscall（规避 Zig 0.16 std.fs 收敛）。
- 默认关闭：启动时读取 `[access_log].enabled`（或 `ZLWEBSERVER_ACCESS_LOG`）；关闭时两处调用立即返回、零 IO。修改需重启。
- 生产接线两点：Worker accept 后 `logIngress(ctx)`（[worker_dispatch.zig](../../src/core/worker_dispatch.zig)）、发送完成 `logComplete(ctx)`（[worker_ops_send.zig](../../src/core/worker_ops_send.zig)）——用于确证请求真实到达/完成。
- 与走私防护联动：path 原样落盘（`\n` 结尾），故解析器拒绝裸 LF/CR 注入（[06-协议栈](06-protocols.md) §1.3）。

## 5. 指标过滤器（[filter/metrics.zig](../../src/filter/metrics.zig)，430 行）

见 [10-可观测性与运维](10-observability-operations.md)。要点：`MAX_PIPELINE_WORKERS = 64` 统计槽上限；`worker_stats_fn` 函数指针由 main 绑定为 `Worker(Net).readStatsErased`，消解底层驱动类型差异。

## 6. 插件示例（[filter/plugins.zig](../../src/filter/plugins.zig)，36 行）

`AuthFilter`（校验 Authorization 头）与 `CompressionFilter`（按客户端能力压缩响应）为**插件架构演示实现**，头注释自述“生产环境中应接入真实的鉴权系统和硬件加速压缩”。全仓无生产调用方（grep 实测）——保留作后续插件机制参考，当前不可宣称可用。

## 7. 过滤器接口契约

A 层过滤器采用 before/after 双阶段接口（`preHandle` / `postHandle`，参见 `AccessLogFilter` 与 [13-开发者接口与扩展契约](13-api-extension.md) §3）；`ConnectionState` 预留 `FilterBefore` / `FilterAfter` 状态位。当前生产预检顺序（pipeline.zig `applyRequestGates`）：

```
firewall(403) → guard(429) → 路由/处理器
```

## 8. 已知边界汇总

| 项 | 边界 |
|----|------|
| guard per-IP | 默认槽表 4096、冲突探测 16 次后放弃（可配；新 IP 可能被误合并/放行，非安全承诺） |
| firewall | 黑名单仅 IPv4；未知来源默认放行、可配置拒绝，zlstack 后端可能全部被拒绝 |
| chunked 请求体 | 支持精确 `chunked` 解码（trailer 接受但不转发）；非 chunked/重复 TE → **411**，TE+CL → **400**；chunk 大小/终止符/总长严格校验 |
| TLS 客户端认证（mTLS） | 已实现：`[tls].client_auth = "require"` + `client_ca_file`，覆盖 TCP/TLS 与 HTTP/3/QUIC（QUIC 握手 provider 校验客户端 Certificate/CertificateVerify/Finished） |
| 请求头直通上限 | H3 dispatch 64 条（超出截断丢弃，防御性） |

## 相关页面

[Home](Home.md) ｜ [05-请求流水线](05-request-pipeline.md) ｜ [06-协议栈](06-protocols.md) ｜ [20-安全加固基线](20-security-hardening.md)
