# 24 — 错误处理与容错机制

> 核对源：[pipeline/pipeline.zig](../../src/pipeline/pipeline.zig)、[core/worker.zig](../../src/core/worker.zig)、[core/worker_ops_*.zig](../../src/core/)、[handler/proxy.zig](../../src/handler/proxy.zig)、[protocol/http1/parser_gen.zig](../../src/protocol/http1/parser_gen.zig)、[protocol/http2/session.zig](../../src/protocol/http2/session.zig)、[protocol/tls/tls_engine.zig](../../src/protocol/tls/tls_engine.zig)、[main.zig](../../src/main.zig)。
> 相关页面：[05-请求流水线](05-request-pipeline.md) §6、[06-协议栈](06-protocols.md)、[09-过滤器与安全](09-filters-security.md) §8、[17-故障排查](17-troubleshooting.md)。

## 1. 错误处理分层

```
协议层错误（解析/帧/握手）
  → H1: 状态码 400/411/413 + Connection: close
  → H2: 连接级 GOAWAY(错误码) / 流级 RST_STREAM(错误码)
  → H3: 帧内 403/429（不建桥）
  → TLS: fail-closed 断连

业务层错误（Handler/Filter）
  → 403 Forbidden（firewall 拒绝）
  → 429 Too Many Requests（guard 令牌桶耗尽）
  → 502 Bad Gateway（代理全节点失败）

系统层错误（资源/连接）
  → 资源耗尽：fail-closed（拒绝/丢弃/502）
  → 连接异常：关闭 + 统计
  → 进程级：信号 + 优雅关闭 + 排空
```

## 2. 协议层错误处理

### 2.1 HTTP/1.1 解析错误（parser_gen.zig）

| 错误 | 错误类型 | HTTP 状态码 | Connection |
|------|----------|-------------|------------|
| 折行头（obs-fold） | `InvalidRequest` | 400 | close |
| 多 Content-Length 不一致 | `ConflictingContentLength` | 400 | close |
| TE + CL 并存 | `AmbiguousRequestFraming` | 400 | close |
| 任意 Transfer-Encoding | `UnsupportedTransferEncoding` | 411 | close |
| 头部 > 16 KiB | `RequestTooLarge` | 413 | close |
| 请求体 > max_body_bytes | `RequestTooLarge` | 413 | close |
| 路径含裸 LF/CR | `InvalidRequest` | 400 | close |
| 其他解析失败 | `InvalidRequest` | 400 | close |

错误→响应映射：[pipeline.zig](../../src/pipeline/pipeline.zig) `rejectParseError`。H2/TLS 路径不塞 H1 文本，直接关连接。

### 2.2 HTTP/2 错误处理（session.zig）

| 错误场景 | 处置 | 错误码 |
|----------|------|--------|
| 前体不匹配 | 连接关闭 | — |
| HPACK 解压失败 | 连接级 GOAWAY | `COMPRESSION_ERROR`(0x9) |
| 流 0 上发 DATA | 连接级 GOAWAY | `PROTOCOL_ERROR`(0x1) |
| 流槽位满 | 流级 RST_STREAM | `REFUSED_STREAM`(0x5) |
| 帧长度非法 | 连接级 GOAWAY | `FRAME_SIZE_ERROR`(0x6) |
| 窗口溢出 | 连接级 GOAWAY | `FLOW_CONTROL_ERROR`(0x3) |
| 收到 PUSH_PROMISE | 连接级 GOAWAY | `PROTOCOL_ERROR`(0x1) |
| 安全拒绝（firewall/guard） | 帧内 403/429 | — |

**原则**：HPACK 失败 = fail-closed（绝不降级为 GET /），连接级错误一律 GOAWAY。

### 2.3 TLS 错误处理（tls_engine.zig）

| 错误场景 | 处置 |
|----------|------|
| 记录超 RFC 上限 | `error.TlsRecordTooLarge` → 断连 |
| 握手失败 | 断连 + 日志（warn 级可见） |
| 解密失败 | 断连 + 日志 |
| 证书过期（Release） | `error.CertificateExpired` → 拒绝握手（fail-closed） |
| 证书过期（Debug） | warn 但继续 |
| 大响应 > 16 KiB | 按 16384B 逐条 record 分片（P1-fix） |

### 2.4 HTTP/3 错误处理（adapter.zig）

| 错误场景 | 处置 |
|----------|------|
| firewall 拒绝 | 帧内 403 |
| guard 限流 | 帧内 429 |
| 代理前缀命中 | H3 下游已走流级异步代理（`Response.deferred` + `http3Respond`）；构造失败/拒绝时同步 502，上游失败/超时帧内 502/504 |
| 头数量超 64 | 截断丢弃（防御性） |

## 3. 代理层错误处理

| 错误场景 | 处置 | 日志/计数 |
|----------|------|-----------|
| 全节点失败 | 502 + Connection: close | `Proxy: 建桥失败` |
| 外联槽池满（1024） | fail-closed 502 | `Proxy: connect 槽池已满(N)，fail-closed` |
| 请求体超 max_buffered_request(128KB) | fail-closed 502 | `Proxy: 请求负载缺失或超限` |
| connect 超时（3000ms） | 换下一节点 | `Proxy: 连接节点 idx=… 超时` |
| 后端无 connectAsync | 502 | `Proxy: 后端缺少 connectAsync` |
| 上游健康检查判死 | 标记 is_alive=false | `Proxy: upstream x:y marked unhealthy` |
| 建桥后下游断开 | 级联关闭上游 | `shouldCascadePeer` 判定 |
| 建桥后上游断开 | 级联关闭下游 | 同上 |

## 4. 资源耗尽处理

| 资源 | 耗尽行为 | 位置 |
|------|----------|------|
| rx_pool / tx_pool（8192 槽位） | `Net.close` + `error.OutOfMemory` | worker_ops_accept.zig 的取池失败路径 |
| conn_map（8192 门限） | `backpressure: conn_map full`（debug 级）→ 拒绝新连接 | worker_ops_accept.zig |
| task_queue（65536） | `task_queue push failed, dropping conn`（warn） | worker.zig |
| proxy_slot_capacity（1024） | fail-closed 502 | worker_ops_proxy.zig |
| H2 流槽位（16） | `REFUSED_STREAM` | session.zig |
| incoming_event_queue（65536） | 计 `incoming_drops` + warn | decouple_events.zig |
| pending_incoming_event_queue | 计 pending_drops + warn | decouple_events.zig |

**原则**：资源耗尽一律 fail-closed（拒绝/丢弃/502），不降低安全保证、不丢弃已建连接。

## 5. 连接异常处理

| 场景 | 处理 |
|------|------|
| 事件到达但 ctx 不在 conn_map | `drain_task_queue` 重试一次 → 仍缺失计 `conn_map_miss` + 关闭 |
| send_ready 事件但 ctx 缺失 | 直接丢弃（完成事件可丢，不计 miss） |
| 连接超时 | 4 层时间轮判定 → cleanupTimeouts → 关闭（close_timeout 统计） |
| 桥接态空闲超时 | `effectiveIdleNs` 判定（max(idle, bridge_idle)） → 关闭 |
| 非法事件类型 | warn + 关闭连接 |
| pipeline 内部错误 | `Pipeline 错误 conn=… state=…`（warn）→ 关闭 |

## 6. 进程级容错

### 6.1 信号处理

| 信号 | 处理 | 安全性 |
|------|------|--------|
| SIGTERM / SIGINT | 置 `g_draining` 原子标志 → 主循环排空 | async-signal-safe（只置原子） |
| SIGHUP | 置 `g_reload_requested` 原子标志 → 主循环 reload | async-signal-safe（P0-fix：不在信号上下文 malloc/IO） |
| 二次 SIGTERM/SIGINT | 立即停所有 Worker running 标志 | 强制退出 |

### 6.2 优雅关闭与排空

```
信号 → g_draining=true + global_state.draining=true
  → 主循环等待 active_conns=0
  → 超时 ZLWEBSERVER_DRAIN_TIMEOUT_SECS（默认 5s）强制退出
  → 退出序列：health.requestStop → 停 Worker → join → w.deinit → globalDeinit
```

### 6.3 Watchdog 停滞检测

`shouldMarkServerNoProgress`（main_lifecycle.zig）：
- 条件：`active>0` 且 `total_requests` / `active_conns` / `rx_bytes` / `tx_bytes` 四计数全部不变
- **必须包含字节推进**：桥接流量不经 HTTP 管线（不增 total_requests），只有 rx/tx 字节增长才能证明正常吞吐
- 连续 20 拍（≈2s）触发告警，限频每秒一条

### 6.4 配置热加载容错

- SIGHUP → `ConfigManager` 解析新配置
- 解析失败：保留旧配置 + warn（不崩溃、不退出）
- 原子指针交换 + **延迟一代回收**：旧配置保留到下一次 reload 才 free，规避并发读 UAF
- 热加载只覆盖 `[guard]` / `[firewall]` / `max_body_bytes`，其余需重启

### 6.5 自杀护栏

`ZLWEBSERVER_MAX_RUNTIME_SECS`：压测防泄漏，到时走正常退出路径（含排空 + deinit）。

## 7. 日志级别与可见性

| 级别 | 编译期处理 | 可见性 | 典型内容 |
|------|-----------|--------|----------|
| `.err` | 保留 | ✅ 可见 | 严重错误、致命路径 |
| `.warn` | 保留 | ✅ 可见 | 运维信号（task_queue 满、节点不健康、绑核告警、backpressure、WATCHDOG） |
| `.info` | **编译期消除** | ❌ 不可见 | 每秒指标、启动日志、监听成功 |
| `.debug` | **编译期消除** | ❌ 不可见 | backpressure 详情、逐连接调试 |

**设计决策**（main.zig `std_options`）：
- P0-fix：原 `.debug` 每请求 stderr write 严重拖 QPS → 改 `.warn`
- P1-fix：原 `.err` 连 warn 一起消除 → 排空超时/丢弃/不健康等关键信号全失 → 最终定 `.warn`

**线上取证**：读 proc 文件（`/var/run/{zlstack,zlwebserver}/{metrics,timeout,app_stage}`），不受日志级别影响。

## 8. fail-safe 与 fail-closed 原则汇总

| 机制 | 策略 | 说明 |
|------|------|------|
| 新能力段（proxy/guard/firewall） | fail-safe | 默认 `enabled=false`，零配置零影响 |
| HPACK 解压失败 | fail-closed | 连接级 GOAWAY，不降级 |
| 资源耗尽 | fail-closed | 拒绝/丢弃/502，不降低保证 |
| TLS 记录超限 | fail-closed | 断连 |
| TLS 证书过期（Release） | fail-closed | 拒绝握手 |
| firewall 身份未知 | 默认拒绝（`unknown_peer=reject`） | `peer_known=false`（旧 daemon）按 `unknown_peer` 决策；显式 `allow` 才放行 |
| guard per-IP 探测耗尽 | fail-open | 放行（不误杀） |
| 代理外联超限 | fail-closed | 502 |
| 配置解析失败 | fail-safe | 保留旧配置，不退出 |

## 相关页面

[Home](Home.md) ｜ [05-请求流水线](05-request-pipeline.md) ｜ [06-协议栈](06-protocols.md) ｜ [09-过滤器与安全](09-filters-security.md) ｜ [10-可观测性](10-observability-operations.md) ｜ [17-故障排查](17-troubleshooting.md)
