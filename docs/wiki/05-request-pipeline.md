# 05 — 请求流水线

状态：CURRENT（2026-12-11 源码核查）

> 核对源：[pipeline/pipeline.zig](../../src/pipeline/pipeline.zig)（939 行）、[pipeline/context.zig](../../src/pipeline/context.zig)（460 行）、[pipeline/state.zig](../../src/pipeline/state.zig)（40 行）。

## 1. ConnectionState 状态机（14 个状态，state.zig `ConnectionState` 实测）

| 状态 | 层 | 含义 |
|------|----|------|
| `Accept` | A | 连接刚被接受，等待处理 |
| `ReadRxBuffer` | B | 从套接字读取数据到接收缓冲区 |
| `ParseRequest` | C | HTTP 请求解析（完整路径，含 HTTP/2 检测） |
| `ParseComptime` | C | 编译期代码生成的高性能 HTTP 解析器 |
| `RouteMatch` | C | 根据请求路径确定处理器 |
| `RouteRequest` | — | （保留）备用路由路径 |
| `ProcessHandler` | A | 执行业务处理器逻辑 |
| `ProcessRequest` | — | （保留）备用处理器路径 |
| `FilterBefore` | A | 处理器执行前的预检链 |
| `FilterAfter` | A | 处理器执行后的后置链 |
| `WriteTxBuffer` | B | 将响应写回客户端 |
| `ProxyConnecting` | A | P2 异步建桥：等待上游 connect 完成（worker `serviceProxyConnects` 驱动） |
| `Bridged` | A | P2 桥已建立：recv 事件经 `bridgeData` 透传，不再进入 HTTP 解析 |
| `Close` | B | 清理资源并关闭 |

主流转（[pipeline.zig](../../src/pipeline/pipeline.zig) 头注释）：

```
ReadRxBuffer → ParseComptime → RouteMatch → ProcessHandler → WriteTxBuffer → Close
```

Keep-Alive 连接在 `WriteTxBuffer` 完成后回到 `ReadRxBuffer` 复用；HTTP Pipelining 依赖缓冲区中残留请求字节继续驱动解析。

## 2. Pipeline.step 驱动（pipeline.zig `step`）

`pub fn step(comptime Net: type, ctx: *RequestContext) anyerror!void`：

1. **ReadRxBuffer**：`Net.recv` 填充 `rx_buffer`；特性：
   - 零拷贝接收路径（`recvZc`）：直接映射内核缓冲区，避免拷贝；
   - 粘包检测：缓冲区已有完整 HTTP 头则跳过 recv 直接解析。
2. **ParseComptime**：调用编译期生成的解析器（见 [06-协议栈](06-protocols.md) §1）；首 4 字节为 `PRI ` 时识别 HTTP/2 前体转入 H2 会话路径。
3. **RouteMatch / ProcessHandler**：进入 A 层前依次执行安全预检（pipeline.zig `applyRequestGates` 实测）：
   - `firewall_mod.global.allowCtx(ctx)` → 拒绝回 403；
   - `guard_mod.global.allowRequest(ctx)` → 拒绝回 429（文本响应 + 关连接）；
   - 然后 `router_gen.matchRouteByPath(path)` 分发（顺序契约见 [07-路由与业务处理器](07-routing-handlers.md) §2）。
4. **WriteTxBuffer**：响应从 `tx_buffer`（或 `tx_file_data` 零拷贝文件映射）经 `Net.send` / `sendLent` 下发，支持大文件流式分发与部分发送续传。
5. **Close**：清理 Arena、归还缓冲、关闭连接。

阶段耗时采样：`profile_sample_rate` 控制每 N 个请求采样一次 `clock_gettime`（0 禁用），采样进入 [observability/path_stage_export.zig](../../src/observability/path_stage_export.zig) 的 parse → handler → response_build → send_prepare 四阶段统计。

## 3. RequestContext（context.zig，B 层核心结构）

关键字段（实测摘录）：

| 字段 | 说明 |
|------|------|
| `id` / `conn_id` | 连接标识 |
| `arena` | 每请求 Arena 分配器（deinit 一次回收全部解析产物） |
| `rx_buffer` / `tx_buffer` | 收发缓冲切片（由 Worker 池借出），配 `rx_len`/`tx_len`/偏移 |
| `recvZc` | 零拷贝接收视图（避免内核→用户态拷贝） |
| `tx_file_data` | 大文件流式分发零拷贝映射（静态服务专用） |
| `method` / `path` | 解析出的 HTTP 元数据，源缓冲区切片（零拷贝） |
| `keep_alive` / `requests_served` | Keep-Alive 与单连接请求计数（`keepalive_max_requests` 上限） |
| `state: ConnectionState` | 状态机当前位置 |
| `peer_id` / `proxy_*` | 代理桥对端与建桥参数（Bridged 路径） |
| `peer_ip4` / `peer_known` | 对端 IPv4 身份（guard per-IP / firewall 用） |
| 关闭原因追踪 | close reason 枚举，供统计 `close_timeout/close_error` 等 |
| `h2_streams` | `[h2_max_streams]H2StreamState`，`h2_max_streams` 编译期默认 16（context.zig），运行时经 `[tuning].h2_max_streams` 可下调 |

## 4. H1 → H2/H3 路径分叉

同一 Worker 事件循环内三条协议路径共享路由与过滤器：

- **HTTP/1.1（含明文转 TLS 端口）**：pipeline.step 状态机全路径。
- **HTTP/2**：解析识别前体后由 [protocol/http2/session.zig](../../src/protocol/http2/session.zig) 接管帧循环，请求完成后经 `router_gen.dispatchUnified` 路由；限流走 `guard.allowGlobal + allowPerIp`（帧内 429，不破坏二进制帧边界，session.zig `respondStream`）。
- **HTTP/3**：UDP 数据报 → zlquic 引擎 → [protocol/http3/adapter.zig](../../src/protocol/http3/adapter.zig) `Http3Adapter.dispatch` → 同样进入 `dispatchUnified`；firewall 用 `allowPeer(peer_ip4, peer_known)`（adapter `dispatch`）。

统一契约 [core/http_types.zig](../../src/core/http_types.zig)：`HttpRequest`（含 `Method` 9 值枚举、`HeaderView`/`HeaderEntry`、stream_id 区分 H1=0）与 `HttpResponse`（status/body/headers）。

## 5. 代理桥状态扩展（Bridged）

命中 `[proxy]` 前缀的请求（`ProxyConnecting`）由 Worker 异步 connect 上游，成功后升级为 `Bridged`：

- 双向 recv 事件经 [worker_bridge.zig](../../src/core/worker_bridge.zig) `bridgeForward` 原样透传（WS 101 后裸帧天然通过，零特判）；
- 空闲窗口 `effectiveIdleNs`：已建桥下游取 `max(idle_timeout, bridge_idle)`（默认桥空闲 300s），避免长连接被常规窗口误杀；
- 一侧关闭时 `shouldCascadePeer` 判定级联关闭对端。

## 6. 失败与防御

- 请求体超 `max_body_bytes`（默认 1MB，可配置）→ 413；走私防护见 [06-协议栈](06-protocols.md) §1.3。
- tx 容量不足：echo/H2 HEADERS 写入返回 false 走重试路径（router_gen 的容量防御 + session 测试覆盖）。
- 路径为空/畸形（不以 `/` 开头）：不回退静态服务，直接旧式 404（router_gen notFoundHandler 注释：曾触发 tx 越界 panic 的修复）。

## 相关页面

[Home](Home.md) ｜ [06-协议栈](06-protocols.md) ｜ [07-路由与业务处理器](07-routing-handlers.md)
