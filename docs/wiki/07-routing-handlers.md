# 07 — 路由与业务处理器

> 核对源：[router/router_gen.zig](../../src/router/router_gen.zig)（372 行）、[handler/static.zig](../../src/handler/static.zig)（651 行）、[handler/proxy.zig](../../src/handler/proxy.zig)（136 行）。设计文档：[../08_proxy_wiring_design.md](../08_proxy_wiring_design.md)。

## 1. 编译期路由表（C 层）

`route_table`（router_gen）当前 **3 条精确路由**，hash 全部编译期计算（Wyhash），运行时一次 hash + 线性扫描：

| 路径 | Handler | 响应 |
|------|---------|------|
| `/` | `indexHandler` | `200 OK`，body `Hello Final`（11B），含 Alt-Svc 头 |
| `/api/status` | `statusHandler` | `200 OK`，body `UP-AND-OK`（9B），含 Alt-Svc 头 |
| `/echo` | `echoHandler` | `200 OK`，回显请求 body（空则回 `echo`），Content-Type text/plain，按 keep-alive 设置 Connection 头 |

新增路由只需向 `route_table` 添加条目（注释明示）；`matchRoute`（comptime switch 版）保留向后兼容，两者由测试 `router_gen: matchRouteByPath matches comptime matchRoute` 断言一致。

**Alt-Svc 模板**：三条响应模板编译期默认通告 `h3=":9443"`；main 启动期调用 `setAltSvcPort(cfg.quic_port)` 重渲染（P2-config，此前硬编码），渲染失败保持旧值。

## 2. 分发顺序契约（P4 红线，测试固化）

```
精确路由命中 → notFoundHandler:
    0. dynamic_routes.match(path) —— [[routes]] radix 命中（精确优先、:name 参数兜底）
    1. redirects.match(path)  —— [[redirects]] 最长前缀命中（段边界）
       → 3xx + Location（H1 与 H2/H3 一致；优先于代理/静态）
    2. 代理前缀命中 —— [proxy] 启用，且站点级 [[sites]].proxy_prefix
       或全局 [proxy].path_prefix 命中（均含段边界检查）
       → beginProxy(ctx)：置 ConnectionState.ProxyConnecting，Worker 异步建桥
    3. staticRoot() 非空且 path 以 '/' 开头
       → 以 [[sites]] 按 Host 选择根目录（未命中或站点仅配 proxy_prefix
         回退 static_root），再应用 [[rewrites]]（前缀替换）后 StaticHandler.handle
       （文件命中 200 / 未命中 404）
    4. 旧式 404（含 Alt-Svc 头）
```

三条红线（均由测试断言）：

1. `/api/status` 精确路由优先于代理前缀 `/api`，绝不劫持；
2. `/api/users` 命中前缀 → `ProxyConnecting`；
3. 段边界防劫持：`/apifile` 不命中 `/api` 前缀 → 回落静态/404。

站点级代理前缀在同一代理步骤内判定：Host 命中 `[[sites]]` 且 path 落在该站点 `proxy_prefix` 的段边界上即视为代理命中；未配置站点前缀时只按全局 `[proxy].path_prefix` 判定。`dispatchUnified`（H2/H3 路径）实现同一顺序，但代理命中简化为同步 `502 Bad Gateway`（异步桥接目前仅 H1 管线），静态回退走 `getFileData`。

## 3. 静态文件服务（StaticHandler）

- **接线**：路由未命中自动回退（`notFoundHandler`）；`static_root` 空字符串则禁用回退。
- **缓存**：zlcore `FileCache`（mmap 零拷贝），main 启动期 `initFileCache` + `preloadRoot()` 递归预热（限量，防 mmap 地址空间膨胀）；冷读回退同步 open/read。
- **头部缓存**：线程本地 4 槽 LRU（`g_static_header_cache`，static.zig），避免重复构造响应头；区分 Keep-Alive / Connection: close 两套。
- **响应特性**：ETag（mtime+size 生成）、Cache-Control、MIME 识别（实测支持 html/css/js/octet-stream）。
- **安全**：路径遍历防护（`/../xxx` → 404，静态回退测试断言不泄漏 `zlwebserver.toml` 内容）；查询串剥离（`/style.css?v=17` 仍命中）。
- **零拷贝发送**：`sendResponse` 设置 `tx_file_data`，大文件不进 tx_buffer。

## 4. 反向代理（Proxy 共享层 + Worker 桥）

架构（P2 重构后，proxy.zig 头注释）：

| 组件 | 职责 |
|------|------|
| [handler/proxy.zig](../../src/handler/proxy.zig) | 共享层门面：re-export 类型/DNS/上游表 API，并实现路由挂载、`captureRequestIfProxied`、`write502` |
| [handler/proxy_types.zig](../../src/handler/proxy_types.zig) | 上游节点/IP 族/`ProxyParams` 纯类型定义 |
| [handler/proxy_dns.zig](../../src/handler/proxy_dns.zig) | IP 字面量解析与双栈 DNS（zlstack 用户态旁路 + 内核回退） |
| [handler/proxy_upstreams.zig](../../src/handler/proxy_upstreams.zig) | 上游节点表（默认进程级，支持 `ServerContext` 注入）、`selectNode`/`beginProxy`/`addUpstream*` 纯函数 |
| [core/worker_ops_proxy.zig](../../src/core/worker_ops_proxy.zig) | Worker 侧：`startProxyConnect`、`serviceProxyConnects`、`proxyFail502`、`finishProxyBridge` |
| [core/worker_proxy_types.zig](../../src/core/worker_proxy_types.zig) | `ProxySlot` / `ProxyPendingEntry` / 容量与超时常量 |
| [core/worker_bridge.zig](../../src/core/worker_bridge.zig) | `bridgeForward` 双向透传、`effectiveIdleNs`、`shouldCascadePeer` 级联关闭 |
| [core/health_check.zig](../../src/core/health_check.zig) | `HealthChecker(Net)`：独立低频线程同步 connect+close 探测，模块级 `should_stop` 可停止 |

关键事实（实测）：

- **上游表**：编译期容量 64（`[proxy].max_upstreams` 可下调），host 静态池 4096B；启动期从 `[[upstreams]]` 快照拷贝（config reload 悬垂消除）；V1 决策 upstreams 变更需重启。
- **负载均衡**：Round-Robin —— `g_rr_cursor.fetchAdd(1) % count` 定起点，`selectNode(tried, start)` 跳过 `is_alive=false` 节点，全部试完返回 null → 502。
- **异步建桥**：`beginProxy` 只置状态，不阻塞数据面；Worker 每轮 `serviceProxyConnects` 推进，connect 超时 `connect_timeout_ms`（默认 3000ms）换下一节点。
- **TLS / H2 回源**：`[[upstreams]].node` 以 `tls://`/`https://` 前缀启用 TLS 1.3 上游，`h2://`/`grpcs://` 启用 TLS + ALPN `h2`，`h2c://`/`grpc://` 启用明文 HTTP/2。H1 回源在桥接态对下游字节加密、对上游密文解密；H2/H2C 回源另外封装 H1↔H2 翻译（单流请求，响应无长度时 chunked）。下游仍只支持 H1 建桥，H2/H3 命中原代理前缀仍回 502。证书校验由 `upstream_verify_tls` / `upstream_ca_file` 控制；回源 mTLS 通过 `upstream_client_cert_file` / `upstream_client_key_file` 出示客户端证书（服务端发送 CertificateRequest 时）。
- **请求捕获与清理**：站点级代理前缀或全局 `[proxy].path_prefix` 命中即捕获完整原始字节；转发前按 RFC 7230 剥离逐跳头（`Expect`/`Proxy-Connection`/`Proxy-Authorization`/`Keep-Alive`/`TE`/`Trailer` 及 `Connection` 点名的头），但保留 `Upgrade` 与 chunked 分帧以支持 WebSocket/上传；其余头部与管线化尾包原样透传。
- **请求缓冲上限**：`max_buffered_request` 默认 131072B，超限 fail-closed（413/502）。
- **桥空闲窗口**：`bridge_idle_timeout_ms` 默认 300000ms（WS 友好）；已建桥下游超时窗口取 max(idle, bridge_idle)。
- **健康检查**：`health_check_interval_ms` 默认 5000ms；探测失败累加 `fail_count`、原子 `is_alive` 翻转，Proxy 选点即时生效（自愈场景见 e2e 脚本）。
- **WebSocket**：设计性零特判 —— 101 切换后同一桥透传裸帧；HTTP 回源本地已验证，WS 端到端 wscat 归双机联调。
- **默认关闭**：`proxy.enabled=false` 时路由不挂载、健康检查不启动，零配置零影响。

## 5. Radix 动态路由

[router/radix_router.zig](../../src/router/radix_router.zig) 提供 Radix Tree（子节点 HashMap O(1) 查找、`:name` 段参数）；[router/dynamic_routes.zig](../../src/router/dynamic_routes.zig) 将其接入生产路径：启动期从 `[[routes]]` 装配，`matchFor` 返回配置的静态响应，H1 与 H2/H3 分发一致。内置 `/`、`/api/status`、`/echo` 仍是编译期 Wyhash 表并优先命中；动态路由只补充“运行期注册”，不替代内置路由。

## 相关页面

[Home](Home.md) ｜ [05-请求流水线](05-request-pipeline.md) ｜ [09-过滤器与安全](09-filters-security.md)
