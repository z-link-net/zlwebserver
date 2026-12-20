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
    2. [[locations]] 命中 —— Host + 路径段边界最长前缀（route_table.resolveProxyFor）
       → 记录 RequestContext.location_idx → beginProxy(ctx)
    3. 旧式代理前缀命中 —— [proxy] 启用，且站点级 [[sites]].proxy_prefix
       或全局 [proxy].path_prefix 命中（均含段边界检查；仅在未命中 locations 时回退）
       → beginProxy(ctx)：置 ConnectionState.ProxyConnecting，Worker 异步建桥
    4. staticRoot() 非空且 path 以 '/' 开头
       → 以 [[sites]] 按 Host 选择根目录（未命中或站点仅配 proxy_prefix
         回退 static_root），再应用 [[rewrites]]（前缀替换）后 StaticHandler.handle
         （文件命中 200 / 未命中 404）
    5. 旧式 404（含 Alt-Svc 头）
```

代理判定唯一入口为 `router/route_table.zig` 的 `resolveProxyFor`：H1 管线捕获、`notFoundHandler`、H2 会话（`h2_proxy.resolveProxyLocation`）、H3 adapter 与 WebSocket 扩展 CONNECT 均复用它；查询串不参与段边界判定。

三条红线（均由测试断言）：

1. `/api/status` 精确路由优先于代理前缀 `/api`，绝不劫持；
2. `/api/users` 命中前缀 → `ProxyConnecting`；
3. 段边界防劫持：`/apifile` 不命中 `/api` 前缀 → 回落静态/404。

站点级代理前缀在同一代理步骤内判定：Host 命中 `[[sites]]` 且 path 落在该站点 `proxy_prefix` 的段边界上即视为代理命中；未配置站点前缀时只按全局 `[proxy].path_prefix` 判定（两者均在未命中 `[[locations]]` 时生效）。H1 走字节级异步桥；H2 下游在 `respondStream` 命中代理前缀时改为流级异步回源（`h2_proxy.isProxyHit` → 构造 H1 请求 → H2 上游优先复用 worker 内的回源会话（一条上游连接承载多流），无可用会话才建连 → H1 响应增量解析回 H2 帧）；H3 下游经 `h3_proxy_hook` 交给当前 Worker 异步建连（`worker_ops_proxy_h3`），上游响应由 `response_parse` 增量编码进有界待发缓冲（64 KiB），经引擎 `http3Respond(cid, sid, data, fin)` 分片写回（`Response.deferred`；引擎背压时下轮重试，上游读取随缓冲满/恢复暂停并重新 arm）；支持 >1 MiB 流式响应与 trailing HEADERS 响应 trailers，**H2/H2C/TLS H2 上游已接入回源会话池与同节点建连合并**（H1/TLS H1 仍每流一条连接），支持小定长可压缩响应压缩；未写出响应前失败回 502/504/413、写出后失败以 FIN 截断；构造失败/拒绝时同步 502。静态回退使用文件缓存 mmap `FileMeta` + `body_stable` 借用切片，H2/H3 按流控分片流式写回。

## 3. 静态文件服务（StaticHandler）

- **接线**：路由未命中自动回退（`notFoundHandler`）；`static_root` 空字符串则禁用回退。
- **缓存**：zlcore `FileCache`（mmap 零拷贝），main 启动期 `initFileCache` + `preloadRoot()` 递归预热（限量，防 mmap 地址空间膨胀）；冷读回退同步 open/read。
- **头部缓存**：线程本地 4 槽 LRU（`g_static_header_cache`，static.zig），避免重复构造响应头；区分 Keep-Alive / Connection: close 两套。
- **响应特性**：ETag（mtime+size 生成）、Last-Modified、Date/Server/Vary/Accept-Ranges、Cache-Control；条件请求 304 与单段 Range 206/416（三协议一致，单段 Range 同时覆盖 H2/H3 内置/动态路由与 H1 内置 `/`、`/api/status`、`/echo`、`/api/trailers`）；静态编码 sidecar（`.gz/.br/.zst`）与可选运行期 br/zstd/gzip；H2/H3 下游代理对小定长可压缩响应做运行期压缩并改写响应头（H1 透明字节桥不压缩）；MIME 识别覆盖 html/htm/css/js/mjs/json/map/xml/txt/svg/图片/字体/wasm/pdf/mp4 等，未知回落 `application/octet-stream`。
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
| [core/worker_ops_proxy.zig](../../src/core/worker_ops_proxy.zig) | Worker 侧：`startProxyConnect`、`serviceProxyConnects`、`proxyFail502`、`finishProxyBridge`；H2 流级代理 `startH2ProxyConnect`/`finishH2ProxyBridge`/`serviceH2Proxy`/`h2ProxyOnEvent` |
| [core/h2_proxy.zig](../../src/core/h2_proxy.zig) | H2 下游流级代理 Link：H1 响应增量解析成帧、窗口/容量背压、错误收尾（502/504/413）；流槽释放时同步解链（`clearLinkSlot`），避免下游流槽复用后读到悬垂 Link |
| [protocol/http2/client_session.zig](../../src/protocol/http2/client_session.zig) | H2 回源多流会话：连接级共享 HPACK 解码器、每流 H1 请求/响应翻译、按流接收窗口（消费才归还）、连接窗口按 32 KiB 批量归还、RST/GOAWAY 收敛 |
| [core/worker_ops_proxy.zig](../../src/core/worker_ops_proxy.zig)（会话池） | `h2SessionOnEvent`/`h2SessionOnRecv`/`serviceH2Sessions`：复用命中、连接事件按会话分发、空闲回收与坏连接收敛 |
| [handler/proxy_request.zig](../../src/handler/proxy_request.zig) | H2 请求头/体 → H1 请求字节（伪头还原、逐跳头剥离、`Connection: close` + 重算 `Content-Length`） |
| [protocol/http1/response_parse.zig](../../src/protocol/http1/response_parse.zig) | 上游 H1 响应增量解析（Content-Length / chunked / until-close / trailers，走私与截断拒绝） |
| [core/worker_proxy_types.zig](../../src/core/worker_proxy_types.zig) | `ProxySlot` / `ProxyPendingEntry` / 容量与超时常量 |
| [core/worker_bridge.zig](../../src/core/worker_bridge.zig) | `bridgeForward` 双向透传、`effectiveIdleNs`、`shouldCascadePeer` 级联关闭 |
| [core/health_check.zig](../../src/core/health_check.zig) | `HealthChecker(Net)`：独立低频线程主动探测（连接级或 HTTP `GET <path>`，`h3://` 走 HEAD），连续成功达阈值恢复，模块级 `should_stop` 可停止 |

关键事实（实测）：

- **上游表**：编译期容量 64（`[proxy].max_upstreams` 可下调），host 静态池 4096B；启动期从 `[[upstreams]]` 快照拷贝（config reload 悬垂消除）；V1 决策 upstreams 变更需重启。
- **负载均衡**：`[proxy].lb` 支持 `round_robin`（按节点 `weight` 加权，`g_rr_cursor` 定起点）/ `least_conn`（按 `active_conns / weight` 取最小，权重越大可承载并发越多，并列按游标轮转）/ `ip_hash`（按客户端 IP 固定落点，未知对端退回轮询）/ `hash`（按 `hash_key` 指定的 URI / 请求头 / Cookie / 对端 IP 取键，加权 Rendezvous（HRW）哈希选点：节点上下线只迁移原属该节点的键，其余键落点不变；取不到键时回落轮询）；`selectNode(tried, start)` 跳过 `is_alive=false` 节点，全部试完返回 null → 502。配置 `slow_start_secs` 后，节点经主动探活恢复时记录恢复时刻，权重在窗口内从 1 线性爬升到 `weight`（round_robin / least_conn / hash 生效，避免恢复瞬间打满）。
- **异步建桥**：`beginProxy` 只置状态，不阻塞数据面；Worker 每轮 `serviceProxyConnects` 推进，connect 超时 `connect_timeout_ms`（默认 3000ms）换下一节点。
- **TLS / H2 回源**：`[[upstreams]].node` 以 `tls://`/`https://` 前缀启用 TLS 1.3 上游，`h2://`/`grpcs://` 启用 TLS + ALPN `h2`，`h2c://`/`grpc://` 启用明文 HTTP/2。H1 回源在桥接态对下游字节加密、对上游密文解密；H2/H2C 回源另外封装 H1↔H2 翻译（单流请求，响应无长度时 chunked）。**H2 下游 → 上游**按节点标志分流：明文 H1 直接写请求字节，`tls`/`h2` 节点复用 `upstream_tls` 编解码层（请求在线翻译/加密，上游响应还原为 H1 明文后走同一条增量解析与成帧链路），因此 H1 / TLS H1 / H2C / TLS H2 四类上游均已接入。其中 H2/H2C 上游走**回源会话池**：一个 worker 内按上游节点复用最多 `h2_max_streams` 条连接，同一连接上以奇号流并发承载多条下游流；连接由池条目持有，单条下游流结束只回收该流（未结束则上行 `RST_STREAM(CANCEL)`），空闲超过 `[proxy].bridge_idle_timeout_ms` 才关连接。上游 H1 头名在 `h2client.encodeHead` 统一小写化（H2 要求）。同一节点建连在途期间的并发流会合并到同一次建连（connect coalescing）：发起者占用待定池槽并建连，后到流登记为等待者，建连完成后在同一会话上逐个开流。H3 下游走流级代理（`worker_ops_proxy_h3.zig`）：支持 H1/TLS H1/H2C/TLS H2 与 `h3://`（QUIC 上游）四/五类上游，响应增量编码并经受背压有界缓冲流式写回 H3（支持 >1 MiB、响应 trailers 与小定长可压缩响应压缩）；**H2/H2C/TLS H2 上游接入回源会话池与同节点建连合并**（与 H2 下游共享池实现、按 `SessionKind` 隔离条目；H1/TLS H1 上游仍每流一条连接）。H2/H3 下游同样可通过 `h3://` 节点回源（`worker_ops_upstream_h3.zig`，非阻塞 QUIC 会话池由 worker 每轮驱动；同节点复用连接，单会话最多 16 并发流，空闲按 `bridge_idle_timeout_ms` 回收；响应按 H3 帧增量解析并流式合成为 H1 chunked + trailer 段，支持 >1 MiB 与响应 trailers）；H1 下游也已支持 `h3://` 节点：命中后启动同一非阻塞 H3 会话池任务，响应合成 H1 字节后按 tx 缓冲可用空间经 `bridgeForward` 分块写出，全部写出后关闭下游（`Connection: close`），任务由 worker 每轮 `service` 驱动。证书校验由 `upstream_verify_tls` / `upstream_ca_file` 控制；回源 mTLS 通过 `upstream_client_cert_file` / `upstream_client_key_file` 出示客户端证书（服务端发送 CertificateRequest 时；TLS/H2 与 `h3://` QUIC 上游均生效）。
- **请求捕获与清理**：站点级代理前缀或全局 `[proxy].path_prefix` 命中即捕获完整原始字节；转发前按 RFC 7230 剥离逐跳头（`Expect`/`Proxy-Connection`/`Proxy-Authorization`/`Keep-Alive`/`TE`/`Trailer` 及 `Connection` 点名的头），但保留 `Upgrade` 与 chunked 分帧以支持 WebSocket/上传；其余头部与管线化尾包原样透传。
- **请求缓冲上限**：`max_buffered_request` 默认 131072B，超限 fail-closed（413/502）。
- **WebSocket over H2（RFC 8441）**：H2 下游用扩展 CONNECT（`:method=CONNECT` + `:protocol: websocket`）建隧道时，`session_frames.startWsProxyStream` 立即构造 H1 升级请求（补 `Upgrade: websocket` / `Connection: Upgrade` / 随机 `Sec-WebSocket-Key` / 缺省 `Sec-WebSocket-Version: 13`，去掉 H2 伪头与客户端 key）并标记 WS 隧道；worker 侧 `h2_proxy.Link` 增加隧道模式：上游 101 转成下游 `200`（RFC 8441 §5，可选回带 `sec-websocket-protocol`），随后 `stage` 字节与下游 DATA 帧双向互转（下行仍受流窗口背压，上行有 256 KiB 待发上限，超限 `RST_STREAM(CANCEL)`）。关闭语义：下游 END_STREAM → 冲完待发字节后关闭上游；上游 EOF → 下游补 END_STREAM；下游 RST → 关闭上游。上游非 101（4xx/5xx）回落常规 H1 响应翻译，错误页原样透传。回源支持 H1 / TLS H1 上游（原始 H1 升级 + 101 解析）与 H2/H2C 上游（扩展 CONNECT 客户端：`client_session.openWsStream` 将 H1 升级请求翻译为 `:method=CONNECT` + `:protocol=websocket`，`sendWsData`/`endWsStream` 发送隧道 DATA/END_STREAM，上游 200 响应合成 H1 101 交由 `driveWsSlice` 继续处理，可与普通 H2 流共用会话池）；H1 下游 `Upgrade: websocket` 回源 H2/H2C 上游由 `protocol/http2/client.zig` 的 `tunnel` 模式支持（合成 101 + Accept，DATA 透传），上游结束后通过 `upstream_tls.wsTunnelEnded` 关闭桥接两侧。
- **响应 trailers**：H1↔H2 双向均已透传——H2 上游的 trailing HEADERS 由 `h2client` 转成 H1 chunked trailer 块（无 `Content-Length` 时才 chunked）；H1 上游的 chunked trailer 段由 `response_parse` + `h2_proxy` 编成下游 trailing HEADERS(END_STREAM|END_HEADERS)，下游写不下时保留 trailer 字节重试；H3 下游流级代理同样在 `response_parse` 的 trailers 事件中把字段小写化/过滤后经 `h3_server.encodeTrailers` 编码为 trailing HEADERS 帧，随 DATA 之后的流式分片写出。请求 trailers 已透传：H2 下游 trailers 经 `HttpRequest.trailers` 暴露，由 `proxy_request.buildH1Request` 编码为 H1 chunked trailer 段（H2/H2C 上游再由 `client_session` 还原为 trailing HEADERS）；H1 请求 trailer 在原始字节桥中天然透传。
- **桥空闲窗口**：`bridge_idle_timeout_ms` 默认 300000ms（WS 友好）；已建桥下游超时窗口取 max(idle, bridge_idle)。
- **健康检查**：`health_check_interval_ms` 默认 5000ms；探测失败累加 `fail_count`、原子 `is_alive` 翻转，Proxy 选点即时生效（自愈场景见 e2e 脚本）。TCP/UDP/UDS 节点默认走同步 connect/close；配置 `health_check_path` 后按上游协议探活：明文 H1 TCP 上游发 `GET <path>` 并解析状态行；TLS H1 上游经 TLS 1.3 客户端（ALPN `http/1.1`，沿用 `upstream_verify_tls`/`upstream_ca_file`/mTLS 凭据）发 `GET <path>`；H2/H2C 上游通过 H2 客户端发送请求帧并解析响应 `:status`（TLS 时 ALPN `h2`）；2xx/3xx 判活，超时 `health_check_timeout_ms`；`h3://` 节点在健康检查线程内用 zlquic 非阻塞 H3 客户端同步驱动一次 `HEAD <path>`（默认 `/`）探活（收到任意状态码的完整 HTTP/3 响应即判活，超时/握手失败判死；不占用 worker 事件循环）。恢复侧 `health_check_healthy_after`（默认 1）要求连续成功达到阈值才复活，避免探测抖动反复上下线；数据面建桥/回源连接成功会清零 `fail_count`（被动成功），连续失败语义与 `unhealthy_after` 一致。`[[upstream_groups]]` 可按组覆盖 `health_check_path`/`health_check_timeout_ms`/`health_check_healthy_after`（未配置继承 `[proxy]`，显式空路径关闭该组 HTTP 探活）。
- **响应级故障转移（next_upstream_status）**：`[proxy].next_upstream_status` 配置状态码列表（如 `"502,503,504"`）。下游请求在响应头尚未转发前扣住响应；命中状态码且请求方法幂等（GET/HEAD/OPTIONS/PUT/DELETE/TRACE）且组内仍有下一节点时，解绑并关闭当前上游、递增 `tries` 重放原请求字节；全部节点尝试完后放行最后一个响应。当前覆盖：H1 下游（H1/TLS H1 上游桥、H1→H2/H2C/TLS H2 上游会话流与 H1→H3 上游任务）、H2 下游（H1/TLS H1 上游桥、H2/H2C/TLS H2 会话池与 `h3://` 上游）、H3 下游（H1/TLS H1 上游、H2/H2C/TLS H2 会话池与 `h3://` 上游）；非幂等请求（如 POST）不重试。
- **代理高可用（粘性会话与探活增强）**：`[proxy]` / `[[upstream_groups]]` 新增 `sticky_cookie` 与 `sticky_ttl_secs`：Cookie 值为节点稳定标识（`host+port+proto` 的 64 位哈希十六进制，与节点下标无关，重排/热加载后仍指向同一后端）；选点命中且节点存活时固定落到该节点，未命中/节点下线/畸形值回落 LB；响应侧经 H1 响应过滤器与 H2/H3 流级代理注入 `Set-Cookie: <name>=<id>; Path=/; HttpOnly[; Max-Age=N]`（H2/H3 通过 `resp_ops` 合并注入）。注意：注入 `Set-Cookie` 的响应按既有缓存规则不进入代理缓存（`proxy_cache` 跳过带 `Set-Cookie` 的响应），需要缓存与粘性同时生效的场景应改用 `ip_hash`。
- **WebSocket**：设计性零特判 —— 101 切换后同一桥透传裸帧；HTTP 回源本地已验证，WS 端到端 wscat 归双机联调。
- **WebSocket over H3（RFC 9220）**：H3 下游 `CONNECT` + `:protocol: websocket` 命中 `[proxy]` 时走 `h3_proxy` 隧道（native QUIC 引擎原生支持，hybrid/ngtcp2 不支持）：上游 101 转成下游 H3 `:status 200`（可回带 `sec-websocket-protocol`），后续 DATA 帧与上游字节流双向透传（上行待发上限 256 KiB，超限按失败收敛）；下游 FIN → 冲完待发后关闭上游并补 FIN，上游 EOF → 下游补 FIN，下游 RESET_STREAM → 回收 Link；未知 `:protocol` 与传统 CONNECT 回 501；回源支持 H1/TLS H1/H2C/TLS H2 与 `h3://` 上游（`worker_ops_upstream_h3` 解析 H1 升级请求后经 zlquic `upstream_client.Session` 发扩展 CONNECT，2xx 合成 H1 101 并按下游 key 重算 `Sec-WebSocket-Accept`；H1/H2/H3 下游通用，隧道复用 worker 级 QUIC 会话池）。
- **默认关闭**：`proxy.enabled=false` 时路由不挂载、健康检查不启动，零配置零影响。
- **按路径路由与多上游组（Phase 1）**：`[[upstream_groups]]` 定义互不串组的节点池（组内独立 `lb` 策略/游标/`unhealthy_after`；旧 `[[upstreams]]` 不写 `group` 归入隐式 `"default"` 组）；`[[locations]]` 按 Host + 路径段边界最长前缀（同长度带 `host` 优先）把请求路由到指定组，并支持位置级覆盖：
  - `strip_prefix`：把匹配前缀替换为目标前缀（`""` 剥离），H1/H2/H3 与 WS/gRPC 一致；
  - `forwarded_headers = true`：自动注入/追加 `X-Forwarded-For`、`X-Real-IP`、`X-Forwarded-Proto`、`X-Forwarded-Host`；
  - `set/add/remove_request_header`、`set/add/remove_response_header`（按配置顺序执行，支持 `{peer_ip}`/`{host}`/`{scheme}` 占位符；禁止改定界/逐跳头，Host 仅允许 `set`）；
  - `connect_timeout_ms` / `bridge_idle_timeout_ms` / `max_buffered_request` 按 location 覆盖（贯通 H1 桥、H1→H2 会话流、H2/H3 流级代理与 `h3://` 回源任务）。
  - 响应头操作在 H1 响应过滤器（`handler/proxy_h1_compress.zig`，流式响应只缓冲头块）、H2 `core/h2_proxy.zig` 与 H3 `core/h3_proxy.zig` 统一应用；H1 带请求侧改写的 location 截断为单请求并注入 `Connection: close`（WS Upgrade 保留握手语义）；H2/H3 WS 扩展 CONNECT 的握手响应头暂不应用响应头操作。
  - 设计细节与决策见 [docs/09_location_routing_design.md](../09_location_routing_design.md)。

- **鉴权 / location ACL / 代理缓存 / 热加载（Phase 2）**：
  - 访问控制：`[[locations]]` 的 `allow`/`deny` 支持 IPv4/IPv6 CIDR（`core/ip_acl.zig` 统一解析与匹配），`[firewall]` 支持 IPv4/IPv6 CIDR `blacklist` + `allowlist`（非法 CIDR 校验期 fail-closed）；posix 后端对端身份支持 IPv4 + 原生 IPv6（H1/H2），H3 对端由 QUIC 引擎提供 IPv4 + 原生 IPv6；per-IP 令牌桶支持 IPv6 键；`peer_known=false` 仍按未知策略处理；
  - 鉴权：`[[auth_policies]]` 支持 `basic`（静态 `user:pass`）、`bearer`（静态令牌）与 `jwt`（HS256，校验 exp/nbf/iss/aud，拒绝 none/其他 alg），location 以 `auth = "策略名"` 绑定；统一分发顺序为 防火墙 → location ACL → 令牌桶限流 → 鉴权，H1/H2/H3 一致；失败返回 401 + `WWW-Authenticate`（不记录/不回显凭据）；
  - 代理缓存：location `cache_ttl_secs > 0` 启用每 Worker 有界内存 LRU（256 条 / 8 MiB），键含表代际 + location + 方法 + Host + 路径/查询 + `Accept-Encoding`，仅缓存 GET 200 定长响应（跳过 `Set-Cookie`、`Cache-Control: no-store/private/no-cache`、chunked 与不可控 `Vary`），命中回写 `Age`；带 `Authorization` 请求与绑定鉴权的 location 不缓存；H1/H2/H3 下游均支持命中与捕获（H2/H3 对带响应头操作的 location 不捕获原始响应）；
  - 热加载：`[[auth_policies]]`/`[[upstream_groups]]`/`[[upstreams]]`/`[[locations]]`/`[[redirects]]`/`[[headers]]`/`[[rewrites]]`/`[[sites]]` 以不可变运行时表快照原子换代（`ServerContext.publishTables`），H1/H2/H3 在途请求/流/回源链路均携带捕获代际读取旧快照的 location 参数、上游组与节点；H2/H3 回源会话池按代际隔离并回收旧空闲会话；监听端口/套件/`[[routes]]`/TLS 启停仍需重启；`[proxy]` 全局开关/前缀/参数热加载仍为原地更新，旧快照保留至进程退出（频繁 SIGHUP 会累积内存）；
  - 端到端回归：`scripts/phase2_features_check.sh`（29 项：JWT/Bearer/Basic、CIDR/IPv4/IPv6 ACL（H1/H2C）、H1+H2C 缓存命中与 Set-Cookie 不缓存、SIGHUP 热加载响应头/鉴权策略/location ACL/路由与上游节点）与 `scripts/phase2_h3_check.sh`（12 项检查：aioquic HTTP/3 下游 Bearer/JWT、IPv4/IPv6 ACL、缓存捕获/命中、Set-Cookie 不缓存）。

## 5. Radix 动态路由

[router/radix_router.zig](../../src/router/radix_router.zig) 提供 Radix Tree（子节点 HashMap O(1) 查找、`:name` 段参数）；[router/dynamic_routes.zig](../../src/router/dynamic_routes.zig) 将其接入生产路径：启动期从 `[[routes]]` 装配，`matchFor` 返回配置的静态响应，H1 与 H2/H3 分发一致。内置 `/`、`/api/status`、`/echo` 仍是编译期 Wyhash 表并优先命中；动态路由只补充“运行期注册”，不替代内置路由。

## 相关页面

[Home](Home.md) ｜ [05-请求流水线](05-request-pipeline.md) ｜ [09-过滤器与安全](09-filters-security.md)
