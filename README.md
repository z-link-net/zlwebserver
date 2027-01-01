# ZLWebServer

基于 zlcore 抽象层的 HTTP/1.1 / HTTP/2 / HTTP/3 服务器，可运行于用户态网络后端或 posix 内核栈。

> 完整文档见 [Repo Wiki（docs/wiki/）](docs/wiki/Home.md)：架构/调度/协议/配置/运维/测试/源码地图，全部基于源码实测编写。
> 简版入口：[中文速览](docs/index.md) ｜ English overview: [docs/overview_en.md](docs/overview_en.md) ｜ 架构图：[docs/archify/zlwebserver-architecture.html](docs/archify/zlwebserver-architecture.html).
> 状态：CURRENT（2026-12-31 源码核查）。

zlwebserver 通过 zlcore 注入 socket 与 QUIC 类型，业务层（HTTP/TLS/路由）与网络后端解耦。`build.zig.zon` 仅依赖 `zlcore`：2026-12 起不再直接依赖或链接 zlstack、zlquic，源码中无 `@import("zlstack")`、无 `extern fn`。规模为 `src/` 下 160 个 .zig 文件、54,401 行，顶层测试 582 个（580 命名 + 2 匿名，2026-12-31 实测）。

## 核心特性

- **后端可切换**：用户态网络栈（Kernel Bypass）或 posix 内核栈，由配置文件 `driver` 键决定；仅在未配置时兼容旧 `ZLWEBSERVER_DRIVER` 环境变量。
- **A+B+C 混合架构**：
  - **A (Layered)**：解耦的业务层、过滤器与处理器。
  - **B (Pipeline)**：基于状态机的数据流转路径。
  - **C (Comptime)**：利用 Zig 编译期特性实现的协议解析器与路由表。
- **多核调度**：主线程分发 + Worker 线程绑核事件循环。
- **反向代理**：支持按路径 location（`[[locations]]`）与多上游组（`[[upstream_groups]]`）的 Round-Robin/least_conn/ip_hash 负载均衡与健康检查（默认关闭）；位置级支持 `strip_prefix`、`forwarded_headers`（`X-Forwarded-*`/`X-Real-IP`）、请求/响应头增删改（`set/add/remove_*_header`、占位符 `{peer_ip}`/`{host}`/`{scheme}`）、连接超时/空闲/请求缓冲上限覆盖、location 级鉴权（`auth` 绑定 `[[auth_policies]]`：Basic/Bearer/HS256 JWT）、IPv4/IPv6 CIDR ACL（`allow`/`deny`）与 GET 代理缓存（`cache_ttl_secs`，每 Worker 有界 LRU）；`[firewall]` 支持 IPv4/IPv6 CIDR 黑白名单；`[[auth_policies]]`/`[[upstream_groups]]`/`[[upstreams]]`/`[[locations]]`/站点头规则等支持 SIGHUP 运行时表快照热加载。H1/H2/H3 与 WS/gRPC 语义一致。
- **协议**：HTTP/1.1（Keep-Alive / Pipelining，含跨 TCP 段半包重驱动）、HTTP/2（流 ID 开放寻址索引、HPACK 动态表环形缓冲）、TLS 1.3（默认后量子混合套件 `mlkem768_x25519`，`tx_pending` 密文滞留与冲刷处理 WouldBlock）、QUIC/HTTP/3（需 `-Dhttp3=true` 构建）。
- **热路径优化**：事件循环阻塞等待返回后刷新时钟（忙轮询不再每轮 clock_gettime）；`RequestContext.tls_established` 连接级缓存；H2 活跃流判定/空闲槽清理合并；H2 优先级空表快路径；AES-GCM 密钥上下文缓存；活跃 TCP 连接自旋轮次 `active_spin_count` 可配。
- **静态文件**：启动期 mmap 预热缓存；posix 明文 H1 下大文件响应使用 `sendfile(2)` 零拷贝。

## 功能接入状态（以代码为准）

> 说明：本表如实区分「已接入生产数据面」与「已实现但未接线（TARGET）」，
> 避免读者按宣传语假设所有能力开箱可用。接线状态以 `router_gen.zig` 的
> `route_table` 与各 handler 是否有生产调用方为唯一事实来源。

| 能力                                         | 状态                                                                                                                                                                                                                                                            | 说明                                                                                                                         |
| -------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| HTTP/1.1 Keep-Alive / Pipelining             | ✅ 已接入                                                                                                                                                                                                                                                       | 编译期解析器，含请求走私防护；明文 H1 简单 GET/HEAD 响应可合批发送                                                           |
| HTTP/2（session/hpack/huffman/flow-control） | ✅ 已接入                                                                                                                                                                                                                                                       | 经 `dispatchUnified` 路由                                                                                                    |
| HTTP/3 / QUIC                                | ✅ 已接入                                                                                                                                                                                                                                                       | QUIC 类型经 zlcore 拉入（native 纯 Zig 引擎为默认，hybrid/ngtcp2 可选），需 `-Dhttp3=true` 构建且配置 `enable_http3=true`    |
| TLS 1.3（含 >16KB 大响应分片）               | ✅ 已接入                                                                                                                                                                                                                                                       | 记录级分片按 16KB 切片加密                                                                                                   |
| 路由 `/`、`/api/status`、`/echo`             | ✅ 已接入                                                                                                                                                                                                                                                       | 当前实际生效的业务路由                                                                                                       |
| 静态文件服务（StaticHandler）                | ✅ 已接入（H1/H2/H3）                                                                                                                                                                                                                                   | 路由未命中时自动回退静态服务；含路径遍历防护与查询串剥离；posix 明文 H1 大文件走 `sendfile(2)`；H2/H3 使用文件缓存 mmap + `body_stable` 借用切片按流控分片流式写回；单段 Range 覆盖静态与内置/动态路由 |
| 反向代理 / 负载均衡                          | ✅ 已接入：H1/H2/H3 下游均支持反向代理，可按 `[[locations]]` 最长前缀路由到不同 `[[upstream_groups]]`（组内独立 LB/健康阈值/故障转移，位置级超时与请求缓冲覆盖、`strip_prefix`、`forwarded_headers`、请求/响应头增删改），可回源 H1/TLS H1/H2C/TLS H2 与 `h3://` QUIC 上游（`h3://` 仅 IPv4、worker 内按节点复用 QUIC 会话、响应流式回源并透传 trailers）；H2 与 H3 下游 → H2/H2C/TLS H2 上游均支持会话池与建连合并；H2/H3 下游代理支持小定长可压缩响应压缩；H1/H2 下游 WebSocket 与 H3 下游 RFC 9220 扩展 CONNECT 均可经代理隧道回源（含 `h3://` 上游）；本地 loopback 端到端验证通过，双机权威性能仍归联调 | 默认 `proxy.enabled=false`，零配置零影响；旧配置（无 groups/locations）行为不变；`h3://` 启动期解析 IPv4；本地验证 `scripts/proxy_e2e_check.sh`；详细边界见 [09 路由设计](docs/09_location_routing_design.md) 与 [15-limitations-roadmap.md](docs/wiki/15-limitations-roadmap.md) |
| 鉴权 / 访问控制 / 代理缓存 / 热加载（Phase 2） | ✅ 已接入                                                                                                                                                                                                                                                       | `[[auth_policies]]`（Basic/Bearer/HS256 JWT）+ location `auth`（401 + `WWW-Authenticate`，不记录凭据）；location `allow`/`deny` 与 `[firewall]` IPv4/IPv6 CIDR 黑白名单（posix H1/H2 原生 IPv6，未知对端配置 ACL 时 fail-closed）；location `cache_ttl_secs` 每 Worker 有界内存 LRU（键含代际/location/方法/Host/路径查询/Accept-Encoding，仅 GET 200 定长响应，跳过 Set-Cookie/禁缓存指令/带 Authorization 请求，命中回写 Age；H1/H2/H3 命中与捕获）；SIGHUP 重建运行时表快照原子换代（在途请求按代际读旧快照，H2/H3 会话池按代际回收）；端到端 `scripts/phase2_features_check.sh`（29 项，含 JWT/H1+H2C/IPv4+IPv6/热加载）与 `scripts/phase2_h3_check.sh`（12 项，aioquic HTTP/3 下游含 IPv6 ACL）通过。限制：未含 OAuth/OIDC/forward-auth，`[proxy]` 全局开关/前缀/参数热加载为原地更新且旧快照保留至关停，缓存为每 Worker 子集，超时/端点/路由表等仍重启生效项见 [08 §11](docs/wiki/08-configuration.md) |
| HTTP/3 0-RTT / H2+H3 推送与优先级            | ✅ 已接入（native 与 hybrid/ngtcp2 服务端；`[tls].enable_0rtt` 默认关闭）                                                                                                                                                                              | HTTP/3 下游 0-RTT：NewSessionTicket 签发、PSK 恢复、early_data 接受与 0-RTT 报文/early key 安装，单次票据防重放（hybrid 回调已接 `ngtcp2_conn_install_0rtt_key` 与票据提交）；H2/H3 服务端推送由响应 `Link: rel=preload` 触发（H3 需 `MAX_PUSH_ID`，hybrid 已对齐）；H2 依赖树优先级调度与 H3 RFC 9218 `PRIORITY_UPDATE` 已接线（hybrid 按 TX 流优先级排序）；`h3://` 上游客户端 0-RTT 仍为 native |
| WebSocket / gRPC / 主动健康检查              | ✅ WebSocket：H1 `Upgrade: websocket`、H2 RFC 8441 扩展 CONNECT、H3 RFC 9220 扩展 CONNECT 均可建立双向隧道并回源 H1/TLS H1/H2C/TLS H2 与 `h3://` QUIC 上游（H3 下游隧道 native 与 hybrid/ngtcp2 服务端均已实现，hybrid 以单测/混合构建验证；`h3://` 隧道复用 worker 级 QUIC 会话池）；未知 `:protocol` / 传统 CONNECT 回 501；H1 `Upgrade` 经 `h3://` 上游时自动合成 101 并重算 `Sec-WebSocket-Accept`；本地 aioquic/h2/原生 H1 回环链式验证通过，双机 `wscat` 与 H3 专项仍归联调。主动健康检查已接线；gRPC H2 下游 → H2C/TLS H2 上游已打通（请求/响应 trailers 透传） | WebSocket 隧道实现见 [h3_proxy.zig](src/core/h3_proxy.zig)、[worker_ops_proxy_h3.zig](src/core/worker_ops_proxy_h3.zig)、[worker_ops_upstream_h3.zig](src/core/worker_ops_upstream_h3.zig)、[h2_proxy.zig](src/core/h2_proxy.zig)；`h3://` 上游隧道经 zlquic `http3/upstream_client.zig` 扩展 CONNECT 会话流 |

## 架构概览

```text
[ zlwebserver ]  <-- 业务层 (HTTP/TLS/Handlers)
      |
[    zlcore    ]  <-- 框架层 (调度/无锁队列/内存池) + socket/QUIC 抽象
      |
[ zlstack | posix ]  <-- 网络后端 (用户态协议栈或内核栈)
```

## 快速开始

### 1. 编译

```bash
# 默认构建（zlstack 后端，-Denable-zlstack 默认为 true）
zig build -Doptimize=ReleaseFast

# posix 内核栈路径
zig build -Denable-zlstack=false -Doptimize=ReleaseFast
```

### 2. 配置 (`zlwebserver.toml`)

```toml
port = 8080
workers = 8
static_root = "./www"

[metrics]
proc_dir = "/var/run/zlwebserver"

[[upstreams]]
node = "127.0.0.1:9000"
# H1 下游可回源 H2：h2c://（明文）或 h2:// / grpcs://（TLS + ALPN h2）
# node = "h2c://127.0.0.1:9001"
```

完整字段见 [docs/wiki/08-configuration.md](docs/wiki/08-configuration.md)。

### 3. 运行

```bash
# 默认：读取当前目录 zlwebserver.toml（不存在则尝试 ./zlwebserver/zlwebserver.toml）
zlwebserver

# 指定配置文件
zlwebserver -c /etc/zlwebserver/zlwebserver.toml
zlwebserver --config=/etc/zlwebserver/zlwebserver.toml

# 指定配置目录：等价于读取 <dir>/zlwebserver.toml
zlwebserver -d /etc/zlwebserver
```

配置路径优先级：`-c/--config` > `-d/--config-dir` > `ZLWEBSERVER_CONFIG` > `ZLWEBSERVER_CONFIG_FILE` > 工作目录探测。相对路径均以**工作目录**为准。

## 自查监控

每秒由定时器线程输出诊断指标并写 proc 文件：

- 指标行格式为 `=== DIAGNOSTIC METRICS ===`（10 项编号指标）与 `[LIFECYCLE_METRICS]`（生命周期计数），均为 `std.log.info`，在编译期 `.warn` 下不输出。
- 默认只输出停滞时的 `ZLWEBSERVER_WATCHDOG|…`；每秒 `[WORKER_PATH_DIAG]` 需设置 `ZLWEBSERVER_PATH_DIAG=1`，QUIC `[QUIC_TX_DIAG]` 需设置 `ZLWEBSERVER_QUIC_TX_DIAG=1`（默认关闭以降低压测热路径开销）。
- proc 快照写入目录优先级：`[metrics].proc_dir` > `ZLWEBSERVER_RUN_DIR` > 按后端默认（`/var/run/zlstack` 或 `/var/run/zlwebserver`），文件为 `metrics` / `timeout` / `app_stage`。

## 性能压测与基准

- zlwebserver 可与 `zlstackd` 多实例并行部署；具体性能数字以联调口径为准，不在 README 复述。
- 权威性能数据与双机压测规范：[../zlstack/docs/dual-host-benchmark.md](../zlstack/docs/dual-host-benchmark.md)
- 阶梯压测脚本：[../zlstack/scripts/bench/http/run_stepped_bench.sh](../zlstack/scripts/bench/http/run_stepped_bench.sh)
- 运维与压测脚本总览：[../zlstack/scripts/README.md](../zlstack/scripts/README.md)

## 许可证

Apache License 2.0
