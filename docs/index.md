# zlwebserver — 中文速览

> 架构图：[archify/zlwebserver-architecture.html](archify/zlwebserver-architecture.html)

状态：CURRENT（与中文 Wiki 对齐，2026-12-31 源码核查）。

zlwebserver 是基于 **zlcore** 抽象层构建的 HTTP 服务器：网络后端通过 zlcore 的 socket trait
注入，同一套服务端代码可运行在用户态网络栈（zlstack / kernel bypass）或 Linux POSIX 内核栈上。

本文件是简版中文入口；完整、逐源码核对的权威文档见 [Wiki 首页](wiki/Home.md)。
英文入口见 [overview_en.md](overview_en.md)。

## 1. 核心能力

| 维度 | 说明 |
|---|---|
| 协议 | HTTP/1.1（keep-alive、pipelining）、HTTP/2、HTTP/3 / QUIC、TLS 1.3 |
| 后端 | `zlstack` 用户态驱动，或 `posix` 内核栈 |
| TLS | 纯 Zig 实现（已移除 OpenSSL），支持国密与后量子套件 |
| 架构 | A+B+C 混合：业务 Filter/Handler、Pipeline 核心、编译期代码生成层 |
| 调度 | Worker 线程绑核、独立事件循环；可选解耦适配器模式 |
| 反向代理 | Round-Robin 负载均衡、异步建桥、健康检查（默认 `proxy.enabled=false`） |
| 静态文件 | FileCache 启动期 mmap 预热；POSIX 明文 H1 走 `sendfile(2)` |

规模（2026-12-31）：`src/` 下 160 个 Zig 文件 / 54,401 行，顶层测试 582 个（580 命名 + 2 匿名）；
`build.zig.zon` 仅依赖 `zlcore`。

## 2. 构建

```bash
# 默认：zlstack 用户态后端
zig build -Doptimize=ReleaseFast

# POSIX 内核栈（无需 AF_XDP 硬件 / 大页）
zig build -Denable-zlstack=false -Doptimize=ReleaseFast

# 测试
zig build test
zig build test-http3        # Http3Adapter 相关子集
```

关键构建选项：`-Denable-zlstack`（默认 `true`）、`-Dhttp1` / `-Dhttp2` / `-Dhttp3`
（默认均为 `true`）、`-Dengine`（`native` 纯 Zig QUIC，默认；或 `hybrid` ngtcp2）、`-Doptimize`。

运行时提示：`-Denable-zlstack=true` 构建需要可用的 `zlstackd`（QUIC 传输经 UDS 控制面）；
无 daemon 的本地冒烟请使用 `-Denable-zlstack=false`。

完整构建/部署说明：[02-构建与部署](wiki/02-build-deploy.md)。

## 3. 运行与配置

```bash
./zig-out/bin/zlwebserver
```

配置查找顺序：`-c/--config` → `-d/--config-dir`（读取 `<dir>/zlwebserver.toml`）→ `ZLWEBSERVER_CONFIG` → `ZLWEBSERVER_CONFIG_FILE` → 工作目录下 `zlwebserver.toml`。

最小配置：

```toml
port = 8080
workers = 8
static_root = "./www"

[[upstreams]]
node = "127.0.0.1:9000"
```

常用顶层键：

| 键 | 默认 | 说明 |
|---|---|---|
| `port` | `8080` | HTTP/1.1 + HTTP/2 监听端口 |
| `workers` | `1`（仓库 toml 为 `8`） | Worker 线程数，逐一绑核 |
| `driver` | 由构建形态决定 | `user` / `user-direct` / `kernel`（`posix`） |
| `worker_capacity` / `max_conns_per_worker` | `131072` | 每 Worker 连接容量 / 上限 |
| `enable_http3` | `false` | 需 `-Dhttp3=true` 且开启 TLS 1.3 |
| `quic_port` | `9443` | QUIC 端口，用于 Alt-Svc 通告 |

完整字段、`[keepalive]` / `[tls]` / `[proxy]` / `[guard]` / `[firewall]` / `[metrics]` /
`[tuning]` 各段与 `ZLWEBSERVER_*` 环境变量覆盖：
[08-配置参考](wiki/08-configuration.md)。

## 4. 对外接口

| 优先级 | 匹配 | 行为 |
|---|---|---|
| 1 | `/` | `200 Hello Final` |
| 1 | `/api/status` | `200 UP-AND-OK` |
| 1 | `/echo` | 回显请求体（空则 `echo`） |
| 2 | `[proxy].path_prefix`（默认 `/api`） | H1：异步建桥转发；H2/H3：`502` |
| 3 | `static_root` 下存在的文件 | 静态文件响应 |
| 4 | 其余 | `404` |

逐接口精确响应字节、状态码与三协议差异：[16-对外 HTTP 接口参考](wiki/16-http-api-reference.md)。

## 5. 运维

- 单线程定时器每秒输出诊断指标并落盘 proc 文件（metrics / timeout / app_stage）；
  主循环 Watchdog 检测停滞。
- 优雅关闭、信号与诊断工具见
  [10-可观测性与运维](wiki/10-observability-operations.md) 与
  [17-故障排查手册](wiki/17-troubleshooting.md)。
- AF_XDP 生命周期由 `zlstack/scripts/ops/start_af_xdp.sh` 管理；systemd unit 由
  `zlstack/scripts/ops/install_systemd.sh` 安装。

## 6. 已知限制

- 反向代理默认关闭；H1/H2/H3 下游均支持回源 H1、TLS H1、TLS H2（`h2://`/`grpcs://`）、明文 H2（`h2c://`/`grpc://`）与 `h3://` QUIC 上游（`h3://` 仅 IPv4，worker 内按节点复用 QUIC 会话；H2 与 H3 下游 → H2/H2C/TLS H2 上游均支持会话池与建连合并；H1/TLS H1 上游与 H1 下游非 `h3://` 回源仍为每请求/每流一条连接）；H2/H3 下游代理支持小定长可压缩响应压缩；单段 Range 覆盖静态与 H2/H3 内置/动态及 H1 内置路由；H2/H3 大静态文件以 mmap + `body_stable` 分片流式发送。
- HTTP/3 下游 0-RTT 已在 native 与 hybrid/ngtcp2 服务端贯通（`[tls].enable_0rtt`，单次票据防重放；`h3://` 上游客户端 0-RTT 仍为 native）；H2/H3 服务端推送由响应 `Link: rel=preload` 触发，H2 依赖树优先级调度与 H3 RFC 9218 `PRIORITY_UPDATE` 已接线，hybrid/ngtcp2 服务端已对齐 0-RTT/推送/优先级/WebSocket 隧道（限制见 [15-限制与路线图](wiki/15-limitations-roadmap.md)）。
- 未内置鉴权 / 访问控制层。
- WebSocket：H1 `Upgrade: websocket`、H2 RFC 8441 扩展 CONNECT 与 H3 RFC 9220 扩展 CONNECT 均可经代理隧道双向透传，回源支持 H1/TLS H1/H2C/TLS H2 与 `h3://` QUIC 上游（H3 下游隧道 native 与 hybrid/ngtcp2 服务端均已实现，hybrid 以单测/混合构建验证；`h3://` 隧道复用 worker 级 QUIC 会话池）；本地回环链式验证通过，端到端 `wscat`/双机 H3 专项验证仍归联调。
- gRPC：H2 下游 → H2C/TLS H2 上游已打通（请求/响应 trailers 透传，回源连接复用已支持）；其余形态与双机验证归联调。
- `radix_router` 已接入 `[[routes]]` 动态路由；过滤插件与 `task_pool` 仍为未接线脚手架。
- 内置 TLS 证书为 `TEST-ONLY-INSECURE`，生产必须替换。

完整负面清单与路线图见 [15-限制与路线图](wiki/15-limitations-roadmap.md) 与
[20-安全加固基线](wiki/20-security-hardening.md)；
代理/WS/gRPC 设计记录见 [08-接线方案设计](08_proxy_wiring_design.md)（TARGET）。

## 7. 性能

每 Worker 缓冲池约 64 MiB；仓库 toml 配置每 Worker 32,768 连接。容量公式、三道上限与
调参建议见 [18-性能与容量规划](wiki/18-performance-capacity.md)。

双机权威性能数据与方法学：
[zlstack 双机压测规范](../../zlstack/docs/dual-host-benchmark.md)。

## 8. 文档地图

| 主题 | 文档 |
|---|---|
| 项目概览 | [wiki/01-overview](wiki/01-overview.md) |
| 构建与部署 | [wiki/02-build-deploy](wiki/02-build-deploy.md) |
| 架构总览 | [wiki/03-architecture](wiki/03-architecture.md) |
| 请求流水线 | [wiki/05-request-pipeline](wiki/05-request-pipeline.md) |
| 配置参考 | [wiki/08-configuration](wiki/08-configuration.md) |
| HTTP 接口 | [wiki/16-http-api-reference](wiki/16-http-api-reference.md) |
| 限制与路线图 | [wiki/15-limitations-roadmap](wiki/15-limitations-roadmap.md) |
| Wiki 总索引 | [wiki/Home](wiki/Home.md) |
