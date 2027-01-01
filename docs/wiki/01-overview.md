# 01 — 项目概览

状态：CURRENT（2026-12-31 源码核查）

## 1. 定位

zlwebserver 是基于 **zlcore** 抽象层构建的 Web 服务器：网络后端通过 zlcore 的 socket trait 注入，可选择用户态网络栈（Kernel Bypass）或 posix 内核栈。源码位于 [../../src/](../../src/)，入口为 [../../src/main.zig](../../src/main.zig)。

依赖边：`build.zig.zon` 仅依赖 `zlcore`；2026-12 起不再直接依赖/链接 zlstack、zlquic（QUIC 类型由 zlcore 单向拉入），源码中无 `@import("zlstack")`、无 `extern fn`。规模为 `src/` 下 160 个 .zig 文件、54,401 行，顶层测试 582 个（580 命名 + 2 匿名，2026-12-31 实测）。

## 2. 核心特性（以代码为准）

| 特性 | 实现位置 | 说明 |
|------|----------|------|
| 内核旁路 | zlcore `impl.socket` / zlstack | 通过 `zlcore` 依赖注入 socket trait；posix 后端为内核容灾路径 |
| A+B+C 混合架构 | [pipeline/state.zig](../../src/pipeline/state.zig) 头注释 | A=业务层(Filter/Handler)、B=Pipeline 核心层、C=编译期代码生成层 |
| 多核调度 | [core/worker.zig](../../src/core/worker.zig) | Worker 线程绑核（pthread 亲和性）、独立事件循环 |
| 反向代理 + LB | [handler/proxy.zig](../../src/handler/proxy.zig) | Round-Robin（`g_rr_cursor` 原子游标）、异步建桥、健康检查 |
| HTTP/1.1 Keep-Alive/Pipelining | [protocol/http1/parser_gen.zig](../../src/protocol/http1/parser_gen.zig) | 编译期解析器，含请求走私防护 |
| HTTP/2 | [protocol/http2/session.zig](../../src/protocol/http2/session.zig) | 严格对齐 RFC 7540/7541：前体、流控、槽位治理 |
| HTTP/3 / QUIC | [protocol/http3/adapter.zig](../../src/protocol/http3/adapter.zig) | QUIC 类型经 zlcore 拉入（native 纯 Zig 引擎为默认，hybrid/ngtcp2 可选），UDP 数据面 |
| TLS 1.3 | [protocol/tls/tls_engine.zig](../../src/protocol/tls/tls_engine.zig) | 纯 Zig 实现（OpenSSL 已移除），支持国密与后量子套件 |
| mmap 文件缓存 | [handler/static.zig](../../src/handler/static.zig) | FileCache + 启动期递归 mmap 预热 |

### 2026-12 新增能力（代码核查）

1. **事件驱动 UDP 接收**：由 peer ring / SHM sub-ring / epoll 事件触发 `drainUdpEvent`，按 `udp_budget` 排空，DCID 亲和路由并在批内合并唤醒。
2. **HTTP/1.1 pipelining 合批**：仅明文 H1、非 H2、非 TLS、无代理/Upgrade/body 时，把完整到达的简单 GET/HEAD 响应合并进同一发送缓冲。
3. **静态文件零拷贝**：posix 明文 H1 下使用 `sendfile(2)`，大文件响应附带源 fd。
4. **运行时 `h2_max_streams` 与 HEAD 请求优化**。
5. **`[metrics].proc_dir` 与运行时目录可配置**；支持多实例 `server_ctx`。
6. **未知配置键告警**：未知顶层/段内键告警但继续加载（`unknown_key_warnings` 原子计数），已知键仍生效。

## 3. 功能接入状态

摘自 [../../README.md](../../README.md)「功能接入状态」表，接线状态以 `router_gen.zig` 的 `route_table` 与 handler 生产调用方为唯一事实来源：

- ✅ 已接入：HTTP/1.1、HTTP/2、HTTP/3/QUIC、TLS 1.3、三条精确路由、静态文件回退、反向代理 P1–P4（默认 `proxy.enabled=false`）
- ✅ WebSocket 代理隧道：H1 `Upgrade: websocket`、H2 RFC 8441 扩展 CONNECT、H3 RFC 9220 扩展 CONNECT 均支持双向字节隧道，可回源 H1/TLS H1/H2C/TLS H2 与 `h3://` QUIC 上游（H3 下游隧道仅 native QUIC 引擎；`h3://` 隧道复用 worker 级 QUIC 会话池）；未知 `:protocol` 与传统 CONNECT 回 501（详见 [07-routing-handlers.md](07-routing-handlers.md) §5、[14-protocol-compliance.md](14-protocol-compliance.md) §4）。主动健康检查已接线；gRPC H2 下游 → H2C/TLS H2 上游已打通（trailers 透传）
- ✅ 代理与协议增强：H3 下游回源 H2/H2C/TLS H2 上游已接入回源会话池与同节点建连合并；H2/H3 下游代理支持小定长可压缩响应压缩；单段 Range 统一覆盖静态、H2/H3 内置/动态与 H1 内置路由；H2/H3 大静态文件走 mmap + `body_stable` 分片流式发送；H2/H3 服务端推送由响应 `Link: rel=preload` 触发（H2 `PUSH_PROMISE`、H3 `MAX_PUSH_ID`+`PUSH_PROMISE`+推送流），H2 依赖树优先级调度与 H3 RFC 9218 `PRIORITY_UPDATE` 已接线；HTTP/3 下游 0-RTT 已在 native QUIC 服务端贯通（单次票据防重放，`[tls].enable_0rtt`）
- 📌 已实现未接线（保留作后续能力脚手架）：[filter/plugins.zig](../../src/filter/plugins.zig)（Auth/Compression 演示）、[core/task_pool.zig](../../src/core/task_pool.zig)（异步任务池骨架）。路径参数路由已通过 `[[routes]]` 接入（见 [07](07-routing-handlers.md) §5）。完整负面清单（死配置、协议边界、文档漂移）见 [15-限制与路线图](15-limitations-roadmap.md)

## 4. 快速开始

```bash
# 编译（zlstack 后端，默认开启）
zig build -Doptimize=ReleaseFast

# posix 内核栈路径（无需 AF_XDP 硬件）
zig build -Denable-zlstack=false -Doptimize=ReleaseFast

# 运行（默认读取当前目录 zlwebserver.toml；可用 -c <file> 或 -d <dir> 指定）
./zig-out/bin/zlwebserver
```

最小配置（[../../zlwebserver.toml](../../zlwebserver.toml)）：

```toml
port = 8080
workers = 8
static_root = "./www"

[[upstreams]]
node = "127.0.0.1:9000"
```

完整字段说明见 [08-配置参考](08-configuration.md)。

## 5. 性能与压测

- 性能口径与权威数据统一在 [../../../zlstack/docs/dual-host-benchmark.md](../../../zlstack/docs/dual-host-benchmark.md)；本页不复述具体数值，避免与联调口径混淆。
- 本机模块级基准：[../../bench_af_xdp.sh](../../bench_af_xdp.sh)（需显式 `--interface <数据网卡> --target-ip <SUT_IP>`；默认路由/管理网卡默认拒绝，pin 目录隔离）、[../../bench_tap_vs_xdp.sh](../../bench_tap_vs_xdp.sh)；极简拉起 [../../run_bench.sh](../../run_bench.sh)。
- 阶梯压测工具：[../../../zlstack/scripts/bench/http/run_stepped_bench.sh](../../../zlstack/scripts/bench/http/run_stepped_bench.sh)。
- 每 Worker 内存开销、连接上限、代理容量放大与调参决策树：[18-性能与容量规划](18-performance-capacity.md)。

## 6. 内置自报告

主进程附带单线程定时器，每 1 秒输出诊断指标并落盘 proc 文件（详见 [10-可观测性与运维](10-observability-operations.md)）。
指标行实际格式为 `=== DIAGNOSTIC METRICS ===` 与 `[LIFECYCLE_METRICS]`（[filter/metrics.zig](../../src/filter/metrics.zig)）；早期文档中的 `[METRICS] 活跃连接: …` 为简化示意，与代码输出不逐字一致。

> ⚠️ 上述两块指标是 `std.log.info`，在编译期 `.warn` 下**默认不输出**；默认可见的是每秒 `[WORKER_PATH_DIAG]`（warn）与停滞时的 `ZLWEBSERVER_WATCHDOG|…`。线上取证请读 `/var/run/{zlstack,zlwebserver}/{metrics,timeout,app_stage}`。

## 下一页

[02-构建与部署](02-build-deploy.md) ｜ [Home](Home.md) ｜ [15-限制与路线图](15-limitations-roadmap.md) ｜ [20-安全加固基线](20-security-hardening.md)
