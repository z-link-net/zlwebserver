# ZLWebServer

基于 zlcore 抽象层的 HTTP/1.1 / HTTP/2 / HTTP/3 服务器，可运行于用户态网络后端或 posix 内核栈。

> 完整文档见 [Repo Wiki（docs/wiki/）](docs/wiki/Home.md)：架构/调度/协议/配置/运维/测试/源码地图，全部基于源码实测编写。
> 简版入口：[中文速览](docs/overview.md) ｜ English overview: [docs/overview_en.md](docs/overview_en.md).
> 状态：CURRENT（2026-12-11 源码核查）。

zlwebserver 通过 zlcore 注入 socket 与 QUIC 类型，业务层（HTTP/TLS/路由）与网络后端解耦。`build.zig.zon` 仅依赖 `zlcore`：2026-12 起不再直接依赖或链接 zlstack、zlquic，源码中无 `@import("zlstack")`、无 `extern fn`。规模为 `src/` 下 114 个 .zig 文件、24,766 行，顶层测试 306 个（304 命名 + 2 匿名）。

## 核心特性

- **后端可切换**：用户态网络栈（Kernel Bypass）或 posix 内核栈，由配置文件 `driver` 键决定；仅在未配置时兼容旧 `ZLWEBSERVER_DRIVER` 环境变量。
- **A+B+C 混合架构**：
  - **A (Layered)**：解耦的业务层、过滤器与处理器。
  - **B (Pipeline)**：基于状态机的数据流转路径。
  - **C (Comptime)**：利用 Zig 编译期特性实现的协议解析器与路由表。
- **多核调度**：主线程分发 + Worker 线程绑核事件循环。
- **反向代理**：支持 Round-Robin 负载均衡与健康检查（默认关闭）。
- **协议**：HTTP/1.1（Keep-Alive / Pipelining）、HTTP/2、TLS 1.3、QUIC/HTTP/3（需 `-Dhttp3=true` 构建）。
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
| 静态文件服务（StaticHandler）                | ✅ 已接入（HTTP/1.1）                                                                                                                                                                                                                                           | 路由未命中时自动回退静态服务；含路径遍历防护与查询串剥离；posix 明文 H1 大文件走 `sendfile(2)`；H2/H3 统一分发走整块缓存回退 |
| 反向代理 / 负载均衡                          | ✅ P1–P4 已实施：桥加固+异步建桥+路由/配置/健康检查接线+端到端打通（posix 后端补齐 connectAsync、零拷贝负载捕获修复）；TLS H1 与 H2/H2C 上游（`h2://`/`h2c://` 等，H1↔H2 翻译）；本地 runbook 各项通过（回源 / 精确路由不劫持 / 502 / 健康检查自愈 / WS 透传 / netem 真实 RTT / 并发 / 多上游容灾），双机权威性能仍归联调 | 见 docs/08_proxy_wiring_design.md；默认 proxy.enabled=false，零配置零影响；下游仅 H1 建桥（H2/H3 仍 502）；本地验证 `scripts/proxy_e2e_check.sh` |
| WebSocket / gRPC / 主动健康检查              | 🚧 WS=字节透明透传桥（与 HTTP 同一条桥，101 后裸 TCP 帧天然通过；HTTP 回源本地已验证，WS 端到端 wscat 归双机联调）；健康检查已接线(P3)；gRPC 设计性搁置                                                                                                         | WS 零特判透传；HealthChecker 可停止+全局节点表；gRPC 见 docs/08 §6                                                           |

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
- 默认可见的是每秒 `[WORKER_PATH_DIAG]`（warn）与停滞时的 `ZLWEBSERVER_WATCHDOG|…`。
- proc 快照写入目录优先级：`[metrics].proc_dir` > `ZLWEBSERVER_RUN_DIR` > 按后端默认（`/var/run/zlstack` 或 `/var/run/zlwebserver`），文件为 `metrics` / `timeout` / `app_stage`。

## 性能压测与基准

- zlwebserver 可与 `zlstackd` 多实例并行部署；具体性能数字以联调口径为准，不在 README 复述。
- 权威性能数据与双机压测规范：[../zlstack/docs/dual-host-benchmark.md](../zlstack/docs/dual-host-benchmark.md)
- 全自动化压测工具：[../zlstack/scripts/bench/http/run_stepped_bench.sh](../zlstack/scripts/bench/http/run_stepped_bench.sh)
- 运维与压测脚本总览：[../zlstack/scripts/README.md](../zlstack/scripts/README.md)

## 许可证

Apache License 2.0
