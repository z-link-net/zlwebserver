# 02 — 构建与部署

状态：CURRENT（2026-12-11 源码核查）

> 核对源：[../../build.zig](../../build.zig)（147 行）、[../../build.zig.zon](../../build.zig.zon)、`zig version = 0.16.0`（本机实测）。

## 1. 构建选项（build.zig）

| 选项 | 类型 | 默认 | 说明 |
|------|------|------|------|
| `-Denable-zlstack` | bool | `true` | 启用 zlstack 用户态协议栈驱动；zlstack 后端需要 `libzlstack.so`（LD_LIBRARY_PATH）、AF_XDP 网卡 + XDP/BPF 程序、大页。无硬件时用 `-Denable-zlstack=false` 走 posix |
| `-Dhttp1` | bool | `true` | 启用 HTTP/1.1 协议与 TCP 栈 |
| `-Dhttp2` | bool | `true` | 启用 HTTP/2 |
| `-Dhttp3` | bool | `true` | 启用 HTTP/3 与 QUIC 栈（经 `zlcore.quic` 门面访问引擎/传输/配置/http3，不再直依赖 zlquic） |
| `-Dengine` | enum | `native` | QUIC 引擎实现：`native`（自研纯 Zig，默认，不链接 ngtcp2）/ `hybrid`（ngtcp2）；取值透传给 zlcore |
| `-Dstatic-path-max` | usize | `512` | 静态路径拼接缓冲大小（编译期定长栈数组，过大会增加栈占用） |
| `-Dworker-flush-batch` | usize | `1024` | Worker 单轮 flush 批量上限（编译期循环上限） |
| `-Dworker-buffer-pool` | usize | `8192` | 单 Worker 缓冲/发送池容量（连接表、RX/TX 池上限） |
| `-Dworker-task-queue` | usize | `65536` | 跨 Worker 任务队列容量 |
| `-Dworker-udp-queue` | usize | `8192` | QUIC UDP 事件队列容量 |
| `-Ddecouple-conn-queue` | usize | `1024` | decouple 单连接收发队列容量 |
| `-Ddecouple-listener-queue` | usize | `65536` | decouple 监听器队列容量 |
| `-Ddecouple-event-queue` | usize | `65536` | decouple 跨 worker/shard 事件队列容量 |
| `-Dtrace` | bool | Debug 时 `true` | 事件追踪基础设施（[core/trace.zig](../../src/core/trace.zig)） |
| `-Doptimize` | enum | — | 标准 Zig 优化模式 |

依赖收敛后 zlwebserver 不再直接导入 zlquic：`http3=false` 时的编译面桩由 `zlcore.quic` 门面负责（原 `src/comptime/dummy_zlquic.zig` 已删除，职能并入 zlcore facade）。

## 2. 依赖（build.zig.zon）

只有一个本地路径依赖：`zlcore`（2026-12 起 zlstack、zlquic 均改由 zlcore 单向拉入，zlwebserver 不再直接依赖或链接）。

| 依赖 | 路径 | 用途 |
|------|------|------|
| `zlcore` | `../zlcore` | 双后端 socket trait 门面（backend 参数随 `enable-zlstack` 取 `.zlstack` / `.posix`）；并经 `zlcore.quic` 门面暴露 QUIC/HTTP3 引擎（`engine` 参数随 `-Dengine` 透传，native 默认） |

版本约束：`minimum_zig_version = "0.16.0"`，包版本 `version = "0.1.0"`，fingerprint `0x479e763f474d7dc3`。

注意：`paths` 现为 `build.zig`、`build.zig.zon`、`src`、`www`、`zlwebserver.toml`、`LICENSE`，不含 `server.zig`（历史遗留项已清理；真实入口为 `src/main.zig`）。

## 3. OpenSSL 移除（Task 7.1）

[build.zig](../../build.zig) 中 `linkSystemLibrary("ssl"/"crypto")` 已全部注释移除，TLS 由纯 Zig 实现承担：[protocol/tls/](../../src/protocol/tls/) 基于 zlcore `impl/tls`（sw_engine），密钥原语含国密 SM3/SM4 与后量子 ML-KEM-768（见 [06-协议栈](06-protocols.md) §4）。

## 4. 构建产物与测试步骤

| 命令 | 说明 |
|------|------|
| `zig build` | 产出 `zig-out/bin/zlwebserver`（exe 使用 LLVM 后端 `use_llvm=true`，`link_libc=true`，保留帧指针） |
| `zig build test` | 以 `src/main.zig` 为 root module 运行全部单元/回归测试 |
| `zig build test-http3` | 仅过滤运行 `Http3Adapter` 相关测试（build.zig 的 `test-http3` filter 定义） |
| `zig build run` | 构建并直接运行 |

## 5. 双后端验证流程

zlwebserver 遵循本仓库「双后端构建验证」规范：修改后需分别验证

```bash
zig build -Denable-zlstack=true  -Doptimize=ReleaseFast   # zlstack 用户态
zig build -Denable-zlstack=false -Doptimize=ReleaseFast   # posix 内核栈
```

运行时后端选择不由构建选项唯一决定：`enable-zlstack=true` 构建下可通过配置文件 `driver` 键在 `user`（DecoupledSocketAdapter）/ `user-direct`（zlcore 直连 socket）/ `kernel|posix`（posix 容灾）之间切换；仅在未配置该键时才回退旧 `ZLWEBSERVER_DRIVER` 环境变量（启动打印弃用告警）。

> **运行时前置条件（实测）**：`enable-zlstack=true` 构建在**无 zlstackd** 时启动失败。实测（`ZLWEBSERVER_DRIVER=posix`、默认 `-Dhttp3=true`）日志依次为：
> `warning: issueIpcCommand: received EOF, closing UDS connection` → `error: ZLCORE_SESSION_LOST: …` → `error: [WORKER_INIT] Worker 0 initWithProvider failed: error.Eof` → 进程退出（rc=1）。
> 失败点在 H3 的 QUIC 传输：经 zlcore `QuicTransportProvider`（UDS）建立，控制面不可达即 Worker 初始化失败（[worker_ops_init.zig](../../src/core/worker_ops_init.zig) 的 `initWithProvider` 失败路径）。脱离 zlstackd 做本地冒烟请用 `-Denable-zlstack=false`，或 `-Dhttp3=false`（后者尚未实测）。

> 驱动能力差异（代理/防火墙/零拷贝/handoff 分别依赖哪个后端）、构建选项迁移与升级回滚流程：见 [19-升级、迁移与兼容指南](19-migration-compatibility.md) §3–§4、§7。

## 6. 部署与启动脚本

| 脚本 | 用途 |
|------|------|
| [../../start_webserver.sh](../../start_webserver.sh) | 生产启停：以内嵌绝对路径拉起 `zig-out/bin/zlwebserver` + `zlwebserver.toml`（脚本内 `ROOT_DIR` 指向 zlstack 目录） |
| [../../run_bench.sh](../../run_bench.sh) | 极简本地压测拉起（设置大页并启动单实例）；生产运维启停请使用 `zlstack/scripts/ops/start_af_xdp.sh` |
| [../../bench_af_xdp.sh](../../bench_af_xdp.sh) | 模块级单机 AF_XDP 基准（参数化：必须 `--interface`/`--target-ip`，管理网卡护栏，隔离 pin 目录） |
| [../../bench_tap_vs_xdp.sh](../../bench_tap_vs_xdp.sh) | TAP vs AF_XDP 对比基准（开发自测用） |
| [../../scripts/proxy_e2e_check.sh](../../scripts/proxy_e2e_check.sh) | 反向代理本地端到端验证（8 项场景） |

## 7. 静态资源目录

`www/`（[index.html](../../www/index.html)、[style.css](../../www/style.css)）为默认 `static_root`；生产路由未命中且启用静态回退时由 StaticHandler 服务（见 [07-路由与业务处理器](07-routing-handlers.md) §3）。

## 8. TLS 证书

`certs/` 内置自签测试证书 `server.crt` / `server.key`（openssl 实测：Subject CN=TEST-ONLY-INSECURE-localhost，ECDSA P-256 位，明文注明 TEST-ONLY-INSECURE，仅供本地测试/mock 夹具用途），对应 `zlwebserver.toml` 的 `[tls].cert_file/key_file`。

> ✅ **这对文件参与握手**：`TlsEngine.setup` 经 `quic_credentials.createWithOcsp` 加载证书链/私钥/可选 OCSP，握手使用加载的 `cert_entries`/`ocsp_response`；文件需存在且可读、EC 链 ≤7600B、ML-DSA 叶+CA 链 ≤12000B；私钥为 EC P-256，或实验性 ML-DSA-65（单证书/CA 链；`ocsp_file` 可下发 staple；不支持真实/公共 CA 生态）。TCP/TLS 与 HTTP/3 均可在替换证书/私钥后发送 SIGHUP 热加载（HTTP/3 由各 Worker 下一轮事件循环重建 provider，[20-安全加固基线](20-security-hardening.md) §3）。

## 相关页面

[Home](Home.md) ｜ [03-架构总览](03-architecture.md) ｜ [08-配置参考](08-configuration.md)