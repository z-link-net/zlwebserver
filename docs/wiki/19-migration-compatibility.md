# 19 — 升级、迁移与兼容指南

> 读者：要把旧部署/旧配置迁到当前代码的人。**本仓无 CHANGELOG、无版本号标签**（`ls CHANGELOG*` 无结果），因此本文不按「vX→vY」组织，而按**行为契约**组织：哪些旧写法已失效、哪些能力随驱动不同、升级与回滚怎么做。
> 逐接口字节见 [16](16-http-api-reference.md)，死配置全表见 [08](08-configuration.md) §12 与 [15](15-limitations-roadmap.md) §2，排障见 [17](17-troubleshooting.md)。

## 1. 迁移的四个维度

| 维度 | 变更性质 | 是否需要重编 |
|------|----------|--------------|
| 配置字段 | 多个字段已成**死配置**，改 TOML 不生效 | 否（改 env 或删字段） |
| 构建选项 | HTTP/3、zlstack 后端、trace 由编译期决定 | **是** |
| 运行驱动 | `user` / `user-direct` / `posix` 能力集不同 | 否（换 env 重启） |
| 协议/响应契约 | 状态码、头、静态回退、H2 多流上限 | 否（客户端侧适配） |

## 2. 配置迁移：旧写法 → 现状

| 旧写法（旧文档/旧 toml 常见） | 现状 | 迁移动作 |
|------|------|----------|
| `worker.max_conns_per_worker`（见 [18](18-performance-capacity.md) §5） | 字段在**顶层** `max_conns_per_worker`，TOML 生效 | env `ZLWEBSERVER_MAX_CONNS_PER_WORKER` 优先；上限受 worker 容量和缓冲池 8192 约束（[18](18-performance-capacity.md) §2） |
| `buffer_size` / `pool_size`（见 [18](18-performance-capacity.md) §1） | 编译期常量 `BufferPool(4096, 8192)`，不可配 | 删除该配置项；容量按 [18](18-performance-capacity.md) §1 估算 |
| `[logging] level = "debug"` | 解析器无 `logging` 分支 | 删除；日志级别是编译期 `std_options.log_level`（[main.zig](../../src/main.zig)） |
| `driver = "user"`（toml 顶层） | 已支持，配置文件优先 | 保留/使用 toml `driver` 键；仅在未配置时兼容旧 `ZLWEBSERVER_DRIVER`（弃用告警） |
| `enable_http3 = true` | 非 config 文件仅 env 赋值，无判定分支 | 改用编译期 `-Dhttp3` |
| `dual_stack_enabled` | 全仓零消费点 | 已移除；旧键触发 unknown key 告警 |
| `tls.min_version = "tls_1_3"` | 仅解析不消费，恒 TLS 1.3 | 已移除；旧键触发 unknown key 告警 |
| `tls.prefer_hardware_offload` | 零消费点 | 已移除；旧键触发 unknown key 告警 |

**仍然有效**的字段（port/workers/static_root/quic_port/max_body_bytes/keepalive/tls 的 enabled·port·cipher_suite·cert_file·key_file/proxy/guard/firewall/access_log/worker_capacity/max_concurrent_streams）见 [08](08-configuration.md) §2 与 §12 审计表。`[tls].cert_file/key_file` 参与握手；`min_version`、`prefer_hardware_offload`、`dual_stack_enabled` 已从解析器移除，旧配置出现时按未知键告警。

## 3. 构建选项迁移

| 选项 | 影响 | 迁移提示 |
|------|------|----------|
| `-Denable-zlstack=true/false` | 决定编译进 zlstack 后端还是 posix 后端 | 双后端必须分别验证（[02](02-build-deploy.md) §5） |
| `-Dhttp3=true`（默认随 zlquic 可用） | 编入 QUIC 引擎；**只有它能开关 H3** | 关 H3 必须重编，且需确认 zlquic 依赖可解析 |
| `-Dtrace` | 14 类事件进共享内存环形缓冲 | Debug 默认开，ReleaseFast 下需显式加 |
| `-Denable_deprecated_direct`（**zlcore 的**选项，本仓 `build.zig` 未透出） | 遗留 in-process direct socket（accept 恒 WouldBlock、UDP 全 stub） | 无法从 zlwebserver CLI 打开；zlcore 依赖调用不传该参数 → 保持默认（不编入），生产统一走 `impl.socket` |

> OpenSSL 已从构建中移除（`linkSystemLibrary("ssl"/"crypto")` 全注释）：旧部署若依赖 `libssl.so` 预加载，可去掉。TLS 由纯 Zig `sw_engine` 承担。

## 4. 运行驱动：能力矩阵（`@hasDecl` 实测）

| 能力 | posix（`kernel`/`posix`） | zlstack 直连（`user-direct`） | 解耦适配器（`user`） |
|------|---------------------------|-------------------------------|------------------------|
| `connectAsync`（**反向代理必需**） | ✅ [posix/socket.zig](../../../zlcore/src/impl/posix/socket.zig) `connectAsync` | ❌ 仅 `connect` | ✅ [decouple_adapter.zig](../../src/core/decouple_adapter.zig) `connectAsync` |
| `peerAddr`（防火墙/按 IP 限流） | ✅ 真实对端 IP | ✅ 协商 peer passthrough v2 后返回 IPv4/IPv6；旧 daemon 返回 null | ❌ 无该方法 |
| `handoffTakeover`（滚动接管） | ❌ | ✅ | ✅ |
| `setZeroCopyTx`（UMEM 零拷贝发） | ❌ | ✅ | ❌ |
| `getWorkersCount`（拓扑对齐） | ✅ | ✅ | ❌（按 `workers` 配置） |
| `serviceConnects` | ✅ | ❌ | ❌ |

**选型结论**：
- 要**反向代理** → 只能 `user` 或 `posix`；`user-direct` 下所有代理请求 fail-closed 502（日志 `Proxy: 后端缺少 connectAsync`）。
- 要**IP 封禁/按 IP 限流** → `posix` 或新 daemon 的 zlstack（peer passthrough v2，IPv4/IPv6 均支持）；仅旧 daemon 需 `posix`。
- 要**零拷贝发送** → 只有 `user-direct`。

## 5. 客户端/上层可观察的契约变化

| 契约 | 当前行为 | 迁移影响 |
|------|----------|----------|
| 静态资源条件请求 | **支持 304 / 206 / 416**（`ETag`/`Last-Modified`/单段 `Range`，三协议一致；单段 Range 亦覆盖 H2/H3 内置/动态与 H1 内置路由） | 校验器按所选表示（identity 与压缩变体 ETag 不同）；代理路径透传上游 206，不二次切片 |
| 静态响应头 | 带 `Date`/`Server`/`Vary`/`ETag`/`Last-Modified`/`Accept-Ranges`/`Cache-Control`；H1 静态不带 `Alt-Svc`，H2/H3 统一静态路径带 `alt-svc` | CDN/探针可按这些头做缓存与协商 |
| 路由响应 vs 静态响应 | H1 路由模板带 `Alt-Svc`、静态不带；H2/H3 两者均带 `alt-svc` | H1 下 H3 发现可先访问路由路径 |
| 方法语义 | 静态资源非 GET/HEAD 回 405 + `Allow`、`OPTIONS` 回 `Allow`；`HEAD` 三协议只回头部（保留 `Content-Length`）；精确路由仍按 path 不按方法分派 | 健康检查 `HEAD` 不再读到 body |
| HTTP/2 明文 | 支持 prior knowledge 与 **h2c Upgrade**（无请求体 + `HTTP2-Settings`） | 不支持的旧客户端仍可 `--http2-prior-knowledge` |
| HTTP/2 并发流 | 默认 16，编译期 `-Dh2-max-streams`（上限 128），运行期 `[tuning].h2_max_streams` 只能下调 | 高并发客户端需增加连接数或调大编译期容量 |
| 代理在 H2/H3 | H1/H2/H3 下游均支持反向代理（均可回源 H1/TLS H1/H2C/TLS H2 与 `h3://` QUIC 上游，`h3://` 仅 IPv4、worker 内按节点复用 QUIC 会话；H2 与 H3 下游 → H2/H2C/TLS H2 上游均走会话池与建连合并，H1/TLS H1 上游每流一条连接；H2/H3 下游代理支持小定长可压缩响应压缩） | H3 下游支持 RFC 9220 WebSocket 隧道（仅 native QUIC 引擎，回源 H1/TLS H1/H2C/TLS H2 与 `h3://` QUIC 上游；H1/H2 下游 WS 回源 `h3://` 亦支持） |
| 请求体定界 | `Content-Length` 或精确 `chunked`；非 chunked/重复 TE → **411**，TE+CL/CL 冲突/obs-fold → 400 | 旧构建（≤2026-10-24）对这些请求是**静默断连无响应**，升级后客户端会收到显式 4xx，需确认探针/网关能处理 411 |
| TLS 证书来源 | 使用 `[tls].cert_file/key_file` 配置证书（经 `quic_credentials.create` 加载并参与握手） | 迁移后用 `openssl s_client` 核对实际出示证书的 CN 与配置一致（[20](20-security-hardening.md) §3） |
| 错误响应 | 一律 `Connection: close` | 客户端需支持错误后重连 |
| 超限 | 头 >16KB 或体 >1MB → 413 | 大表单/大 JSON 需调 `max_body_bytes`（可热更） |

## 6. 升级 Runbook

1. **备份**：`cp zlwebserver.toml zlwebserver.toml.bak`；记录当前 `ZLWEBSERVER_*` 环境变量与 `taskset` 掩码。
2. **清理死配置**：按 §2 删除或改写字段（否则会出现「改了没反应」的误判）。
3. **双后端编译**：`zig build -Denable-zlstack=true -Doptimize=ReleaseFast` 与 `-Denable-zlstack=false` 各一次（[02](02-build-deploy.md) §5）。
4. **确认大页**：`run_bench.sh` 会写 1024 个 2MiB 大页；生产按 [18](18-performance-capacity.md) §1 预留缓冲池内存（每 Worker ≈66 MiB）。
5. **先起控制面**：zlstack 构建（尤其带 H3）必须有 zlstackd，否则 Worker 初始化失败退出（[17](17-troubleshooting.md) §3）。
6. **冒烟**：
   ```bash
   curl -s  localhost:8080/                 # Hello Final
   curl -s  localhost:8080/api/status       # UP-AND-OK
   curl -si localhost:8080/ | grep -i alt-svc
   bash scripts/proxy_e2e_check.sh          # 若启用 [proxy]
   ```
7. **观察**：读 `/var/run/{zlstack,zlwebserver}/metrics`（每秒指标日志默认被 `.warn` 丢弃，见 [10](10-observability-operations.md) §1）与 `[WORKER_PATH_DIAG]`。
8. **验收**：按 §5 逐条对照客户端行为。

## 7. 回滚与灰度

| 手段 | 操作 | 备注 |
|------|------|------|
| 驱动回退（不重编） | 改配置 `driver = "kernel"` 重启（未配置时可临时用 `ZLWEBSERVER_DRIVER=posix` 兜底） | 立即绕开 zlstack/QUIC 问题，但失去零拷贝与 handoff |
| 配置回退 | 恢复 `.bak`；`kill -HUP` 仅热更 `[guard]`/`[firewall]`/`max_body_bytes` | 其余字段必须重启 |
| 优雅停机 | `kill -TERM` → 排空，超时 `ZLWEBSERVER_DRAIN_TIMEOUT_SECS`（默认 5s） | 二次信号立即退出 |
| 滚动接管 | 新进程带 `ZLWEBSERVER_HANDOFF_OLD_PID=<旧pid>` 启动 | 仅 zlstack 后端/解耦适配器支持；posix 无此方法（[main_boot.zig](../../src/main_boot.zig) 的 `ZLWEBSERVER_HANDOFF_OLD_PID` 分支） |
| 二进制回滚 | 用旧 `zig-out/bin/zlwebserver` + 旧 toml | 注意旧 binary 的无效字段行为不同 |

## 8. 迁移验收命令集

```bash
# 1) 死配置自查：改 TOML 之后行为是否真的变了
grep -rn "enable_http3\|dual_stack_enabled\|prefer_hardware_offload\|max_conns_per_worker" src | grep -v core/config.zig

# 2) 驱动能力自查
grep -n "pub fn connectAsync\|pub fn peerAddr\|pub fn handoffTakeover" \
  ../zlcore/src/impl/posix/socket.zig ../zlcore/src/backends/zlstack/socket.zig src/core/decouple_adapter.zig

# 3) 连接上限自查（是否误以为 env 能突破池容量）
grep -rn "WORKER_BUFFER_POOL_SIZE" src/core/worker.zig src/core/worker_ops_init.zig

# 4) 契约自查（静态 200 无 Alt-Svc、404 两形态）
curl -si localhost:8080/style.css | head -8
curl -si localhost:8080/missing.zzz | head -4
```

## 相关页面

[Home](Home.md) ｜ [02-构建与部署](02-build-deploy.md) ｜ [08-配置参考](08-configuration.md) ｜ [15-限制与路线图](15-limitations-roadmap.md) ｜ [16-对外 HTTP 接口参考](16-http-api-reference.md) ｜ [17-故障排查手册](17-troubleshooting.md)
