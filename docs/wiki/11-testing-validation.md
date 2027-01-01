# 11 — 测试与验证指南

状态：CURRENT（2026-12-31 源码核查）

> 实测环境：Zig 0.16.0；统计命令与结果均在本机复跑。回归方法论参见仓库级 [AGENTS.md](../../../AGENTS.md) 的测试入口与各仓 `zig build test` 门禁。

## 1. 测试体系构成

| 层 | 入口 | 内容 |
|----|------|------|
| 单元/内联测试 | `zig build test` | root module = `src/main.zig`，经 main.zig 测试聚合块编译 tls_engine/http_types/parser_gen/pipeline/context/h2 session/guard/static/radix/router_gen/rate_limit/firewall/metrics/config_manager/config_test/preflight/task_pool/observability/worker_ops_*/worker_dispatch/wait/quic（http3 adapter 依构建选项门控）全部 `test` 块 |
| ReleaseFast 编译门禁 | `zig build test`（内置 `check-release`） | 以 ReleaseFast 完整实例化入口编译图，捕获仅优化构建暴露的跨文件可见性 / 惰性分析错误；不重复运行测试 |
| HTTP/3 专项 | `zig build test-http3` | filter = `Http3Adapter`（build.zig 的 `test-http3` 步骤） |
| Worker 模拟测试 | [core/worker_test.zig](../../src/core/worker_test.zig)（659 行） | Mock socket（socket_traits 桩）驱动 Worker 循环与事件路径 |
| 聚合门禁（AF_XDP） | [../../scripts/check_all.sh](../../scripts/check_all.sh) | AF_XDP 环境预检（backend/interface/XDP attach/app socket）→ AF_XDP 后端单测 → posix 兼容性 → http3-off → 风格 → 格式 → 文档链接；AF_XDP 为必跑项 |
| 端到端本地验证 | [../../scripts/proxy_e2e_check.sh](../../scripts/proxy_e2e_check.sh) | 反向代理 8 项场景（回源/精确路由不劫持/502/健康检查自愈/WS 透传/netem 真实 RTT/c=50 并发/多上游容灾，README 记载 8/8 全绿） |
| 基准/压测 | bench 脚本 + run_stepped_bench（全链路工具链另有 zlbench） | 见 [10-可观测性与运维](10-observability-operations.md) §7 |

## 2. 测试计数实测（命名测试 `test "..."`）

| 位置 | 数量 |
|------|------|
| src/main_test.zig | 10 |
| core/ | 123 |
| pipeline/ | 5 |
| handler/ | 20 |
| filter/ | 12 |
| router/ | 12 |
| protocol/ | 68（http1=12、http2=38、http3=10、tls=8） |
| utils/ | 6 |
| observability/ | 27 |
| **合计（命名测试）** | **283** |

另有 2 个匿名 `test {` 块（[main.zig](../../src/main.zig) 测试聚合块、[utils/mpsc_queue.zig](../../src/utils/mpsc_queue.zig) 匿名测试）→ 顶层共 **582 个 test 块**（2026-12-31 源码核查：580 命名 + 2 匿名；`src/` 160 文件 / 54,401 行）。具体通过/跳过数量随构建后端与 zlstackd 是否运行而变化，以本地 `zig build test` 输出为准。

复现命令：

```bash
grep -rn 'test "' src --include='*.zig' | wc -l            # 283（命名测试）
grep -rnE '^\s*test\b' src --include='*.zig' | wc -l      # 285（含匿名 test 块）
grep -rnE '^\s*test \{' src --include='*.zig' | wc -l     # 2
```

注意 Zig 0.16 `zig build test` 输出中若出现 `failed command` 但各测试行均 OK，按本仓库既有判读经验以实际测试日志为准（假性失败提示）。

## 3. 关键回归红线（测试固化的行为契约）

| 契约 | 测试位置 |
|------|----------|
| 分发顺序：精确路由 > [proxy] 前缀 > 静态/404；段边界防劫持 | [router_gen.zig](../../src/router/router_gen.zig) 的分发测试 |
| 默认值红线：未配置 `[proxy]`/`[guard]` 时关闭（零影响承诺） | [config_test.zig](../../src/core/config_test.zig) 的 `[proxy]`/`[guard]` 用例 |
| 静态回退：查询串剥离、路径遍历 404、www/style.css 命中 | `notFoundHandler` 的静态回退测试 |
| 走私防护：CL 冲突 / TE+CL 歧义 / TE 拒绝 / 折行头拒绝 | [parser_gen.zig](../../src/protocol/http1/parser_gen.zig) 的走私防护测试 |
| H2 流槽位治理：填满 16 槽后新流 REFUSED_STREAM | [session_test.zig](../../src/protocol/http2/session_test.zig) 的 `session: HTTP/2 refuses stream beyond capacity with REFUSED_STREAM` |
| H2/H3 帧内 403/429 不进业务派发 | session_test 的 firewall/guard 用例；[adapter.zig](../../src/protocol/http3/adapter.zig) firewall/guard 测试 |
| Watchdog 桥接流量不误判（字节推进维度） | [main_test.zig](../../src/main_test.zig) 的 `shouldMarkServerNoProgress` 用例 |
| accept 归属：zlstack 恒 0 / posix 按 id 散列 | [main_test.zig](../../src/main_test.zig) 的 `accepted conn should route to worker` 用例 |
| selectNode 跳过死亡节点、全灭返回 null | [proxy_upstreams.zig](../../src/handler/proxy_upstreams.zig) `selectNode` |

## 4. 双后端验证规范

任何数据面改动需在两个后端分别构建+测试通过（本仓库构建验证规范）：

```bash
zig build -Denable-zlstack=true  -Doptimize=Debug && zig build test -Denable-zlstack=true
zig build -Denable-zlstack=false -Doptimize=Debug && zig build test -Denable-zlstack=false
```

posix 后端同时是防火墙/per-IP 身份维度的完整生效路径（zlstack 一期 peer 地址不可得 → 放行），安全相关用例应在 posix 后端跑主验证。

## 5. TLS 测试门控

sw_engine TLS 测试桩遵循显式构建选项门控规范（不再依赖 Debug-only 隐式分支）；zlwebserver 侧 tls_engine 测试仅覆盖生命周期与 `parseCipherSuite`，密码学正确性以 zlcore `impl/tls` 测试为准。

## 6. 手工冒烟

```bash
zig build -Denable-zlstack=false && ./zig-out/bin/zlwebserver &
curl -s localhost:8080/            # Hello Final
curl -s localhost:8080/api/status  # UP-AND-OK
curl -s -d ping localhost:8080/echo   # ping
curl -sI localhost:8080/style.css  # 静态回退 200 text/css
# 访问日志默认关闭：需 [access_log] enabled=true 后重启，才会产生 ingress + complete 两行
tail /tmp/zlwebserver_access.log
```

HTTP/2 冒烟：`curl --http2-prior-knowledge -s localhost:8080/`；HTTP/3 冒烟：`curl --http3 -s localhost:9443/`（需 zlquic 链路与 QUIC 端口配置，Alt-Svc 头随 `quic_port` 通告）。

## 7. 已知薄弱面（如实标注）

- observability/ 目录现有 27 个命名测试（计数隔离/零值/大值/并发、path_stage 与 timeout 两组 seqlock 快照一致性「字段不撕裂」与重试耗尽兜底、timeout `ns_max` 单调性与全零扫描、proc 文件内容、长度边界、EISDIR/ENOTDIR、缺失目录、fork+setuid(nobody) 的真实 EACCES、O_NOFOLLOW 符号链接防护、FIFO 无读者时不阻塞导出线程），但真实 procfs 挂载点的可见性仍建议 e2e 观察。
- utils/mpsc_queue、ring_buffer 测试共 7 个，但跨 Worker 移交路径主要靠 worker_test 桩覆盖。
- HTTP/3 与 TLS 的线上级验证依赖双机联调（本地仅单元/环回）。
- 文档链接与源码引用校验：建议按仓库规范跑 Python 断链脚本（见 [../../../docs/INDEX.md](../../../docs/INDEX.md) 相关工具）。

## 相关页面

[Home](Home.md) ｜ [02-构建与部署](02-build-deploy.md) ｜ [12-源码地图与术语表](12-source-map-glossary.md) ｜ [14-协议合规矩阵](14-protocol-compliance.md)
