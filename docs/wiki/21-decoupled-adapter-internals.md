# 21 — 解耦适配器内部架构

> 核对源：[core/decouple.zig](../../src/core/decouple.zig)（门面，57 行）、[core/decouple_state.zig](../../src/core/decouple_state.zig)（176 行）、[core/decouple_queues.zig](../../src/core/decouple_queues.zig)（196 行）、[core/decouple_route.zig](../../src/core/decouple_route.zig)（226 行）、[core/decouple_events.zig](../../src/core/decouple_events.zig)（105 行）、[core/decouple_adapter.zig](../../src/core/decouple_adapter.zig)（门面 240 行；实现拆分到 `decouple_adapter_state.zig` 162 行、`decouple_adapter_control.zig` 246 行、`decouple_adapter_io.zig` 288 行、`decouple_adapter_dispatch.zig` 576 行）。
> 相关页面：[03-架构总览](03-architecture.md) §4 决策 3、[04-线程模型与调度](04-threading-scheduling.md) §8、[19-升级迁移](19-migration-compatibility.md) §4 驱动能力矩阵。

## 1. 设计动机

zlstack 网络分片数（shard）由硬件队列数决定，而 zlwebserver Worker 线程数由 CPU 核数决定。两者通常不相等：

```
zlstack: 8 shards (NIC RX/TX queue pairs)
zlwebserver: 16 workers (CPU cores)

若不解耦：只能 max(shards, workers) 取齐 → 要么浪费 CPU、要么浪费队列
解耦后：16 Worker 线程 ↔ 8 Shard 队列，经路由表 + 事件 handoff 通信
```

`ZLWEBSERVER_DRIVER=user` 时，`Net = DecoupledSocketAdapter`，Worker 线程与 zlstack 分片完全解耦。

## 2. 五模块分层

```
decouple.zig (门面 re-export)
  ├── decouple_queues.zig   — 环形队列原语 + 消息类型
  ├── decouple_state.zig    — 全局路由/事件表 + 诊断
  ├── decouple_route.zig    — ConnRoute 懒创建/owner 映射/拆除
  ├── decouple_events.zig   — 跨 Worker 事件 handoff + 唤醒
  └── decouple_adapter.zig  — DecoupledSocketAdapter 门面（state/control/io/dispatch 4 子模块）
```

### 2.1 队列原语层（decouple_queues.zig）

| 类型 | 说明 |
|------|------|
| `LockFreeRingBuffer(T, N)` | Vyukov Bounded MPMC 无锁环形队列；capacity 必须是 2 的幂；Cell 序列号法 CAS 无锁；64B cache-line 对齐 padding 防伪共享 |
| `MutexRingBuffer(T, N)` | 自旋锁保护的环形队列；SpinLock 先自旋 32 次再 `Thread.yield`，用于不要求无锁的场景（ConnRoute 的 incoming/outgoing 队列） |
| `HandoffEvent` | 跨 Worker 事件投递消息：`typ`(EventType) + `conn_id` + `listener_id` + `retries` |
| `ConnectRequest` | 异步外联请求：`host` + `port` + `result_id` + `result_err` + `done`(原子) + `cancelled`(原子) |
| `WriteRequest` | 写操作消息：`conn_id` + `typ`(send/close/release_zc/connect) + `connect_req` + `handle` |
| `IncomingData` | 入向数据投递：含 conn_id + 数据切片 + 零拷贝标志 |
| `OutgoingBuffer` | 出向缓冲投递：含 conn_id + 数据切片 |
| `ConnRoute` | 每连接路由对象：`incoming_queue`(MutexRingBuffer 1024) + `outgoing_queue`(MutexRingBuffer 1024) |

### 2.2 全局状态层（decouple_state.zig）

| 全局变量 | 类型 | 说明 |
|----------|------|------|
| `zlstack_shards_count` | usize | zlstack 分片数（运行时 `SocketApiAdapter.getQueueCount` 获取） |
| `zlwebserver_workers_count` | usize | zlwebserver Worker 线程数 |
| `conn_owners` | `[][MAX_CONNS_PER_SHARD]std.atomic.Value(u16)` | 连接→Owner Worker 映射表（shard × conn 二维数组） |
| `conn_routes` | `[][MAX_CONNS_PER_SHARD]std.atomic.Value(?*ConnRoute)` | 连接→路由对象映射表 |
| `listener_accepted_queues` | `[][MAX_CONNS_PER_SHARD]std.atomic.Value(?*MutexRingBuffer(u64, 65536))` | 每 listener 的已 accept 连接队列 |
| `incoming_event_queues` | `[]LockFreeRingBuffer(HandoffEvent, 65536)` | 每 Worker 的入向事件无锁队列 |
| `pending_incoming_event_queues` | `[]MutexRingBuffer(HandoffEvent, 65536)` | 每 Shard 的待路由事件队列（owner 未定时暂存） |
| `app_conn_owners_flat` / `app_conn_routes_flat` / `app_listener_queues_flat` | flat 数组 | AppRuntime handle 专用路由表（O(1) 查找，无 shard 维度） |

**关键常量**：

| 常量 | 值 | 说明 |
|------|----|------|
| `MAX_WORKERS` | 128 | Worker 数上限 |
| `MAX_SHARDS` | 64 | Shard 数上限 |
| `MAX_CONNS_PER_SHARD` | 65536 | 每 shard 连接容量上限（P3-MEM 从 131072 降至 65536） |
| `LISTENER_QUEUE_CAPACITY` | 65536 | Listener 已 accept 队列容量 |
| `NO_OWNER` | 0xFFFF | 无 owner 标记值 |

**handle 路由**：

- zlstack handle：高 16 位含 shard 索引，`routeQueueIndex = (handle >> 48) % shards_count`
- AppRuntime handle：高 16 位为 `0xFFFF`，`isAppRuntimeHandle` 判定后用 hash 路由

### 2.3 路由层（decouple_route.zig）

| 函数 | 说明 |
|------|------|
| `getRoute(conn_id) ?*ConnRoute` | 懒创建路由对象：查表→命中返回；未命中分配+CAS 安装（双重检查避免竞争） |
| `peekRoute(conn_id) ?*ConnRoute` | 只读查询，**不创建**（P3-MEM 修复：send_ready/recv 路径用 peek 替代 get 避免惰性创建 ConnRoute） |
| `getListenerQueue(listener_id)` | 懒创建 listener 已 accept 队列（同 CAS 安装模式） |
| `getOwner(conn_id)` / `setOwner(conn_id, worker_id)` | 连接 owner 原子读写 |
| `clearRoute(conn_id)` | 路由拆除：置 routes=null、owners=NO_OWNER |
| `setLeftoverSend(conn_id, buf)` | 记录残留发送缓冲（用于连接关闭前的 flush） |

### 2.4 事件层（decouple_events.zig）

| 函数 | 说明 |
|------|------|
| `pushIncomingEvent(worker_id, ev)` | 向目标 Worker 的无锁队列推送事件；满时计 `incoming_drops` 并 warn；成功后清 sleeping 标志 + `wakeWorker` |
| `wakeSleepingWorkers()` | 广播唤醒所有休眠 Worker（accept_ready 事件到达时调用） |
| `pendingEventForConn(conn_id, ev)` | owner 未定时暂存到 shard pending 队列 |
| `drainPendingEvents(shard_idx)` | 延迟路由排空：从 pending 队列取出事件，按当前 owner 路由 |

**唤醒机制**（P0-3 CPU-OPT）：跨 Worker 事件推送后必须 `SocketApiAdapter.wakeWorker(worker_id)` 写 eventfd 唤醒目标 Worker 的 epoll，杜绝 sleeping 标志竞态导致的漏唤醒。

### 2.5 适配器层（decouple_adapter*.zig）

`DecoupledSocketAdapter` 实现 `isSocketApi` 23 项最小契约 + 多个可选能力。门面保留类型与全部 trait 方法（同名薄转发），实现按 `decouple_adapter_state`（全局表初始化）、`decouple_adapter_control`（注册/监听/外联/事件投递）、`decouple_adapter_io`（收发/关闭/零拷贝）、`decouple_adapter_dispatch`（waitOn/收割/accept 分发）分文件：

| 方法类别 | 实现要点 |
|----------|----------|
| `listen` / `listenOnAllShards` | 注册 known_listener，委托 `SocketApiAdapter.listenOnAllShards` |
| `accept` / `acceptBatch` | 从 listener_accepted_queues 取已 accept 的 conn_id；无锁队列无锁获取 |
| `recv` / `recvZc` | 从 ConnRoute.incoming_queue 取 IncomingData；非本 Worker 的连接经事件 handoff 路由 |
| `send` / `sendBatchMulti` | 写入 ConnRoute.outgoing_queue；由 shard 侧 flush 后实际下发 |
| `connectAsync` | 向目标 shard 的 write_queue 投递 ConnectRequest；P2 异步建桥基础 |
| `close` | 拆除路由 + 委托 SocketApiAdapter.close |
| `waitOn` / `reapOn` / `reapOnBatch` | 委托 SocketApiAdapter（事件收割走 shard 侧 epoll/eventfd） |
| `wakeWorker` / `pushIncomingEvent` | 跨 Worker 事件推送 + eventfd 唤醒 |
| `handoffTakeover` | 滚动升级连接接管（委托 SocketApiAdapter） |
| `peerAddr` | 透传 `SocketApiAdapter.peerAddr`（IPv4/IPv6 v2）；旧 daemon 返回 null → 按 `unknown_peer` 决策 |

## 3. 数据流转路径

### 3.1 新连接 Accept 流程

```
zlstack shard accept → listener_accepted_queue[shard][listener_id] → conn_id
Worker 事件循环 → drainPendingAccepts → acceptBatch
  → targetWorkerForAcceptedConn: 按 listener_id 路由到 owner worker
  → 若 owner == 本 worker: 直接创建 RequestContext + getRoute
  → 若 owner != 本 worker: task_queue.push(conn_id) 跨 Worker 移交
```

### 3.2 数据收发流程

```
[recv 路径]
zlstack shard 收包 → SocketApiAdapter.recv 填入 ConnRoute.incoming_queue
Worker 事件循环 → drainIncomingEvents → pushIncomingEvent(owner, {recv_ready, conn_id})
目标 Worker 收到事件 → conn_map 查找 ctx → pipeline.step

[send 路径]
Worker pipeline → DecoupledSocketAdapter.send → ConnRoute.outgoing_queue
shard 侧 flush → SocketApiAdapter.sendBatchMulti 实际下发
```

### 3.3 跨 Worker 事件 Handoff

```
Shard A 收到属于 Worker B 的连接事件:
  1. pushIncomingEvent(B, ev) → incoming_event_queues[B].push(ev)
  2. worker_is_sleeping[B] = false
  3. SocketApiAdapter.wakeWorker(B) → eventfd write → Worker B epoll 唤醒
  4. Worker B 醒来 → incoming_event_queues[B].pop → handle_event
```

若 owner 未知（新连接尚未 setOwner）：
```
  1. pendingEventForConn(conn_id, ev) → pending_incoming_event_queues[shard].push(ev)
  2. 后续 setOwner 后 drainPendingEvents(shard) → pushIncomingEvent(owner, ev)
```

## 4. P3-MEM 内存优化（2026-10-06）

| 问题 | 修复 |
|------|------|
| `MAX_CONNS_PER_SHARD=131072` 导致 8 shard × 3 数组预分配 18MB 虚拟空间，逐条目原子写触发全量 page-in，1 小时 RSS 增至 26GB+ | 降至 65536；`@memset` 批量初始化替代逐条目原子写 |
| `getRoute` 在 send_ready/recv 路径惰性创建 ConnRoute（含 2×1024 容量 MutexRingBuffer） | 新增 `peekRoute` 只读查询，send_ready/recv/recvZc/outgoing send 路径改用 peekRoute |

## 5. 诊断计数（decouple_state 内置）

| 计数器 | 说明 |
|--------|------|
| `event_path_diag.incoming_pushes` / `incoming_drops` | 跨 Worker 事件推送成功/溢出 |
| `event_path_diag.recv_events` / `send_events` | 事件类型分布 |
| `event_path_diag.pending_pushes` | pending 队列推送 |
| `worker_event_diag[i].*` | 每 Worker 事件计数 + max_depth + futex_wake_calls |

## 相关页面

[Home](Home.md) ｜ [03-架构总览](03-architecture.md) ｜ [04-线程模型与调度](04-threading-scheduling.md) ｜ [19-升级迁移](19-migration-compatibility.md) ｜ [23-并发原语](23-concurrency-primitives.md)
