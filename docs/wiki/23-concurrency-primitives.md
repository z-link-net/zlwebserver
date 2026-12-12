# 23 — 并发原语与无锁数据结构

> 核对源：[utils/mpsc_queue.zig](../../src/utils/mpsc_queue.zig)（216 行）、[core/decouple_queues.zig](../../src/core/decouple_queues.zig) §LockFreeRingBuffer/MutexRingBuffer/SpinLock（196 行）、[utils/ring_buffer.zig](../../src/utils/ring_buffer.zig)（16 行 re-export）、[utils/cache_align.zig](../../src/utils/cache_align.zig)（16 行）、[core/shared_state.zig](../../src/core/shared_state.zig)（15 行）。
> 相关页面：[04-线程模型与调度](04-threading-scheduling.md)、[21-解耦适配器](21-decoupled-adapter-internals.md)。

## 1. 并发原语全景

| 原语 | 类型 | 使用场景 | 无锁 |
|------|------|----------|------|
| `LockFreeRingBuffer` | MPMC Bounded Vyukov Queue | decouple incoming_event_queues、listener_accepted_queues | ✅ CAS 无锁 |
| `MutexRingBuffer` | 自旋锁保护环形队列 | ConnRoute incoming/outgoing 队列、pending 队列 | ❌ SpinLock |
| `MpscQueue` | MPSC Bounded Queue | Worker task_queue、udp_peer_ring | ✅ CAS 无锁 |
| `SpscRing` | SPSC Bounded Ring | Worker send_queue | ✅ 原子读写 |
| `SpinLock` | 自旋锁 + yield | MutexRingBuffer 内部、access_log 互斥 | ❌ 自旋 |
| `std.atomic.Value` | 原子变量 | 全局/Worker 统计、标志位、路由表 | ✅ 原子 |
| `FutexMutex` | Linux futex 互斥 | 无（zlwebserver 侧未使用；zlbench webui 使用） | ❌ futex |

## 2. LockFreeRingBuffer（Vyukov Bounded MPMC Queue）

### 2.1 设计

基于 Dmitry Vyukov 的 bounded MPMC queue，用 Cell 序列号法实现无锁多生产多消费：

```zig
pub fn LockFreeRingBuffer(comptime T: type, comptime capacity: usize) type {
    const Cell = struct {
        sequence: std.atomic.Value(usize),
        data: T,
    };
    return struct {
        buffer: [capacity]Cell,
        _pad1: [64]u8,           // cache-line padding 防伪共享
        enqueue_pos: std.atomic.Value(usize),
        _pad2: [64]u8,
        dequeue_pos: std.atomic.Value(usize),
        _pad3: [64]u8,
    };
}
```

- `capacity` 必须是 2 的幂（编译期断言）
- `mask = capacity - 1`，位运算取模
- 每个 Cell 的 `sequence` 初始值为自身索引，enqueue 后变为 `index + capacity`，dequeue 后变回 `index`

### 2.2 Enqueue（生产者）

```
1. pos = enqueue_pos.load(acquire)
2. cell = &buffer[pos & mask]
3. seq = cell.sequence.load(acquire)
4. diff = seq - pos
5. if diff == 0:           // 可写
     CAS enqueue_pos: pos → pos+1
     cell.data = data
     cell.sequence.store(pos + capacity, release)
     return true
   elif diff < 0:          // 队列满
     return false
   else:                   // 被其他生产者抢先
     pos = enqueue_pos.load(acquire)  // 重读
```

### 2.3 Dequeue（消费者）

```
1. pos = dequeue_pos.load(acquire)
2. cell = &buffer[pos & mask]
3. seq = cell.sequence.load(acquire)
4. diff = seq - (pos + 1)
5. if diff == 0:           // 可读
     CAS dequeue_pos: pos → pos+1
     data = cell.data
     cell.sequence.store(pos + capacity, release)
     return data
   elif diff < 0:          // 队列空
     return null
   else:                   // 被其他消费者抢先
     pos = dequeue_pos.load(acquire)  // 重读
```

### 2.4 使用场景

| 实例 | 容量 | 生产者 | 消费者 |
|------|------|--------|--------|
| `incoming_event_queues[worker]` | 65536 | zlstack shard 线程 | 单 Worker 线程 |
| `listener_accepted_queues[shard][listener]` | 65536 | zlstack shard | Worker 线程 |

## 3. MpscQueue（多生产单消费队列）

### 3.1 设计

基于 CAS 的 MPSC bounded queue，专门优化多生产者→单消费者场景：

| 操作 | 复杂度 | 机制 |
|------|--------|------|
| `push(item) bool` | O(1) | CAS `head` 指针；满返回 false |
| `pop() ?T` | O(1) | 原子 `tail` 指针；单消费者无需 CAS |
| `len() usize` | O(1) | `head - tail`（原子读） |

### 3.2 使用场景

| 实例 | 容量 | 生产者 | 消费者 |
|------|------|--------|--------|
| `task_queue` | 65536 | 其他 Worker（跨 Worker 连接移交） | 单 Worker |
| `udp_peer_ring` | 配置依赖 | 其他 Worker（QUIC 数据报派发） | 单 Worker |

## 4. SpscRing（单生产单消费环形缓冲）

| 实例 | 容量 | 用途 |
|------|------|------|
| `send_queue` | 8192 | Worker 线程本地批量发送缓冲（单生产=Worker 线程，单消费=同一线程 flush） |

单线程内使用，原子操作仅用于内存序保证（实际无竞争）。

## 5. MutexRingBuffer + SpinLock

### 5.1 SpinLock 实现

```zig
pub const SpinLock = struct {
    state: std.atomic.Mutex = .unlocked,

    pub fn lock(self: *SpinLock) void {
        var iters: usize = 0;
        while (!self.state.tryLock()) {
            iters += 1;
            if (iters < 32) {
                std.atomic.spinLoopHint();  // CPU pause
            } else {
                std.Thread.yield() catch {};  // OS 调度器让步
                iters = 0;
            }
        }
    }
    pub fn unlock(self: *SpinLock) void { self.state.unlock(); }
};
```

**策略**：先自旋 32 次（CPU `pause` 指令），再 `Thread.yield` 让出 CPU。兼顾低延迟（短临界区无需系统调用）和公平性（长等待不让 CPU 空转）。

### 5.2 使用场景

| 实例 | 容量 | 用途 |
|------|------|------|
| `ConnRoute.incoming_queue` | 1024 | 每连接入向数据缓冲 |
| `ConnRoute.outgoing_queue` | 1024 | 每连接出向数据缓冲 |
| `pending_incoming_event_queues[shard]` | 65536 | 每 shard 待路由事件暂存 |
| access_log 文件写入 | — | 多 Worker 串行化日志写入 |

## 6. 原子变量与统计聚合

### 6.1 全局统计（shared_state.zig）

`global_state = zlcore.utils.shared_state.GenericGlobalState(anyopaque)` 单例：

| 字段 | 类型 | 说明 |
|------|------|------|
| `active_conns` | `std.atomic.Value(usize)` | 活跃连接数 |
| `total_requests` | `std.atomic.Value(u64)` | 总请求数 |
| `rx_bytes` / `tx_bytes` | `std.atomic.Value(u64)` | 收发字节总计 |
| `draining` | `std.atomic.Value(bool)` | 排空标志 |
| `workers` | `[]const *anyopaque` | Worker 指针数组 |

> `timeout_scan_*`（扫描次数/连接数/关闭数/耗时）虽为独立原子，但写入统一走
> `recordTimeoutScan()` 的 seqlock（自旋锁 + 奇偶序号），`timeoutSnapshot()` 读取时
> 校验前后序号，避免导出快照中字段互不匹配。

### 6.2 Worker 本地统计批量汇总

Worker 不直接写全局原子（避免竞争），而是先写线程本地 `LocalStats`，定期批量 `fetchAdd` 到全局：

```
Worker 事件循环 → local_stats.requests += 1（线程本地，无原子）
  ↓ 每 N 轮
global_state.total_requests.fetchAdd(local_stats.requests, .monotonic)
local_stats.requests = 0
```

**优势**：高频计数（每请求）无原子竞争，批量汇总降低 cache-line bounce。

## 7. Cache-Line 对齐

### 7.1 utils/cache_align.zig

```zig
pub const CACHE_LINE: usize = 64;
pub fn Aligned(comptime T: type) type {
    return extern struct {
        _pad: [CACHE_LINE]u8 = [_]u8{0} ** CACHE_LINE,
        value: T,
    };
}
```

### 7.2 使用模式

- `LockFreeRingBuffer` 的 `enqueue_pos` / `dequeue_pos` 之间插入 64B padding，防止多核修改不同指针时的伪共享（false sharing）
- `ConnRoute` 的 incoming/outgoing 队列在不同 cache-line 上（SpinLock 粒度）
- Worker 的 `LocalStats` 在线程本地，天然无共享

## 8. 并发安全保证

| 场景 | 机制 |
|------|------|
| 跨 Worker 连接移交 | MpscQueue 无锁 + eventfd 唤醒 |
| 跨 Worker QUIC 数据报派发 | MpscQueue + wakeWorker |
| 路由表读写 | `std.atomic.Value` 指针 CAS 安装 + lazy create |
| 连接关闭 vs 事件处理 | conn_map 查找 + `drain_task_queue` 重试（覆盖跨 Worker 移交窗口） |
| 配置热加载 | 原子指针交换 + 延迟一代回收（旧配置保留到下次 reload） |
| 信号处理 | 只置原子标志（async-signal-safe），主循环执行实际操作 |

## 相关页面

[Home](Home.md) ｜ [04-线程模型与调度](04-threading-scheduling.md) ｜ [21-解耦适配器](21-decoupled-adapter-internals.md) ｜ [22-内存管理](22-memory-management.md) ｜ [12-源码地图](12-source-map-glossary.md)
