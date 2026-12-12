# 22 — 内存管理与缓冲池

> 核对源：[core/buffer_pool.zig](../../src/core/buffer_pool.zig)（144 行）、[core/worker_ops_init.zig](../../src/core/worker_ops_init.zig)（248 行）、[core/conn_pool.zig](../../src/core/conn_pool.zig)（10 行 re-export）、[pipeline/context.zig](../../src/pipeline/context.zig)（460 行）、[core/decouple_state.zig](../../src/core/decouple_state.zig)、[core/file_cache.zig](../../src/core/file_cache.zig)、[main.zig](../../src/main.zig)。
> 相关页面：[18-性能与容量规划](18-performance-capacity.md)（容量算术）、[12-源码地图](12-source-map-glossary.md)。

## 1. 内存分配层次

```
进程级
  ├── mmap 大页缓冲池（rx_pool / tx_pool）        ← BufferPool(4096, 8192)
  ├── TcpConnPool 预分配连接槽                     ← worker_capacity 决定
  ├── DecoupledSocketAdapter 全局路由表            ← shard × MAX_CONNS_PER_SHARD
  └── 定时器线程 malloc_trim(0)                   ← 每 5 拍归还堆页

Worker 级（每线程独占）
  ├── rx_pool: BufferPool(4096, 8192) = 32 MiB    ← mmap + MAP_HUGETLB
  ├── tx_pool: BufferPool(4096, 8192) = 32 MiB    ← mmap + MAP_HUGETLB
  ├── tcp_pool: TcpConnPool(RequestContext)       ← 预分配 + 索引栈
  ├── task_queue: MpscQueue(u64, 65536) = 512 KiB  ← 堆分配
  ├── send_queue: SpscRing(u64, 8192) = 64 KiB    ← 栈内定长
  ├── udp_peer_ring: MpscQueue(UdpDatagramView)    ← 堆分配
  ├── conn_map: AutoHashMap(u64, *RequestContext)  ← 堆分配
  ├── timer_wheel: zlcore 4 层时间轮               ← 堆分配
  └── proxy_slots: [proxy_slot_capacity]ProxySlot  ← 栈内定长

请求级（每连接/每请求）
  ├── RequestContext: 由 tcp_pool 分配/回收         ← 索引栈 LIFO
  │     ├── arena: std.heap.ArenaAllocator          ← 每请求独立，deinit 一次回收
  │     ├── rx_buffer / tx_buffer: 从 rx_pool/tx_pool acquire ← LIFO 无锁栈
  │     ├── h2_streams[16]: H2StreamState 定长数组   ← RequestContext 内联
  │     └── 代理桥缓冲: 从同 Worker 的 rx/tx_pool 取
  └── FileCache: zlcore mmap 零拷贝文件缓存         ← 全局单例
```

## 2. BufferPool 泛型缓冲池（buffer_pool.zig）

### 2.1 数据结构

```zig
pub fn BufferPool(comptime buffer_size: usize, comptime pool_size: usize) type {
    return struct {
        buffers: [*]u8,                    // mmap 大块连续内存
        free_indices: [pool_size]usize,   // LIFO 空闲索引栈
        free_top: usize,                  // 栈顶指针（pool_size = 空）
        free_slots: [pool_size]bool,      // 槽位占用位图（O(1) 双重释放检测）
    };
}
```

### 2.2 初始化

- `mmap` 总大小 = `pool_size × buffer_size`（实测 8192 × 4096 = 32 MiB）
- 优先 `MAP_HUGETLB`（大页），失败 warn 一行后回退普通匿名映射
- 回退时 warn 格式：`buffer_pool: MAP_HUGETLB unavailable for size=33554432`（33554432 = 32 MiB，可反向验证单池大小）
- 空闲索引栈初始化为顺序索引 `[0, 1, 2, ..., pool_size-1]`

### 2.3 Acquire / Release

| 操作 | 复杂度 | 说明 |
|------|--------|------|
| `acquire() ?[]u8` | O(1) | LIFO 弹栈：`free_top -= 1` → 返回 `buffers[idx * size .. (idx+1) * size]` |
| `release(buf) void` | O(1) | LIFO 压栈：从 buf 指针反算 idx → `free_slots[idx] = true` → `free_indices[free_top] = idx; free_top += 1` |
| `release` 双重释放检测 | O(1) | `free_slots[idx] == false` → warn + return（不压栈，防止同一缓冲区被重复 acquire 造成立即别名） |

### 2.4 生命周期

```
Worker.init → BufferPool.init → mmap（32 MiB）
  ↓
accept 新连接 → rx_pool.acquire + tx_pool.acquire → RequestContext.rx_buffer / tx_buffer
  ↓
请求处理中 → arena 分配解析产物（头/路径/体切片，零拷贝引用 rx_buffer）
  ↓
连接关闭 → rx_pool.release(rx_buffer) + tx_pool.release(tx_buffer) + arena.deinit()
  ↓
Worker.deinit → munmap
```

## 3. TcpConnPool 连接池（zlcore re-export）

- 泛型 `TcpConnPool(T)` 预分配的是 `worker_capacity` 个 **`TcpConn(T)` 包装槽位**，**不是 T 本身**：`TcpConn = { id: u64, user_ctx: *T, last_active: i128, in_use: bool }`（[zlcore/src/utils/conn_pool.zig](../../../zlcore/src/utils/conn_pool.zig) L5–14）
- 内部用索引栈 LIFO 分配，O(1) acquire/release，并含重复归还保护
- **`RequestContext` 不在池内**：接受连接时 `allocator.create(RequestContext)`（[worker_ops_accept.zig](../../src/core/worker_ops_accept.zig)），连接关闭时 destroy；池只负责连接编号与归属包装
- 池数组内存 = `worker_capacity × (sizeof(TcpConn) + sizeof(usize))`：按字段布局推算 **≈56 B/槽**（48 B 结构体 + 8 B 索引）→ `worker_capacity=131072`（代码默认）≈ **7.3 MiB/Worker**，仓库 toml 的 `32768` ≈ **1.8 MiB/Worker**。实际 RSS 随活跃连接数增长（每连接另有一个 RequestContext 及其 arena）

## 4. RequestContext 内存布局

| 字段类别 | 字段 | 分配方式 | 生命周期 |
|----------|------|----------|----------|
| 连接元数据 | `id` / `conn_id` / `state` / `peer_id` | RequestContext 自身（`allocator.create`，每连接一个） | 连接级 |
| 收发缓冲 | `rx_buffer` / `tx_buffer` / 偏移/长度 | 从 rx_pool/tx_pool acquire | 请求级（每请求归还/重取） |
| 零拷贝 | `recvZc` / `tx_file_data` | 引用底层缓冲 | 请求级 |
| HTTP 元数据 | `method` / `path` / 头列表 | rx_buffer 切片（零拷贝） | 请求级 |
| Arena | `arena` | std.heap.ArenaAllocator | 请求级（deinit 全部回收） |
| H2 流槽 | `h2_streams[16]` | RequestContext 内联定长数组 | 连接级 |
| 代理桥 | `proxy_*` / `peer_*` | RequestContext 内联 | 连接级 |
| 统计 | `requests_served` / `keep_alive` | RequestContext 内联 | 连接级 |

**Arena 用途**：解析过程中的临时分配（头名/值列表、路径拼接等）全部由 arena 分配，连接关闭时 `arena.deinit()` 一次回收全部，无需逐个 free。

## 5. FileCache（zlcore re-export）

- zlcore `FileCache` 使用 `mmap` 零拷贝缓存文件内容
- main 启动期 `initFileCache` + `preloadRoot()` 递归预热
- 预热量有限制，防止 mmap 地址空间膨胀
- 冷读回退同步 `open/read`
- 静态文件响应设置 `tx_file_data`，大文件不进 tx_buffer（零拷贝发送路径）

## 6. DecoupledSocketAdapter 路由表内存

| 结构 | 大小 | 说明 |
|------|------|------|
| `conn_owners` | `shards × MAX_CONNS_PER_SHARD × 2B` | 8 × 65536 × 2 = 1 MiB |
| `conn_routes` | `shards × MAX_CONNS_PER_SHARD × 8B` | 8 × 65536 × 8 = 4 MiB |
| `listener_accepted_queues` | `shards × MAX_CONNS_PER_SHARD × 8B` | 8 × 65536 × 8 = 4 MiB |
| `app_*_flat` | `3 × MAX_CONNS_PER_SHARD × 8B` | 3 × 65536 × 8 = 1.5 MiB |
| `incoming_event_queues` | `workers × sizeof(LockFreeRingBuffer(HandoffEvent, 65536))` | 每 Worker ≈ 65536 × ~24B ≈ 1.5 MiB |
| `pending_incoming_event_queues` | `shards × sizeof(MutexRingBuffer(HandoffEvent, 65536))` | 每 Shard ≈ 1.5 MiB |
| `ConnRoute` 懒创建 | 每连接 2 × MutexRingBuffer(1024) | 仅活跃连接分配 |

P3-MEM 修复后，初始化使用 `@memset` 批量置零替代逐条目原子写，避免全量 page-in。

> ⚠️ **同名不同值**：上表 `MAX_CONNS_PER_SHARD` 指 zlwebserver 侧 [decouple_state.zig](../../src/core/decouple_state.zig) 的 `MAX_CONNS_PER_SHARD`；zlstack 控制面 [state.zig](../../../zlstack/src/ipc/uds/state.zig) 的同名常量仍是 **131072**，且静态数组按 `MAX_SHARDS=16` 声明（`conn_apps` / `conn_rx_eventfds` / `conn_tx_eventfds` ≈ 16 shard × 131072 × 16B ≈ **32 MiB** BSS）。排 RSS 问题时两个阶段要分别看。

## 7. malloc_trim 节拍

- 定时器线程每 5 个报告周期调用 `malloc_trim(0)`（main_lifecycle.zig `spawnTimerThread`）
- 归还 glibc 堆的空闲页给操作系统，抑制 RSS 增长
- 主要针对 Arena 分配器的碎片（Arena deinit 后底层页归还 glibc 但不一定立即返还 OS）

## 8. 内存泄漏防护

| 机制 | 位置 | 说明 |
|------|------|------|
| Arena deinit | pipeline Close 状态 | `arena.deinit()` 一次回收所有解析产物 |
| rx/tx buffer release | pipeline Close 状态 | 归还到 Worker 的 rx_pool/tx_pool |
| tcp_pool release | worker close 路径 | RequestContext 归还到 tcp_pool 索引栈 |
| 双重释放检测 | BufferPool.release | `free_slots` 位图 O(1) 检测 |
| Worker.deinit | main 退出序列 | 逐个 `w.deinit()` 刷统计 + 回收资源（P1-fix） |
| ConnRoute clearRoute | 连接关闭 | 路由表条目清空，ConnRoute 对象销毁 |

## 相关页面

[Home](Home.md) ｜ [04-线程模型与调度](04-threading-scheduling.md) §5 资源结构 ｜ [18-性能与容量规划](18-performance-capacity.md) §1 内存算术 ｜ [21-解耦适配器](21-decoupled-adapter-internals.md) ｜ [23-并发原语](23-concurrency-primitives.md)
