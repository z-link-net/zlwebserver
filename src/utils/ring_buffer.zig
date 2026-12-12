//! 无锁 SPSC 环形缓冲区导出。
// ============================================================================
// 无锁环形缓冲区 (Ring Buffer)
// 对 zlcore SPSC 环形缓冲区的导出，Worker 间任务传递
//
// 功能说明：
// - 对 zlcore 底层 SPSC（Single Producer Single Consumer）环形缓冲区的再导出
// - 用于 Worker 线程之间的无锁任务传递（如异步日志）
// - 线程安全：基于原子操作，无需互斥锁
// - 固定容量 4096 槽位，避免动态内存分配
//
// 使用场景：
// - HTTP 过滤器中异步写入访问日志
// - Worker 间事件传递和协调
// ============================================================================
const zlcore = @import("zlcore");
pub const SpscRing = zlcore.utils.ring_buffer.SpscRing;
