//! 缓存行对齐工具导出。
// ============================================================================
// 缓存行对齐工具 (Cache Line Alignment)
// 对 zlcore 缓存行对齐工具的导出，避免伪共享
//
// 功能说明：
// - 导出 zlcore 的缓存行大小常量（通常为 64 字节）
// - 导出 CacheAligned 包装器，确保结构体按缓存行对齐
//
// 伪共享 (False Sharing) 问题：
// 当多个 CPU 核心频繁写入同一缓存行的不同变量时，
// 会导致缓存一致性协议引发严重的性能下降。
// 缓存行对齐确保不同核心访问的变量位于不同的缓存行中。
// ============================================================================
const zlcore = @import("zlcore");
pub const CACHE_LINE_SIZE = zlcore.utils.cache_align.CACHE_LINE_SIZE;
pub const CacheAligned = zlcore.utils.cache_align.CacheAligned;
