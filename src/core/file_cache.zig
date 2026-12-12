//! 静态文件缓存导出。
// ============================================================================
// 文件缓存 (File Cache)
//
// 对 zlcore 文件缓存模块的导出。
// 缓存 MMap 后的静态文件，实现零拷贝静态文件服务。
// 避免重复的磁盘 I/O 和系统调用开销。
// ============================================================================
const zlcore = @import("zlcore");
pub const CachedFile = zlcore.utils.file_cache.CachedFile;
pub const FileCache = zlcore.utils.file_cache.FileCache;
