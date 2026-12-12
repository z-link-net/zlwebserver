//! 异步日志线程导出。
// ============================================================================
// 日志线程 (Logger Thread)
//
// 对 zlcore 日志线程模块的导出。
// 使用异步日志队列，将日志写入操作剥离到独立线程，
// 避免日志 I/O 阻塞 Worker 事件循环。
// ============================================================================
const zlcore = @import("zlcore");
pub const LogMessage = zlcore.utils.logger_thread.LogMessage;
pub const LogQueue = zlcore.utils.logger_thread.LogQueue;
pub const LoggerManager = zlcore.utils.logger_thread.LoggerManager;
