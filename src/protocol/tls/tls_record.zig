//! TLS 记录层加解密的 zlcore re-export。
// TLS record 层加解密模块已迁移至 zlcore/src/impl/tls/tls_record.zig
// zlwebserver 仅作为应用层调用 zlcore 的加密模块

const core = @import("zlcore").impl.tls_record;

pub const CipherSuite = core.CipherSuite;
pub const AesGcmKeyCtx = core.AesGcmKeyCtx;
pub const buildNonce = core.buildNonce;
pub const encryptRecord = core.encryptRecord;
pub const decryptRecord = core.decryptRecord;
/// 保留认证后的 TLSInnerPlaintext 类型与明文。
pub const DecryptedRecord = core.DecryptedRecord;
/// 加密含真实 inner type 的完整 TLS record。
pub const encryptTls13Record = core.encryptTls13Record;
/// 认证完整 record header 并保留 inner type。
pub const decryptTls13Record = core.decryptTls13Record;
/// 连接级 AES-GCM key schedule 缓存入口。
pub const encryptRecordCtx = core.encryptRecordCtx;
pub const decryptTls13RecordCtx = core.decryptTls13RecordCtx;
