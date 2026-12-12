//! 国密与后量子密码原语的 zlcore re-export。
// 国密 SM2/SM3/SM4 + 后量子 ML-KEM 原语已迁移至 zlcore/src/impl/tls/sm_crypto.zig
// zlwebserver 仅作为应用层调用 zlcore 的加密模块

const core = @import("zlcore").impl.sm_crypto;

pub const Sm3 = core.Sm3;
pub const Sm4Gcm = core.Sm4Gcm;
pub const MlKem768 = core.MlKem768;
pub const sm3HkdfExtract = core.sm3HkdfExtract;
pub const sm3HkdfExpand = core.sm3HkdfExpand;
pub const sm3HkdfExpandLabel = core.sm3HkdfExpandLabel;
