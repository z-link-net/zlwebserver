//! TLS 握手状态机的 zlcore re-export。
// TLS 握手状态机模块已迁移至 zlcore/src/impl/tls/tls_handshake.zig
// zlwebserver 仅作为应用层调用 zlcore 的加密模块

const core = @import("zlcore").impl.tls_handshake;

pub const CipherSuite = core.CipherSuite;
pub const AlpnProtocol = core.AlpnProtocol;
pub const HandshakeState = core.HandshakeState;
pub const ContentType = core.ContentType;
pub const HandshakeKeys = core.HandshakeKeys;
pub const processClientHello = core.processClientHello;
pub const buildServerHelloResponse = core.buildServerHelloResponse;
pub const buildServerHelloResponseWithChain = core.buildServerHelloResponseWithChain;
pub const verifyClientFinished = core.verifyClientFinished;
/// 消费完整 KeyUpdate 后推进服务端接收密钥。
pub const updateApplicationRx = core.updateApplicationRx;
/// 完整发送 KeyUpdate 后推进服务端发送密钥。
pub const updateApplicationTx = core.updateApplicationTx;
