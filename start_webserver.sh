#!/usr/bin/env bash
# =============================================================================
# zlwebserver 通用启动脚本示例 (AF_XDP / User 模式)
#
# 支持环境变量推导与自定义配置，适用于开发测试与生产示例。
# 环境变量：
#   ZLSTACK_DIR               zlstack 仓根目录 (默认根据相对路径推导)
#   ZLSTACK_CONFIG_FILE       zlstack.toml 路径 (默认 ${ZLSTACK_DIR}/zlstack.toml)
#   ZLWEBSERVER_BIN           zlwebserver 二进制路径 (默认 zig-out/bin/zlwebserver)
#   ZLWEBSERVER_CONFIG        zlwebserver.toml 配置文件路径
#   ZLWEBSERVER_PORT          HTTP 端口 (默认 8080)
#   ZLWEBSERVER_TLS_PORT      HTTPS 端口 (默认 8443)
#   ZLWEBSERVER_QUIC_PORT     QUIC/HTTP3 端口 (默认 9443)
#   ZLWEBSERVER_WORKERS       工作线程数 (默认 8)
#   ZLWEBSERVER_CPUS          绑核掩码/列表 (例如 "8-15"，默认不强制绑定)
#   ZLWEBSERVER_LOG           日志文件路径 (默认 /tmp/zlwebserver_1.log)
# =============================================================================
set -euo pipefail

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    sed -n '2,17p' "$0" | sed 's/^# \?//'
    exit 0
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="${ZLSTACK_DIR:-$(cd "${SCRIPT_DIR}/../zlstack" 2>/dev/null && pwd || echo "${SCRIPT_DIR}/../zlstack")}"
ZLWEB_DIR="${ZLWEBSERVER_DIR:-${SCRIPT_DIR}}"
ZLWEB="${ZLWEB_BIN:-${ZLWEB_DIR}/zig-out/bin/zlwebserver}"
ZLWEB_CONF="${ZLWEBSERVER_CONFIG:-${ZLWEB_DIR}/zlwebserver.toml}"
ZLSTACK_CONF="${ZLSTACK_CONFIG_FILE:-${ROOT_DIR}/zlstack.toml}"
LOG_FILE="${ZLWEBSERVER_LOG:-/tmp/zlwebserver_1.log}"

# 绑核推导：优先读取环境变量；若未指定且系统具备足够核心，可配置默认范围
TASKSET_PREFIX=()
if [[ -n "${ZLWEBSERVER_CPUS:-}" ]]; then
    if command -v taskset >/dev/null 2>&1; then
        TASKSET_PREFIX=(taskset -c "${ZLWEBSERVER_CPUS}")
    else
        echo "[!] taskset 未找到，跳过 CPU 亲和性绑定" >&2
    fi
fi

if [[ ! -x "$ZLWEB" ]]; then
    echo "[-] zlwebserver 二进制文件不存在: ${ZLWEB}" >&2
    echo "    请先在 ${SCRIPT_DIR} 运行 'zig build' 进行编译。" >&2
    exit 1
fi

echo "[*] 启动 zlwebserver..."
echo "    二进制:   ${ZLWEB}"
echo "    配置文件: ${ZLWEB_CONF}"
echo "    堆栈配置: ${ZLSTACK_CONF}"
echo "    日志文件: ${LOG_FILE}"
if [[ ${#TASKSET_PREFIX[@]} -gt 0 ]]; then
    echo "    CPU 绑定: ${ZLWEBSERVER_CPUS}"
fi

exec setsid env \
    MALLOC_ARENA_MAX=4 \
    ZLSTACK_CONFIG_FILE="${ZLSTACK_CONF}" \
    ZLSTACK_BACKEND="${ZLSTACK_BACKEND:-af_xdp}" \
    ZLSTACK_AF_XDP_SIM="${ZLSTACK_AF_XDP_SIM:-false}" \
    ZLSTACK_RX_SPSC="${ZLSTACK_RX_SPSC:-true}" \
    ZLSTACK_APP_SHARD_PROTOCOL_OWNER="${ZLSTACK_APP_SHARD_PROTOCOL_OWNER:-true}" \
    ZLSTACK_TYPED_TX_DESCRIPTOR="${ZLSTACK_TYPED_TX_DESCRIPTOR:-true}" \
    ZLWEBSERVER_CONFIG="${ZLWEB_CONF}" \
    ZLWEBSERVER_DRIVER="${ZLWEBSERVER_DRIVER:-user}" \
    ZLWEBSERVER_PORT="${ZLWEBSERVER_PORT:-8080}" \
    ZLWEBSERVER_TLS_PORT="${ZLWEBSERVER_TLS_PORT:-8443}" \
    ZLWEBSERVER_QUIC_PORT="${ZLWEBSERVER_QUIC_PORT:-9443}" \
    ZLWEBSERVER_ENABLE_HTTP3="${ZLWEBSERVER_ENABLE_HTTP3:-true}" \
    ZLWEBSERVER_IDLE_TIMEOUT_SECS="${ZLWEBSERVER_IDLE_TIMEOUT_SECS:-60}" \
    ZLWEBSERVER_MAX_CONNS_PER_WORKER="${ZLWEBSERVER_MAX_CONNS_PER_WORKER:-65536}" \
    ZLWEBSERVER_WORKERS="${ZLWEBSERVER_WORKERS:-8}" \
    "${TASKSET_PREFIX[@]}" "$ZLWEB" </dev/null >"${LOG_FILE}" 2>&1
