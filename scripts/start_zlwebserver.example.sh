#!/usr/bin/env bash
# zlwebserver 启动/停止脚本示例：网络驱动由配置文件 driver 键决定（不通过环境变量切换）
#
# 用法:
#   ./scripts/start_zlwebserver.example.sh [start|stop|status|restart] [配置文件路径]
#   省略子命令时默认 start；也可以直接传配置文件路径。
#
# 驱动切换（编辑配置文件顶层，必须写在任何 [section] 之前）:
#   driver = "user"         # 解耦适配器，需要 zlstackd
#   driver = "user-direct"  # 直连 zlcore 用户态 socket，需要 zlstackd（zlstack 构建默认）
#   driver = "kernel"       # Linux 内核 POSIX 栈，不依赖 zlstackd
#
# 可选环境变量（仅路径与运行参数，不参与模式选择）:
#   ZLWEBSERVER_BIN      zlwebserver 二进制路径（默认 <repo>/zig-out/bin/zlwebserver）
#   ZLSTACK_CONFIG_FILE  zlstackd 配置路径（user/user-direct 需要）
#   ZLWEBSERVER_CPUS     CPU 绑核列表（默认 8-15，空字符串表示不绑核）
#   ZLWEBSERVER_LOG      日志路径（默认 /tmp/zlwebserver.log）
#   ZLWEBSERVER_PID      PID 文件（默认 /tmp/zlwebserver.pid）
#   ZLWEBSERVER_STOP_TIMEOUT_SECS  SIGTERM 等待秒数（默认 30）
#
# 多 App 实例：同时运行多个 zlwebserver 时，请为每个实例设置不同的
# ZLWEBSERVER_PID / ZLWEBSERVER_LOG / 端口与 CPU 绑核。
set -euo pipefail

usage() {
    awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"
}

die() {
    echo "start_zlwebserver.example.sh: $*" >&2
    exit 1
}

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ZLWEB_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ROOT_DIR="$(cd "${ZLWEB_DIR}/.." && pwd)"
BIN="${ZLWEBSERVER_BIN:-${ZLWEB_DIR}/zig-out/bin/zlwebserver}"
ZLSTACK_CONF="${ZLSTACK_CONFIG_FILE:-${ROOT_DIR}/zlstack/zlstack.toml}"
CPU_SET="${ZLWEBSERVER_CPUS-8-15}"
LOG_FILE="${ZLWEBSERVER_LOG:-/tmp/zlwebserver.log}"
PID_FILE="${ZLWEBSERVER_PID:-/tmp/zlwebserver.pid}"
STOP_TIMEOUT_SECS="${ZLWEBSERVER_STOP_TIMEOUT_SECS:-30}"
PROC_NAME="zlwebserver"

# 只读取首个 [section] 之前的顶层 driver 键，与配置解析器的顶层语义一致。
read_driver() {
    awk '
        /^[[:space:]]*\[/ { exit }
        /^[[:space:]]*driver[[:space:]]*=/ {
            line = $0
            sub(/#.*/, "", line)
            split(line, kv, "=")
            gsub(/[[:space:]"]/, "", kv[2])
            print kv[2]
            exit
        }
    ' "$1"
}

pid_is_running() {
    local pid="$1"
    [[ "${pid}" =~ ^[0-9]+$ ]] || return 1
    kill -0 "${pid}" 2>/dev/null || return 1
    local comm
    comm="$(cat "/proc/${pid}/comm" 2>/dev/null || true)"
    [[ "${comm}" == "${PROC_NAME}" ]]
}

cmd_start() {
    local conf="$1"

    [[ -x "${BIN}" ]] || die "二进制不存在或不可执行: ${BIN}（请先运行 zig build）"
    [[ -r "${conf}" ]] || die "配置文件不存在或不可读: ${conf}"

    local driver
    driver="$(read_driver "${conf}")"
    if [[ -n "${driver}" ]]; then
        case "${driver}" in
            user | user-direct | user_direct | kernel | posix) ;;
            *) die "配置文件 driver='${driver}' 非法，允许: user | user-direct | kernel" ;;
        esac
    fi

    case "${driver}" in
        user | user-direct | user_direct)
            [[ -r "${ZLSTACK_CONF}" ]] || die "user 模式需要 zlstackd 配置: ${ZLSTACK_CONF}"
            if ! pgrep -x zlstackd >/dev/null 2>&1; then
                echo "[!] 未检测到 zlstackd 进程；driver='${driver}' 启动后可能因 UDS 不可达而失败" >&2
            fi
            ;;
    esac

    # PID 文件存在且进程身份匹配 → 拒绝重复启动；陈旧 PID 文件则清理。
    if [[ -f "${PID_FILE}" ]]; then
        local old_pid
        old_pid="$(cat "${PID_FILE}" 2>/dev/null || true)"
        if pid_is_running "${old_pid}"; then
            die "${PROC_NAME} 已在运行 pid=${old_pid}；请先执行 stop"
        fi
        rm -f "${PID_FILE}"
    fi

    local -a taskset_prefix=()
    if [[ -n "${CPU_SET}" ]] && command -v taskset >/dev/null 2>&1; then
        taskset_prefix=(taskset -c "${CPU_SET}")
    fi

    echo "[*] 启动 zlwebserver"
    echo "    二进制:   ${BIN}"
    echo "    配置文件: ${conf}"
    echo "    驱动:     ${driver:-未显式配置（按构建默认：user-direct / kernel）}"
    echo "    堆栈配置: ${ZLSTACK_CONF}"
    echo "    日志文件: ${LOG_FILE}"
    if [[ ${#taskset_prefix[@]} -gt 0 ]]; then
        echo "    CPU 绑定: ${CPU_SET}"
    fi

    nohup env \
        MALLOC_ARENA_MAX=4 \
        ZLSTACK_CONFIG_FILE="${ZLSTACK_CONF}" \
        LD_LIBRARY_PATH="${ROOT_DIR}/zlstack/zig-out/lib:${LD_LIBRARY_PATH:-}" \
        "${taskset_prefix[@]}" "${BIN}" -c "${conf}" </dev/null >"${LOG_FILE}" 2>&1 &

    local pid=$!
    echo "${pid}" >"${PID_FILE}"
    echo "[*] zlwebserver 已启动 pid=${pid}，PID 文件: ${PID_FILE}"
    echo "    查看日志: tail -f ${LOG_FILE}"
}

cmd_stop() {
    if [[ ! -f "${PID_FILE}" ]]; then
        echo "[*] ${PROC_NAME} 未运行（无 PID 文件）"
        return 0
    fi

    local pid
    pid="$(cat "${PID_FILE}" 2>/dev/null || true)"
    if [[ ! "${pid}" =~ ^[0-9]+$ ]]; then
        echo "[!] PID 文件内容非法: ${PID_FILE}" >&2
        rm -f "${PID_FILE}"
        return 1
    fi
    if ! kill -0 "${pid}" 2>/dev/null; then
        echo "[*] 进程 ${pid} 不存在，清理 PID 文件"
        rm -f "${PID_FILE}"
        return 0
    fi
    local comm
    comm="$(cat "/proc/${pid}/comm" 2>/dev/null || true)"
    if [[ "${comm}" != "${PROC_NAME}" ]]; then
        echo "[!] PID ${pid} 对应进程 '${comm}'，不是 ${PROC_NAME}，拒绝停止" >&2
        return 1
    fi

    echo "[*] 停止 ${PROC_NAME} pid=${pid}..."
    kill -TERM "${pid}" 2>/dev/null || true
    local i
    for ((i = 0; i < STOP_TIMEOUT_SECS * 10; i++)); do
        if ! kill -0 "${pid}" 2>/dev/null; then
            rm -f "${PID_FILE}"
            echo "[*] 已停止"
            return 0
        fi
        sleep 0.1
    done

    echo "[!] ${STOP_TIMEOUT_SECS}s 内未退出，发送 SIGKILL" >&2
    kill -KILL "${pid}" 2>/dev/null || true
    sleep 0.5
    if kill -0 "${pid}" 2>/dev/null; then
        echo "[!] 进程 ${pid} 仍然存在" >&2
        return 1
    fi
    rm -f "${PID_FILE}"
    echo "[*] 已强制停止"
}

cmd_status() {
    if [[ ! -f "${PID_FILE}" ]]; then
        echo "[*] ${PROC_NAME}: stopped"
        return 1
    fi
    local pid
    pid="$(cat "${PID_FILE}" 2>/dev/null || true)"
    if pid_is_running "${pid}"; then
        echo "[*] ${PROC_NAME}: running pid=${pid}"
        return 0
    fi
    echo "[*] ${PROC_NAME}: stopped（PID 文件陈旧: ${PID_FILE}）"
    return 1
}

CMD="start"
if (($# > 0)); then
    case "$1" in
        start | stop | status | restart)
            CMD="$1"
            shift
            ;;
        -h | --help)
            usage
            exit 0
            ;;
    esac
fi
CONF="${1:-${ZLWEBSERVER_CONFIG:-${ZLWEB_DIR}/zlwebserver.toml}}"

case "${CMD}" in
    start) cmd_start "${CONF}" ;;
    stop) cmd_stop ;;
    status) cmd_status ;;
    restart)
        cmd_stop
        cmd_start "${CONF}"
        ;;
    *) die "未知子命令: ${CMD}" ;;
esac
