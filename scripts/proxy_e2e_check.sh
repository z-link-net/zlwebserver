#!/usr/bin/env bash
# P4 反向代理端到端本地验证 runbook（docs/08_proxy_wiring_design.md §7）。
#
# 用 posix 容灾驱动（ZLWEBSERVER_DRIVER=posix，-Denable-zlstack=false 构建）：纯内核
# TCP，无需 zlstackd / 大页 / XDP 网卡，任何开发机或压机可跑。覆盖八段红线：
#   1 回源  2 分发顺序（精确路由不被代理劫持）  3 上游不可达 → 502
#   4 健康检查自愈（置死 → 重启 → 恢复 200）  5 WebSocket 透传（101 + 双向帧回显）
#   6 真实 RTT（lo netem 100ms）下建桥回源  7 并发正确性 smoke（非性能门禁）
#   8 多上游容灾（首节点拒绝 → 轮换次节点）
#
# 用法:
#   ./scripts/proxy_e2e_check.sh
#   ZWS_DIR=/path/to/zlwebserver ./scripts/proxy_e2e_check.sh   # 指定仓库根（默认脚本自身仓库）
#   PROXY_PORT=18080 UP_PORT=18081 ./scripts/proxy_e2e_check.sh # 指定端口
#
# 依赖: bash / python3 / curl；可选 tc(用例6，无权限时 SKIP) 与 ab(用例7，缺失时 SKIP)。
# 退出码: 0 = 全部通过（SKIP 不算失败）；1 = 至少一条断言失败（保留 WORK 目录便于排查）。
#
# 失败排查：脚本会打印 WORK 路径与 zlwebserver 日志尾部；代理链路的 ET/rearm 事件
# 丢失与桥接字节记账问题见 zlstack 仓库 docs/proxy-bridge-stall-postmortem.md。
set -Eeuo pipefail

# 默认取脚本自身所在仓库根，便于从任意工作目录调用
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ZWS_DIR_RAW="${ZWS_DIR:-${REPO_ROOT}}"
if ! ZWS_DIR="$(cd "${ZWS_DIR_RAW}" 2>/dev/null && pwd)"; then
  echo "找不到 zlwebserver 仓库: ${ZWS_DIR_RAW}（用 ZWS_DIR=... 指定）" >&2
  exit 1
fi
# posix 容灾二进制：-Denable-zlstack=false 构建（HTTP/3 是编译期开关，默认二进制
# 的 QUIC 走 zlstack 后端需守护进程；此构建下 QUIC/TCP 全走内核，纯用户态可跑）。
BIN="${BIN:-${ZWS_DIR}/zig-out-posix/bin/zlwebserver}"
PROXY_PORT="${PROXY_PORT:-18080}"
UP_PORT="${UP_PORT:-18081}"
WORK="$(mktemp -d /tmp/proxy_e2e.XXXXXX)"
UP_PID=""; ZWS_PID=""; ZWS2_PID=""; NETEM=0
MARKER="UPSTREAM-E2E-OK-$$"
FAIL=0

cleanup() {
  if [ "${NETEM}" = "1" ]; then tc qdisc del dev lo root 2>/dev/null || true; fi
  [ -n "${ZWS_PID}" ] && kill "${ZWS_PID}" 2>/dev/null || true
  [ -n "${ZWS2_PID}" ] && kill "${ZWS2_PID}" 2>/dev/null || true
  [ -n "${UP_PID}" ] && kill "${UP_PID}" 2>/dev/null || true
  wait 2>/dev/null || true
  if [ "${FAIL}" = "0" ]; then rm -rf "${WORK}"; else echo "  [保留] WORK=${WORK}（便于排查）"; fi
}
trap cleanup EXIT

pass(){ echo "  [PASS] $1"; }
fail(){ echo "  [FAIL] $1"; FAIL=1; }

if [ ! -x "${BIN}" ]; then
  echo "== 构建 posix 二进制（首次，-Denable-zlstack=false）=="
  ( cd "${ZWS_DIR}" && zig build -Denable-zlstack=false --prefix zig-out-posix ) || { echo "构建失败"; exit 1; }
fi
[ -x "${BIN}" ] || { echo "二进制缺失：${BIN}"; exit 1; }

# ---- 上游：单端口同时服务 HTTP echo（线程化 keep-alive）与 WS（101 + 帧回显）----
cat > "${WORK}/upstream.py" <<'PY_UPSTREAM'
import sys, socket, threading, base64, hashlib, struct
port = int(sys.argv[1]); marker = sys.argv[2]
GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

class R:
    def __init__(self, c, init=b""): self.c = c; self.b = bytearray(init)
    def need(self, n):
        while len(self.b) < n:
            d = self.c.recv(65536)
            if not d: return False
            self.b += d
        return True
    def take(self, n):
        o = bytes(self.b[:n]); del self.b[:n]; return o

def send_frame(c, op, payload):
    n = len(payload); h = bytes([0x80 | op])
    if n < 126: h += bytes([n])
    elif n < 65536: h += bytes([126]) + struct.pack("!H", n)
    else: h += bytes([127]) + struct.pack("!Q", n)
    c.sendall(h + payload)

def ws_loop(c, init):
    r = R(c, init)
    while True:
        if not r.need(2): return
        b0, b1 = r.take(2)
        op = b0 & 0x0f; masked = b1 & 0x80; ln = b1 & 0x7f
        if ln == 126:
            if not r.need(2): return
            ln = struct.unpack("!H", r.take(2))[0]
        elif ln == 127:
            if not r.need(8): return
            ln = struct.unpack("!Q", r.take(8))[0]
        mask = b""
        if masked:
            if not r.need(4): return
            mask = r.take(4)
        if not r.need(ln): return
        p = bytearray(r.take(ln))
        if masked:
            for i in range(ln): p[i] ^= mask[i % 4]
        if op == 0x8:
            send_frame(c, 0x8, b""); return
        elif op == 0x9:
            send_frame(c, 0xA, bytes(p))
        else:
            send_frame(c, op, bytes(p))

def handle(c):
    try:
        buf = b""
        while True:
            while b"\r\n\r\n" not in buf:
                d = c.recv(65536)
                if not d: return
                buf += d
            head, buf = buf.split(b"\r\n\r\n", 1)
            lines = head.split(b"\r\n"); req = lines[0].decode("latin1", "replace")
            hdr = {}
            for l in lines[1:]:
                if b":" in l:
                    k, v = l.split(b":", 1); hdr[k.strip().lower()] = v.strip()
            if hdr.get(b"upgrade", b"").lower() == b"websocket":
                acc = base64.b64encode(hashlib.sha1(hdr.get(b"sec-websocket-key", b"") + GUID).digest())
                c.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                          b"Connection: Upgrade\r\nSec-WebSocket-Accept: " + acc + b"\r\n\r\n")
                ws_loop(c, buf); return
            parts = req.split(" ")
            path = parts[1] if len(parts) > 1 else "/"
            body = ("hello-from-upstream " + marker + " path=" + path).encode()
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode()
                      + b"\r\nConnection: keep-alive\r\n\r\n" + body)
    except Exception:
        pass
    finally:
        try: c.close()
        except Exception: pass

def main():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port)); s.listen(512)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()
main()
PY_UPSTREAM

# ---- WS 客户端（stdlib，裸帧）：校验 101 + Sec-WebSocket-Accept + 帧双向回显 ----
cat > "${WORK}/ws_client.py" <<'PY_WSCLIENT'
import sys, socket, base64, os, struct, hashlib
port = int(sys.argv[1]); path = sys.argv[2]; marker = sys.argv[3]
GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
key = base64.b64encode(os.urandom(16))
req = (b"GET " + path.encode() + b" HTTP/1.1\r\nHost: 127.0.0.1\r\n"
       b"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " + key +
       b"\r\nSec-WebSocket-Version: 13\r\n\r\n")
s = socket.create_connection(("127.0.0.1", port), timeout=5)
s.sendall(req)
buf = b""
while b"\r\n\r\n" not in buf:
    d = s.recv(4096)
    if not d:
        print("FAIL: 无响应"); sys.exit(1)
    buf += d
head, rest = buf.split(b"\r\n\r\n", 1)
st = head.split(b"\r\n")[0].decode("latin1", "replace")
if "101" not in st:
    print("FAIL: 非101 status=" + st); sys.exit(1)
acc = None
for l in head.split(b"\r\n")[1:]:
    if l.lower().startswith(b"sec-websocket-accept:"):
        acc = l.split(b":", 1)[1].strip()
want = base64.b64encode(hashlib.sha1(key + GUID).digest())
if acc != want:
    print("FAIL: Accept 不匹配 got=%s want=%s" % (acc, want)); sys.exit(1)

def send_text(c, payload):
    mask = os.urandom(4); p = bytearray(payload)
    for i in range(len(p)): p[i] ^= mask[i % 4]
    n = len(payload); h = bytes([0x81])
    if n < 126: h += bytes([0x80 | n])
    elif n < 65536: h += bytes([0x80 | 126]) + struct.pack("!H", n)
    else: h += bytes([0x80 | 127]) + struct.pack("!Q", n)
    c.sendall(h + mask + bytes(p))

msg = ("PING-WS-" + marker).encode()
send_text(s, msg)
r = bytearray(rest)
def need(n):
    while len(r) < n:
        d = s.recv(65536)
        if not d: return False
        r.extend(d)
    return True
def take(n):
    o = bytes(r[:n]); del r[:n]; return o
if not need(2):
    print("FAIL: 无回显"); sys.exit(1)
b0, b1 = take(2); ln = b1 & 0x7f
if ln == 126:
    if not need(2): print("FAIL: 帧头不完整"); sys.exit(1)
    ln = struct.unpack("!H", take(2))[0]
elif ln == 127:
    if not need(8): print("FAIL: 帧头不完整"); sys.exit(1)
    ln = struct.unpack("!Q", take(8))[0]
if not need(ln):
    print("FAIL: 回显不完整"); sys.exit(1)
payload = take(ln)
if payload != msg:
    print("FAIL: 回显不一致 got=%r" % (payload,)); sys.exit(1)
s.sendall(bytes([0x88, 0x80]) + os.urandom(4))
s.close()
print("WS-OK")
PY_WSCLIENT

cat > "${WORK}/proxy.toml" <<EOF
workers = 2
port = ${PROXY_PORT}
enable_http3 = false
static_root = "${ZWS_DIR}/www"

[keepalive]
idle_timeout_secs = 30

[proxy]
enabled = true
path_prefix = "/api"
connect_timeout_ms = 3000
health_check_interval_ms = 1000

[[upstreams]]
node = "127.0.0.1:${UP_PORT}"
EOF

echo "== 启动 zlwebserver（posix 驱动, :${PROXY_PORT}）=="
export ZLWEBSERVER_DRIVER=posix
export ZLWEBSERVER_CONFIG="${WORK}/proxy.toml"
cd "${ZWS_DIR}"
"${BIN}" > "${WORK}/zws.log" 2>&1 &
ZWS_PID=$!

ready=""
for _ in $(seq 1 50); do
  if curl -fsS "http://127.0.0.1:${PROXY_PORT}/" >/dev/null 2>&1; then ready=1; break; fi
  kill -0 "${ZWS_PID}" 2>/dev/null || { echo "zlwebserver 提前退出："; tail -25 "${WORK}/zws.log"; exit 1; }
  sleep 0.2
done
[ -n "${ready}" ] || { echo "就绪超时："; tail -25 "${WORK}/zws.log"; exit 1; }
pass "zlwebserver posix 启动就绪 (pid ${ZWS_PID})"

start_upstream(){ python3 "${WORK}/upstream.py" "${UP_PORT}" "${MARKER}" & UP_PID=$!; sleep 0.5; }
stop_upstream(){ [ -n "${UP_PID}" ] && kill "${UP_PID}" 2>/dev/null || true; wait "${UP_PID}" 2>/dev/null || true; UP_PID=""; }

echo "== 拉起上游 (:${UP_PORT}) =="
start_upstream

echo "== 用例1：回源 GET /api/echo =="
resp="$(curl -fsS --max-time 5 "http://127.0.0.1:${PROXY_PORT}/api/echo" 2>/dev/null || true)"
if printf '%s' "${resp}" | grep -q "${MARKER}"; then
  pass "回源命中上游 body"
else
  fail "回源失败 resp=[${resp}]"; tail -30 "${WORK}/zws.log" || true
fi

echo "== 用例2：精确路由不被代理劫持 /api/status =="
sresp="$(curl -fsS --max-time 5 "http://127.0.0.1:${PROXY_PORT}/api/status" 2>/dev/null || true)"
if printf '%s' "${sresp}" | grep -q "UP-AND-OK"; then
  pass "/api/status 走内置 statusHandler（未被劫持）"
else
  fail "/api/status 异常 [${sresp}]"
fi

echo "== 用例3：上游不可达 → 502 =="
stop_upstream; sleep 0.3
code="$(curl -s --max-time 5 -o /dev/null -w '%{http_code}' "http://127.0.0.1:${PROXY_PORT}/api/gone" 2>/dev/null || true)"
if [ "${code}" = "502" ]; then pass "上游不可达返回 502"; else fail "502 断言失败 code=${code}"; fi

echo "== 用例4：健康检查自愈（置死→重启→markHealthy→200）=="
# 探测间隔 1s、连续 3 次失败置死：等 4s 确保节点已下线
sleep 4
code_dead="$(curl -s --max-time 4 -o /dev/null -w '%{http_code}' "http://127.0.0.1:${PROXY_PORT}/api/echo" 2>/dev/null || true)"
start_upstream
recovered=0
for _ in $(seq 1 40); do
  c2="$(curl -s --max-time 4 -o /dev/null -w '%{http_code}' "http://127.0.0.1:${PROXY_PORT}/api/echo" 2>/dev/null || true)"
  if [ "${c2}" = "200" ]; then recovered=1; break; fi
  sleep 0.25
done
if [ "${code_dead}" = "502" ] && [ "${recovered}" = "1" ]; then
  pass "自愈成立（下线期 502 → 重启后恢复 200）"
else
  fail "自愈失败（dead_code=${code_dead}, recovered=${recovered}）"; tail -30 "${WORK}/zws.log" || true
fi

echo "== 用例5：WebSocket 透传（101 握手 + 双向帧回显）=="
if wsr="$(python3 "${WORK}/ws_client.py" "${PROXY_PORT}" "/api/ws" "${MARKER}" 2>&1)"; then
  pass "WS 透传通过（${wsr}）"
else
  fail "WS 透传失败：${wsr}"; tail -30 "${WORK}/zws.log" || true
fi

echo "== 用例6：真实 RTT（lo netem 100ms）下建桥回源 =="
if tc qdisc add dev lo root netem delay 100ms 2>/dev/null; then
  NETEM=1
  out="$(curl -s --max-time 8 -o /dev/null -w '%{http_code} %{time_total}' "http://127.0.0.1:${PROXY_PORT}/api/echo" 2>/dev/null || true)"
  tc qdisc del dev lo root 2>/dev/null || true; NETEM=0
  rc="${out%% *}"; tt="${out##* }"
  ok="$(python3 -c "import sys; print(1 if sys.argv[1]=='200' and float(sys.argv[2])>=0.25 else 0)" "${rc}" "${tt}" 2>/dev/null || echo 0)"
  if [ "${ok}" = "1" ]; then
    pass "延迟握手回源成功（code=${rc}, time=${tt}s ≥0.25s 证明非阻塞 connect 正确等待）"
  else
    fail "RTT 回源异常（code=${rc}, time=${tt}s）"
    echo "  -- 事件循环存活探查（静态 /）--"
    curl -s --max-time 3 -o /dev/null -w '  static / => code=%{http_code} t=%{time_total}\n' "http://127.0.0.1:${PROXY_PORT}/" 2>/dev/null || echo "  static / 也无响应（worker 可能卡死）"
    echo "  -- 代理相关日志 --"; grep -iE "Proxy|Bridge|502|HEALTH" "${WORK}/zws.log" | tail -15 || true
  fi
else
  echo "  [SKIP] 无 tc/netem 权限，跳过真实 RTT 用例"
fi
if [ "${NETEM}" = "1" ]; then tc qdisc del dev lo root 2>/dev/null || true; NETEM=0; fi

echo "== 用例7：并发正确性 smoke（ab -k 50 并发，非性能门禁）=="
if command -v ab >/dev/null 2>&1; then
  about="$(ab -k -q -n 3000 -c 50 "http://127.0.0.1:${PROXY_PORT}/api/echo" 2>/dev/null || true)"
  failed="$(printf '%s' "${about}" | awk '/Failed requests:/{print $3}')"
  non2xx="$(printf '%s' "${about}" | awk '/Non-2xx responses:/{print $3}')"
  rps="$(printf '%s' "${about}" | awk '/Requests per second:/{print $4}')"
  if [ "${failed:-1}" = "0" ] && [ "${non2xx:-0}" = "0" ]; then
    pass "并发 smoke 全成功（3000 req / c=50，RPS≈${rps:-nan}，仅信息性）"
  else
    fail "并发 smoke 异常（failed=${failed:-?}, non2xx=${non2xx:-?}）"; tail -30 "${WORK}/zws.log" || true
  fi
else
  echo "  [SKIP] 无 ab，跳过并发 smoke"
fi

echo "== 用例8：多上游容灾（首节点同步拒绝 → 轮换次节点 200）=="
DEAD_PORT="${DEAD_PORT:-18099}"
cat > "${WORK}/proxy2.toml" <<EOF2
workers = 1
port = $((PROXY_PORT+1))
enable_http3 = false
static_root = "${ZWS_DIR}/www"

[proxy]
enabled = true
path_prefix = "/api"
connect_timeout_ms = 3000
health_check_interval_ms = 5000

[[upstreams]]
node = "127.0.0.1:${DEAD_PORT}"

[[upstreams]]
node = "127.0.0.1:${UP_PORT}"
EOF2
ZLWEBSERVER_DRIVER=posix ZLWEBSERVER_CONFIG="${WORK}/proxy2.toml" "${BIN}" > "${WORK}/zws2.log" 2>&1 &
ZWS2_PID=$!
for _ in $(seq 1 50); do
  curl -fsS --max-time 2 "http://127.0.0.1:$((PROXY_PORT+1))/" >/dev/null 2>&1 && break
  sleep 0.2
done
r8="$(curl -s --max-time 6 "http://127.0.0.1:$((PROXY_PORT+1))/api/fo" 2>/dev/null || true)"
if printf '%s' "${r8}" | grep -q "${MARKER}"; then
  pass "多上游容灾：首节点拒绝后轮换次节点成功"
else
  fail "多上游容灾失败：[${r8}] "; tail -20 "${WORK}/zws2.log" || true
fi
kill "${ZWS2_PID}" 2>/dev/null || true; wait "${ZWS2_PID}" 2>/dev/null || true; ZWS2_PID=""

echo "== 用例9：UDS 流式套接字反向代理（unix:/path/to.sock）=="
UDS_SOCK="${WORK}/uds_upstream.sock"
cat > "${WORK}/uds_upstream.py" <<PY_UDS
import sys, socket, os
path = sys.argv[1]; marker = sys.argv[2]
if os.path.exists(path): os.remove(path)
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(path)
s.listen(5)
while True:
    try:
        c, _ = s.accept()
        data = c.recv(4096)
        if not data:
            c.close()
            continue
        body = f"HTTP/1.1 200 OK\r\nContent-Length: {len(marker)}\r\nConnection: close\r\n\r\n{marker}"
        c.sendall(body.encode())
        c.close()
    except Exception:
        pass
PY_UDS
python3 "${WORK}/uds_upstream.py" "${UDS_SOCK}" "UDS-${MARKER}" &
UDS_PID=$!
sleep 0.2

cat > "${WORK}/proxy_uds.toml" <<EOF_UDS
workers = 1
port = $((PROXY_PORT+2))
enable_http3 = false
static_root = "${ZWS_DIR}/www"

[proxy]
enabled = true
path_prefix = "/api"
connect_timeout_ms = 3000
health_check_interval_ms = 5000

[[upstreams]]
node = "unix:${UDS_SOCK}"
EOF_UDS

ZLWEBSERVER_DRIVER=posix ZLWEBSERVER_CONFIG="${WORK}/proxy_uds.toml" "${BIN}" > "${WORK}/zws_uds.log" 2>&1 &
ZWS_UDS_PID=$!
for _ in $(seq 1 50); do
  curl -fsS --max-time 2 "http://127.0.0.1:$((PROXY_PORT+2))/" >/dev/null 2>&1 && break
  sleep 0.2
done
r9="$(curl -s --max-time 6 "http://127.0.0.1:$((PROXY_PORT+2))/api/uds" 2>/dev/null || true)"
if printf '%s' "${r9}" | grep -q "UDS-${MARKER}"; then
  pass "UDS 流式套接字反向代理成功命中上游"
else
  fail "UDS 反代失败：[${r9}]"; tail -20 "${WORK}/zws_uds.log" || true
fi
kill "${ZWS_UDS_PID}" 2>/dev/null || true; wait "${ZWS_UDS_PID}" 2>/dev/null || true
kill "${UDS_PID}" 2>/dev/null || true; wait "${UDS_PID}" 2>/dev/null || true

echo "== 用例10：主机名/域名 DNS 回环解析代理（localhost:PORT）=="
cat > "${WORK}/proxy_dns.toml" <<EOF_DNS
workers = 1
port = $((PROXY_PORT+3))
enable_http3 = false
static_root = "${ZWS_DIR}/www"

[proxy]
enabled = true
path_prefix = "/api"
connect_timeout_ms = 3000
health_check_interval_ms = 5000

[[upstreams]]
node = "localhost:${UP_PORT}"
EOF_DNS

ZLWEBSERVER_DRIVER=posix ZLWEBSERVER_CONFIG="${WORK}/proxy_dns.toml" "${BIN}" > "${WORK}/zws_dns.log" 2>&1 &
ZWS_DNS_PID=$!
for _ in $(seq 1 50); do
  curl -fsS --max-time 2 "http://127.0.0.1:$((PROXY_PORT+3))/" >/dev/null 2>&1 && break
  sleep 0.2
done
r10="$(curl -s --max-time 6 "http://127.0.0.1:$((PROXY_PORT+3))/api/dns" 2>/dev/null || true)"
if printf '%s' "${r10}" | grep -q "${MARKER}"; then
  pass "域名 localhost 原生 DNS 解析回源成功"
else
  fail "域名解析回源失败：[${r10}]"; tail -20 "${WORK}/zws_dns.log" || true
fi
kill "${ZWS_DNS_PID}" 2>/dev/null || true; wait "${ZWS_DNS_PID}" 2>/dev/null || true

echo "== 结果 FAIL=${FAIL} =="
exit "${FAIL}"
