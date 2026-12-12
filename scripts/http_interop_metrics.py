#!/usr/bin/env python3
"""Collect per-language HTTP/1.1, HTTP/2, HTTP/3 latency data from zlwebserver."""
from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from statistics import median

ROOT = Path(__file__).resolve().parents[2]
WEB = ROOT / "zlwebserver"
INTEROP = ROOT / "zlstack-sdk/tests/http_interop"
PORTS = {"h1": 18080, "h2": 18443, "h3": 19443}


def wait_port(port: int, timeout: float = 15.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def start_server(tmp: Path) -> subprocess.Popen[bytes]:
    config = tmp / "zlwebserver.toml"
    config.write_text(
        f"""workers = 2
port = {PORTS['h1']}
http2_port = {PORTS['h2']}
http3_port = {PORTS['h3']}
enable_http3 = true
static_root = "{WEB / 'www'}"
worker_capacity = 1024
max_conns_per_worker = 1024

[tuning]
zero_copy_tx = false

[tls]
enabled = true
cert_file = "{WEB / 'certs/server.crt'}"
key_file = "{WEB / 'certs/server.key'}"
cipher_suite = "aes_128_gcm"

[proxy]
enabled = false
[firewall]
enabled = false
""",
        encoding="utf-8",
    )
    log = (tmp / "server.log").open("wb")
    env = {**os.environ, "ZLWEBSERVER_CONFIG": str(config)}
    process = subprocess.Popen(
        [str(WEB / "zig-out/bin/zlwebserver")],
        env=env,
        stdout=log,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    if not wait_port(PORTS["h1"]):
        raise RuntimeError(f"server did not start; see {tmp / 'server.log'}")
    return process


def stop(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is not None:
        return
    try:
        os.killpg(process.pid, signal.SIGTERM)
        process.wait(timeout=5)
    except Exception:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def build_clients(tmp: Path) -> dict[str, Path]:
    bin_dir = tmp / "bin"
    bin_dir.mkdir()
    subprocess.run(["gcc", "-O2", "-o", str(bin_dir / "c_h1"), str(INTEROP / "c_http.c")], check=True)
    subprocess.run(["go", "build", "-o", str(bin_dir / "gohttp"), "."], cwd=INTEROP / "go_http", check=True)
    env = {**os.environ, "RUSTFLAGS": "--cfg reqwest_unstable"}
    subprocess.run(["cargo", "build", "--release", "--quiet"], cwd=INTEROP / "rust_http", env=env, check=True)
    return {
        "c_h1": bin_dir / "c_h1",
        "go": bin_dir / "gohttp",
        "rust": INTEROP / "rust_http/target/release/rust_http",
        "node": INTEROP / "node_http.js",
        "python": INTEROP / "python_http.py",
    }


def cells(bins: dict[str, Path]) -> list[tuple[str, str, list[str], str]]:
    h1 = f"http://127.0.0.1:{PORTS['h1']}/"
    h2 = f"https://127.0.0.1:{PORTS['h2']}/"
    h3 = f"https://127.0.0.1:{PORTS['h3']}/"
    curl_h2 = ["curl", "-sS", "--http2", "-k", "-o", "/dev/null", "-w", "%{http_code} %{http_version} %{time_total} %{size_download}", h2]
    return [
        ("c", "h1", [str(bins["c_h1"]), "127.0.0.1", str(PORTS["h1"])], "1.1"),
        ("c", "h2", curl_h2, "2"),
        ("rust", "h1", [str(bins["rust"]), "h1", h1], "1.1"),
        ("rust", "h2", [str(bins["rust"]), "h2", h2], "2.0"),
        ("go", "h1", [str(bins["go"]), "h1", h1], "1.1"),
        ("go", "h2", [str(bins["go"]), "h2", h2], "2.0"),
        ("go", "h3", [str(bins["go"]), "h3", h3], "3.0"),
        ("node", "h1", ["node", str(bins["node"]), "h1", h1], "1.1"),
        ("node", "h2", ["node", str(bins["node"]), "h2", h2], "2.0"),
        ("python", "h1", [sys.executable, str(bins["python"]), "h1", h1], "1.1"),
        ("python", "h2", [sys.executable, str(bins["python"]), "h2", h2], "2.0"),
        ("python", "h3", [sys.executable, str(bins["python"]), "h3", h3], "3.0"),
    ]


def pct(values: list[int], p: float) -> int:
    if not values:
        return 0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int(round((p / 100.0) * (len(ordered) - 1)))))
    return ordered[index]


def measure(cmd: list[str], expect: str, requests: int) -> dict[str, object]:
    latencies: list[int] = []
    sizes: list[int] = []
    versions: set[str] = set()
    ok = 0
    errors: list[str] = []
    for _ in range(requests):
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        lines = [line for line in result.stdout.strip().splitlines() if line.strip()]
        if result.returncode != 0 or not lines:
            errors.append((result.stderr or result.stdout).strip()[:200])
            continue
        parts = lines[-1].split()
        try:
            status = int(parts[0])
            version = parts[1]
            raw = parts[2]
            us = int(float(raw) * 1_000_000) if "." in raw else int(raw)
            size = int(parts[3])
        except (ValueError, IndexError):
            errors.append(lines[-1][:200])
            continue
        if status == 200 and expect in version:
            ok += 1
            latencies.append(us)
            sizes.append(size)
            versions.add(version)
        else:
            errors.append(lines[-1][:200])
    return {
        "ok": ok,
        "errors": errors[:3],
        "versions": sorted(versions),
        "min_us": min(latencies) if latencies else 0,
        "p50_us": pct(latencies, 50),
        "p95_us": pct(latencies, 95),
        "p99_us": pct(latencies, 99),
        "max_us": max(latencies) if latencies else 0,
        "bytes": int(median(sizes)) if sizes else 0,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--requests", type=int, default=50)
    args = parser.parse_args()
    tmp = Path(tempfile.mkdtemp(prefix="zlweb-metrics-"))
    server = None
    try:
        subprocess.run(["zig", "build", "-Denable-zlstack=false", "-Dhttp3=true"], cwd=WEB, check=True)
        bins = build_clients(tmp)
        server = start_server(tmp)
        results = []
        for lang, proto, cmd, expect in cells(bins):
            metrics = measure(cmd, expect, args.requests)
            results.append({"lang": lang, "proto": proto, **metrics})
            print(
                f"{lang:7s} {proto:2s} ok={metrics['ok']:2d}/{args.requests} "
                f"p50={metrics['p50_us'] / 1000:8.3f}ms p95={metrics['p95_us'] / 1000:8.3f}ms "
                f"p99={metrics['p99_us'] / 1000:8.3f}ms max={metrics['max_us'] / 1000:8.3f}ms "
                f"bytes={metrics['bytes']:2d} ver={','.join(metrics['versions'])}"
            )
        out_dir = ROOT / "benchmarks/http-interop"
        out_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        out = out_dir / f"interop-{stamp}.json"
        out.write_text(json.dumps({"requests": args.requests, "results": results}, indent=2) + "\n", encoding="utf-8")
        failed = [r for r in results if r["ok"] != args.requests]
        print(f"json={out}")
        if failed:
            for row in failed:
                print(f"FAIL {row['lang']} {row['proto']}: {row['errors']}", file=sys.stderr)
            return 1
        print("HTTP_INTEROP_METRICS_PASS")
        return 0
    finally:
        if server is not None:
            stop(server)
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
