# zlwebserver — English Overview

Status: CURRENT (aligned with the Chinese Wiki, 2026-12-11 source audit).

zlwebserver is an HTTP server built on the **zlcore** abstraction layer. The network
backend is injected through zlcore's socket trait, so the same server can run on a
user-space stack (zlstack / kernel bypass) or on the Linux POSIX stack.

This file is a short English entry point. The Chinese [Wiki](wiki/Home.md) is the
**authoritative** documentation and is verified against the source.

## 1. Highlights

| Area | Detail |
|---|---|
| Protocols | HTTP/1.1 (keep-alive, pipelining), HTTP/2, HTTP/3 / QUIC, TLS 1.3 |
| Backends | `zlstack` user-space driver, or `posix` kernel stack |
| TLS | Pure Zig implementation (OpenSSL removed); supports SM and post-quantum suites |
| Architecture | A+B+C hybrid: business filters/handlers, pipeline core, compile-time generated layer |
| Scheduling | Dedicated worker threads with CPU affinity; optional decoupled adapter mode |
| Proxy | Reverse proxy + round-robin LB, async bridge, health checks (`proxy.enabled=false` by default) |
| Static files | FileCache with startup mmap warm-up; `sendfile(2)` on POSIX plaintext H1 |

Scale (2026-12-14): `src/` contains 114 Zig files / 24,766 lines and 306 top-level
tests. `build.zig.zon` depends only on `zlcore`.

## 2. Build

```bash
# Default: zlstack user-space backend
zig build -Doptimize=ReleaseFast

# POSIX kernel stack (no AF_XDP hardware / huge pages required)
zig build -Denable-zlstack=false -Doptimize=ReleaseFast

# Tests
zig build test
zig build test-http3        # Http3Adapter-focused subset
```

Key build options: `-Denable-zlstack` (default `true`), `-Dhttp1` / `-Dhttp2` /
`-Dhttp3` (default `true`), `-Dengine` (`native` pure-Zig QUIC by default, or
`hybrid` ngtcp2), `-Doptimize`.

Runtime note: a build with `-Denable-zlstack=true` requires a reachable `zlstackd`
for the QUIC transport; for local smoke tests without a daemon use
`-Denable-zlstack=false`.

Full build/deploy details: [02-build-deploy](wiki/02-build-deploy.md).

## 3. Run and configure

```bash
./zig-out/bin/zlwebserver
```

Configuration lookup order: `-c/--config` → `-d/--config-dir` (`<dir>/zlwebserver.toml`) →
`ZLWEBSERVER_CONFIG` → `ZLWEBSERVER_CONFIG_FILE` → `zlwebserver.toml` in the working directory.

Minimal configuration:

```toml
port = 8080
workers = 8
static_root = "./www"

[[upstreams]]
node = "127.0.0.1:9000"
```

Frequently used top-level keys:

| Key | Default | Meaning |
|---|---|---|
| `port` | `8080` | HTTP/1.1 + HTTP/2 listener |
| `workers` | `1` (repo toml: `8`) | Worker threads, each pinned to a CPU |
| `driver` | derived from build | `user` / `user-direct` / `kernel` (`posix`) |
| `worker_capacity` / `max_conns_per_worker` | `131072` | Per-worker connection capacity / limit |
| `enable_http3` | `false` | Requires `-Dhttp3=true` and TLS 1.3 |
| `quic_port` | `9443` | QUIC port used for Alt-Svc advertisement |

Complete field list, sections (`[keepalive]`, `[tls]`, `[proxy]`, `[guard]`,
`[firewall]`, `[metrics]`, `[tuning]`) and `ZLWEBSERVER_*` environment overrides:
[08-configuration](wiki/08-configuration.md).

## 4. Endpoints

| Priority | Match | Behavior |
|---|---|---|
| 1 | `GET /` | `200 Hello Final` |
| 1 | `GET /api/status` | `200 UP-AND-OK` |
| 1 | `/echo` | Echoes request body (`echo` when empty) |
| 2 | `[proxy].path_prefix` (default `/api`) | H1: async proxy bridge; H2/H3: `502` |
| 3 | Existing file under `static_root` | Static file response |
| 4 | Anything else | `404` |

Exact response bytes, status codes and per-protocol differences:
[16-http-api-reference](wiki/16-http-api-reference.md).

## 5. Operations

- A single-threaded timer emits diagnostics once per second and writes proc files
  (metrics / timeout / app_stage); a watchdog reports stalls on the main loop.
- Graceful shutdown, signals and the diagnostic toolbox are documented in
  [10-observability-operations](wiki/10-observability-operations.md) and
  [17-troubleshooting](wiki/17-troubleshooting.md).
- AF_XDP lifecycle is managed by `zlstack/scripts/ops/start_af_xdp.sh`; systemd
  units are installed by `zlstack/scripts/ops/install_systemd.sh`.

## 6. Known limitations

- Reverse proxy is disabled by default. H1/H2/H3 downstream clients can proxy to
  H1, TLS H1, H2C/TLS H2 and `h3://` QUIC upstreams (`h3://` is IPv4-only and
  reuses worker-level QUIC sessions; H2/H2C upstreams use a session pool with
  connect coalescing; non-`h3://` H1/H2 upstreams still open one connection per
  request).
- No authentication / access-control layer is built in.
- WebSocket: H1 `Upgrade: websocket`, H2 RFC 8441 extended CONNECT and H3
  RFC 9220 extended CONNECT are supported as bidirectional proxy tunnels to
  H1/TLS H1/H2C/TLS H2 and `h3://` QUIC upstreams (H3 downstream tunnels require
  the native QUIC engine; `h3://` tunnels reuse the worker QUIC session pool).
  Loopback chain tests pass; end-to-end `wscat`/dual-host verification still
  belongs to integration.
- gRPC: H2 downstream to H2C/TLS H2 upstream works (request/response trailers
  pass through; upstream session reuse is supported); other combinations and
  dual-host verification remain integration work.
- `radix_router` now backs runtime `[[routes]]`; filter plugins and `task_pool` remain unwired scaffolding.
- The bundled TLS certificate is `TEST-ONLY-INSECURE` and must be replaced for
  production.

Full negative list and roadmap: [15-limitations-roadmap](wiki/15-limitations-roadmap.md)
and [20-security-hardening](wiki/20-security-hardening.md).
The proxy/WebSocket/gRPC design record is kept in
[08_proxy_wiring_design](08_proxy_wiring_design.md) (TARGET).

## 7. Performance

Per-worker buffer pools account for roughly 64 MiB; the repository TOML configures
32,768 connections per worker. Capacity formulas, the three limiting caps and
tuning guidance are in [18-performance-capacity](wiki/18-performance-capacity.md).

Authoritative dual-host benchmark data and methodology:
[zlstack dual-host benchmark](../../zlstack/docs/dual-host-benchmark.md).

## 8. Documentation map

| Topic | Document |
|---|---|
| Project overview | [wiki/01-overview](wiki/01-overview.md) |
| Build and deploy | [wiki/02-build-deploy](wiki/02-build-deploy.md) |
| Architecture | [wiki/03-architecture](wiki/03-architecture.md) |
| Request pipeline | [wiki/05-request-pipeline](wiki/05-request-pipeline.md) |
| Configuration | [wiki/08-configuration](wiki/08-configuration.md) |
| HTTP API | [wiki/16-http-api-reference](wiki/16-http-api-reference.md) |
| Limitations | [wiki/15-limitations-roadmap](wiki/15-limitations-roadmap.md) |
| Full Wiki index | [wiki/Home](wiki/Home.md) |
