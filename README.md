# cportscan

A TCP port scanner and small web UI. The original C scanner lives on as
[`cpscan.c`](cpscan.c); the Rust rebuild adds a concurrent CLI and an
Axum/SQLx service with the same API and database schema as the Node version.

Only scan systems you own or have explicit permission to test.

## Build

```bash
cargo build --release
```

Two binaries are produced:

- `target/release/cportscan` — the web service
- `target/release/cpscan` — the standalone CLI

## CLI

```bash
# Open ports only (default concurrency: 500)
./target/release/cpscan 127.0.0.1 -s 1 -e 1024

# Print every port and emit JSON
./target/release/cpscan 127.0.0.1 -s 1 -e 1024 --all
./target/release/cpscan 127.0.0.1 -s 1 -e 1024 --json
```

| flag | meaning |
|---|---|
| `-s, --start` | first port (default `1`) |
| `-e, --end` | last port (default `65535`) |
| `-t, --timeout-ms` | per-port connect timeout (default `300`) |
| `-c, --concurrency` | maximum in-flight connects (default `500`) |
| `--all` | print closed ports too, matching the C tool's output |
| `--json` | one machine-readable report |

The legacy C tool is still built with:

```bash
cc -O2 -o cpscan-c cpscan.c
printf '127.0.0.1\n1\n1024\n' | ./cpscan-c
```

## Web service

```bash
cargo run --release --bin cportscan
# http://localhost:3000
```

Environment (see `.env`):

| variable | default | purpose |
|---|---|---|
| `PORT` | `3000` | HTTP port |
| `DB_PATH` | `./data/cportscan.db` | SQLite database |
| `JWT_SECRET` | `change-me-in-production` | token signing key — change it |
| `ALLOW_REGISTRATION` | `false` | enable `/api/auth/register` |
| `MAX_PORTS` | `1000` | ports per scan |
| `MAX_CONCURRENT_SCANS` | `5` | concurrent scans |
| `SCAN_TIMEOUT` | `1000` | per-port timeout in ms |
| `RATE_LIMIT_SCANS_PER_HOUR` | `20` | per-user/IP scan limit |

API routes match the previous Node service:

- `GET /api/health`
- `POST /api/auth/register`, `POST /api/auth/login`, `GET /api/auth/me`
- `POST /api/scans/scan`, `POST /api/scans/scan/batch`
- `GET /api/scans/scan/:id`, `GET /api/scans/history`, `GET /api/scans/all`
- `GET /ws/:scanId` for progress events

`public/index.html` is still the UI; the server serves it from `public/`.

## C vs Rust benchmark

Local loopback, `127.0.0.1`, ports `1–65535`, 100 ms timeout, Apple M1
(8 cores, macOS 27.0.1). Times are external wall-clock medians of 5 runs;
the C tool's own `clock()` number is CPU time, so it is not used here. The C
tool prints every port and the Rust CLI prints open ports only; both had stdout
redirected to `/dev/null`.

| scanner | median | min | relative |
|---|---:|---:|---:|
| C, sequential | 1.660 s | 1.617 s | 1.00× |
| Rust, `-c 1` | 2.089 s | 2.067 s | 0.79× |
| Rust, `-c 500` | 1.148 s | 1.081 s | 1.45× |

Both scanners found the same 20 open ports. Rust at concurrency 1 is slower per
connection because each connect goes through Tokio; concurrency 500 recovers
that overhead and finishes about 1.45× faster than the C loop on loopback. On a
target that drops packets the gap grows with the timeout, because the C scanner
pays the timeout serially while the Rust scanner overlaps connects.

## Docker

```bash
docker compose up --build
```

The compose file mounts a named volume for the SQLite database.
