# RelayShield

**Abuse-Resistant Rate Limiter & Security Reverse Proxy**

Built by **Brain Kolawole** ([QUARDS](https://github.com/quards) — *Building scalable and secure systems*).

RelayShield is a lightweight, production-focused Python HTTP reverse proxy and rate-limiting engine designed to sit in front of APIs, webhooks, and authentication endpoints. It combines exact rate-limiting algorithms, credential-stuffing detection with progressive IP bans, constant-time HMAC-SHA256 webhook verification, hardened header hygiene, and Prometheus observability with minimal runtime dependencies.

---

## Architecture

```text
                       +---------------------------------------------------------+
                       |                     RelayShield Edge                    |
                       |                                                         |
  Client HTTP Request  |  +---------------+   +---------------+   +-----------+  |
  ===================> |  | IP Extraction |-->| Active IP Ban |-->|   Rate    |  |
                       |  | & Spoof Guard |   |   Check       |   |  Limiter  |  |
                       |  +---------------+   +-------+-------+   +-----+-----+  |
                       |                              | 403             | 429    |
                       |                              v                 v        |
                       |                        [Retry-After]     [Retry-After]  |
                       |                                                         |
                       |  +------------------+   +----------------------------+  |
                       |  | Optional Webhook |-->| Header Sanitizer & Upstream|  |
                       |  | HMAC-SHA256 Auth |   | Forwarder (httpx pooled)   |  |
                       |  +------------------+   +-------------+--------------+  |
                       |                                       |                 |
                       |  +------------------------------------+--------------+  |
                       |  | 401/403 Auth Failure Tracker & Progressive Banlist|  |
                       |  +------------------------------------+--------------+  |
                       |                                       |                 |
                       |  +------------------------------------+--------------+  |
                       |  | Security Header Injection & Prometheus Telemetry  |  |
                       |  +------------------------------------+--------------+  |
                       +---------------------------------------|-----------------+
                                                               |
                        /_shield/health   /_shield/status      |  /_shield/metrics
                                                               v
                                                    +---------------------+
                                                    |   Upstream Origin   |
                                                    |  (API / Auth / App) |
                                                    +---------------------+
```

---

## Core Capabilities

- **Dual Rate Limiting Algorithms (`relay_shield/limiters.py`)**
  - **Token Bucket**: Allows controlled short bursts while enforcing a steady refill rate (`rpm` + `burst`).
  - **Sliding Window Log**: Enforces exact request caps over rolling sub-windows, eliminating fixed-window boundary spikes.
  - **Pluggable Storage Backends**: Thread-safe `InMemoryBackend` with TTL expiration & pruning, plus `RedisLuaBackend` using atomic Lua scripts (`HMGET`/`HSET`/`PEXPIRE` and `ZREMRANGEBYSCORE`/`ZCARD`/`ZADD`/`PEXPIRE`).
- **Abuse & Credential-Stuffing Engine (`relay_shield/abuse.py`)**
  - Monitors rapid `401`/`403` responses per `(ip, route)` and per `ip`.
  - Automatically places abusive IPs onto a temporary banlist with **progressive exponential cooldowns** (e.g., `30s -> 60s -> 120s -> ...` up to `max_ban_seconds`) and RFC-compliant `Retry-After` headers.
  - **Constant-Time Webhook Verification**: HMAC-SHA256 signing & verification (`hmac.compare_digest`) with versioned `t=<unix_ts>,v1=<digest>` headers and anti-replay timestamp tolerance.
  - **Header Hygiene**: Strips hop-by-hop headers, strips CR/LF control characters, rejects spoofed forwarding headers unless explicitly trusted, and injects `X-Content-Type-Options`, `X-Frame-Options`, `Strict-Transport-Security`, `Referrer-Policy`, `Permissions-Policy`, `X-RelayShield-Limit`, and `X-RelayShield-Remaining`.
- **Prometheus Telemetry (`relay_shield/metrics.py`)**
  - Exposes `/_shield/metrics` in Prometheus text exposition format `0.0.4`, alongside `/_shield/health` and `/_shield/status`.

---

## Algorithm Comparison

| Property | Token Bucket | Sliding Window Log |
| --- | --- | --- |
| **Burst Handling** | Explicitly allows bursts up to `burst` capacity | Strictly caps total requests within any rolling window |
| **Boundary Abuse** | Smooth continuous token refill | Zero fixed-window edge spikes |
| **Memory per Key** | O(1) (`tokens`, `last_refill`) | O(N) timestamps within active window |
| **Best Fit** | General API traffic, spiky legitimate clients | Auth endpoints, OTP/SMS gates, strict quota billing |

---

## Redis Lua Atomic Execution

When scaling horizontally across multiple RelayShield instances, pass `--redis-url redis://...` (requires optional `redis>=5.0.0`). `RedisLuaBackend` executes all read-evaluate-write steps inside a single Redis Lua script so concurrent proxy nodes never suffer check-then-act race conditions:

- **Token Bucket (`TOKEN_BUCKET_LUA`)**: Reads `tokens` and `last_refill` from a hash, computes elapsed refill, deducts cost if permitted, writes updated state, and refreshes key TTL via `PEXPIRE`.
- **Sliding Window (`SLIDING_WINDOW_LUA`)**: Evicts expired timestamps with `ZREMRANGEBYSCORE`, checks `ZCARD`, inserts unique timestamped members via `ZADD` (using monotonic suffixes so same-millisecond requests never collide), computes exact `retry_after` from the oldest surviving member, and refreshes TTL.

---

## Quick Start

### 1. Install Dependencies

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Run the Reverse Proxy

```bash
python3 -m relay_shield serve \
  --upstream http://127.0.0.1:8000 \
  --host 127.0.0.1 \
  --port 8080 \
  --algorithm token_bucket \
  --rpm 60 \
  --burst 15 \
  --auth-threshold 5 \
  --ban-seconds 30
```

### 3. Run the Built-In Limiter Benchmark

```bash
python3 -m relay_shield benchmark --requests 25000 --clients 100 --rpm 600 --burst 50
```

### 4. Programmatic Usage

```python
from relay_shield import (
    AbuseProtectionEngine,
    TokenBucketLimiter,
    WebhookSigner,
)

limiter = TokenBucketLimiter.from_rpm(rpm=120, burst=20)
decision = limiter.allow("203.0.113.42")
assert decision.allowed

signer = WebhookSigner(secret="whsec_live_example", tolerance_seconds=300)
payload = b'{"event":"invoice.paid"}'
sig_header = signer.sign(payload)
assert signer.verify(payload, sig_header)

abuse = AbuseProtectionEngine(failure_threshold=5, base_ban_seconds=30.0)
abuse.record_response("198.51.100.9", "/api/login", 401)
```

### 5. Run with Docker

```bash
docker build -t relay-shield .
docker run --rm -p 8080:8080 relay-shield \
  serve --upstream http://host.docker.internal:8000 --host 0.0.0.0 --port 8080
```

---

## Prometheus Metrics Sample (`GET /_shield/metrics`)

```prometheus
# HELP relayshield_requests_total Total HTTP requests processed by RelayShield.
# TYPE relayshield_requests_total counter
relayshield_requests_total{method="GET",outcome="allowed",status="200"} 42
relayshield_requests_total{method="GET",outcome="rate_limited",status="429"} 3
relayshield_requests_total{method="POST",outcome="banned",status="403"} 1

# HELP relayshield_blocked_total Total requests blocked by RelayShield security controls.
# TYPE relayshield_blocked_total counter
relayshield_blocked_total{reason="credential_stuffing"} 1
relayshield_blocked_total{reason="ip_banned"} 1
relayshield_blocked_total{reason="rate_limit"} 3

# HELP relayshield_active_bans Current number of actively banned client IP addresses.
# TYPE relayshield_active_bans gauge
relayshield_active_bans 1

# HELP relayshield_upstream_latency_ms Upstream forwarding latency in milliseconds.
# TYPE relayshield_upstream_latency_ms histogram
relayshield_upstream_latency_ms_bucket{le="1"} 5
relayshield_upstream_latency_ms_bucket{le="5"} 28
relayshield_upstream_latency_ms_bucket{le="10"} 39
relayshield_upstream_latency_ms_bucket{le="25"} 42
relayshield_upstream_latency_ms_bucket{le="+Inf"} 42
relayshield_upstream_latency_ms_sum 174.620
relayshield_upstream_latency_ms_count 42
```

---

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

---

## License

MIT License — Copyright (c) 2026 Brain Kolawole. See [LICENSE](LICENSE).
