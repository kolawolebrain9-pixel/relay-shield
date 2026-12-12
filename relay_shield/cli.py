"""Command-line interface for RelayShield (`serve` and `benchmark`)."""

from __future__ import annotations

import argparse
import logging
import sys
import time
from typing import Sequence

from relay_shield.limiters import (
    InMemoryBackend,
    RateLimiter,
    SlidingWindowLimiter,
    TokenBucketLimiter,
)
from relay_shield.proxy import ProxyConfig, create_proxy_server


def _percentile(sorted_samples: list[float], pct: float) -> float:
    if not sorted_samples:
        return 0.0
    idx = min(len(sorted_samples) - 1, int(round((pct / 100.0) * (len(sorted_samples) - 1))))
    return sorted_samples[idx]


def _run_limiter_benchmark(
    name: str,
    limiter: RateLimiter,
    total_requests: int,
    num_clients: int,
) -> dict[str, float | int | str]:
    latencies_us: list[float] = []
    allowed = 0
    blocked = 0
    keys = [f"10.0.{(i // 255) % 255}.{i % 255}" for i in range(num_clients)]

    start_all = time.perf_counter()
    for i in range(total_requests):
        key = keys[i % num_clients]
        t0 = time.perf_counter_ns()
        res = limiter.allow(key)
        t1 = time.perf_counter_ns()
        latencies_us.append((t1 - t0) / 1000.0)
        if res.allowed:
            allowed += 1
        else:
            blocked += 1
    elapsed = max(1e-9, time.perf_counter() - start_all)

    latencies_us.sort()
    return {
        "name": name,
        "requests": total_requests,
        "clients": num_clients,
        "allowed": allowed,
        "blocked": blocked,
        "elapsed_s": elapsed,
        "ops_per_sec": total_requests / elapsed,
        "p50_us": _percentile(latencies_us, 50.0),
        "p95_us": _percentile(latencies_us, 95.0),
        "p99_us": _percentile(latencies_us, 99.0),
    }


def _cmd_serve(args: argparse.Namespace) -> int:
    logging.basicConfig(
        level=logging.WARNING if args.quiet else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    config = ProxyConfig(
        upstream_url=args.upstream,
        host=args.host,
        port=args.port,
        algorithm=args.algorithm,
        rpm=args.rpm,
        burst=args.burst,
        window_seconds=args.window,
        auth_failure_threshold=args.auth_threshold,
        auth_failure_window=args.auth_window,
        base_ban_seconds=args.ban_seconds,
        max_ban_seconds=args.max_ban_seconds,
        upstream_timeout=args.timeout,
        webhook_secret=args.webhook_secret,
        trust_proxy_headers=args.trust_proxy_headers,
        redis_url=args.redis_url,
        quiet=args.quiet,
    )

    server = create_proxy_server(config)
    bound_host, bound_port = server.server_address[:2]
    if not args.quiet:
        print(
            f"RelayShield listening on http://{bound_host}:{bound_port} "
            f"-> upstream {config.normalized_upstream()} "
            f"(algorithm={config.algorithm}, rpm={config.rpm}, burst={config.burst})"
        )
        print(
            f"Control plane: /_shield/health | /_shield/metrics | /_shield/status"
        )

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        if not args.quiet:
            print("\nShutting down RelayShield...")
    finally:
        server.server_close()
    return 0


def _cmd_benchmark(args: argparse.Namespace) -> int:
    tb = TokenBucketLimiter.from_rpm(
        rpm=args.rpm,
        burst=args.burst,
        backend=InMemoryBackend(),
    )
    sw = SlidingWindowLimiter(
        limit=args.rpm,
        window_seconds=args.window,
        backend=InMemoryBackend(),
    )

    results = [
        _run_limiter_benchmark("TokenBucketLimiter", tb, args.requests, args.clients),
        _run_limiter_benchmark("SlidingWindowLimiter", sw, args.requests, args.clients),
    ]

    print(
        f"RelayShield Limiter Benchmark "
        f"({args.requests:,} ops across {args.clients} simulated client IPs)\n"
    )
    header = (
        f"{'Algorithm':<22} {'Ops/sec':>12} {'Allowed':>10} {'Blocked':>10} "
        f"{'p50 (us)':>10} {'p95 (us)':>10} {'p99 (us)':>10}"
    )
    print(header)
    print("-" * len(header))
    for row in results:
        print(
            f"{row['name']:<22} "
            f"{row['ops_per_sec']:>12,.0f} "
            f"{row['allowed']:>10,} "
            f"{row['blocked']:>10,} "
            f"{row['p50_us']:>10.2f} "
            f"{row['p95_us']:>10.2f} "
            f"{row['p99_us']:>10.2f}"
        )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="relay_shield",
        description="RelayShield — Abuse-Resistant Rate Limiter & Security Reverse Proxy",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    serve = subparsers.add_parser("serve", help="Run the RelayShield HTTP reverse proxy")
    serve.add_argument(
        "--upstream",
        required=True,
        help="Upstream origin base URL (e.g. http://127.0.0.1:8000)",
    )
    serve.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    serve.add_argument("--port", type=int, default=8080, help="Bind port (default: 8080)")
    serve.add_argument(
        "--algorithm",
        choices=("token_bucket", "sliding_window"),
        default="token_bucket",
        help="Rate limiting algorithm (default: token_bucket)",
    )
    serve.add_argument("--rpm", type=int, default=60, help="Requests per minute per client IP")
    serve.add_argument(
        "--burst",
        type=int,
        default=15,
        help="Token bucket burst capacity (default: 15)",
    )
    serve.add_argument(
        "--window",
        type=float,
        default=60.0,
        help="Sliding window duration in seconds (default: 60.0)",
    )
    serve.add_argument(
        "--auth-threshold",
        type=int,
        default=5,
        help="401/403 responses within auth-window before auto-ban (default: 5)",
    )
    serve.add_argument(
        "--auth-window",
        type=float,
        default=60.0,
        help="Auth failure tracking window in seconds (default: 60.0)",
    )
    serve.add_argument(
        "--ban-seconds",
        type=float,
        default=30.0,
        help="Initial temporary ban duration in seconds (default: 30.0)",
    )
    serve.add_argument(
        "--max-ban-seconds",
        type=float,
        default=3600.0,
        help="Maximum progressive ban duration in seconds (default: 3600.0)",
    )
    serve.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="Upstream request timeout in seconds (default: 10.0)",
    )
    serve.add_argument(
        "--webhook-secret",
        default=None,
        help="Optional HMAC-SHA256 secret to require signed inbound requests",
    )
    serve.add_argument(
        "--trust-proxy-headers",
        action="store_true",
        help="Trust inbound X-Forwarded-For header for client IP extraction",
    )
    serve.add_argument(
        "--redis-url",
        default=None,
        help="Optional Redis connection URL (uses atomic Lua scripts via redis-py)",
    )
    serve.add_argument("--quiet", action="store_true", help="Suppress access log output")
    serve.set_defaults(func=_cmd_serve)

    bench = subparsers.add_parser(
        "benchmark",
        help="Benchmark Token Bucket vs Sliding Window limiter throughput",
    )
    bench.add_argument(
        "--requests",
        type=int,
        default=25000,
        help="Total rate-limit evaluations per algorithm (default: 25000)",
    )
    bench.add_argument(
        "--clients",
        type=int,
        default=100,
        help="Number of distinct simulated client IPs (default: 100)",
    )
    bench.add_argument("--rpm", type=int, default=600, help="Configured RPM (default: 600)")
    bench.add_argument("--burst", type=int, default=50, help="Configured burst (default: 50)")
    bench.add_argument(
        "--window",
        type=float,
        default=60.0,
        help="Sliding window seconds (default: 60.0)",
    )
    bench.set_defaults(func=_cmd_benchmark)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
