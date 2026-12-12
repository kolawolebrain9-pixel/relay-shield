"""Comprehensive unittest suite for RelayShield."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import threading
import unittest
from unittest import mock

import httpx

from relay_shield.abuse import (
    AbuseProtectionEngine,
    SignatureVerificationError,
    WebhookSigner,
    build_security_headers,
    extract_client_ip,
    sanitize_request_headers,
)
from relay_shield.cli import main as cli_main
from relay_shield.limiters import (
    InMemoryBackend,
    RedisLuaBackend,
    SlidingWindowLimiter,
    TokenBucketLimiter,
)
from relay_shield.metrics import MetricsRegistry
from relay_shield.proxy import ProxyConfig, create_proxy_server


class FakeClock:
    """Deterministic monotonic clock for unit testing time-sensitive logic."""

    def __init__(self, initial: float = 1_700_000_000.0) -> None:
        self.now = float(initial)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> float:
        self.now += seconds
        return self.now


class FakeRedisClient:
    """Lightweight test double recording Redis Lua script eval calls."""

    def __init__(self) -> None:
        self.eval_calls: list[tuple[str, int, tuple[object, ...]]] = []
        self.deleted_keys: list[tuple[str, ...]] = []
        self.next_result: list[object] = [1, 9, "0.5", "0.0"]

    def eval(self, script: str, numkeys: int, *keys_and_args: object) -> list[object]:
        self.eval_calls.append((script, numkeys, keys_and_args))
        return self.next_result

    def delete(self, *keys: str) -> int:
        self.deleted_keys.append(keys)
        return len(keys)


class TestTokenBucketLimiter(unittest.TestCase):
    def test_burst_consumption_and_refill(self) -> None:
        clock = FakeClock(1000.0)
        limiter = TokenBucketLimiter(capacity=5, refill_rate=1.0, clock=clock)

        for expected_remaining in (4, 3, 2, 1, 0):
            res = limiter.allow("203.0.113.10")
            self.assertTrue(res.allowed)
            self.assertEqual(res.limit, 5)
            self.assertEqual(res.remaining, expected_remaining)
            self.assertEqual(res.retry_after, 0.0)
            self.assertEqual(res.algorithm, "token_bucket")

        blocked = limiter.allow("203.0.113.10")
        self.assertFalse(blocked.allowed)
        self.assertEqual(blocked.remaining, 0)
        self.assertAlmostEqual(blocked.retry_after, 1.0, places=5)
        self.assertIn("Retry-After", blocked.to_headers())

        # Advance 0.5s -> still insufficient for cost=1
        clock.advance(0.5)
        still_blocked = limiter.allow("203.0.113.10")
        self.assertFalse(still_blocked.allowed)
        self.assertAlmostEqual(still_blocked.retry_after, 0.5, places=5)

        # Advance another 2.5s -> 3.0 tokens total available
        clock.advance(2.5)
        allowed_again = limiter.allow("203.0.113.10")
        self.assertTrue(allowed_again.allowed)
        self.assertEqual(allowed_again.remaining, 2)

        # Advance 100s -> tokens cap at capacity (5)
        clock.advance(100.0)
        capped = limiter.allow("203.0.113.10")
        self.assertTrue(capped.allowed)
        self.assertEqual(capped.remaining, 4)

    def test_from_rpm_and_concurrent_thread_safety(self) -> None:
        clock = FakeClock(2000.0)
        limiter = TokenBucketLimiter.from_rpm(rpm=60, burst=25, clock=clock)

        def hit(_: int) -> bool:
            return limiter.allow("198.51.100.7").allowed

        with ThreadPoolExecutor(max_workers=10) as pool:
            outcomes = list(pool.map(hit, range(60)))

        self.assertEqual(sum(outcomes), 25)
        self.assertEqual(outcomes.count(False), 35)

    def test_in_memory_backend_ttl_pruning(self) -> None:
        clock = FakeClock(500.0)
        backend = InMemoryBackend(prune_interval=100)
        limiter = TokenBucketLimiter(capacity=2, refill_rate=1.0, backend=backend, clock=clock)

        limiter.allow("client-a")
        limiter.allow("client-b")
        self.assertEqual(backend.key_count(), 2)

        clock.advance(20.0)
        evicted = backend.prune(now=clock())
        self.assertEqual(evicted, 2)
        self.assertEqual(backend.key_count(), 0)


class TestSlidingWindowLimiter(unittest.TestCase):
    def test_exact_limit_and_window_rollover(self) -> None:
        clock = FakeClock(10_000.0)
        limiter = SlidingWindowLimiter(limit=3, window_seconds=10.0, clock=clock)

        # t=0, t=2, t=5 -> 3 requests admitted
        r1 = limiter.allow("192.0.2.1")
        self.assertTrue(r1.allowed)
        self.assertEqual(r1.remaining, 2)

        clock.advance(2.0)
        r2 = limiter.allow("192.0.2.1")
        self.assertTrue(r2.allowed)
        self.assertEqual(r2.remaining, 1)

        clock.advance(3.0)
        r3 = limiter.allow("192.0.2.1")
        self.assertTrue(r3.allowed)
        self.assertEqual(r3.remaining, 0)

        # t=6 -> blocked; oldest entry was at t=0, expires at t=10 -> retry_after == 4.0s
        clock.advance(1.0)
        blocked = limiter.allow("192.0.2.1")
        self.assertFalse(blocked.allowed)
        self.assertEqual(blocked.remaining, 0)
        self.assertAlmostEqual(blocked.retry_after, 4.0, places=5)

        # Separate client is unaffected
        other = limiter.allow("192.0.2.2")
        self.assertTrue(other.allowed)
        self.assertEqual(other.remaining, 2)

        # Advance to t=10.01 -> t=0 entry falls out of [0.01, 10.01] window
        clock.advance(4.01)
        rolled = limiter.allow("192.0.2.1")
        self.assertTrue(rolled.allowed)
        self.assertEqual(rolled.remaining, 0)

        # Next request blocked until t=2 entry expires at t=12 -> ~1.99s
        blocked_again = limiter.allow("192.0.2.1")
        self.assertFalse(blocked_again.allowed)
        self.assertAlmostEqual(blocked_again.retry_after, 1.99, places=2)

    def test_redis_lua_backend_adapter(self) -> None:
        fake_redis = FakeRedisClient()
        clock = FakeClock(5000.0)
        backend = RedisLuaBackend(client=fake_redis, key_prefix="rs")

        tb = TokenBucketLimiter(capacity=10, refill_rate=2.0, backend=backend, clock=clock)
        res_tb = tb.allow("client-1", cost=1)
        self.assertTrue(res_tb.allowed)
        self.assertEqual(res_tb.remaining, 9)
        self.assertEqual(fake_redis.eval_calls[0][0], RedisLuaBackend.TOKEN_BUCKET_SCRIPT)
        self.assertEqual(fake_redis.eval_calls[0][2][0], "rs:tb:client-1")

        fake_redis.next_result = [0, 0, "12.5", "3.2"]
        sw = SlidingWindowLimiter(limit=5, window_seconds=30.0, backend=backend, clock=clock)
        res_sw = sw.allow("client-1", cost=1)
        self.assertFalse(res_sw.allowed)
        self.assertAlmostEqual(res_sw.retry_after, 3.2, places=5)
        self.assertEqual(fake_redis.eval_calls[1][0], RedisLuaBackend.SLIDING_WINDOW_SCRIPT)
        self.assertEqual(fake_redis.eval_calls[1][2][0], "rs:sw:client-1")

        sw.reset("client-1")
        self.assertEqual(
            fake_redis.deleted_keys[-1],
            ("rs:tb:client-1", "rs:sw:client-1"),
        )


class TestAbuseProtectionEngine(unittest.TestCase):
    def test_credential_stuffing_triggers_progressive_bans(self) -> None:
        clock = FakeClock(50_000.0)
        engine = AbuseProtectionEngine(
            failure_threshold=3,
            failure_window_seconds=60.0,
            base_ban_seconds=30.0,
            backoff_factor=2.0,
            max_ban_seconds=120.0,
            clock=clock,
        )

        # Normal 200 / 404 responses never trigger auth failure bans
        for status in (200, 200, 404, 500):
            d = engine.record_response("198.51.100.99", "/api/login", status)
            self.assertFalse(d.blocked)

        # First two 401 failures are below threshold
        self.assertFalse(engine.record_response("198.51.100.99", "/api/login", 401).blocked)
        self.assertFalse(engine.record_response("198.51.100.99", "/api/login", 401).blocked)
        self.assertFalse(engine.check_ip("198.51.100.99").blocked)

        # Third 401 triggers Strike 1 ban -> 30s
        ban1 = engine.record_response("198.51.100.99", "/api/login", 401)
        self.assertTrue(ban1.blocked)
        self.assertTrue(ban1.newly_banned)
        self.assertEqual(ban1.strike_count, 1)
        self.assertAlmostEqual(ban1.retry_after, 30.0, places=5)
        self.assertEqual(engine.active_ban_count(), 1)

        # Active check reports remaining cooldown
        clock.advance(10.0)
        check = engine.check_ip("198.51.100.99")
        self.assertTrue(check.blocked)
        self.assertAlmostEqual(check.retry_after, 20.0, places=5)
        self.assertEqual(check.to_headers()["Retry-After"], "20")

        # Cooldown expires at +30s
        clock.advance(21.0)
        self.assertFalse(engine.check_ip("198.51.100.99").blocked)
        self.assertEqual(engine.active_ban_count(), 0)

        # Repeat offense triggers Strike 2 -> 60s
        for _ in range(2):
            self.assertFalse(engine.record_response("198.51.100.99", "/api/login", 403).blocked)
        ban2 = engine.record_response("198.51.100.99", "/api/login", 403)
        self.assertTrue(ban2.blocked)
        self.assertEqual(ban2.strike_count, 2)
        self.assertAlmostEqual(ban2.retry_after, 60.0, places=5)

        # Strike 3 -> 120s, Strike 4 -> capped at max_ban_seconds (120s)
        clock.advance(61.0)
        ban3 = engine.ban_ip("198.51.100.99", reason="repeat_offender")
        self.assertEqual(ban3.strike_count, 3)
        self.assertAlmostEqual(ban3.retry_after, 120.0, places=5)

        clock.advance(121.0)
        ban4 = engine.ban_ip("198.51.100.99", reason="repeat_offender")
        self.assertEqual(ban4.strike_count, 4)
        self.assertAlmostEqual(ban4.retry_after, 120.0, places=5)

        # Manual unban clears active ban immediately
        self.assertTrue(engine.unban_ip("198.51.100.99"))
        self.assertFalse(engine.check_ip("198.51.100.99").blocked)


class TestWebhookSigner(unittest.TestCase):
    def test_sign_verify_tamper_and_replay_protection(self) -> None:
        clock = FakeClock(1_750_000_000.0)
        signer = WebhookSigner(secret="whsec_super_secret_key", tolerance_seconds=60, clock=clock)
        payload = b'{"event":"payment.succeeded","amount":4900}'

        header = signer.sign(payload)
        self.assertTrue(header.startswith("t=1750000000,v1="))
        self.assertTrue(signer.verify(payload, header))

        # Tampered payload is rejected
        tampered = b'{"event":"payment.succeeded","amount":999999}'
        self.assertFalse(signer.verify(tampered, header))

        # Different secret is rejected
        other_signer = WebhookSigner(secret="whsec_wrong_secret", tolerance_seconds=60, clock=clock)
        self.assertFalse(other_signer.verify(payload, header))

        # Malformed headers are rejected
        self.assertFalse(signer.verify(payload, "invalid-header"))
        self.assertFalse(signer.verify(payload, "t=notanumber,v1=abc"))
        self.assertFalse(signer.verify(payload, ""))

        # Inside replay window (+59s) -> still valid
        clock.advance(59.0)
        self.assertTrue(signer.verify(payload, header))

        # Outside replay window (+61s total) -> rejected
        clock.advance(2.0)
        self.assertFalse(signer.verify(payload, header))
        with self.assertRaises(SignatureVerificationError):
            signer.verify_or_raise(payload, header)

        # Future-dated timestamp beyond tolerance -> rejected
        future_sig = signer.sign(payload, timestamp=int(clock()) + 120)
        self.assertFalse(signer.verify(payload, future_sig))


class TestHeadersAndMetrics(unittest.TestCase):
    def test_header_sanitization_and_security_headers(self) -> None:
        raw_headers = [
            ("Host", "proxy.local"),
            ("Connection", "keep-alive, X-Custom-Hop"),
            ("X-Custom-Hop", "drop-me"),
            ("Transfer-Encoding", "chunked"),
            ("X-Forwarded-For", "1.2.3.4"),
            ("X-Original-URL", "/admin"),
            ("X-User-Header", "safe\r\nInjected: bad"),
        ]
        sanitized = sanitize_request_headers(raw_headers, client_ip="198.51.100.5")
        self.assertNotIn("Host", sanitized)
        self.assertNotIn("Connection", sanitized)
        self.assertNotIn("X-Custom-Hop", sanitized)
        self.assertNotIn("Transfer-Encoding", sanitized)
        self.assertNotIn("X-Original-URL", sanitized)
        self.assertEqual(sanitized["X-Forwarded-For"], "198.51.100.5")
        self.assertEqual(sanitized["X-User-Header"], "safeInjected: bad")

        # Trusting proxy headers preserves upstream XFF chain
        self.assertEqual(
            extract_client_ip("10.0.0.1", {"X-Forwarded-For": "203.0.113.5, 10.0.0.2"}, True),
            "203.0.113.5",
        )
        self.assertEqual(
            extract_client_ip("10.0.0.1", {"X-Forwarded-For": "203.0.113.5"}, False),
            "10.0.0.1",
        )

        sec = build_security_headers()
        self.assertEqual(sec["X-Content-Type-Options"], "nosniff")
        self.assertEqual(sec["X-Frame-Options"], "DENY")
        self.assertIn("max-age=", sec["Strict-Transport-Security"])

    def test_prometheus_metrics_rendering(self) -> None:
        registry = MetricsRegistry()
        registry.record_request("GET", 200, "allowed")
        registry.record_request("GET", 429, "rate_limited")
        registry.record_blocked("rate_limit")
        registry.set_active_bans(2)
        registry.observe_upstream_latency_ms(12.5)
        registry.observe_upstream_latency_ms(80.0)

        output = registry.render_prometheus()
        self.assertIn(
            'relayshield_requests_total{method="GET",outcome="allowed",status="200"} 1',
            output,
        )
        self.assertIn('relayshield_blocked_total{reason="rate_limit"} 1', output)
        self.assertIn("relayshield_active_bans 2", output)
        self.assertIn('relayshield_upstream_latency_ms_bucket{le="25"} 1', output)
        self.assertIn('relayshield_upstream_latency_ms_bucket{le="100"} 2', output)
        self.assertIn("relayshield_upstream_latency_ms_count 2", output)


class _DummyUpstreamHandler(BaseHTTPRequestHandler):
    """Minimal local upstream application for end-to-end proxy tests."""

    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:
        return

    def _reply(self, status: int, payload: dict[str, object]) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Upstream-Service", "demo-origin")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        if self.path.startswith("/api/data"):
            self._reply(
                200,
                {
                    "ok": True,
                    "path": self.path,
                    "xff": self.headers.get("X-Forwarded-For", ""),
                    "proxied": self.headers.get("X-RelayShield-Proxied", ""),
                },
            )
            return
        if self.path.startswith("/api/login"):
            self._reply(401, {"error": "invalid_credentials"})
            return
        self._reply(404, {"error": "not_found"})

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length > 0 else b""
        if self.path.startswith("/api/login"):
            self._reply(401, {"error": "invalid_credentials"})
            return
        self._reply(200, {"echo": body.decode("utf-8"), "path": self.path})


class TestRelayShieldProxyEndToEnd(unittest.TestCase):
    def setUp(self) -> None:
        self.upstream = ThreadingHTTPServer(("127.0.0.1", 0), _DummyUpstreamHandler)
        self.upstream.daemon_threads = True
        self.upstream_port = self.upstream.server_address[1]
        self.upstream_thread = threading.Thread(
            target=self.upstream.serve_forever, daemon=True
        )
        self.upstream_thread.start()

    def tearDown(self) -> None:
        self.upstream.shutdown()
        self.upstream.server_close()
        self.upstream_thread.join(timeout=2.0)

    def _start_proxy(self, config: ProxyConfig) -> tuple[object, str, threading.Thread]:
        server = create_proxy_server(config)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, f"http://127.0.0.1:{port}", thread

    def _stop_proxy(self, server: object, thread: threading.Thread) -> None:
        server.shutdown()  # type: ignore[attr-defined]
        server.server_close()  # type: ignore[attr-defined]
        thread.join(timeout=2.0)

    def test_end_to_end_forwarding_rate_limit_metrics_and_autoban(self) -> None:
        config = ProxyConfig(
            upstream_url=f"http://127.0.0.1:{self.upstream_port}",
            host="127.0.0.1",
            port=0,
            algorithm="token_bucket",
            rpm=6,
            burst=4,
            auth_failure_threshold=3,
            auth_failure_window=60.0,
            base_ban_seconds=30.0,
            trust_proxy_headers=True,
            quiet=True,
        )
        proxy, base_url, thread = self._start_proxy(config)
        try:
            with httpx.Client(trust_env=False, timeout=5.0) as client:
                # 1. Control plane health check
                health = client.get(f"{base_url}/_shield/health")
                self.assertEqual(health.status_code, 200)
                self.assertEqual(health.json()["status"], "ok")

                # 2. Normal forwarding + security headers (Client A)
                headers_a = {"X-Forwarded-For": "203.0.113.10"}
                resp = client.get(f"{base_url}/api/data?item=42", headers=headers_a)
                self.assertEqual(resp.status_code, 200)
                body = resp.json()
                self.assertTrue(body["ok"])
                self.assertEqual(body["path"], "/api/data?item=42")
                self.assertEqual(body["proxied"], "1")
                self.assertEqual(resp.headers["x-content-type-options"], "nosniff")
                self.assertEqual(resp.headers["x-frame-options"], "DENY")
                self.assertIn("max-age=", resp.headers["strict-transport-security"])
                self.assertEqual(resp.headers["x-relayshield-limit"], "4")
                self.assertEqual(resp.headers["x-relayshield-remaining"], "3")
                self.assertEqual(resp.headers["x-upstream-service"], "demo-origin")

                # 3. POST echo forwarding (consumes token #2 of 4)
                post_resp = client.post(
                    f"{base_url}/api/echo",
                    content=b"hello-quards",
                    headers=headers_a,
                )
                self.assertEqual(post_resp.status_code, 200)
                self.assertEqual(post_resp.json()["echo"], "hello-quards")

                # 4. Drain remaining 2 burst tokens, then hit 429 rate limit
                self.assertEqual(
                    client.get(f"{base_url}/api/data", headers=headers_a).status_code, 200
                )
                self.assertEqual(
                    client.get(f"{base_url}/api/data", headers=headers_a).status_code, 200
                )
                limited = client.get(f"{base_url}/api/data", headers=headers_a)
                self.assertEqual(limited.status_code, 429)
                self.assertIn("retry-after", limited.headers)
                self.assertGreaterEqual(int(limited.headers["retry-after"]), 1)
                self.assertEqual(limited.headers["x-relayshield-remaining"], "0")
                self.assertEqual(limited.json()["error"], "rate_limit_exceeded")

                # 5. Credential-stuffing auto-ban on Client B (3x 401 -> 4th blocked with 403)
                headers_b = {"X-Forwarded-For": "198.51.100.77"}
                for idx in range(3):
                    login_resp = client.post(
                        f"{base_url}/api/login",
                        content=b'{"user":"admin","pass":"wrong"}',
                        headers=headers_b,
                    )
                    self.assertEqual(login_resp.status_code, 401)
                    if idx == 2:
                        self.assertEqual(
                            login_resp.headers.get("x-relayshield-ban-triggered"), "true"
                        )
                        self.assertIn("retry-after", login_resp.headers)

                banned_resp = client.get(f"{base_url}/api/data", headers=headers_b)
                self.assertEqual(banned_resp.status_code, 403)
                self.assertIn("retry-after", banned_resp.headers)
                self.assertEqual(banned_resp.json()["error"], "ip_temporarily_banned")

                # 6. Status endpoint reports active ban
                status_resp = client.get(f"{base_url}/_shield/status")
                self.assertEqual(status_resp.status_code, 200)
                self.assertIn("198.51.100.77", status_resp.json()["active_bans"])

                # 7. Prometheus metrics endpoint
                metrics_resp = client.get(f"{base_url}/_shield/metrics")
                self.assertEqual(metrics_resp.status_code, 200)
                self.assertIn("text/plain", metrics_resp.headers["content-type"])
                text = metrics_resp.text
                self.assertIn("relayshield_requests_total", text)
                self.assertIn('relayshield_blocked_total{reason="rate_limit"} 1', text)
                self.assertIn('relayshield_blocked_total{reason="credential_stuffing"} 1', text)
                self.assertIn('relayshield_blocked_total{reason="ip_banned"} 1', text)
                self.assertIn("relayshield_active_bans 1", text)
                self.assertIn("relayshield_upstream_latency_ms_count", text)
        finally:
            self._stop_proxy(proxy, thread)

    def test_proxy_webhook_signature_enforcement(self) -> None:
        secret = "whsec_live_test_99"
        signer = WebhookSigner(secret=secret)
        config = ProxyConfig(
            upstream_url=f"http://127.0.0.1:{self.upstream_port}",
            host="127.0.0.1",
            port=0,
            rpm=60,
            burst=20,
            webhook_secret=secret,
            quiet=True,
        )
        proxy, base_url, thread = self._start_proxy(config)
        try:
            payload = b'{"order_id":"ord_123"}'
            with httpx.Client(trust_env=False, timeout=5.0) as client:
                # Unsigned request rejected
                unsigned = client.post(f"{base_url}/api/echo", content=payload)
                self.assertEqual(unsigned.status_code, 401)
                self.assertEqual(unsigned.json()["error"], "invalid_webhook_signature")

                # Signed request accepted
                sig = signer.sign(payload)
                signed = client.post(
                    f"{base_url}/api/echo",
                    content=payload,
                    headers={"X-RelayShield-Signature": sig},
                )
                self.assertEqual(signed.status_code, 200)
                self.assertEqual(signed.json()["echo"], '{"order_id":"ord_123"}')
        finally:
            self._stop_proxy(proxy, thread)


class TestCLIBenchmark(unittest.TestCase):
    def test_benchmark_command_runs_cleanly(self) -> None:
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            exit_code = cli_main(["benchmark", "--requests", "500", "--clients", "10"])
        self.assertEqual(exit_code, 0)
        output = buf.getvalue()
        self.assertIn("TokenBucketLimiter", output)
        self.assertIn("SlidingWindowLimiter", output)


if __name__ == "__main__":
    unittest.main()
