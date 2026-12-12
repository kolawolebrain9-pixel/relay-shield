"""Production HTTP reverse proxy powered by RelayShield rate limiting and abuse controls."""

from __future__ import annotations

from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import time
from typing import Any
from urllib.parse import urlsplit

import httpx

from relay_shield.abuse import (
    AbuseProtectionEngine,
    SignatureVerificationError,
    WebhookSigner,
    build_security_headers,
    extract_client_ip,
    filter_response_headers,
    sanitize_request_headers,
)
from relay_shield.limiters import (
    InMemoryBackend,
    RateLimiter,
    RedisLuaBackend,
    SlidingWindowLimiter,
    StorageBackend,
    TokenBucketLimiter,
)
from relay_shield.metrics import MetricsRegistry

logger = logging.getLogger("relay_shield.proxy")

SHIELD_HEALTH_PATH = "/_shield/health"
SHIELD_METRICS_PATH = "/_shield/metrics"
SHIELD_STATUS_PATH = "/_shield/status"


@dataclass(slots=True)
class ProxyConfig:
    """Configuration for a RelayShield reverse proxy instance."""

    upstream_url: str
    host: str = "127.0.0.1"
    port: int = 8080
    algorithm: str = "token_bucket"
    rpm: int = 60
    burst: int = 15
    window_seconds: float = 60.0
    auth_failure_threshold: int = 5
    auth_failure_window: float = 60.0
    base_ban_seconds: float = 30.0
    backoff_factor: float = 2.0
    max_ban_seconds: float = 3600.0
    upstream_timeout: float = 10.0
    webhook_secret: str | None = None
    webhook_signature_header: str = "X-RelayShield-Signature"
    webhook_tolerance_seconds: int = 300
    trust_proxy_headers: bool = False
    max_body_bytes: int = 10 * 1024 * 1024
    redis_url: str | None = None
    quiet: bool = False

    def normalized_upstream(self) -> str:
        parsed = urlsplit(self.upstream_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError(
                f"Invalid upstream_url {self.upstream_url!r}: must start with http:// or https://"
            )
        return self.upstream_url.rstrip("/")


class RelayShieldEngine:
    """Core proxy runtime coordinating limiters, abuse detection, signing, and upstream I/O."""

    def __init__(
        self,
        config: ProxyConfig,
        limiter: RateLimiter | None = None,
        abuse_engine: AbuseProtectionEngine | None = None,
        metrics: MetricsRegistry | None = None,
        backend: StorageBackend | None = None,
        http_client: httpx.Client | None = None,
        version: str = "1.0.0",
    ) -> None:
        self.config = config
        self.upstream_base = config.normalized_upstream()
        self.version = version
        self.started_at = time.time()

        if backend is None:
            if config.redis_url:
                backend = RedisLuaBackend.from_url(config.redis_url)
            else:
                backend = InMemoryBackend()
        self.backend = backend

        if limiter is not None:
            self.limiter = limiter
        elif config.algorithm == "token_bucket":
            self.limiter = TokenBucketLimiter.from_rpm(
                rpm=config.rpm,
                burst=config.burst,
                backend=self.backend,
            )
        elif config.algorithm == "sliding_window":
            self.limiter = SlidingWindowLimiter(
                limit=config.rpm,
                window_seconds=config.window_seconds,
                backend=self.backend,
            )
        else:
            raise ValueError(
                f"Unsupported algorithm {config.algorithm!r}; use 'token_bucket' or 'sliding_window'"
            )

        self.abuse = (
            abuse_engine
            if abuse_engine is not None
            else AbuseProtectionEngine(
                failure_threshold=config.auth_failure_threshold,
                failure_window_seconds=config.auth_failure_window,
                base_ban_seconds=config.base_ban_seconds,
                backoff_factor=config.backoff_factor,
                max_ban_seconds=config.max_ban_seconds,
            )
        )

        self.metrics = (
            metrics
            if metrics is not None
            else MetricsRegistry(active_bans_provider=self.abuse.active_ban_count)
        )
        self.metrics.set_active_bans_provider(self.abuse.active_ban_count)

        self.webhook_signer = (
            WebhookSigner(
                secret=config.webhook_secret,
                tolerance_seconds=config.webhook_tolerance_seconds,
            )
            if config.webhook_secret
            else None
        )

        self._owns_client = http_client is None
        self.http_client = (
            http_client
            if http_client is not None
            else httpx.Client(
                timeout=config.upstream_timeout,
                follow_redirects=False,
                trust_env=False,
            )
        )

    def build_upstream_url(self, request_path: str) -> str:
        path = request_path if request_path.startswith("/") else f"/{request_path}"
        return f"{self.upstream_base}{path}"

    def health_payload(self) -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "relay-shield",
            "version": self.version,
            "upstream": self.upstream_base,
            "uptime_seconds": round(max(0.0, time.time() - self.started_at), 2),
        }

    def status_payload(self) -> dict[str, Any]:
        return {
            "service": "relay-shield",
            "version": self.version,
            "upstream": self.upstream_base,
            "uptime_seconds": round(max(0.0, time.time() - self.started_at), 2),
            "config": {
                "algorithm": self.config.algorithm,
                "rpm": self.config.rpm,
                "burst": self.config.burst,
                "window_seconds": self.config.window_seconds,
                "auth_failure_threshold": self.config.auth_failure_threshold,
                "base_ban_seconds": self.config.base_ban_seconds,
                "webhook_verification_enabled": self.webhook_signer is not None,
            },
            "active_bans": self.abuse.active_bans(),
            "metrics": self.metrics.snapshot(),
        }

    def close(self) -> None:
        if self._owns_client:
            self.http_client.close()


class RelayShieldHTTPServer(ThreadingHTTPServer):
    """Multi-threaded HTTP server hosting the RelayShield reverse proxy."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        engine: RelayShieldEngine,
    ) -> None:
        self.engine = engine
        super().__init__(server_address, RelayShieldHandler)

    def server_close(self) -> None:
        try:
            super().server_close()
        finally:
            self.engine.close()


class RelayShieldHandler(BaseHTTPRequestHandler):
    """HTTP request handler implementing RelayShield's security & proxy pipeline."""

    protocol_version = "HTTP/1.1"
    server: RelayShieldHTTPServer  # type: ignore[assignment]

    def log_message(self, format: str, *args: object) -> None:
        if not self.server.engine.config.quiet:
            logger.info("%s - %s", self.address_string(), format % args)

    def do_GET(self) -> None:
        self._handle_request("GET")

    def do_POST(self) -> None:
        self._handle_request("POST")

    def do_PUT(self) -> None:
        self._handle_request("PUT")

    def do_PATCH(self) -> None:
        self._handle_request("PATCH")

    def do_DELETE(self) -> None:
        self._handle_request("DELETE")

    def do_HEAD(self) -> None:
        self._handle_request("HEAD")

    def do_OPTIONS(self) -> None:
        self._handle_request("OPTIONS")

    def _send_payload(
        self,
        status: int,
        body: bytes,
        content_type: str,
        headers: dict[str, str] | list[tuple[str, str]] | None = None,
        send_body: bool = True,
    ) -> None:
        self.send_response(status)
        header_items: list[tuple[str, str]] = []
        if isinstance(headers, dict):
            header_items = list(headers.items())
        elif headers is not None:
            header_items = list(headers)

        seen_lower: set[str] = set()
        for name, value in header_items:
            lower = name.lower()
            if lower in {"content-length", "content-type"}:
                continue
            seen_lower.add(lower)
            self.send_header(name, value)

        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if send_body and body:
            self.wfile.write(body)

    def _send_json(
        self,
        status: int,
        payload: dict[str, Any],
        headers: dict[str, str] | None = None,
        method: str = "GET",
    ) -> None:
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self._send_payload(
            status=status,
            body=raw,
            content_type="application/json; charset=utf-8",
            headers=headers,
            send_body=method != "HEAD",
        )

    def _read_body(self, max_bytes: int) -> tuple[bytes | None, int | None]:
        content_length_raw = self.headers.get("Content-Length")
        if content_length_raw is None:
            return b"", None
        try:
            length = int(content_length_raw)
        except ValueError:
            return None, HTTPStatus.BAD_REQUEST
        if length < 0:
            return None, HTTPStatus.BAD_REQUEST
        if length > max_bytes:
            return None, HTTPStatus.REQUEST_ENTITY_TOO_LARGE
        if length == 0:
            return b"", None
        return self.rfile.read(length), None

    def _handle_internal(self, method: str, path_only: str) -> bool:
        engine = self.server.engine
        sec_headers = build_security_headers()

        if path_only == SHIELD_HEALTH_PATH:
            engine.metrics.record_request(method, HTTPStatus.OK, "internal")
            self._send_json(
                HTTPStatus.OK,
                engine.health_payload(),
                headers=sec_headers,
                method=method,
            )
            return True

        if path_only == SHIELD_METRICS_PATH:
            body = engine.metrics.render_prometheus().encode("utf-8")
            engine.metrics.record_request(method, HTTPStatus.OK, "internal")
            self._send_payload(
                status=HTTPStatus.OK,
                body=body,
                content_type="text/plain; version=0.0.4; charset=utf-8",
                headers=sec_headers,
                send_body=method != "HEAD",
            )
            return True

        if path_only == SHIELD_STATUS_PATH:
            engine.metrics.record_request(method, HTTPStatus.OK, "internal")
            self._send_json(
                HTTPStatus.OK,
                engine.status_payload(),
                headers=sec_headers,
                method=method,
            )
            return True

        return False

    def _handle_request(self, method: str) -> None:
        engine = self.server.engine
        path_only = urlsplit(self.path).path

        if self._handle_internal(method, path_only):
            return

        peer_ip = self.client_address[0] if self.client_address else "0.0.0.0"
        inbound_headers = dict(self.headers.items())
        client_ip = extract_client_ip(
            peer_ip=peer_ip,
            headers=inbound_headers,
            trust_proxy_headers=engine.config.trust_proxy_headers,
        )

        # 1. Active ban check
        ban_decision = engine.abuse.check_ip(client_ip)
        if ban_decision.blocked:
            engine.metrics.record_blocked("ip_banned")
            engine.metrics.record_request(method, HTTPStatus.FORBIDDEN, "banned")
            headers = build_security_headers(abuse_decision=ban_decision)
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {
                    "error": "ip_temporarily_banned",
                    "reason": ban_decision.reason,
                    "retry_after": int(headers.get("Retry-After", "1")),
                },
                headers=headers,
                method=method,
            )
            return

        # 2. Rate limit evaluation
        rate_result = engine.limiter.allow(client_ip)
        if not rate_result.allowed:
            engine.metrics.record_blocked("rate_limit")
            engine.metrics.record_request(method, HTTPStatus.TOO_MANY_REQUESTS, "rate_limited")
            headers = build_security_headers(rate_result=rate_result)
            self._send_json(
                HTTPStatus.TOO_MANY_REQUESTS,
                {
                    "error": "rate_limit_exceeded",
                    "algorithm": rate_result.algorithm,
                    "retry_after": int(headers.get("Retry-After", "1")),
                },
                headers=headers,
                method=method,
            )
            return

        # 3. Read request body with size bound
        body, read_err = self._read_body(engine.config.max_body_bytes)
        if read_err is not None or body is None:
            status = read_err or HTTPStatus.BAD_REQUEST
            engine.metrics.record_request(method, status, "client_error")
            self._send_json(
                status,
                {"error": HTTPStatus(status).phrase},
                headers=build_security_headers(rate_result=rate_result),
                method=method,
            )
            return

        # 4. Optional constant-time HMAC-SHA256 webhook verification
        if engine.webhook_signer is not None:
            sig_header = self.headers.get(engine.config.webhook_signature_header, "")
            try:
                engine.webhook_signer.verify_or_raise(body, sig_header)
            except SignatureVerificationError as exc:
                engine.metrics.record_blocked("invalid_signature")
                engine.metrics.record_request(method, HTTPStatus.UNAUTHORIZED, "invalid_signature")
                self._send_json(
                    HTTPStatus.UNAUTHORIZED,
                    {"error": "invalid_webhook_signature", "detail": str(exc)},
                    headers=build_security_headers(rate_result=rate_result),
                    method=method,
                )
                return

        # 5. Sanitize inbound headers and forward to upstream
        forwarded_headers = sanitize_request_headers(
            headers=self.headers.items(),
            client_ip=client_ip,
            trust_proxy_headers=engine.config.trust_proxy_headers,
        )
        upstream_url = engine.build_upstream_url(self.path)

        start = time.perf_counter()
        try:
            upstream_resp = engine.http_client.request(
                method=method,
                url=upstream_url,
                headers=forwarded_headers,
                content=body if body else None,
            )
        except httpx.TimeoutException:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            engine.metrics.observe_upstream_latency_ms(elapsed_ms)
            engine.metrics.record_request(method, HTTPStatus.GATEWAY_TIMEOUT, "upstream_error")
            self._send_json(
                HTTPStatus.GATEWAY_TIMEOUT,
                {"error": "upstream_timeout"},
                headers=build_security_headers(rate_result=rate_result),
                method=method,
            )
            return
        except httpx.RequestError as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            engine.metrics.observe_upstream_latency_ms(elapsed_ms)
            engine.metrics.record_request(method, HTTPStatus.BAD_GATEWAY, "upstream_error")
            self._send_json(
                HTTPStatus.BAD_GATEWAY,
                {"error": "upstream_unreachable", "detail": str(exc)},
                headers=build_security_headers(rate_result=rate_result),
                method=method,
            )
            return

        elapsed_ms = (time.perf_counter() - start) * 1000.0
        engine.metrics.observe_upstream_latency_ms(elapsed_ms)

        # 6. Feed response status to credential-stuffing abuse detector
        abuse_update = engine.abuse.record_response(
            ip=client_ip,
            route=path_only,
            status_code=upstream_resp.status_code,
        )
        extra_headers: dict[str, str] = {}
        if abuse_update.newly_banned:
            engine.metrics.record_blocked("credential_stuffing")
            extra_headers["X-RelayShield-Ban-Triggered"] = "true"

        engine.metrics.record_request(method, upstream_resp.status_code, "allowed")

        # 7. Merge upstream headers with enforced RelayShield security headers
        security_headers = build_security_headers(
            rate_result=rate_result,
            abuse_decision=abuse_update if abuse_update.newly_banned else None,
            extra=extra_headers or None,
        )
        override_keys = {k.lower() for k in security_headers}

        upstream_headers = [
            (k, v)
            for k, v in filter_response_headers(upstream_resp.headers.multi_items())
            if k.lower() not in override_keys
        ]
        merged_headers = upstream_headers + list(security_headers.items())
        resp_content_type = upstream_resp.headers.get(
            "content-type", "application/octet-stream"
        )

        self._send_payload(
            status=upstream_resp.status_code,
            body=upstream_resp.content,
            content_type=resp_content_type,
            headers=merged_headers,
            send_body=method != "HEAD",
        )


def create_proxy_server(
    config: ProxyConfig,
    limiter: RateLimiter | None = None,
    abuse_engine: AbuseProtectionEngine | None = None,
    metrics: MetricsRegistry | None = None,
    backend: StorageBackend | None = None,
) -> RelayShieldHTTPServer:
    """Create a configured ``RelayShieldHTTPServer`` bound to ``config.host:config.port``."""
    engine = RelayShieldEngine(
        config=config,
        limiter=limiter,
        abuse_engine=abuse_engine,
        metrics=metrics,
        backend=backend,
    )
    return RelayShieldHTTPServer((config.host, config.port), engine)
