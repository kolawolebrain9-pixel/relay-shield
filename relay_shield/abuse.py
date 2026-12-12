"""Abuse detection, progressive IP cooldowns, webhook HMAC signing, and header hygiene."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import hashlib
import hmac
import math
import threading
import time
from typing import Callable, Iterable, Mapping

from relay_shield.limiters import RateLimitResult

AUTH_FAILURE_STATUSES = frozenset({401, 403})

# RFC 9110 hop-by-hop headers that proxies must not forward verbatim.
HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)

# Spoofable routing / client-identity headers stripped when untrusted.
UNTRUSTED_CLIENT_HEADERS = frozenset(
    {
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-real-ip",
        "x-original-url",
        "x-rewrite-url",
        "forwarded",
    }
)

DEFAULT_SECURITY_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
}


@dataclass(frozen=True, slots=True)
class AbuseDecision:
    """Result of checking or updating an IP's abuse standing."""

    blocked: bool
    reason: str | None = None
    retry_after: float = 0.0
    strike_count: int = 0
    ban_expires_at: float | None = None
    newly_banned: bool = False

    def to_headers(self) -> dict[str, str]:
        if not self.blocked and not self.newly_banned:
            return {}
        return {"Retry-After": str(max(1, math.ceil(self.retry_after)))}


@dataclass(slots=True)
class _BanRecord:
    expires_at: float
    reason: str
    strikes: int
    last_offense_at: float


class AbuseProtectionEngine:
    """Detects credential stuffing / brute-force auth failures and enforces progressive bans.

    Tracks rapid ``401`` / ``403`` responses per ``(ip, route)`` as well as
    aggregate auth failures per ``ip``. Crossing the threshold places the IP
    into a temporary banlist whose duration doubles (or scales by
    ``backoff_factor``) on each repeat offense up to ``max_ban_seconds``.
    """

    def __init__(
        self,
        failure_threshold: int = 5,
        failure_window_seconds: float = 60.0,
        base_ban_seconds: float = 30.0,
        backoff_factor: float = 2.0,
        max_ban_seconds: float = 3600.0,
        strike_reset_seconds: float = 86400.0,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if failure_threshold < 1:
            raise ValueError("failure_threshold must be >= 1")
        if failure_window_seconds <= 0:
            raise ValueError("failure_window_seconds must be > 0")
        if base_ban_seconds <= 0:
            raise ValueError("base_ban_seconds must be > 0")
        if backoff_factor < 1.0:
            raise ValueError("backoff_factor must be >= 1.0")
        if max_ban_seconds < base_ban_seconds:
            raise ValueError("max_ban_seconds must be >= base_ban_seconds")

        self.failure_threshold = failure_threshold
        self.failure_window_seconds = float(failure_window_seconds)
        self.base_ban_seconds = float(base_ban_seconds)
        self.backoff_factor = float(backoff_factor)
        self.max_ban_seconds = float(max_ban_seconds)
        self.strike_reset_seconds = float(strike_reset_seconds)
        self._clock = clock

        self._lock = threading.RLock()
        self._route_failures: dict[tuple[str, str], deque[float]] = {}
        self._ip_failures: dict[str, deque[float]] = {}
        self._bans: dict[str, _BanRecord] = {}
        self._strikes: dict[str, tuple[int, float]] = {}

    def _prune_deque(self, dq: deque[float], cutoff: float) -> None:
        while dq and dq[0] <= cutoff:
            dq.popleft()

    def _next_ban_duration_locked(self, ip: str, now: float) -> tuple[int, float]:
        prev = self._strikes.get(ip)
        if prev is None or (now - prev[1]) > self.strike_reset_seconds:
            strikes = 1
        else:
            strikes = prev[0] + 1
        self._strikes[ip] = (strikes, now)
        duration = min(
            self.max_ban_seconds,
            self.base_ban_seconds * (self.backoff_factor ** (strikes - 1)),
        )
        return strikes, duration

    def _ban_ip_locked(self, ip: str, reason: str, now: float) -> AbuseDecision:
        strikes, duration = self._next_ban_duration_locked(ip, now)
        expires_at = now + duration
        self._bans[ip] = _BanRecord(
            expires_at=expires_at,
            reason=reason,
            strikes=strikes,
            last_offense_at=now,
        )
        # Clear current failure logs so post-ban probes start a fresh window.
        self._ip_failures.pop(ip, None)
        for key in [k for k in self._route_failures if k[0] == ip]:
            del self._route_failures[key]

        return AbuseDecision(
            blocked=True,
            reason=reason,
            retry_after=duration,
            strike_count=strikes,
            ban_expires_at=expires_at,
            newly_banned=True,
        )

    def check_ip(self, ip: str) -> AbuseDecision:
        """Check whether ``ip`` is currently banned."""
        now = self._clock()
        with self._lock:
            record = self._bans.get(ip)
            if record is None:
                return AbuseDecision(blocked=False)
            remaining = record.expires_at - now
            if remaining <= 0:
                del self._bans[ip]
                return AbuseDecision(blocked=False, strike_count=record.strikes)
            return AbuseDecision(
                blocked=True,
                reason=record.reason,
                retry_after=remaining,
                strike_count=record.strikes,
                ban_expires_at=record.expires_at,
                newly_banned=False,
            )

    def record_response(self, ip: str, route: str, status_code: int) -> AbuseDecision:
        """Record an upstream response status for credential-stuffing detection."""
        if status_code not in AUTH_FAILURE_STATUSES:
            return AbuseDecision(blocked=False)

        now = self._clock()
        cutoff = now - self.failure_window_seconds
        normalized_route = route.split("?", 1)[0] or "/"

        with self._lock:
            route_key = (ip, normalized_route)
            route_dq = self._route_failures.setdefault(route_key, deque())
            self._prune_deque(route_dq, cutoff)
            route_dq.append(now)

            ip_dq = self._ip_failures.setdefault(ip, deque())
            self._prune_deque(ip_dq, cutoff)
            ip_dq.append(now)

            if len(route_dq) >= self.failure_threshold:
                return self._ban_ip_locked(
                    ip=ip,
                    reason=f"credential_stuffing:{normalized_route}",
                    now=now,
                )

            if len(ip_dq) >= self.failure_threshold:
                return self._ban_ip_locked(
                    ip=ip,
                    reason="credential_stuffing:multi_route",
                    now=now,
                )

            return AbuseDecision(blocked=False)

    def ban_ip(self, ip: str, reason: str = "manual_ban") -> AbuseDecision:
        """Immediately apply a progressive temporary ban to ``ip``."""
        now = self._clock()
        with self._lock:
            return self._ban_ip_locked(ip=ip, reason=reason, now=now)

    def unban_ip(self, ip: str, clear_strikes: bool = False) -> bool:
        """Lift an active ban for ``ip``. Returns ``True`` if a ban was removed."""
        with self._lock:
            removed = self._bans.pop(ip, None) is not None
            if clear_strikes:
                self._strikes.pop(ip, None)
            return removed

    def active_bans(self) -> dict[str, dict[str, object]]:
        """Return a JSON-serializable snapshot of currently active bans."""
        now = self._clock()
        with self._lock:
            self._prune_expired_locked(now)
            return {
                ip: {
                    "reason": rec.reason,
                    "strikes": rec.strikes,
                    "retry_after": round(max(0.0, rec.expires_at - now), 2),
                    "expires_at": rec.expires_at,
                }
                for ip, rec in self._bans.items()
            }

    def active_ban_count(self) -> int:
        """Return the number of non-expired bans."""
        now = self._clock()
        with self._lock:
            self._prune_expired_locked(now)
            return len(self._bans)

    def _prune_expired_locked(self, now: float) -> int:
        removed = 0
        expired_bans = [ip for ip, rec in self._bans.items() if rec.expires_at <= now]
        for ip in expired_bans:
            del self._bans[ip]
            removed += 1

        cutoff = now - self.failure_window_seconds
        for key in list(self._route_failures.keys()):
            dq = self._route_failures[key]
            self._prune_deque(dq, cutoff)
            if not dq:
                del self._route_failures[key]

        for ip in list(self._ip_failures.keys()):
            dq = self._ip_failures[ip]
            self._prune_deque(dq, cutoff)
            if not dq:
                del self._ip_failures[ip]

        for ip in list(self._strikes.keys()):
            if (now - self._strikes[ip][1]) > self.strike_reset_seconds and ip not in self._bans:
                del self._strikes[ip]

        return removed

    def prune(self) -> int:
        """Evict expired bans and stale failure tracking state."""
        with self._lock:
            return self._prune_expired_locked(self._clock())


class SignatureVerificationError(ValueError):
    """Raised when a webhook HMAC signature is missing, malformed, expired, or invalid."""


class WebhookSigner:
    """Constant-time HMAC-SHA256 webhook signer & verifier with replay protection.

    Header format: ``t=<unix_timestamp>,v1=<hex_hmac_sha256>``
    Signed payload: ``b"<unix_timestamp>." + payload_bytes``
    """

    def __init__(
        self,
        secret: str | bytes,
        tolerance_seconds: int = 300,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if isinstance(secret, str):
            secret_bytes = secret.encode("utf-8")
        else:
            secret_bytes = bytes(secret)
        if not secret_bytes:
            raise ValueError("Webhook signing secret must not be empty")
        if tolerance_seconds < 0:
            raise ValueError("tolerance_seconds must be >= 0")

        self._secret = secret_bytes
        self.tolerance_seconds = tolerance_seconds
        self._clock = clock

    def _compute_digest(self, timestamp: int, payload: bytes) -> str:
        signed_message = f"{timestamp}.".encode("ascii") + payload
        return hmac.new(self._secret, signed_message, hashlib.sha256).hexdigest()

    def sign(self, payload: bytes | str, timestamp: int | None = None) -> str:
        """Generate a timestamped HMAC-SHA256 signature header value."""
        payload_bytes = payload.encode("utf-8") if isinstance(payload, str) else payload
        ts = int(self._clock()) if timestamp is None else int(timestamp)
        digest = self._compute_digest(ts, payload_bytes)
        return f"t={ts},v1={digest}"

    @staticmethod
    def _parse_header(signature_header: str) -> tuple[int, list[str]]:
        if not signature_header or not isinstance(signature_header, str):
            raise SignatureVerificationError("Missing webhook signature header")

        timestamp: int | None = None
        signatures: list[str] = []

        for part in signature_header.split(","):
            item = part.strip()
            if "=" not in item:
                continue
            key, value = item.split("=", 1)
            key = key.strip()
            value = value.strip()
            if key == "t":
                try:
                    timestamp = int(value)
                except ValueError as exc:
                    raise SignatureVerificationError("Malformed signature timestamp") from exc
            elif key == "v1" and value:
                signatures.append(value)

        if timestamp is None or not signatures:
            raise SignatureVerificationError("Signature header must include 't' and 'v1'")

        return timestamp, signatures

    def verify_or_raise(
        self,
        payload: bytes | str,
        signature_header: str,
        now: float | None = None,
    ) -> bool:
        """Verify signature in constant time and enforce the anti-replay window."""
        payload_bytes = payload.encode("utf-8") if isinstance(payload, str) else payload
        timestamp, candidates = self._parse_header(signature_header)

        current_ts = self._clock() if now is None else float(now)
        if self.tolerance_seconds > 0 and abs(current_ts - timestamp) > self.tolerance_seconds:
            raise SignatureVerificationError(
                f"Signature timestamp outside allowed {self.tolerance_seconds}s replay window"
            )

        expected = self._compute_digest(timestamp, payload_bytes)
        matched = False
        for candidate in candidates:
            if hmac.compare_digest(expected, candidate):
                matched = True

        if not matched:
            raise SignatureVerificationError("Invalid webhook HMAC-SHA256 signature")

        return True

    def verify(
        self,
        payload: bytes | str,
        signature_header: str,
        now: float | None = None,
    ) -> bool:
        """Return ``True`` if ``signature_header`` is valid and fresh, else ``False``."""
        try:
            return self.verify_or_raise(payload, signature_header, now=now)
        except SignatureVerificationError:
            return False


def _strip_crlf(value: str) -> str:
    return value.replace("\r", "").replace("\n", "").strip()


def extract_client_ip(
    peer_ip: str,
    headers: Mapping[str, str],
    trust_proxy_headers: bool = False,
) -> str:
    """Resolve client IP safely without trusting spoofable headers by default."""
    if trust_proxy_headers:
        for header_name, header_val in headers.items():
            if header_name.lower() == "x-forwarded-for" and header_val.strip():
                first = header_val.split(",", 1)[0].strip()
                if first:
                    return _strip_crlf(first)
    return _strip_crlf(peer_ip) or "0.0.0.0"


def sanitize_request_headers(
    headers: Iterable[tuple[str, str]],
    client_ip: str,
    trust_proxy_headers: bool = False,
) -> dict[str, str]:
    """Sanitize inbound client headers before forwarding to an upstream service.

    Removes hop-by-hop headers, strips CR/LF control characters to prevent
    header injection, strips spoofable forwarding headers unless trusted, and
    sets an authoritative ``X-Forwarded-For`` header.
    """
    header_list = [(k, v) for k, v in headers]

    # Respect dynamic hop-by-hop headers listed inside Connection.
    connection_tokens: set[str] = set()
    for name, value in header_list:
        if name.lower() == "connection":
            for token in value.split(","):
                cleaned = token.strip().lower()
                if cleaned:
                    connection_tokens.add(cleaned)

    sanitized: dict[str, str] = {}
    existing_xff: str | None = None

    for name, value in header_list:
        clean_name = _strip_crlf(name)
        clean_value = _strip_crlf(value)
        lower = clean_name.lower()

        if not clean_name:
            continue
        if lower in HOP_BY_HOP_HEADERS or lower in connection_tokens or lower == "host":
            continue
        if lower == "x-forwarded-for":
            if trust_proxy_headers and clean_value:
                existing_xff = clean_value
            continue
        if not trust_proxy_headers and lower in UNTRUSTED_CLIENT_HEADERS:
            continue

        sanitized[clean_name] = clean_value

    clean_ip = _strip_crlf(client_ip)
    if existing_xff:
        sanitized["X-Forwarded-For"] = f"{existing_xff}, {clean_ip}"
    else:
        sanitized["X-Forwarded-For"] = clean_ip

    sanitized["X-RelayShield-Proxied"] = "1"
    return sanitized


def filter_response_headers(headers: Iterable[tuple[str, str]]) -> list[tuple[str, str]]:
    """Strip hop-by-hop and content-length headers from an upstream response."""
    filtered: list[tuple[str, str]] = []
    for name, value in headers:
        lower = name.lower()
        if lower in HOP_BY_HOP_HEADERS or lower == "content-length":
            continue
        filtered.append((_strip_crlf(name), _strip_crlf(value)))
    return filtered


def build_security_headers(
    rate_result: RateLimitResult | None = None,
    abuse_decision: AbuseDecision | None = None,
    extra: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Assemble hardened security response headers and RelayShield telemetry headers."""
    headers = dict(DEFAULT_SECURITY_HEADERS)
    if rate_result is not None:
        headers.update(rate_result.to_headers())
    if abuse_decision is not None:
        headers.update(abuse_decision.to_headers())
    if extra:
        for k, v in extra.items():
            headers[_strip_crlf(k)] = _strip_crlf(v)
    return headers
