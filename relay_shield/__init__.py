"""RelayShield — Abuse-Resistant Rate Limiter & Security Reverse Proxy."""

from __future__ import annotations

from relay_shield.abuse import (
    AbuseDecision,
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
    RateLimitResult,
    RedisLuaBackend,
    SlidingWindowLimiter,
    StorageBackend,
    TokenBucketLimiter,
)
from relay_shield.metrics import MetricsRegistry
from relay_shield.proxy import (
    ProxyConfig,
    RelayShieldEngine,
    RelayShieldHandler,
    RelayShieldHTTPServer,
    create_proxy_server,
)

__version__ = "1.0.0"

__all__ = [
    "__version__",
    "AbuseDecision",
    "AbuseProtectionEngine",
    "InMemoryBackend",
    "MetricsRegistry",
    "ProxyConfig",
    "RateLimiter",
    "RateLimitResult",
    "RedisLuaBackend",
    "RelayShieldEngine",
    "RelayShieldHandler",
    "RelayShieldHTTPServer",
    "SignatureVerificationError",
    "SlidingWindowLimiter",
    "StorageBackend",
    "TokenBucketLimiter",
    "WebhookSigner",
    "build_security_headers",
    "create_proxy_server",
    "extract_client_ip",
    "filter_response_headers",
    "sanitize_request_headers",
]
