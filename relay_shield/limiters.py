"""Rate limiting algorithms and storage backends for RelayShield.

Provides thread-safe Token Bucket and Sliding Window Log rate limiters backed
by either an in-memory TTL store or atomic Redis Lua scripts.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections import deque
from dataclasses import dataclass
import math
import threading
import time
from typing import Any, Callable


@dataclass(frozen=True, slots=True)
class RateLimitResult:
    """Outcome of a single rate limit evaluation."""

    allowed: bool
    limit: int
    remaining: int
    reset_after: float
    retry_after: float
    algorithm: str

    def to_headers(self) -> dict[str, str]:
        """Serialize rate limit state to standard HTTP headers."""
        headers = {
            "X-RelayShield-Limit": str(self.limit),
            "X-RelayShield-Remaining": str(max(0, self.remaining)),
            "X-RelayShield-Reset": str(max(0, math.ceil(self.reset_after))),
        }
        if not self.allowed:
            headers["Retry-After"] = str(max(1, math.ceil(self.retry_after)))
        return headers


class StorageBackend(ABC):
    """Abstract persistence layer for rate limiter state."""

    @abstractmethod
    def consume_token_bucket(
        self,
        key: str,
        capacity: int,
        refill_rate: float,
        cost: int,
        now: float,
    ) -> RateLimitResult:
        """Atomically evaluate and update token bucket state."""

    @abstractmethod
    def consume_sliding_window(
        self,
        key: str,
        limit: int,
        window_seconds: float,
        cost: int,
        now: float,
    ) -> RateLimitResult:
        """Atomically evaluate and update sliding window state."""

    @abstractmethod
    def reset(self, key: str) -> None:
        """Remove all rate-limit state associated with ``key``."""

    def prune(self, now: float | None = None) -> int:
        """Evict expired entries where supported. Returns evicted key count."""
        return 0


@dataclass(slots=True)
class _BucketState:
    tokens: float
    last_refill: float
    expires_at: float


@dataclass(slots=True)
class _WindowState:
    timestamps: deque[float]
    expires_at: float


class InMemoryBackend(StorageBackend):
    """Thread-safe in-memory storage backend with TTL expiry and pruning."""

    def __init__(self, prune_interval: int = 256) -> None:
        if prune_interval < 1:
            raise ValueError("prune_interval must be >= 1")
        self._lock = threading.RLock()
        self._buckets: dict[str, _BucketState] = {}
        self._windows: dict[str, _WindowState] = {}
        self._prune_interval = prune_interval
        self._ops_since_prune = 0

    def _maybe_prune_locked(self, now: float) -> None:
        self._ops_since_prune += 1
        if self._ops_since_prune >= self._prune_interval:
            self._ops_since_prune = 0
            self._prune_locked(now)

    def _prune_locked(self, now: float) -> int:
        removed = 0
        expired_buckets = [k for k, v in self._buckets.items() if v.expires_at <= now]
        for k in expired_buckets:
            del self._buckets[k]
            removed += 1

        expired_windows = [k for k, v in self._windows.items() if v.expires_at <= now]
        for k in expired_windows:
            del self._windows[k]
            removed += 1

        return removed

    def prune(self, now: float | None = None) -> int:
        ts = time.monotonic() if now is None else now
        with self._lock:
            return self._prune_locked(ts)

    def consume_token_bucket(
        self,
        key: str,
        capacity: int,
        refill_rate: float,
        cost: int,
        now: float,
    ) -> RateLimitResult:
        if cost < 1:
            raise ValueError("cost must be >= 1")

        # TTL gives enough time for a completely drained bucket to refill plus buffer.
        ttl = (capacity / refill_rate) * 2.0 + 1.0

        with self._lock:
            self._maybe_prune_locked(now)
            state = self._buckets.get(key)
            if state is None or state.expires_at <= now:
                tokens = float(capacity)
                last_refill = now
            else:
                elapsed = max(0.0, now - state.last_refill)
                tokens = min(float(capacity), state.tokens + elapsed * refill_rate)
                last_refill = now

            if tokens >= cost:
                tokens -= cost
                allowed = True
                retry_after = 0.0
            else:
                allowed = False
                deficit = cost - tokens
                retry_after = deficit / refill_rate if refill_rate > 0 else float("inf")

            reset_after = (capacity - tokens) / refill_rate if refill_rate > 0 else 0.0
            self._buckets[key] = _BucketState(
                tokens=tokens,
                last_refill=last_refill,
                expires_at=now + ttl,
            )

            return RateLimitResult(
                allowed=allowed,
                limit=capacity,
                remaining=int(math.floor(tokens)),
                reset_after=max(0.0, reset_after),
                retry_after=max(0.0, retry_after),
                algorithm="token_bucket",
            )

    def consume_sliding_window(
        self,
        key: str,
        limit: int,
        window_seconds: float,
        cost: int,
        now: float,
    ) -> RateLimitResult:
        if cost < 1:
            raise ValueError("cost must be >= 1")

        cutoff = now - window_seconds

        with self._lock:
            self._maybe_prune_locked(now)
            state = self._windows.get(key)
            if state is None or state.expires_at <= now:
                timestamps: deque[float] = deque()
                state = _WindowState(timestamps=timestamps, expires_at=now + window_seconds)
                self._windows[key] = state
            else:
                timestamps = state.timestamps
                while timestamps and timestamps[0] <= cutoff:
                    timestamps.popleft()

            current_count = len(timestamps)
            if current_count + cost <= limit:
                for _ in range(cost):
                    timestamps.append(now)
                allowed = True
                remaining = limit - len(timestamps)
                retry_after = 0.0
            else:
                allowed = False
                remaining = max(0, limit - current_count)
                if timestamps:
                    # Wait until enough oldest entries expire to admit `cost`.
                    needed = (current_count + cost) - limit
                    evict_idx = min(needed - 1, len(timestamps) - 1)
                    retry_after = max(0.0, (timestamps[evict_idx] + window_seconds) - now)
                else:
                    retry_after = window_seconds

            reset_after = (
                max(0.0, (timestamps[0] + window_seconds) - now)
                if timestamps
                else 0.0
            )
            state.expires_at = now + window_seconds + 1.0

            return RateLimitResult(
                allowed=allowed,
                limit=limit,
                remaining=remaining,
                reset_after=reset_after,
                retry_after=retry_after,
                algorithm="sliding_window",
            )

    def reset(self, key: str) -> None:
        with self._lock:
            self._buckets.pop(key, None)
            self._windows.pop(key, None)

    def key_count(self) -> int:
        """Return total active keys tracked across both algorithms."""
        with self._lock:
            return len(self._buckets) + len(self._windows)


# Atomic Redis Lua script for Token Bucket.
# KEYS[1]: bucket hash key
# ARGV[1]: capacity (number)
# ARGV[2]: refill_rate (tokens per second)
# ARGV[3]: cost (tokens requested)
# ARGV[4]: now (seconds, float)
# ARGV[5]: ttl_ms (integer)
# Returns: {allowed (0|1), remaining_floor, reset_after_str, retry_after_str}
TOKEN_BUCKET_LUA = """
local key = KEYS[1]
local capacity = tonumber(ARGV[1])
local refill_rate = tonumber(ARGV[2])
local cost = tonumber(ARGV[3])
local now = tonumber(ARGV[4])
local ttl_ms = tonumber(ARGV[5])

local data = redis.call("HMGET", key, "tokens", "last_refill")
local tokens = tonumber(data[1])
local last_refill = tonumber(data[2])

if tokens == nil or last_refill == nil then
    tokens = capacity
    last_refill = now
else
    local elapsed = math.max(0, now - last_refill)
    tokens = math.min(capacity, tokens + (elapsed * refill_rate))
    last_refill = now
end

local allowed = 0
local retry_after = 0.0

if tokens >= cost then
    tokens = tokens - cost
    allowed = 1
else
    local deficit = cost - tokens
    retry_after = deficit / refill_rate
end

local reset_after = (capacity - tokens) / refill_rate
redis.call("HSET", key, "tokens", tostring(tokens), "last_refill", tostring(last_refill))
redis.call("PEXPIRE", key, ttl_ms)

return {allowed, math.floor(tokens), tostring(reset_after), tostring(retry_after)}
"""

# Atomic Redis Lua script for Sliding Window Log.
# KEYS[1]: zset key
# ARGV[1]: limit (integer)
# ARGV[2]: window_seconds (float)
# ARGV[3]: cost (integer)
# ARGV[4]: now (seconds, float)
# ARGV[5]: unique_prefix (string to prevent member collisions at identical timestamps)
# Returns: {allowed (0|1), remaining, reset_after_str, retry_after_str}
SLIDING_WINDOW_LUA = """
local key = KEYS[1]
local limit = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local cost = tonumber(ARGV[3])
local now = tonumber(ARGV[4])
local prefix = ARGV[5]

local cutoff = now - window
redis.call("ZREMRANGEBYSCORE", key, "-inf", cutoff)

local current = redis.call("ZCARD", key)
local allowed = 0
local retry_after = 0.0
local remaining = 0

if current + cost <= limit then
    for i = 1, cost do
        redis.call("ZADD", key, now, prefix .. ":" .. tostring(i))
    end
    allowed = 1
    remaining = limit - (current + cost)
else
    remaining = math.max(0, limit - current)
    local needed = (current + cost) - limit
    local idx = math.min(needed - 1, math.max(0, current - 1))
    local oldest = redis.call("ZRANGE", key, idx, idx, "WITHSCORES")
    if oldest[2] ~= nil then
        retry_after = math.max(0, (tonumber(oldest[2]) + window) - now)
    else
        retry_after = window
    end
end

local first = redis.call("ZRANGE", key, 0, 0, "WITHSCORES")
local reset_after = 0.0
if first[2] ~= nil then
    reset_after = math.max(0, (tonumber(first[2]) + window) - now)
end

redis.call("PEXPIRE", key, math.ceil((window + 1) * 1000))
return {allowed, remaining, tostring(reset_after), tostring(retry_after)}
"""


class RedisLuaBackend(StorageBackend):
    """Distributed Redis backend executing atomic Lua scripts.

    Lazily imports ``redis`` only when connecting via ``from_url`` so the
    package remains dependency-light in single-node deployments. Any client
    exposing ``eval`` and ``delete`` (such as ``redis.Redis`` or a test double)
    can also be passed directly to ``__init__``.
    """

    TOKEN_BUCKET_SCRIPT = TOKEN_BUCKET_LUA
    SLIDING_WINDOW_SCRIPT = SLIDING_WINDOW_LUA

    def __init__(
        self,
        client: Any,
        key_prefix: str = "relayshield",
    ) -> None:
        self._client = client
        self._key_prefix = key_prefix.rstrip(":")
        self._seq_lock = threading.Lock()
        self._seq = 0

    @classmethod
    def from_url(
        cls,
        url: str,
        key_prefix: str = "relayshield",
        **redis_kwargs: Any,
    ) -> RedisLuaBackend:
        """Create a backend connected to Redis using ``redis-py``."""
        try:
            import redis  # type: ignore[import-not-found]
        except ImportError as exc:
            raise ImportError(
                "The 'redis' package is required for RedisLuaBackend.from_url(). "
                "Install it with: pip install redis"
            ) from exc

        client = redis.Redis.from_url(url, decode_responses=True, **redis_kwargs)
        return cls(client=client, key_prefix=key_prefix)

    def _next_prefix(self, now: float) -> str:
        with self._seq_lock:
            self._seq += 1
            return f"{now:.6f}:{self._seq}"

    def _format_key(self, namespace: str, key: str) -> str:
        return f"{self._key_prefix}:{namespace}:{key}"

    def consume_token_bucket(
        self,
        key: str,
        capacity: int,
        refill_rate: float,
        cost: int,
        now: float,
    ) -> RateLimitResult:
        if cost < 1:
            raise ValueError("cost must be >= 1")
        ttl_ms = int(math.ceil(((capacity / refill_rate) * 2.0 + 1.0) * 1000))
        redis_key = self._format_key("tb", key)
        raw = self._client.eval(
            self.TOKEN_BUCKET_SCRIPT,
            1,
            redis_key,
            capacity,
            refill_rate,
            cost,
            now,
            ttl_ms,
        )
        return RateLimitResult(
            allowed=bool(int(raw[0])),
            limit=capacity,
            remaining=int(raw[1]),
            reset_after=max(0.0, float(raw[2])),
            retry_after=max(0.0, float(raw[3])),
            algorithm="token_bucket",
        )

    def consume_sliding_window(
        self,
        key: str,
        limit: int,
        window_seconds: float,
        cost: int,
        now: float,
    ) -> RateLimitResult:
        if cost < 1:
            raise ValueError("cost must be >= 1")
        redis_key = self._format_key("sw", key)
        unique_prefix = self._next_prefix(now)
        raw = self._client.eval(
            self.SLIDING_WINDOW_SCRIPT,
            1,
            redis_key,
            limit,
            window_seconds,
            cost,
            now,
            unique_prefix,
        )
        return RateLimitResult(
            allowed=bool(int(raw[0])),
            limit=limit,
            remaining=int(raw[1]),
            reset_after=max(0.0, float(raw[2])),
            retry_after=max(0.0, float(raw[3])),
            algorithm="sliding_window",
        )

    def reset(self, key: str) -> None:
        self._client.delete(
            self._format_key("tb", key),
            self._format_key("sw", key),
        )


class RateLimiter(ABC):
    """Base rate limiter interface."""

    @abstractmethod
    def allow(self, key: str, cost: int = 1) -> RateLimitResult:
        """Evaluate whether ``key`` may consume ``cost`` units."""

    @abstractmethod
    def reset(self, key: str) -> None:
        """Clear accumulated limiter state for ``key``."""


class TokenBucketLimiter(RateLimiter):
    """Token Bucket rate limiter supporting smooth refills and burst tolerance."""

    def __init__(
        self,
        capacity: int,
        refill_rate: float,
        backend: StorageBackend | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if capacity < 1:
            raise ValueError("capacity must be >= 1")
        if refill_rate <= 0:
            raise ValueError("refill_rate must be > 0")
        self.capacity = capacity
        self.refill_rate = float(refill_rate)
        self.backend = backend if backend is not None else InMemoryBackend()
        self._clock = clock

    @classmethod
    def from_rpm(
        cls,
        rpm: int,
        burst: int | None = None,
        backend: StorageBackend | None = None,
        clock: Callable[[], float] = time.time,
    ) -> TokenBucketLimiter:
        """Construct a TokenBucketLimiter from requests-per-minute and burst size."""
        if rpm < 1:
            raise ValueError("rpm must be >= 1")
        capacity = burst if burst is not None else max(1, rpm)
        return cls(
            capacity=capacity,
            refill_rate=rpm / 60.0,
            backend=backend,
            clock=clock,
        )

    def allow(self, key: str, cost: int = 1) -> RateLimitResult:
        return self.backend.consume_token_bucket(
            key=key,
            capacity=self.capacity,
            refill_rate=self.refill_rate,
            cost=cost,
            now=self._clock(),
        )

    def reset(self, key: str) -> None:
        self.backend.reset(key)


class SlidingWindowLimiter(RateLimiter):
    """Exact Sliding Window Log rate limiter preventing boundary burst abuse."""

    def __init__(
        self,
        limit: int,
        window_seconds: float = 60.0,
        backend: StorageBackend | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if limit < 1:
            raise ValueError("limit must be >= 1")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be > 0")
        self.limit = limit
        self.window_seconds = float(window_seconds)
        self.backend = backend if backend is not None else InMemoryBackend()
        self._clock = clock

    def allow(self, key: str, cost: int = 1) -> RateLimitResult:
        return self.backend.consume_sliding_window(
            key=key,
            limit=self.limit,
            window_seconds=self.window_seconds,
            cost=cost,
            now=self._clock(),
        )

    def reset(self, key: str) -> None:
        self.backend.reset(key)
