"""Thread-safe Prometheus text exposition format metrics collector."""

from __future__ import annotations

from collections import defaultdict
import threading
from typing import Callable

DEFAULT_LATENCY_BUCKETS_MS: tuple[float, ...] = (
    1.0,
    5.0,
    10.0,
    25.0,
    50.0,
    100.0,
    250.0,
    500.0,
    1000.0,
    2500.0,
    5000.0,
)


def _escape_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _format_labels(labels: dict[str, str]) -> str:
    if not labels:
        return ""
    pairs = [f'{k}="{_escape_label(str(v))}"' for k, v in sorted(labels.items())]
    return "{" + ",".join(pairs) + "}"


class MetricsRegistry:
    """In-process Prometheus metrics collector for RelayShield.

    Exposes:
      - ``relayshield_requests_total`` (counter, labeled by method/status/outcome)
      - ``relayshield_blocked_total`` (counter, labeled by reason)
      - ``relayshield_active_bans`` (gauge)
      - ``relayshield_upstream_latency_ms`` (histogram)
    """

    def __init__(
        self,
        latency_buckets_ms: tuple[float, ...] = DEFAULT_LATENCY_BUCKETS_MS,
        active_bans_provider: Callable[[], int] | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._buckets = tuple(sorted(latency_buckets_ms))
        self._active_bans_provider = active_bans_provider

        self._requests_total: dict[tuple[str, str, str], int] = defaultdict(int)
        self._blocked_total: dict[str, int] = defaultdict(int)
        self._active_bans: int = 0

        self._latency_bucket_counts: dict[float, int] = {b: 0 for b in self._buckets}
        self._latency_count: int = 0
        self._latency_sum_ms: float = 0.0

    def set_active_bans_provider(self, provider: Callable[[], int]) -> None:
        with self._lock:
            self._active_bans_provider = provider

    def record_request(self, method: str, status: int, outcome: str) -> None:
        """Increment total processed requests counter."""
        key = (method.upper(), str(status), outcome)
        with self._lock:
            self._requests_total[key] += 1

    def record_blocked(self, reason: str) -> None:
        """Increment blocked requests counter by blocking reason."""
        with self._lock:
            self._blocked_total[reason] += 1

    def set_active_bans(self, count: int) -> None:
        """Explicitly set the active bans gauge."""
        with self._lock:
            self._active_bans = max(0, int(count))

    def observe_upstream_latency_ms(self, latency_ms: float) -> None:
        """Record an upstream request latency sample in milliseconds."""
        sample = max(0.0, float(latency_ms))
        with self._lock:
            self._latency_count += 1
            self._latency_sum_ms += sample
            for bound in self._buckets:
                if sample <= bound:
                    self._latency_bucket_counts[bound] += 1

    def _current_active_bans_locked(self) -> int:
        if self._active_bans_provider is not None:
            return max(0, int(self._active_bans_provider()))
        return self._active_bans

    def snapshot(self) -> dict[str, object]:
        """Return a structured JSON-friendly snapshot of current metrics."""
        with self._lock:
            avg_ms = (
                round(self._latency_sum_ms / self._latency_count, 3)
                if self._latency_count > 0
                else 0.0
            )
            return {
                "requests_total": sum(self._requests_total.values()),
                "requests_by_label": {
                    f"{method}:{status}:{outcome}": count
                    for (method, status, outcome), count in sorted(self._requests_total.items())
                },
                "blocked_total": sum(self._blocked_total.values()),
                "blocked_by_reason": dict(sorted(self._blocked_total.items())),
                "active_bans": self._current_active_bans_locked(),
                "upstream_latency_ms": {
                    "count": self._latency_count,
                    "sum": round(self._latency_sum_ms, 3),
                    "avg": avg_ms,
                },
            }

    def render_prometheus(self) -> str:
        """Render all metrics in Prometheus text exposition format 0.0.4."""
        lines: list[str] = []
        with self._lock:
            lines.append(
                "# HELP relayshield_requests_total Total HTTP requests processed by RelayShield."
            )
            lines.append("# TYPE relayshield_requests_total counter")
            for (method, status, outcome), count in sorted(self._requests_total.items()):
                labels = _format_labels(
                    {"method": method, "status": status, "outcome": outcome}
                )
                lines.append(f"relayshield_requests_total{labels} {count}")

            lines.append("")
            lines.append(
                "# HELP relayshield_blocked_total Total requests blocked by RelayShield security controls."
            )
            lines.append("# TYPE relayshield_blocked_total counter")
            for reason, count in sorted(self._blocked_total.items()):
                labels = _format_labels({"reason": reason})
                lines.append(f"relayshield_blocked_total{labels} {count}")

            lines.append("")
            lines.append(
                "# HELP relayshield_active_bans Current number of actively banned client IP addresses."
            )
            lines.append("# TYPE relayshield_active_bans gauge")
            lines.append(f"relayshield_active_bans {self._current_active_bans_locked()}")

            lines.append("")
            lines.append(
                "# HELP relayshield_upstream_latency_ms Upstream forwarding latency in milliseconds."
            )
            lines.append("# TYPE relayshield_upstream_latency_ms histogram")
            for bound in self._buckets:
                bound_str = f"{bound:g}"
                lines.append(
                    f'relayshield_upstream_latency_ms_bucket{{le="{bound_str}"}} '
                    f"{self._latency_bucket_counts[bound]}"
                )
            lines.append(
                f'relayshield_upstream_latency_ms_bucket{{le="+Inf"}} {self._latency_count}'
            )
            lines.append(f"relayshield_upstream_latency_ms_sum {self._latency_sum_ms:.3f}")
            lines.append(f"relayshield_upstream_latency_ms_count {self._latency_count}")

        return "\n".join(lines) + "\n"
