"""In-memory sliding-window rate limiter for login endpoints (anti-brute-force)."""

from __future__ import annotations

import math
import threading
import time
from collections import deque
from dataclasses import dataclass


@dataclass(frozen=True)
class RateLimitResult:
    """Outcome of a rate-limit evaluation."""

    allowed: bool
    retry_after_seconds: int = 0
    remaining: int = 0


class SlidingWindowRateLimiter:
    """Thread-safe sliding window rate limiter keyed by client IP or IP+username."""

    def __init__(self, max_attempts: int, window_seconds: int) -> None:
        self._max_attempts = max_attempts
        self._window_seconds = window_seconds
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    def check_and_consume(self, key: str, *, now_monotonic: float | None = None) -> RateLimitResult:
        """Record an attempt if below threshold; otherwise return retry-after seconds."""
        now = time.monotonic() if now_monotonic is None else now_monotonic
        cutoff = now - self._window_seconds

        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                bucket = deque()
                self._buckets[key] = bucket

            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= self._max_attempts:
                retry_after = max(1, math.ceil(bucket[0] + self._window_seconds - now))
                return RateLimitResult(allowed=False, retry_after_seconds=retry_after, remaining=0)

            bucket.append(now)
            remaining = max(0, self._max_attempts - len(bucket))
            return RateLimitResult(allowed=True, retry_after_seconds=0, remaining=remaining)

    def reset(self, key: str | None = None) -> None:
        """Clear rate-limit buckets (used in tests or explicit admin reset)."""
        with self._lock:
            if key is None:
                self._buckets.clear()
            else:
                self._buckets.pop(key, None)
