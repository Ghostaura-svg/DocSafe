"""Lightweight thread-safe in-memory sliding-window rate limiter for auth endpoints.

Note: In-memory state is per-process. For multi-worker or multi-instance production
deployments, enforce rate limits at a reverse proxy or use a shared store.
"""

from collections import defaultdict, deque
import math
import threading
import time

from fastapi import HTTPException, status


class SlidingWindowRateLimiter:
    """Thread-safe sliding-window rate limiter keyed by arbitrary string identifiers."""

    def __init__(self, time_fn=time.monotonic) -> None:
        self._time_fn = time_fn
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = defaultdict(deque)

    def _prune(self, bucket: deque[float], now: float, window_seconds: int) -> None:
        cutoff = now - window_seconds
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

    def check_limit(self, key: str, *, limit: int, window_seconds: int) -> None:
        """Raise HTTP 429 if `key` already reached `limit` events inside `window_seconds`."""
        if limit <= 0 or window_seconds <= 0:
            return
        now = self._time_fn()
        with self._lock:
            bucket = self._buckets[key]
            self._prune(bucket, now, window_seconds)
            if len(bucket) >= limit:
                retry_after = max(1, math.ceil(window_seconds - (now - bucket[0])))
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Too many authentication attempts. Please try again later.",
                    headers={"Retry-After": str(retry_after)},
                )

    def record_hit(self, key: str, *, limit: int, window_seconds: int) -> None:
        """Record an event and raise HTTP 429 if the window limit is exceeded."""
        if limit <= 0 or window_seconds <= 0:
            return
        now = self._time_fn()
        with self._lock:
            bucket = self._buckets[key]
            self._prune(bucket, now, window_seconds)
            if len(bucket) >= limit:
                retry_after = max(1, math.ceil(window_seconds - (now - bucket[0])))
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Too many authentication attempts. Please try again later.",
                    headers={"Retry-After": str(retry_after)},
                )
            bucket.append(now)

    def reset_key(self, key: str) -> None:
        """Clear recorded hits for a single key (e.g., after successful login)."""
        with self._lock:
            self._buckets.pop(key, None)

    def clear(self) -> None:
        """Reset all rate-limit buckets (used by automated tests)."""
        with self._lock:
            self._buckets.clear()


auth_rate_limiter = SlidingWindowRateLimiter()
