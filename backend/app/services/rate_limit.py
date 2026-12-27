"""In-memory sliding-window rate limiter (single-instance MVP; v2 uses Redis)."""

import time
from collections import defaultdict, deque

from fastapi import HTTPException, status

_REQUEST_WINDOWS: dict[str, deque[float]] = defaultdict(deque)


def check_rate_limit(key: str, *, max_requests: int = 10, window_seconds: int = 60) -> None:
    """Enforce sliding-window rate limit per key; raises 429 when exceeded."""
    now = time.monotonic()
    bucket = _REQUEST_WINDOWS[key]
    cutoff = now - window_seconds
    while bucket and bucket[0] < cutoff:
        bucket.popleft()
    if len(bucket) >= max_requests:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"RATE_LIMIT_EXCEEDED: Max {max_requests} requests per {window_seconds}s",
        )
    bucket.append(now)


def reset_rate_limits() -> None:
    """Clear in-memory rate-limit buckets (used in tests)."""
    _REQUEST_WINDOWS.clear()
