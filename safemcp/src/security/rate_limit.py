from collections import defaultdict, deque
import math
import threading
import time

from src.utils.config import settings


class RateLimiter:
    """Thread-safe sliding-window per-client rate limiter."""

    def __init__(
        self,
        max_requests: int | None = None,
        window_seconds: int | None = None,
    ):
        self._max_requests = max_requests
        self._window_seconds = window_seconds
        self._events: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def _limits(self) -> tuple[int, int]:
        max_req = (
            self._max_requests
            if self._max_requests is not None
            else int(getattr(settings, "rate_limit_max_requests", 60))
        )
        window = (
            self._window_seconds
            if self._window_seconds is not None
            else int(getattr(settings, "rate_limit_window_seconds", 60))
        )
        return max(1, max_req), max(1, window)

    def check(self, client_id: str = "default") -> tuple[bool, int]:
        """Record a request if under limit; return (allowed, retry_after_seconds)."""
        key = client_id.strip() if isinstance(client_id, str) and client_id.strip() else "default"
        max_requests, window_seconds = self._limits()
        now = time.monotonic()
        cutoff = now - window_seconds

        with self._lock:
            timestamps = self._events[key]
            while timestamps and timestamps[0] <= cutoff:
                timestamps.popleft()

            if len(timestamps) >= max_requests:
                retry_after = max(1, math.ceil(timestamps[0] + window_seconds - now))
                return False, retry_after

            timestamps.append(now)
            return True, 0

    def reset(self) -> None:
        """Clear all recorded rate-limit state."""
        with self._lock:
            self._events.clear()


rate_limiter = RateLimiter()
