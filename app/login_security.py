"""Process-local login abuse protection with bounded in-memory state.

Keys use only the connecting socket address; forwarded headers are not trusted.
This is a defense-in-depth control, not a substitute for a shared production
rate limiter when running multiple workers or instances.
"""
import threading
import time
from collections import deque


class LoginAttemptLimiter:
    def __init__(
        self,
        attempts: int = 5,
        window_seconds: int = 900,
        max_clients: int = 10_000,
        cleanup_interval: int = 64,
    ):
        if attempts < 1 or window_seconds < 1 or max_clients < 1 or cleanup_interval < 1:
            raise ValueError("Limiter limits must be positive integers.")
        self.attempts = attempts
        self.window_seconds = window_seconds
        self.max_clients = max_clients
        self.cleanup_interval = cleanup_interval
        self._failures: dict[str, deque[float]] = {}
        self._lock = threading.Lock()
        self._operations = 0

    def _prune(self, now: float) -> None:
        cutoff = now - self.window_seconds
        for key, failures in list(self._failures.items()):
            while failures and failures[0] <= cutoff:
                failures.popleft()
            if not failures:
                self._failures.pop(key, None)

    def _periodic_cleanup(self, now: float) -> None:
        self._operations += 1
        if self._operations % self.cleanup_interval == 0:
            self._prune(now)

    def retry_after(self, client_key: str) -> int:
        now = time.monotonic()
        with self._lock:
            self._periodic_cleanup(now)
            failures = self._failures.get(client_key)
            if not failures:
                return 0
            cutoff = now - self.window_seconds
            while failures and failures[0] <= cutoff:
                failures.popleft()
            if not failures:
                self._failures.pop(client_key, None)
                return 0
            if len(failures) < self.attempts:
                return 0
            return max(1, int(self.window_seconds - (now - failures[0]) + 0.999))

    def record_failure(self, client_key: str) -> None:
        now = time.monotonic()
        with self._lock:
            self._periodic_cleanup(now)
            failures = self._failures.get(client_key)
            if failures is None:
                if len(self._failures) >= self.max_clients:
                    # Evict the least-recently-failed client to keep memory bounded.
                    oldest_key = min(
                        self._failures,
                        key=lambda key: self._failures[key][-1] if self._failures[key] else float("-inf"),
                    )
                    self._failures.pop(oldest_key, None)
                failures = self._failures.setdefault(client_key, deque())
            failures.append(now)

    def reset(self, client_key: str) -> None:
        with self._lock:
            self._failures.pop(client_key, None)
