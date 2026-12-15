"""Process-local login abuse protection.

Keys use only the connecting socket address; forwarded headers are not trusted.
This is a defense-in-depth control, not a substitute for a shared production
rate limiter when running multiple workers or instances.
"""
import threading
import time
from collections import deque


class LoginAttemptLimiter:
    def __init__(self, attempts: int = 5, window_seconds: int = 900):
        self.attempts = attempts
        self.window_seconds = window_seconds
        self._failures: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def _active(self, client_key: str, now: float) -> deque[float]:
        failures = self._failures.setdefault(client_key, deque())
        cutoff = now - self.window_seconds
        while failures and failures[0] <= cutoff:
            failures.popleft()
        if not failures:
            self._failures.pop(client_key, None)
            return deque()
        return failures

    def retry_after(self, client_key: str) -> int:
        now = time.monotonic()
        with self._lock:
            failures = self._active(client_key, now)
            if len(failures) < self.attempts:
                return 0
            return max(1, int(self.window_seconds - (now - failures[0]) + 0.999))

    def record_failure(self, client_key: str) -> None:
        now = time.monotonic()
        with self._lock:
            failures = self._active(client_key, now)
            failures.append(now)

    def reset(self, client_key: str) -> None:
        with self._lock:
            self._failures.pop(client_key, None)
