import threading
import time
from collections import defaultdict, deque


class LoginLimiter:
    """Small in-memory limiter: blocks a (client, email) pair after
    too many failed logins. Use Redis if you run several backend copies."""

    def __init__(self, max_failures: int = 5, window_seconds: int = 300):
        self.max_failures = max_failures
        self.window = window_seconds
        self._failures: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def _purge(self, key: str) -> None:
        cutoff = time.monotonic() - self.window
        q = self._failures[key]
        while q and q[0] < cutoff:
            q.popleft()

    def is_blocked(self, key: str) -> bool:
        with self._lock:
            self._purge(key)
            return len(self._failures[key]) >= self.max_failures

    def record_failure(self, key: str) -> None:
        with self._lock:
            self._purge(key)
            self._failures[key].append(time.monotonic())

    def clear(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)

    def reset(self) -> None:
        with self._lock:
            self._failures.clear()


login_limiter = LoginLimiter()
