import redis
import base64
import os
import time
import threading
from ..config import REDIS_URL

class NonceStore:
    """
    Nonce persistence backed by Redis with a graceful in-memory fallback.

    The fallback is useful in unit tests or developer machines where Redis
    isn't running. TTL semantics are approximated in-memory.
    """

    def __init__(self):
        self.r = redis.from_url(REDIS_URL, decode_responses=True)
        # In-memory fallback store: key -> expiry_epoch_seconds
        self._mem = {}
        self._lock = threading.Lock()

    def _prune_expired(self, now: float) -> None:
        # Best-effort pruning to prevent unbounded growth in tests
        expired = [k for k, exp in self._mem.items() if exp <= now]
        for k in expired:
            self._mem.pop(k, None)

    def issue(self, route: str, client_ip: str, tls_id: str, ttl: int = 300) -> str:
        nonce = base64.b64encode(os.urandom(32)).decode()
        key = f"pch:{route}:{client_ip}:{tls_id}:{nonce}"
        try:
            # Prefer Redis if available
            self.r.set(key, "1", ex=ttl, nx=True)
        except (redis.exceptions.ConnectionError, redis.exceptions.TimeoutError):
            # Fallback to in-memory store
            now = time.time()
            with self._lock:
                self._prune_expired(now)
                # NX semantics are naturally satisfied due to random nonce uniqueness
                self._mem[key] = now + ttl
        return nonce

    def consume(self, route: str, client_ip: str, tls_id: str, nonce: str) -> bool:
        key = f"pch:{route}:{client_ip}:{tls_id}:{nonce}"
        try:
            with self.r.pipeline() as p:
                p.delete(key)
                deleted, = p.execute()
            return deleted == 1
        except (redis.exceptions.ConnectionError, redis.exceptions.TimeoutError):
            now = time.time()
            with self._lock:
                self._prune_expired(now)
                if key in self._mem and self._mem[key] > now:
                    self._mem.pop(key, None)
                    return True
                return False
