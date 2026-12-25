import threading
import time
from ipaddress import ip_address

from fastapi import HTTPException, Request

from app.core.config import get_settings
from app.core.redis import get_redis


class _Memory:
    def __init__(self) -> None:
        self._data: dict[str, tuple[int, float]] = {}
        self._lock = threading.Lock()

    def hit(self, key: str, window: int) -> int:
        now = time.time()
        with self._lock:
            if len(self._data) > 10_000:
                self._data = {k: v for k, v in self._data.items() if v[1] > now}
            count, expires = self._data.get(key, (0, now + window))
            if expires <= now:
                count, expires = 0, now + window
            self._data[key] = (count + 1, expires)
            return count + 1

    def clear(self) -> None:
        self._data.clear()


memory = _Memory()


def hit(name: str, identity: str, limit: int, window: int) -> None:
    """Fixed-window limiter, shared between processes when Redis is configured."""
    if not get_settings().rate_limit_enabled:
        return
    slot = int(time.time() // window)
    key = f"rl:{name}:{identity}:{slot}"
    if client := get_redis():
        pipe = client.pipeline()
        pipe.incr(key)
        pipe.expire(key, window)
        count = pipe.execute()[0]
    else:
        count = memory.hit(key, window)
    if count > limit:
        retry = int((slot + 1) * window - time.time()) + 1
        raise HTTPException(429, "Too many requests. Try again shortly.", headers={"Retry-After": str(retry)})


def client_ip(request: Request) -> str:
    if header := get_settings().client_ip_header:
        try:
            return str(ip_address(request.headers.get(header, "").strip()))
        except ValueError:
            pass
    # uvicorn resolves X-Forwarded-For only for proxies listed in FORWARDED_ALLOW_IPS.
    return request.client.host if request.client else "unknown"
