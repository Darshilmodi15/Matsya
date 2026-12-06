"""Rate limiter with optional shared Redis backing, progressive backoff, and thread-safe in-memory fallback."""
from collections import OrderedDict, deque
import ipaddress
import logging
import math
import os
import threading
import time
from typing import Any, Optional, Sequence
from fastapi import HTTPException, Request, status

from app.services.redis_utils import normalize_redis_url

logger = logging.getLogger(__name__)

DEFAULT_BACKOFF_STEPS: tuple[int, ...] = (2, 5, 15, 60, 300)


def _valid_ip(candidate: str) -> Optional[str]:
    text = candidate.strip()
    if not text:
        return None
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def get_client_ip(request: Request) -> str:
    """Resolve the real client IP from Cloudflare/proxy headers or socket peer."""
    cf_ip = request.headers.get("cf-connecting-ip")
    if cf_ip:
        valid = _valid_ip(cf_ip)
        if valid:
            return valid
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        for part in forwarded.split(","):
            valid = _valid_ip(part)
            if valid:
                return valid
    real_ip = request.headers.get("x-real-ip")
    if real_ip:
        valid = _valid_ip(real_ip)
        if valid:
            return valid
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


try:
    import redis
    REDIS_AVAILABLE = True
except ImportError:
    REDIS_AVAILABLE = False


class FixedWindowRateLimiter:
    """Shared fixed-window and progressive-backoff rate limiter (Redis with in-memory fallback)."""

    def __init__(self, max_keys: int = 5000, redis_url: Optional[str] = None):
        self._events: OrderedDict[tuple[str, str], deque[float]] = OrderedDict()
        # (scope, subject) -> (failure_count, window_expires_mono, blocked_until_mono)
        self._backoffs: OrderedDict[tuple[str, str], tuple[int, float, float]] = OrderedDict()
        self._max_keys = max_keys
        self._lock = threading.Lock()
        self._redis_client: Optional[Any] = None

        raw_url = redis_url if redis_url is not None else (os.getenv("REDIS_URL") or os.getenv("KEY_VALUE_URL") or "")
        target_url = normalize_redis_url(raw_url)
        if REDIS_AVAILABLE and target_url:
            try:
                client = redis.Redis.from_url(
                    target_url,
                    decode_responses=True,
                    socket_timeout=0.5,
                    socket_connect_timeout=0.5,
                )
                client.ping()
                self._redis_client = client
                logger.info("Connected rate limiter to shared Redis store.")
            except Exception as exc:
                logger.warning("Redis rate limiter unavailable (%s); using in-memory store.", type(exc).__name__)
                self._redis_client = None

    def check(self, scope: str, subject: str, limit: int, window_seconds: int = 60) -> None:
        if self._redis_client is not None:
            try:
                bucket = int(time.time() // max(1, window_seconds))
                rkey = f"orca:rl:{scope}:{subject}:{bucket}"
                pipe = self._redis_client.pipeline()
                pipe.incr(rkey, 1)
                pipe.expire(rkey, max(1, window_seconds) + 5)
                count, _ = pipe.execute()
                if int(count) > limit:
                    raise HTTPException(
                        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                        detail="Too many requests. Please retry later.",
                        headers={"Retry-After": str(max(1, window_seconds))},
                    )
                return
            except HTTPException:
                raise
            except Exception as exc:
                logger.warning("Redis rate-limit check failed (%s); falling back to memory.", type(exc).__name__)

        now = time.monotonic()
        key = (scope, subject)
        cutoff = now - window_seconds
        with self._lock:
            events = self._events.get(key)
            if events is None:
                events = deque()
                self._events[key] = events
            else:
                self._events.move_to_end(key)
            while events and events[0] <= cutoff:
                events.popleft()
            if len(events) >= limit:
                retry_after = max(1, int(math.ceil(events[0] + window_seconds - now)))
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Too many requests. Please retry later.",
                    headers={"Retry-After": str(retry_after)},
                )
            events.append(now)
            while len(self._events) > self._max_keys:
                self._events.popitem(last=False)

    def check_backoff(self, scope: str, subject: str) -> None:
        """Raise HTTP 429 with Retry-After if `(scope, subject)` is currently in a progressive cooldown."""
        if self._redis_client is not None:
            try:
                block_key = f"orca:rl:bo_until:{scope}:{subject}"
                ttl = self._redis_client.ttl(block_key)
                if isinstance(ttl, int) and ttl > 0:
                    raise HTTPException(
                        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                        detail=f"Too many failed attempts. Please wait {ttl} seconds and try again.",
                        headers={"Retry-After": str(ttl)},
                    )
                return
            except HTTPException:
                raise
            except Exception as exc:
                logger.warning("Redis backoff check failed (%s); falling back to memory.", type(exc).__name__)

        now = time.monotonic()
        key = (scope, subject)
        with self._lock:
            state = self._backoffs.get(key)
            if not state:
                return
            count, window_until, blocked_until = state
            if now >= window_until and now >= blocked_until:
                self._backoffs.pop(key, None)
                return
            if now < blocked_until:
                wait = max(1, int(math.ceil(blocked_until - now)))
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail=f"Too many failed attempts. Please wait {wait} seconds and try again.",
                    headers={"Retry-After": str(wait)},
                )

    def record_backoff_failure(
        self,
        scope: str,
        subject: str,
        *,
        free_attempts: int = 3,
        steps: Sequence[int] = DEFAULT_BACKOFF_STEPS,
        window_seconds: int = 900,
    ) -> int:
        """Record a failure and compute progressive cooldown seconds (0 if within free_attempts)."""
        effective_steps = tuple(steps) or DEFAULT_BACKOFF_STEPS
        if self._redis_client is not None:
            try:
                cnt_key = f"orca:rl:bo_cnt:{scope}:{subject}"
                block_key = f"orca:rl:bo_until:{scope}:{subject}"
                pipe = self._redis_client.pipeline()
                pipe.incr(cnt_key, 1)
                pipe.expire(cnt_key, max(1, window_seconds))
                failures, _ = pipe.execute()
                failures_int = int(failures)
                if failures_int > free_attempts:
                    idx = min(failures_int - free_attempts - 1, len(effective_steps) - 1)
                    delay = max(1, int(effective_steps[idx]))
                    self._redis_client.setex(block_key, delay, "1")
                    return delay
                return 0
            except Exception as exc:
                logger.warning("Redis backoff record failed (%s); falling back to memory.", type(exc).__name__)

        now = time.monotonic()
        key = (scope, subject)
        with self._lock:
            state = self._backoffs.get(key)
            if state is None or now >= state[1]:
                failures = 1
            else:
                failures = state[0] + 1
                self._backoffs.move_to_end(key)

            delay = 0
            blocked_until = 0.0
            if failures > free_attempts:
                idx = min(failures - free_attempts - 1, len(effective_steps) - 1)
                delay = max(1, int(effective_steps[idx]))
                blocked_until = now + delay

            self._backoffs[key] = (failures, now + max(1, window_seconds), blocked_until)
            while len(self._backoffs) > self._max_keys:
                self._backoffs.popitem(last=False)
            return delay

    def backoff_failure_count(self, scope: str, subject: str) -> int:
        """Return recent failure count recorded for `(scope, subject)`."""
        if self._redis_client is not None:
            try:
                raw = self._redis_client.get(f"orca:rl:bo_cnt:{scope}:{subject}")
                return int(raw) if raw is not None else 0
            except Exception:
                pass

        now = time.monotonic()
        with self._lock:
            state = self._backoffs.get((scope, subject))
            if not state or now >= state[1]:
                return 0
            return state[0]

    def reset_backoff(self, scope: str, subject: str) -> None:
        """Clear progressive backoff state for `(scope, subject)` (e.g. after successful login)."""
        with self._lock:
            self._backoffs.pop((scope, subject), None)
        if self._redis_client is not None:
            try:
                self._redis_client.delete(
                    f"orca:rl:bo_cnt:{scope}:{subject}",
                    f"orca:rl:bo_until:{scope}:{subject}",
                )
            except Exception as exc:
                logger.warning("Redis backoff reset skipped: %s", type(exc).__name__)

    def clear(self) -> None:
        with self._lock:
            self._events.clear()
            self._backoffs.clear()
        if self._redis_client is not None:
            try:
                for k in self._redis_client.scan_iter(match="orca:rl:*", count=500):
                    self._redis_client.delete(k)
            except Exception as exc:
                logger.warning("Redis rate-limit clear skipped: %s", type(exc).__name__)


rate_limiter = FixedWindowRateLimiter()
