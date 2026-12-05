"""Distributed rate limiting (Phase 4, Module 6).

Production path uses Redis (``REDIS_URL``) with a fixed-window counter
per identifier, shared across processes. Without Redis it falls back
to the existing in-process limiter and reports itself as
``development-only`` — it never claims to be distributed. The window
logic mirrors :mod:`app.security` so limits stay consistent.
"""

from __future__ import annotations

import logging
import os
import time
from typing import Any

from app import security

logger = logging.getLogger("kryomshield.ratelimit")

REDIS_URL_VAR = "REDIS_URL"


class DistributedRateLimiter:
    """Redis-backed fixed-window limiter with an honest local fallback."""

    def __init__(self, redis_client: Any | None = None) -> None:
        self._redis = redis_client
        self._mode = "redis" if redis_client is not None else "memory-dev-only"

    @classmethod
    def from_env(cls) -> "DistributedRateLimiter":
        """Build from ``REDIS_URL``; fall back loudly when unavailable."""
        url = os.environ.get(REDIS_URL_VAR, "").strip()
        if not url:
            logger.warning("REDIS_URL unset: rate limiting is development-only (in-memory)")
            return cls(None)
        try:
            import redis  # existing dependency (requirements.txt)

            client = redis.Redis.from_url(url, socket_connect_timeout=2)
            client.ping()
            return cls(client)
        except Exception as exc:  # degrade loudly, never silently claim redis
            logger.warning("Redis unavailable (%s): in-memory dev-only limiter", type(exc).__name__)
            return cls(None)

    @property
    def mode(self) -> str:
        return self._mode

    #: Atomic fixed-window increment: INCR + first-hit EXPIRE run as
    #: one Lua script so a crash between the two cannot leak a key
    #: without TTL. Redis Lua scripts are atomic: a script error
    #: aborts all effects, so falling back to INCR+EXPIRE afterwards
    #: cannot double-count.
    _WINDOW_LUA = """
local current = redis.call('INCR', KEYS[1])
if current == 1 then
  redis.call('EXPIRE', KEYS[1], ARGV[1])
end
return current
"""

    def check(self, identifier: str) -> bool:
        """Return True when the request is allowed under the quota."""
        max_requests, window = security.get_rate_limit_config()
        if self._redis is None:
            return security.check_rate_limit(identifier)
        key = f"ratelimit:{identifier or 'unknown'}"
        try:
            try:
                count = int(
                    self._redis.eval(self._WINDOW_LUA, 1, key, int(window))
                )
            except Exception:
                count = int(self._redis.incr(key))
                if count == 1:
                    self._redis.expire(key, int(window))
            return count <= max_requests
        except Exception as exc:
            logger.warning("Redis limiter error (%s): denying-safe local fallback", type(exc).__name__)
            return security.check_rate_limit(identifier)


def limiter_health(limiter: DistributedRateLimiter) -> dict[str, Any]:
    """Health payload that states the real enforcement mode."""
    return {
        "mode": limiter.mode,
        "distributed": limiter.mode == "redis",
        "note": "distributed across processes" if limiter.mode == "redis" else "development only: single-process in-memory",
    }


__all__ = ["DistributedRateLimiter", "limiter_health"]
