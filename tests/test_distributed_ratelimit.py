"""Distributed rate-limiter tests (Gap 2a).

Proves multi-worker semantics without a live Redis server: two
limiter instances over one shared fake backend enforce one quota
(exactly what two workers over one Redis would see). Also proves
the honest fallbacks (no URL, unreachable URL, client errors) and
the atomic Lua path with its INCR+EXPIRE fallback.
"""

import os
import time

import pytest

from app import security
from app.enterprise.ratelimit import DistributedRateLimiter, limiter_health


class FakeRedis:
    """Minimal shared-state Redis double (incr/expire/eval/ping)."""

    def __init__(self, store=None):
        self.store = store if store is not None else {}
        self.expiries = {}
        self.eval_calls = 0

    def _purge(self, key):
        if key in self.expiries and self.expiries[key] <= time.monotonic():
            self.store.pop(key, None)
            self.expiries.pop(key, None)

    def incr(self, key):
        self._purge(key)
        self.store[key] = int(self.store.get(key, 0)) + 1
        return self.store[key]

    def expire(self, key, seconds):
        self.expiries[key] = time.monotonic() + seconds
        return True

    def eval(self, script, numkeys, key, ttl):
        self.eval_calls += 1
        count = self.incr(key)
        if count == 1:
            self.expire(key, int(ttl))
        return count

    def ping(self):
        return True


class FakeNoEval(FakeRedis):
    """Backend without Lua support (forces the INCR+EXPIRE fallback)."""

    def eval(self, script, numkeys, key, ttl):
        raise RuntimeError("NOSCRIPT")


class FakeBroken:
    """Backend that fails every command (forces local fallback)."""

    def incr(self, key):
        raise ConnectionError("down")

    def expire(self, key, seconds):
        raise ConnectionError("down")

    def eval(self, *args):
        raise ConnectionError("down")

    def ping(self):
        raise ConnectionError("down")


@pytest.fixture(autouse=True)
def small_quota(monkeypatch):
    """Three requests per minute; memory store cleared per test."""
    monkeypatch.setenv("AGENTSHIELD_RATE_LIMIT_REQUESTS", "3")
    monkeypatch.setenv("AGENTSHIELD_RATE_LIMIT_WINDOW_SECONDS", "60")
    monkeypatch.delenv("REDIS_URL", raising=False)
    security.reset_rate_limiter()
    yield
    security.reset_rate_limiter()


def test_two_limiters_share_one_quota_like_two_workers():
    """Two instances over one backend enforce a single quota of 3."""
    shared = {}
    worker_a = DistributedRateLimiter(FakeRedis(shared))
    worker_b = DistributedRateLimiter(FakeRedis(shared))
    assert worker_a.mode == "redis"
    assert worker_a.check("tenant-x") is True
    assert worker_a.check("tenant-x") is True
    assert worker_b.check("tenant-x") is True
    assert worker_b.check("tenant-x") is False
    assert worker_a.check("tenant-x") is False
    assert worker_b.check("other-tenant") is True


def test_lua_path_is_used_when_available():
    fake = FakeRedis()
    limiter = DistributedRateLimiter(fake)
    assert limiter.check("a") is True
    assert fake.eval_calls == 1


def test_incr_fallback_when_lua_missing():
    fake = FakeNoEval()
    limiter = DistributedRateLimiter(fake)
    assert [limiter.check("a") for _ in range(3)] == [True, True, True]
    assert limiter.check("a") is False


def test_broken_client_falls_back_to_memory():
    limiter = DistributedRateLimiter(FakeBroken())
    assert limiter.mode == "redis"
    assert [limiter.check("a") for _ in range(3)] == [True, True, True]
    assert limiter.check("a") is False


def test_from_env_without_url_is_memory_dev_only():
    limiter = DistributedRateLimiter.from_env()
    assert limiter.mode == "memory-dev-only"
    assert [limiter.check("a") for _ in range(3)] == [True, True, True]
    assert limiter.check("a") is False


def test_from_env_unreachable_url_falls_back_loudly(monkeypatch):
    monkeypatch.setenv("REDIS_URL", "redis://localhost:6390/0")
    limiter = DistributedRateLimiter.from_env()
    assert limiter.mode == "memory-dev-only"
    assert limiter.check("a") is True


def test_limiter_health_reports_real_mode():
    assert limiter_health(DistributedRateLimiter(None)) == {
        "mode": "memory-dev-only",
        "distributed": False,
        "note": "development only: single-process in-memory",
    }
    healthy = limiter_health(DistributedRateLimiter(FakeRedis()))
    assert healthy["mode"] == "redis"
    assert healthy["distributed"] is True


def test_health_reports_limiter_mode():
    from fastapi.testclient import TestClient

    from app.main import app

    payload = TestClient(app).get("/health").json()
    assert payload["rate_limit_mode"] == "memory-dev-only"


def test_requests_served_when_redis_unreachable(monkeypatch, tmp_path):
    """Fail-open: unreachable REDIS_URL never breaks the API."""
    import os as _os

    from fastapi.testclient import TestClient

    from app import database, settings
    from app.main import app

    monkeypatch.setenv("REDIS_URL", "redis://localhost:6390/0")
    snapshot = dict(_os.environ)
    settings.set_env_path(tmp_path / ".env")
    settings.reset_selection()
    database.configure_database(tmp_path / "test_ratelimit_failopen.db")
    database.initialize_database()
    try:
        response = TestClient(app).post("/scans", json={"scan_id": "rl-1"})
        assert response.status_code == 201
    finally:
        database.configure_database(None)
        settings.set_env_path(None)
        settings.reset_selection()
        _os.environ.clear()
        _os.environ.update(snapshot)
