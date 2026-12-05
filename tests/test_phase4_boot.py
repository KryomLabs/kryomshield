"""Phase 4.1 boot smoke tests (regression for the missing tiers module).

The application previously crashed on ``import app.main`` because
``app.export_api``, ``app.audit_log_api`` and ``app.threat_lab_page``
imported a tier module that did not exist, and ``GET /api/tiers`` was
absent while the dashboard fetched it. These tests pin the boot
contract: the app imports, tier gating resolves server-side, the
tier route serves, and core routes stay registered exactly once.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app import security, tiers
from app.main import app


@pytest.fixture()
def client(monkeypatch) -> TestClient:
    monkeypatch.delenv("AGENTSHIELD_API_KEY", raising=False)
    monkeypatch.delenv("KRYOMSHIELD_API_KEY", raising=False)
    monkeypatch.setenv("AGENTSHIELD_ENV", "test")
    monkeypatch.delenv("KRYOMSHIELD_TIER", raising=False)
    security.reset_rate_limiter()
    yield TestClient(app)
    security.reset_rate_limiter()


def _route_keys() -> set[tuple[str, str]]:
    keys: set[tuple[str, str]] = set()
    for route in app.routes:
        path = getattr(route, "path", None)
        methods = getattr(route, "methods", None) or set()
        if path:
            for method in methods:
                keys.add((str(method).upper(), path))
    return keys


def test_app_imports_with_tier_routes_registered_once() -> None:
    keys = _route_keys()
    assert ("GET", "/api/tiers") in keys
    assert ("GET", "/policies") in keys
    assert ("GET", "/health") in keys
    seen: list[tuple[str, str]] = []
    for route in app.routes:
        path = getattr(route, "path", None)
        methods = getattr(route, "methods", None) or set()
        if path:
            seen.extend((str(m).upper(), path) for m in methods)
    assert seen.count(("GET", "/api/tiers")) == 1
    assert seen.count(("GET", "/policies")) == 1


def test_tier_defaults_to_least_privilege(monkeypatch) -> None:
    monkeypatch.delenv("KRYOMSHIELD_TIER", raising=False)
    assert tiers.current_tier() == "startup"
    assert tiers.tier_has("startup", "export_reports") is False
    assert tiers.tier_has("enterprise", "export_reports") is True
    assert tiers.tier_has("enterprise", "unknown_feature") is False


def test_tier_env_selection_and_unknown_fallback(monkeypatch) -> None:
    monkeypatch.setenv("KRYOMSHIELD_TIER", "enterprise")
    assert tiers.current_tier() == "enterprise"
    assert tiers.tier_has(tiers.current_tier(), "audit_log_view") is True
    monkeypatch.setenv("KRYOMSHIELD_TIER", "bogus")
    assert tiers.current_tier() == "startup"


def test_tiers_endpoint_shape(client: TestClient) -> None:
    resp = client.get("/api/tiers")
    assert resp.status_code == 200
    data = resp.json()
    assert data["current"] == "startup"
    assert set(data["features"]["export_reports"]["tiers"]) == {
        "startup",
        "growth",
        "enterprise",
    }
    assert data["features"]["export_reports"]["tiers"]["enterprise"] is True
    assert data["features"]["export_reports"]["tiers"]["startup"] is False
