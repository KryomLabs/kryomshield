"""Phase 7 platform tests: 24-screen registry, search/notifications
tenant isolation, billing honesty, RBAC.

The Phase 7 platform *shell* (platform.html/css/js) was deleted
2026-12-02; the console is the single frontend. Its URLs redirect.
The platform *backend* (screens/search/billing/notifications APIs)
is unchanged and stays pinned.
"""
from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import database, security
from app.platform_api import SCREENS


@pytest.fixture()
def client(tmp_path: Path, monkeypatch) -> TestClient:
    monkeypatch.delenv("AGENTSHIELD_API_KEY", raising=False)
    monkeypatch.delenv("KRYOMSHIELD_API_KEY", raising=False)
    monkeypatch.setenv("AGENTSHIELD_ENV", "test")
    security.reset_rate_limiter()
    database.configure_database(tmp_path / "api.db")
    database.initialize_database()
    from app.main import app
    yield TestClient(app)
    database.configure_database(None)
    security.reset_rate_limiter()


def _user(client: TestClient, email: str) -> tuple[str, str]:
    client.post("/api/enterprise/auth/register",
                json={"email": email, "password": "correct horse battery"})
    token = client.post("/api/enterprise/auth/login",
                        json={"email": email,
                              "password": "correct horse battery"}).json()["token"]
    h = {"X-Session-Token": token}
    tenant = client.post("/api/enterprise/tenants", json={"name": "Acme"},
                         headers=h).json()["tenant_id"]
    return token, tenant


def test_screen_registry_has_24_screens() -> None:
    assert len(SCREENS) == 24
    assert [s["id"] for s in SCREENS] == [f"{i:02d}" for i in range(1, 25)]
    by_id = {s["id"]: s for s in SCREENS}
    assert by_id["17"]["status"] == "unavailable_external"
    assert by_id["21"]["status"] == "mapping_only"


def test_platform_shell_retired_redirects(client: TestClient) -> None:
    for url in ("/dashboard/platform", "/dashboard/platform.js",
                "/dashboard/platform.css"):
        response = client.get(url, follow_redirects=False)
        assert response.status_code == 302, url
        assert response.headers["location"] == "/dashboard/console", url
    shell = client.get("/dashboard/console")
    assert shell.status_code == 200
    assert 'id="side-nav"' in shell.text


def test_invalid_expired_and_multi_tenant_auth(client: TestClient) -> None:
    token, tenant_a = _user(client, "carol@example.com")
    h_a = {"X-Session-Token": token, "X-Tenant-Id": tenant_a}
    # invalid credentials: no session is created
    bad = client.post("/api/enterprise/auth/login",
                      json={"email": "carol@example.com",
                            "password": "wrong wrong wrong"})
    assert bad.status_code == 401
    # missing/expired (bogus) session never yields protected data
    bogus = {"X-Session-Token": "not-a-session", "X-Tenant-Id": tenant_a}
    assert client.get("/api/twin/overview", headers=bogus).status_code == 401
    assert client.get("/api/platform/search", headers=bogus).status_code in (401, 403)
    assert client.get("/api/twin/overview").status_code == 401
    # second tenant for the same user; switcher data comes from /me
    tenant_b = client.post("/api/enterprise/tenants", json={"name": "Beta"},
                           headers={"X-Session-Token": token}).json()["tenant_id"]
    me = client.get("/api/enterprise/me",
                    headers={"X-Session-Token": token}).json()
    assert {t["tenant_id"] for t in me["tenants"]} == {tenant_a, tenant_b}
    # cross-tenant: tenant_a data invisible under tenant_b context
    client.post("/api/twin/assets", headers=h_a, json={"asset": {
        "asset_id": "only-a", "tenant_id": tenant_a, "kind": "asset",
        "name": "only-in-a"}})
    h_b = {"X-Session-Token": token, "X-Tenant-Id": tenant_b}
    found_b = client.get("/api/platform/search", headers=h_b,
                         params={"q": "only-in-a"})
    assert found_b.json()["total"] == 0
    found_a = client.get("/api/platform/search", headers=h_a,
                         params={"q": "only-in-a"})
    assert found_a.json()["total"] == 1


def test_platform_api_rbac_search_billing(client: TestClient) -> None:
    assert client.get("/api/platform/screens").status_code == 401
    token, tenant = _user(client, "alice@example.com")
    h = {"X-Session-Token": token, "X-Tenant-Id": tenant}
    screens = client.get("/api/platform/screens",
                         headers={"X-Session-Token": token})
    assert screens.status_code == 200 and screens.json()["total"] == 24
    created = client.post("/api/twin/assets", headers=h, json={"asset": {
        "asset_id": "a1", "tenant_id": tenant, "kind": "ai_agent",
        "name": "searchable-agent"}})
    assert created.status_code == 200
    found = client.get("/api/platform/search", headers=h,
                       params={"q": "searchable"})
    assert found.json()["total"] >= 1
    other = client.get("/api/platform/search",
                       headers={"X-Session-Token": token,
                                "X-Tenant-Id": "other"}, params={"q": "x"})
    assert other.status_code == 403
    plans = client.get("/api/platform/billing/plans",
                       headers={"X-Session-Token": token}).json()
    assert plans["payment"] == "NOT_IMPLEMENTED"
    sub = client.get("/api/platform/billing/subscription", headers=h).json()
    assert sub["invoices"] == [] and sub["payment"] == "NOT_IMPLEMENTED"
    notes = client.get("/api/platform/notifications", headers=h)
    assert notes.status_code == 200
