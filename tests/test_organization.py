"""Organization foundation tests: profile, ownership, onboarding,
plan catalog/entitlements, subscription honesty, integration states,
tenant isolation, secret-safe profile validation."""
from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import database, security
from app.organization import (PLAN_CATALOG, CompanyProfile, OrgStore,
                              check_entitlement)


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


def _user(client: TestClient, email: str, org: str = "Acme"):
    client.post("/api/enterprise/auth/register",
                json={"email": email, "password": "correct horse battery"})
    token = client.post("/api/enterprise/auth/login",
                        json={"email": email,
                              "password": "correct horse battery"}).json()["token"]
    h = {"X-Session-Token": token}
    tenant = client.post("/api/enterprise/tenants", json={"name": org},
                         headers=h).json()["tenant_id"]
    return {**h, "X-Tenant-Id": tenant}, tenant


def test_plan_catalog_prices_unset_and_entitlements() -> None:
    assert set(PLAN_CATALOG) == {"pro", "pro_max", "pro_ultra"}
    for plan in PLAN_CATALOG.values():
        assert plan["price"] is None
        assert "assets" in plan["entitlements"]
    assert PLAN_CATALOG["pro"]["entitlements"]["assets"] < \
        PLAN_CATALOG["pro_ultra"]["entitlements"]["assets"]


def test_profile_onboarding_plan_and_isolation(client: TestClient) -> None:
    h, tenant = _user(client, "owner@example.com")
    empty = client.get("/api/platform/org/profile", headers=h).json()
    assert empty["state"] == "NO DATA / NOT CONNECTED"
    saved = client.put("/api/platform/org/profile", headers=h, json={"profile": {
        "tenant_id": tenant, "legal_name": "Acme Ltd", "display_name": "Acme",
        "industry": "fintech", "country": "IN",
        "security_contact_email": "sec@example.com"}})
    assert saved.status_code == 200 and saved.json()["complete"] is True
    onb = client.get("/api/platform/org/onboarding", headers=h).json()
    assert onb["steps"]["3_company_profile"] is True
    # Invitations exist now (Phase 5): fresh tenant = no invites, one member.
    assert onb["steps"]["4_invite_team"] is False
    plan = client.post("/api/platform/org/plan", headers=h,
                       json={"plan_id": "pro_max"})
    assert plan.status_code == 200
    assert plan.json()["status"] == "not_subscribed_payments_not_configured"
    sub = client.get("/api/platform/billing/subscription", headers=h).json()
    assert sub["plan_id"] == "pro_max" and sub["invoices"] == []
    assert sub["payment_display"] == "PAYMENTS NOT CONFIGURED"
    ent = client.get("/api/platform/org/entitlement", headers=h,
                     params={"feature": "assets", "count": 99999}).json()
    assert ent["allowed"] is False
    ints = client.get("/api/platform/integrations", headers=h).json()
    states = {c["kind"]: c["state"] for c in ints["integrations"]}
    assert states["kubernetes"] == "UNAVAILABLE"
    assert states["local_twin"] in ("NOT CONNECTED", "CONNECTED")
    # cross-tenant: another user/tenant sees no profile
    h2, _t2 = _user(client, "other@example.com", "Other")
    assert client.get("/api/platform/org/profile", headers=h2).json()["profile"] is None
    denied = client.put("/api/platform/org/profile", headers=h2, json={"profile": {
        "tenant_id": tenant, "legal_name": "Hijack"}})
    assert denied.status_code == 403


def test_profile_rejects_unsafe_url() -> None:
    with pytest.raises(Exception):
        CompanyProfile(tenant_id="t", website="javascript:alert(1)")


def test_entitlement_unknown_feature_denied(tmp_path: Path) -> None:
    store = OrgStore(tmp_path / "o.db")
    store.initialize()
    assert check_entitlement(store, "t1", "nope")["allowed"] is False
    assert check_entitlement(store, "t1", "assets", 50)["allowed"] is True
    assert check_entitlement(store, "t1", "assets", 100)["allowed"] is False


def test_attack_lab_gated_to_pro_max_and_above(client: TestClient) -> None:
    """Task 4: Attack Simulation Lab needs pro_max+ (server verdict)."""
    headers, _tenant = _user(client, "lab-owner@example.com")
    denied = client.get("/api/platform/org/entitlement", headers=headers,
                        params={"feature": "attack_lab"}).json()
    assert denied == {"allowed": False, "feature": "attack_lab", "limit": False}
    client.post("/api/platform/org/plan", headers=headers,
                json={"plan_id": "pro_max"})
    allowed = client.get("/api/platform/org/entitlement", headers=headers,
                         params={"feature": "attack_lab"}).json()
    assert allowed["allowed"] is True


def test_upgrade_request_logged_without_plan_change(client: TestClient) -> None:
    """Task 4: Request Upgrade logs; plan + payment stay untouched."""
    headers, tenant = _user(client, "up-owner@example.com")
    before = client.get("/api/platform/billing/subscription",
                        headers=headers).json()
    assert before["plan_id"] == "pro"
    logged = client.post("/api/platform/billing/upgrade-request",
                         headers=headers,
                         json={"plan_id": "pro_ultra"}).json()
    assert logged["tenant_id"] == tenant
    assert logged["plan_id"] == "pro_ultra"
    assert logged["status"] == "requested"
    assert logged["payment"] == "NOT_IMPLEMENTED"
    assert logged["request_id"]
    listed = client.get("/api/platform/billing/upgrade-requests",
                        headers=headers).json()
    assert [r["plan_id"] for r in listed["requests"]] == ["pro_ultra"]
    after = client.get("/api/platform/billing/subscription",
                       headers=headers).json()
    assert after["plan_id"] == "pro"
    assert after["payment"] == "NOT_IMPLEMENTED"
    bad = client.post("/api/platform/billing/upgrade-request",
                      headers=headers, json={"plan_id": "diamond"})
    assert bad.status_code == 400
    # cross-tenant isolation: another tenant sees none of these
    headers2, _t2 = _user(client, "up-other@example.com", "Other")
    assert client.get("/api/platform/billing/upgrade-requests",
                      headers=headers2).json()["requests"] == []
