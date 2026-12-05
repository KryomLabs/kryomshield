"""Sales-lead API tests: public quote intake + admin-only inbox.

POST /api/leads validates strictly (lowercase detail errors) and
persists to the OrgStore sales_leads table; GET /api/leads needs a
session with users:manage (org admin) in the current tenant.
"""
from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import database, security
from app.organization import LEAD_PLANS, OrgStore


@pytest.fixture()
def client(tmp_path: Path, monkeypatch) -> TestClient:
    monkeypatch.delenv("AGENTSHIELD_API_KEY", raising=False)
    monkeypatch.delenv("KRYOMSHIELD_API_KEY", raising=False)
    monkeypatch.setenv("AGENTSHIELD_ENV", "test")
    security.reset_rate_limiter()
    database.configure_database(tmp_path / "leads.db")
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
    headers = {"X-Session-Token": token}
    tenant = client.post("/api/enterprise/tenants", json={"name": org},
                         headers=headers).json()["tenant_id"]
    return {**headers, "X-Tenant-Id": tenant}, tenant


def _lead(**over):
    body = {"name": "Asha Rao", "company": "Finlytics",
            "email": "asha@finlytics.in", "phone": "+91-98",
            "plan_id": "pro_max", "message": "Need a quote."}
    body.update(over)
    return body


def test_lead_plans_cover_price_sheet() -> None:
    assert set(LEAD_PLANS) == {
        "pro", "pro_max", "pro_ultra", "audit_single",
        "redteam_operation", "enterprise_yearly",
    }


def test_create_lead_public_201_and_persists(client: TestClient) -> None:
    response = client.post("/api/leads", json=_lead())
    assert response.status_code == 201
    data = response.json()
    assert data["lead_id"] and data["created_at"]
    assert data["plan_name"] == "Pro Max (Monthly)"
    assert data["payment"] == "DIRECT ONLY"
    assert "Direct Bank Transfer / Invoice" in data["note"]
    assert OrgStore().list_leads()[0]["email"] == "asha@finlytics.in"


def test_create_lead_rejects_bad_input(client: TestClient) -> None:
    bad_email = client.post("/api/leads", json=_lead(email="nope"))
    assert bad_email.status_code == 400
    assert "detail" in bad_email.json()
    blank = client.post("/api/leads", json=_lead(name="  "))
    assert blank.status_code == 400
    unknown = client.post("/api/leads", json=_lead(plan_id="diamond"))
    assert unknown.status_code == 400
    assert "detail" in unknown.json()


def test_create_lead_attaches_session_when_signed_in(
        client: TestClient) -> None:
    headers, tenant = _user(client, "owner@example.com")
    data = client.post("/api/leads", json=_lead(),
                       headers=headers).json()
    assert data["tenant_id"] == tenant
    assert data["created_by"]


def test_list_leads_requires_admin(client: TestClient) -> None:
    assert client.post("/api/leads", json=_lead()).status_code == 201
    assert client.get("/api/leads").status_code == 401
    headers, _tenant = _user(client, "owner@example.com")
    denied = client.get("/api/leads",
                        headers={"X-Session-Token":
                                 headers["X-Session-Token"],
                                 "X-Tenant-Id": "other"})
    assert denied.status_code == 403
    inbox = client.get("/api/leads", headers=headers)
    assert inbox.status_code == 200
    assert inbox.json()["total"] == 1
    assert inbox.json()["leads"][0]["company"] == "Finlytics"


def test_list_leads_newest_first(client: TestClient) -> None:
    headers, _tenant = _user(client, "owner@example.com")
    client.post("/api/leads", json=_lead(email="first@x.in"))
    client.post("/api/leads", json=_lead(email="second@x.in"))
    leads = client.get("/api/leads", headers=headers).json()["leads"]
    assert [row["email"] for row in leads] == ["second@x.in", "first@x.in"]
