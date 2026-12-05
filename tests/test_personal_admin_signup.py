"""Personal Admin signup + old company org deletion tests.

Covers: old KryomCode company org deleted via real backend (members,
leads, tenant scans) and gone from GET /api/orgs with audit proof;
first personal signup becomes Admin; company/second signup becomes
Client; only ONE Admin via signup; Admin-only promotion guardrail.
"""
from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import database, security


@pytest.fixture()
def client(tmp_path: Path, monkeypatch) -> TestClient:
    monkeypatch.delenv("AGENTSHIELD_API_KEY", raising=False)
    monkeypatch.delenv("KRYOMSHIELD_API_KEY", raising=False)
    monkeypatch.setenv("AGENTSHIELD_ENV", "test")
    security.reset_rate_limiter()
    database.configure_database(tmp_path / "admin.db")
    database.initialize_database()
    from app.main import app
    yield TestClient(app)
    database.configure_database(None)
    security.reset_rate_limiter()


def _register(client: TestClient, email: str, name: str = "",
              company: str = "") -> dict:
    r = client.post("/api/enterprise/auth/register", json={
        "email": email, "password": "correct horse battery",
        "name": name, "company": company,
    })
    assert r.status_code == 200, r.text
    return r.json()


def _login(client: TestClient, email: str) -> dict:
    r = client.post("/api/enterprise/auth/login", json={
        "email": email, "password": "correct horse battery",
    })
    assert r.status_code == 200, r.text
    return r.json()


def test_first_personal_signup_becomes_admin(client: TestClient) -> None:
    reg = _register(client, "owner@gmail.com", "Owner",
                    "KryomShield Admin")
    assert reg["global_role"] == "admin"
    me = client.get("/api/enterprise/me", headers={
        "X-Session-Token": _login(client, "owner@gmail.com")["token"],
    }).json()
    assert me["global_role"] == "admin"
    assert me["display_name"] == "Owner"
    assert me["company"] == "KryomShield Admin"


def test_second_signup_becomes_client_not_admin(client: TestClient) -> None:
    assert _register(client, "first@gmail.com")["global_role"] == "admin"
    second = _register(client, "second@gmail.com")
    assert second["global_role"] == "client"
    assert _login(client, "second@gmail.com")["global_role"] == "client"


def test_company_email_never_auto_admin(client: TestClient) -> None:
    first = _register(client, "boss@company.com")
    assert first["global_role"] == "client"
    personal = _register(client, "human@gmail.com")
    assert personal["global_role"] == "admin"


def test_only_admin_can_promote(client: TestClient) -> None:
    _register(client, "admin@gmail.com")
    tok_admin = _login(client, "admin@gmail.com")["token"]
    cid = _register(client, "staff@company.com")["user_id"]
    tok_client = _login(client, "staff@company.com")["token"]
    denied = client.put(f"/api/enterprise/users/{cid}/global-role",
                        json={"role": "admin"},
                        headers={"X-Session-Token": tok_client})
    assert denied.status_code == 403
    ok = client.put(f"/api/enterprise/users/{cid}/global-role",
                    json={"role": "admin"},
                    headers={"X-Session-Token": tok_admin})
    assert ok.status_code == 200
    assert ok.json()["global_role"] == "admin"


def test_old_company_org_deleted_and_gone_from_orgs(client: TestClient) -> None:
    from app.organization import OrgStore
    # Old company test org setup
    _register(client, "oldtester@company.com")
    tok = _login(client, "oldtester@company.com")["token"]
    headers = {"X-Session-Token": tok}
    tenant = client.post("/api/enterprise/tenants",
                         json={"name": "KryomCode"},
                         headers=headers).json()["tenant_id"]
    full = {**headers, "X-Tenant-Id": tenant}
    OrgStore().save_lead(name="Old", company="KryomCode",
                         email="old@kryomcode.test", plan_id="pro",
                         tenant_id=tenant,
                         created_by=client.get(
                             "/api/enterprise/me",
                             headers=headers).json()["user_id"])
    before = client.get("/api/orgs", headers=headers).json()
    assert any(o["name"] == "KryomCode" for o in before["orgs"])
    # Real backend delete
    done = client.request("DELETE",
                          f"/api/enterprise/tenants/{tenant}",
                          json={"confirm_name": "KryomCode"},
                          headers=headers)
    assert done.status_code == 200
    assert done.json() == {"deleted": True, "tenant_id": tenant}
    after = client.get("/api/orgs", headers=headers).json()
    assert all(o["name"] != "KryomCode" for o in after["orgs"])
    assert OrgStore().list_leads() == []
    events = database.list_audit_events(limit=200, offset=0)
    assert any(e.event_type == "tenant.deleted" for e in events)


def test_signup_form_and_admin_redirect_markers(client: TestClient) -> None:
    router = client.get("/dashboard/console.js").text
    assert 'id="li-name"' in router or "li-name" in router
    assert "Personal Email" in router
    assert "li-company" in router
    assert "KryomShield Admin / KryomLabs" in router
    assert "#/admin-command-center" in router
    assert '"admin-command-center"' in router
    gov = client.get("/dashboard/console-views-gov.js").text
    assert 'Views["admin-command-center"]' in gov
    # Command Center loads its data from the admin API (backend-gated).
    assert "/api/admin/overview" in gov
