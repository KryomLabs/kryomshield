"""Phase 5 org onboarding tests: directory, invites, keys, heartbeats.

Covers tenant info/members, email+role invitations with token redeem
(no SMTP: delivery is manual), tenant API keys (hash-stored, shown
once, revocable), and key-authed agent heartbeats with freshness.
All routes reuse the existing session+RBAC guards; cross-tenant and
outsider access stays denied.
"""
from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import database, security
from app.enterprise.store import EnterpriseStore


@pytest.fixture()
def client(tmp_path: Path, monkeypatch) -> TestClient:
    monkeypatch.delenv("AGENTSHIELD_API_KEY", raising=False)
    monkeypatch.delenv("KRYOMSHIELD_API_KEY", raising=False)
    monkeypatch.setenv("AGENTSHIELD_ENV", "test")
    security.reset_rate_limiter()
    database.configure_database(tmp_path / "org.db")
    database.initialize_database()
    from app.main import app
    yield TestClient(app)
    database.configure_database(None)
    security.reset_rate_limiter()


@pytest.fixture()
def store(tmp_path: Path) -> EnterpriseStore:
    enterprise = EnterpriseStore(tmp_path / "org-store.db")
    enterprise.initialize()
    return enterprise


def _register(client: TestClient, email: str) -> str:
    client.post("/api/enterprise/auth/register",
                json={"email": email, "password": "correct horse battery"})
    return client.post("/api/enterprise/auth/login",
                       json={"email": email,
                             "password": "correct horse battery"}).json()["token"]


def _user_with_tenant(client: TestClient, email: str) -> tuple[str, str]:
    token = _register(client, email)
    headers = {"X-Session-Token": token}
    tenant = client.post("/api/enterprise/tenants", json={"name": "Acme"},
                         headers=headers).json()["tenant_id"]
    return token, tenant


def test_me_includes_org_names_and_email(client: TestClient) -> None:
    token, tenant = _user_with_tenant(client, "me@example.com")
    me = client.get("/api/enterprise/me",
                    headers={"X-Session-Token": token}).json()
    assert me["email"] == "me@example.com"
    assert me["tenants"] == [
        {"tenant_id": tenant, "name": "Acme", "plan_tier": "startup",
         "role": "org_admin"}
    ]


def test_get_tenant_member_ok_outsider_denied(client: TestClient) -> None:
    token, tenant = _user_with_tenant(client, "owner@example.com")
    other = _register(client, "outsider@example.com")
    headers = {"X-Session-Token": token}
    info = client.get(f"/api/enterprise/tenants/{tenant}",
                      headers=headers).json()
    assert info["name"] == "Acme"
    assert info["my_role"] == "org_admin"
    denied = client.get(f"/api/enterprise/tenants/{tenant}",
                        headers={"X-Session-Token": other})
    assert denied.status_code == 403


def test_list_members_directory(client: TestClient) -> None:
    token, tenant = _user_with_tenant(client, "dir@example.com")
    headers = {"X-Session-Token": token}
    members = client.get(f"/api/enterprise/tenants/{tenant}/members",
                         headers=headers).json()["members"]
    assert members == [
        {"user_id": members[0]["user_id"], "email": "dir@example.com",
         "role": "org_admin", "created_at": members[0]["created_at"]}
    ]
    assert client.get(f"/api/enterprise/tenants/{tenant}/members").status_code == 401


def test_invite_create_list_redeem_flow(client: TestClient) -> None:
    admin, tenant = _user_with_tenant(client, "admin@example.com")
    headers = {"X-Session-Token": admin}
    invite = client.post(f"/api/enterprise/tenants/{tenant}/invites",
                         json={"email": "new@example.com", "role": "analyst"},
                         headers=headers).json()
    assert invite["email"] == "new@example.com"
    assert invite["role"] == "analyst"
    assert invite["token"]
    assert invite["delivery"].startswith("manual")
    listed = client.get(f"/api/enterprise/tenants/{tenant}/invites",
                        headers=headers).json()["invites"]
    assert len(listed) == 1
    assert "token" not in listed[0] and "token_hash" not in listed[0]
    assert listed[0]["accepted_at"] is None
    # Wrong account cannot redeem someone else's invite.
    wrong = _register(client, "wrong@example.com")
    bad = client.post("/api/enterprise/invites/redeem",
                      json={"token": invite["token"]},
                      headers={"X-Session-Token": wrong})
    assert bad.status_code == 400
    # Matching account redeems and becomes a member.
    newcomer = _register(client, "new@example.com")
    done = client.post("/api/enterprise/invites/redeem",
                       json={"token": invite["token"]},
                       headers={"X-Session-Token": newcomer}).json()
    assert done == {"tenant_id": tenant, "role": "analyst",
                    "invite_id": invite["invite_id"]}
    members = client.get(f"/api/enterprise/tenants/{tenant}/members",
                         headers=headers).json()["members"]
    assert {m["email"] for m in members} == {"admin@example.com", "new@example.com"}
    # Double redeem is refused.
    again = client.post("/api/enterprise/invites/redeem",
                        json={"token": invite["token"]},
                        headers={"X-Session-Token": newcomer})
    assert again.status_code == 400


def test_invite_validation_and_rbac(client: TestClient) -> None:
    admin, tenant = _user_with_tenant(client, "inv-admin@example.com")
    headers = {"X-Session-Token": admin}
    assert client.post(
        f"/api/enterprise/tenants/{tenant}/invites",
        json={"email": "not-an-email", "role": "analyst"},
        headers=headers).status_code == 400
    assert client.post(
        f"/api/enterprise/tenants/{tenant}/invites",
        json={"email": "x@example.com", "role": "superuser"},
        headers=headers).status_code == 400
    viewer = _register(client, "inv-viewer@example.com")
    viewer_id = client.post("/api/enterprise/auth/login",
                            json={"email": "inv-viewer@example.com",
                                  "password": "correct horse battery"}).json()["user_id"]
    client.post(f"/api/enterprise/tenants/{tenant}/members",
                json={"user_id": viewer_id, "role": "viewer"}, headers=headers)
    denied = client.post(
        f"/api/enterprise/tenants/{tenant}/invites",
        json={"email": "y@example.com", "role": "viewer"},
        headers={"X-Session-Token": viewer})
    assert denied.status_code == 403
    assert client.post("/api/enterprise/invites/redeem",
                       json={"token": "no-such-token-value"},
                       headers=headers).status_code == 400


def test_invite_expiry_at_store_level(store: EnterpriseStore) -> None:
    admin = store.create_user("exp-admin@example.com", "correct horse battery")
    tenant = store.create_tenant("Acme")
    store.add_membership(tenant, admin, "org_admin")
    invite = store.create_invite(tenant, "late@example.com", "viewer",
                                 admin, ttl_hours=-1)
    user = store.create_user("late@example.com", "correct horse battery")
    with pytest.raises(ValueError, match="expired"):
        store.redeem_invite(invite["token"], user)


def test_tenant_api_key_lifecycle(client: TestClient) -> None:
    admin, tenant = _user_with_tenant(client, "key-admin@example.com")
    headers = {"X-Session-Token": admin}
    created = client.post(f"/api/enterprise/tenants/{tenant}/api-keys",
                          json={"label": "custom-ETL"}, headers=headers).json()
    raw = created["api_key"]
    assert raw.startswith("ks_")
    listed = client.get(f"/api/enterprise/tenants/{tenant}/api-keys",
                        headers=headers).json()["keys"]
    assert len(listed) == 1
    assert "api_key" not in listed[0] and "key_hash" not in listed[0]
    assert listed[0]["key_prefix"] == raw[:11]
    assert listed[0]["revoked_at"] is None
    good = client.post(f"/api/enterprise/tenants/{tenant}/api-keys/verify",
                       json={"api_key": raw}, headers=headers).json()
    assert good["valid"] is True
    assert good["key"]["key_prefix"] == raw[:11]
    bad = client.post(f"/api/enterprise/tenants/{tenant}/api-keys/verify",
                      json={"api_key": "ks_wrong-key-value-here"},
                      headers=headers).json()
    assert bad == {"valid": False, "key": None}
    assert client.delete(
        f"/api/enterprise/tenants/{tenant}/api-keys/{created['key_id']}",
        headers=headers).json() == {"revoked": True, "key_id": created["key_id"]}
    after = client.post(f"/api/enterprise/tenants/{tenant}/api-keys/verify",
                        json={"api_key": raw}, headers=headers).json()
    assert after["valid"] is False


def test_api_key_rbac_and_unknown_revoke(client: TestClient) -> None:
    admin, tenant = _user_with_tenant(client, "key-owner@example.com")
    viewer = _register(client, "key-viewer@example.com")
    viewer_id = client.post("/api/enterprise/auth/login",
                            json={"email": "key-viewer@example.com",
                                  "password": "correct horse battery"}).json()["user_id"]
    headers = {"X-Session-Token": admin}
    client.post(f"/api/enterprise/tenants/{tenant}/members",
                json={"user_id": viewer_id, "role": "viewer"}, headers=headers)
    viewer_headers = {"X-Session-Token": viewer}
    assert client.post(f"/api/enterprise/tenants/{tenant}/api-keys",
                       json={"label": "x"}, headers=viewer_headers).status_code == 403
    assert client.get(f"/api/enterprise/tenants/{tenant}/api-keys",
                      headers=viewer_headers).status_code == 403
    # Members may verify (wizard step) but not mint.
    assert client.post(
        f"/api/enterprise/tenants/{tenant}/api-keys/verify",
        json={"api_key": "ks_anything-here-ok"}, headers=viewer_headers).json() == {
            "valid": False, "key": None}
    assert client.delete(f"/api/enterprise/tenants/{tenant}/api-keys/nope",
                         headers=headers).status_code == 404


def test_agent_heartbeat_flow(client: TestClient) -> None:
    admin, tenant = _user_with_tenant(client, "hb-admin@example.com")
    headers = {"X-Session-Token": admin}
    raw = client.post(f"/api/enterprise/tenants/{tenant}/api-keys",
                      json={"label": "agent-01"}, headers=headers).json()["api_key"]
    missing = client.get(
        f"/api/enterprise/tenants/{tenant}/agent-heartbeat?agent_id=web-01",
        headers=headers).json()
    assert missing == {"agent_id": "web-01", "state": "never_seen", "fresh": False}
    posted = client.post("/api/enterprise/agent-heartbeat",
                         json={"tenant_id": tenant, "agent_id": "web-01",
                               "api_key": raw, "hostname": "web-01"}).json()
    assert posted["agent_id"] == "web-01"
    assert posted["last_seen_at"]
    status = client.get(
        f"/api/enterprise/tenants/{tenant}/agent-heartbeat?agent_id=web-01",
        headers=headers).json()
    assert status["state"] == "connected"
    assert status["fresh"] is True
    assert status["age_seconds"] >= 0
    # Wrong key is refused; revoked key stops working.
    assert client.post("/api/enterprise/agent-heartbeat",
                       json={"tenant_id": tenant, "agent_id": "web-01",
                             "api_key": "ks_wrong-key-value-here"}).status_code == 401
    key_id = client.get(f"/api/enterprise/tenants/{tenant}/api-keys",
                        headers=headers).json()["keys"][0]["key_id"]
    client.delete(f"/api/enterprise/tenants/{tenant}/api-keys/{key_id}",
                  headers=headers)
    assert client.post("/api/enterprise/agent-heartbeat",
                       json={"tenant_id": tenant, "agent_id": "web-01",
                             "api_key": raw}).status_code == 401


def test_store_directory_helpers(store: EnterpriseStore) -> None:
    user = store.create_user("dir2@example.com", "correct horse battery")
    tenant = store.create_tenant("Globex", "growth")
    store.add_membership(tenant, user, "org_admin")
    assert store.tenant_info(tenant)["name"] == "Globex"
    assert store.tenant_info("missing") is None
    assert store.list_members(tenant)[0]["email"] == "dir2@example.com"
    assert store.user_email(user) == "dir2@example.com"
    assert store.user_email("missing") is None
    assert store.heartbeat_status(tenant, "ghost") is None
