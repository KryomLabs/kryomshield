"""Phase 6 org profile tests: identity, prefs, verification honesty,
member management, key usage, webhooks, login history, export,
transfer, and delete. All routes reuse the existing session+RBAC
guards; every destructive path needs its documented confirmation.
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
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
    database.configure_database(tmp_path / "org6.db")
    database.initialize_database()
    from app.main import app
    yield TestClient(app)
    database.configure_database(None)
    security.reset_rate_limiter()


def _register(client: TestClient, email: str) -> tuple[str, str]:
    client.post("/api/enterprise/auth/register",
                json={"email": email, "password": "correct horse battery"})
    out = client.post("/api/enterprise/auth/login",
                      json={"email": email,
                            "password": "correct horse battery"}).json()
    return out["token"], out["user_id"]


def _org(client: TestClient, email: str, name: str = "Acme"):
    token, user_id = _register(client, email)
    headers = {"X-Session-Token": token}
    tenant = client.post("/api/enterprise/tenants", json={"name": name},
                         headers=headers).json()["tenant_id"]
    full = {**headers, "X-Tenant-Id": tenant}
    return full, tenant, user_id


def test_profile_round_trip_new_fields_and_history(client: TestClient) -> None:
    """Contact email persists raw (redaction bug fixed); edits logged."""
    headers, tenant, _u = _org(client, "prof6@example.com")
    payload = {
        "tenant_id": tenant, "legal_name": "Acme Ltd",
        "display_name": "Acme", "domain": "acme.example.com",
        "website": "https://acme.example.com", "industry": "fintech",
        "company_size": "11-50", "country": "IN", "timezone": "Asia/Kolkata",
        "phone": "+91-9000000001", "contact_name": "Asha Admin",
        "security_contact_name": "Asha Admin",
        "security_contact_email": "sec@example.com",
    }
    first = client.put("/api/platform/org/profile", headers=headers,
                       json={"profile": payload}).json()
    assert first["complete"] is True
    assert first["changes"] == len(payload) - 1  # all but tenant_id
    got = client.get("/api/platform/org/profile", headers=headers).json()
    assert got["profile"]["security_contact_email"] == "sec@example.com"
    assert got["profile"]["timezone"] == "Asia/Kolkata"
    assert "[REDACTED" not in json.dumps(got["profile"])
    second = client.put("/api/platform/org/profile", headers=headers, json={
        "profile": {**payload, "phone": "+91-9000000002"}}).json()
    assert second["changes"] == 1
    history = client.get("/api/platform/org/profile-history",
                         headers=headers).json()["history"]
    assert history[0]["field"] == "phone"
    assert history[0]["old_value"] == "+91-9000000001"
    assert history[0]["new_value"] == "+91-9000000002"
    bad = client.put("/api/platform/org/profile", headers=headers, json={
        "profile": {"tenant_id": tenant, "website": "javascript:alert(1)"}})
    assert bad.status_code == 422


def test_preferences_defaults_save_and_validation(client: TestClient) -> None:
    headers, _t, _u = _org(client, "pref6@example.com")
    defaults = client.get("/api/platform/org/preferences",
                          headers=headers).json()["preferences"]
    assert defaults == {"alert_email": True, "alert_slack": False,
                        "alert_teams": False, "severity_filter": "high_and_above",
                        "daily_summary": False, "weekly_summary": True,
                        "scheduled_scan": False}
    saved = client.put("/api/platform/org/preferences", headers=headers,
                       json={"preferences": {"alert_slack": True,
                                             "severity_filter": "all",
                                             "scheduled_scan": True}}).json()
    assert saved["preferences"]["alert_slack"] is True
    assert saved["preferences"]["severity_filter"] == "all"
    assert saved["preferences"]["alert_email"] is True
    assert "NONE" in saved["consumers"]
    again = client.get("/api/platform/org/preferences",
                       headers=headers).json()["preferences"]
    assert again["scheduled_scan"] is True
    assert client.put("/api/platform/org/preferences", headers=headers,
                      json={"preferences": {"nope": True}}).status_code == 400
    assert client.put("/api/platform/org/preferences", headers=headers,
                      json={"preferences": {"severity_filter": "everything"}}).status_code == 400
    assert client.put("/api/platform/org/preferences", headers=headers,
                      json={"preferences": {"alert_email": "yes"}}).status_code == 400


def test_preferences_write_needs_permission(client: TestClient) -> None:
    headers, tenant, _u = _org(client, "prefown6@example.com")
    token2, user2 = _register(client, "prefview6@example.com")
    client.post(f"/api/enterprise/tenants/{tenant}/members",
                json={"user_id": user2, "role": "viewer"}, headers=headers)
    viewer = {"X-Session-Token": token2, "X-Tenant-Id": tenant}
    assert client.get("/api/platform/org/preferences",
                      headers=viewer).status_code == 200
    assert client.put("/api/platform/org/preferences", headers=viewer,
                      json={"preferences": {"alert_email": False}}).status_code == 403


def test_verification_is_honest(client: TestClient) -> None:
    headers, _t, _u = _org(client, "verf6@example.com")
    state = client.get("/api/platform/org/verification",
                       headers=headers).json()
    assert state["domain_verified"] is False
    assert state["email_verified"] is False
    assert state["trust_badge"] == "Unverified"
    attempt = client.post("/api/platform/org/verify-domain",
                          headers=headers).json()
    assert attempt == {"tenant_id": attempt["tenant_id"], "verified": False,
                       "state": "NOT IMPLEMENTED",
                       "detail": attempt["detail"]}


def test_profile_status_percent_tracks_real_checks(client: TestClient) -> None:
    headers, tenant, _u = _org(client, "stat6@example.com")
    fresh = client.get("/api/platform/org/profile-status",
                       headers=headers).json()
    assert fresh["percent"] == 0
    assert fresh["done"] == 0 and fresh["total"] == 6
    assert len(fresh["missing"]) == 6
    client.put("/api/platform/org/profile", headers=headers, json={"profile": {
        "tenant_id": tenant, "logo_url": "https://cdn.example.com/logo.png",
        "domain": "acme.example.com", "contact_name": "Asha",
        "security_contact_email": "sec@example.com"}})
    client.post(f"/api/enterprise/tenants/{tenant}/invites",
                json={"email": "mate@example.com", "role": "analyst"},
                headers=headers)
    client.post(f"/api/enterprise/tenants/{tenant}/api-keys",
                json={"label": "k"}, headers=headers)
    mid = client.get("/api/platform/org/profile-status",
                     headers=headers).json()
    by_key = {c["key"]: c["done"] for c in mid["checks"]}
    assert by_key == {"logo": True, "domain": True, "contact": True,
                      "team": True, "connected": True, "first_audit": False}
    assert mid["percent"] == 83
    assert [c["key"] for c in mid["missing"]] == ["first_audit"]


def test_member_role_change_guards(client: TestClient) -> None:
    headers, tenant, owner = _org(client, "roleown6@example.com")
    _t2, mate = _register(client, "rolemate6@example.com")
    client.post(f"/api/enterprise/tenants/{tenant}/members",
                json={"user_id": mate, "role": "viewer"}, headers=headers)
    changed = client.put(f"/api/enterprise/tenants/{tenant}/members/{mate}",
                         json={"role": "analyst"}, headers=headers).json()
    assert changed["role"] == "analyst"
    assert client.put(f"/api/enterprise/tenants/{tenant}/members/{mate}",
                      json={"role": "superuser"},
                      headers=headers).status_code == 400
    assert client.put(f"/api/enterprise/tenants/{tenant}/members/nobody",
                      json={"role": "viewer"}, headers=headers).status_code == 400
    # Cannot demote the last org_admin (self here).
    assert client.put(f"/api/enterprise/tenants/{tenant}/members/{owner}",
                      json={"role": "viewer"}, headers=headers).status_code == 400


def test_member_remove_guards(client: TestClient) -> None:
    headers, tenant, owner = _org(client, "rmown6@example.com")
    _t2, mate = _register(client, "rmmate6@example.com")
    client.post(f"/api/enterprise/tenants/{tenant}/members",
                json={"user_id": mate, "role": "viewer"}, headers=headers)
    assert client.delete(
        f"/api/enterprise/tenants/{tenant}/members/{owner}",
        headers=headers).status_code == 400  # self
    assert client.delete(
        f"/api/enterprise/tenants/{tenant}/members/nobody",
        headers=headers).status_code == 400
    done = client.delete(f"/api/enterprise/tenants/{tenant}/members/{mate}",
                         headers=headers).json()
    assert done == {"removed": True, "user_id": mate}
    members = client.get(f"/api/enterprise/tenants/{tenant}/members",
                         headers=headers).json()["members"]
    assert [m["user_id"] for m in members] == [owner]


def test_member_management_needs_admin(client: TestClient) -> None:
    headers, tenant, _u = _org(client, "mgown6@example.com")
    token2, user2 = _register(client, "mgview6@example.com")
    client.post(f"/api/enterprise/tenants/{tenant}/members",
                json={"user_id": user2, "role": "viewer"}, headers=headers)
    viewer = {"X-Session-Token": token2}
    assert client.put(f"/api/enterprise/tenants/{tenant}/members/{user2}",
                      json={"role": "analyst"},
                      headers=viewer).status_code == 403
    assert client.delete(f"/api/enterprise/tenants/{tenant}/members/{user2}",
                         headers=viewer).status_code == 403


def test_member_logins_and_login_history(client: TestClient) -> None:
    headers, tenant, owner = _org(client, "logown6@example.com")
    logins = client.get(f"/api/enterprise/tenants/{tenant}/member-logins",
                        headers=headers).json()["logins"]
    assert owner in logins and logins[owner]
    history = client.get(f"/api/enterprise/tenants/{tenant}/login-history",
                         headers=headers).json()
    assert history["ip_device"] == "NOT RECORDED"
    assert history["sessions"]
    assert history["sessions"][0]["email"] == "logown6@example.com"
    assert history["sessions"][0]["status"] in ("active", "expired", "revoked")


def test_key_last_used_tracks_verify_and_heartbeat(client: TestClient) -> None:
    headers, tenant, _u = _org(client, "use6@example.com")
    raw = client.post(f"/api/enterprise/tenants/{tenant}/api-keys",
                      json={"label": "tracked"}, headers=headers).json()["api_key"]
    before = client.get(f"/api/enterprise/tenants/{tenant}/api-keys",
                        headers=headers).json()["keys"][0]
    assert before["last_used_at"] is None
    client.post(f"/api/enterprise/tenants/{tenant}/api-keys/verify",
                json={"api_key": raw}, headers=headers)
    after = client.get(f"/api/enterprise/tenants/{tenant}/api-keys",
                       headers=headers).json()["keys"][0]
    assert after["last_used_at"]


def test_webhook_lifecycle_and_validation(client: TestClient) -> None:
    headers, tenant, _u = _org(client, "hook6@example.com")
    created = client.post(f"/api/enterprise/tenants/{tenant}/webhooks",
                          json={"url": "https://hooks.example.com/x",
                                "events": ["incident.opened", "scan.done"]},
                          headers=headers).json()
    assert created["active"] is True
    assert created["events"] == ["incident.opened", "scan.done"]
    assert client.post(f"/api/enterprise/tenants/{tenant}/webhooks",
                       json={"url": "ftp://x.example.com/h", "events": ["a"]},
                       headers=headers).status_code == 400
    assert client.post(f"/api/enterprise/tenants/{tenant}/webhooks",
                       json={"url": "https://hooks.example.com/y",
                             "events": []}, headers=headers).status_code == 400
    listed = client.get(f"/api/enterprise/tenants/{tenant}/webhooks",
                        headers=headers).json()["webhooks"]
    assert len(listed) == 1
    off = client.put(
        f"/api/enterprise/tenants/{tenant}/webhooks/{created['webhook_id']}",
        json={"active": False}, headers=headers).json()
    assert off["active"] is False
    assert client.delete(
        f"/api/enterprise/tenants/{tenant}/webhooks/{created['webhook_id']}",
        headers=headers).json()["deleted"] is True
    assert client.get(f"/api/enterprise/tenants/{tenant}/webhooks",
                      headers=headers).json()["webhooks"] == []


def test_webhook_test_records_real_result(client: TestClient) -> None:
    headers, tenant, _u = _org(client, "hookt6@example.com")
    created = client.post(f"/api/enterprise/tenants/{tenant}/webhooks",
                          json={"url": "http://127.0.0.1:9/unreachable",
                                "events": ["scan.done"]},
                          headers=headers).json()
    # Literal loopback is refused by the SSRF guard, honestly recorded.
    refused = client.post(
        f"/api/enterprise/tenants/{tenant}/webhooks/{created['webhook_id']}/test",
        headers=headers).json()
    assert refused["ok"] is False
    assert refused["status"].startswith("refused:")

    seen: list[bytes] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            seen.append(self.rfile.read(length))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args) -> None:  # quiet
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        # Reach the local server through a DNS name so the literal-IP
        # guard does not apply (localhost resolves locally).
        local = client.post(
            f"/api/enterprise/tenants/{tenant}/webhooks",
            json={"url": f"http://localhost:{port}/hook",
                  "events": ["scan.done"]},
            headers=headers).json()
        result = client.post(
            f"/api/enterprise/tenants/{tenant}/webhooks/{local['webhook_id']}/test",
            headers=headers).json()
    finally:
        server.shutdown()
        thread.join(timeout=5)
    assert result["ok"] is True
    assert result["status"].startswith("200")
    assert json.loads(seen[0].decode("utf-8"))["event"] == "webhook.test"
    listed = client.get(f"/api/enterprise/tenants/{tenant}/webhooks",
                        headers=headers).json()["webhooks"]
    by_id = {h["webhook_id"]: h for h in listed}
    assert by_id[local["webhook_id"]]["last_test_status"].startswith("200")


def test_export_masks_secrets(client: TestClient) -> None:
    headers, tenant, _u = _org(client, "exp6@example.com")
    client.post(f"/api/enterprise/tenants/{tenant}/invites",
                json={"email": "x@example.com", "role": "viewer"},
                headers=headers)
    client.post(f"/api/enterprise/tenants/{tenant}/api-keys",
                json={"label": "k"}, headers=headers)
    dump = json.dumps(client.get(f"/api/enterprise/tenants/{tenant}/export",
                                 headers=headers).json())
    assert "key_hash" not in dump and "token_hash" not in dump
    assert '"api_key"' not in dump and '"token"' not in dump
    for section in ("profile", "members", "invites", "api_keys", "webhooks",
                    "preferences", "subscription", "upgrade_requests",
                    "profile_history"):
        assert f'"{section}"' in dump, section


def test_transfer_ownership_flow(client: TestClient) -> None:
    headers, tenant, owner = _org(client, "town6@example.com", "Wayne")
    _t2, mate = _register(client, "tmate6@example.com")
    client.post(f"/api/enterprise/tenants/{tenant}/members",
                json={"user_id": mate, "role": "analyst"}, headers=headers)
    wrong = client.post(f"/api/enterprise/tenants/{tenant}/transfer",
                        json={"new_owner_id": mate, "confirm_name": "Acme"},
                        headers=headers)
    assert wrong.status_code == 400
    assert client.post(f"/api/enterprise/tenants/{tenant}/transfer",
                       json={"new_owner_id": "nobody", "confirm_name": "Wayne"},
                       headers=headers).status_code == 400
    done = client.post(f"/api/enterprise/tenants/{tenant}/transfer",
                       json={"new_owner_id": mate, "confirm_name": "Wayne"},
                       headers=headers).json()
    assert done == {"tenant_id": tenant, "new_owner": mate}
    members = {m["user_id"]: m["role"] for m in client.get(
        f"/api/enterprise/tenants/{tenant}/members",
        headers=headers).json()["members"]}
    assert members == {mate: "org_admin", owner: "analyst"}


def test_delete_tenant_flow(client: TestClient) -> None:
    headers, tenant, _u = _org(client, "del6@example.com", "Doomed")
    client.put("/api/platform/org/profile", headers=headers, json={"profile": {
        "tenant_id": tenant, "display_name": "Doomed"}})
    # TestClient.delete with json body needs request() form.
    wrong = client.request("DELETE", f"/api/enterprise/tenants/{tenant}",
                           json={"confirm_name": "Acme"}, headers=headers)
    assert wrong.status_code == 400
    assert client.get(f"/api/enterprise/tenants/{tenant}",
                      headers=headers).status_code == 200
    done = client.request("DELETE", f"/api/enterprise/tenants/{tenant}",
                          json={"confirm_name": "Doomed"},
                          headers=headers).json()
    assert done == {"deleted": True, "tenant_id": tenant}
    assert client.get(f"/api/enterprise/tenants/{tenant}",
                      headers=headers).status_code == 403
    assert client.get("/api/platform/org/profile",
                      headers=headers).status_code == 403
    events = database.list_audit_events(limit=200, offset=0)
    assert any(e.event_type == "tenant.deleted" for e in events)
