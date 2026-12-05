"""Login repair tests: empty-DB overview, legacy-DB migration, no demo.

Proves: Admin overview returns 200 with honest zeros on an empty DB
and on a legacy DB whose sales_leads lacks status columns (the real
500: index created before the migration); no demo-login artifacts
remain; real PBKDF2 login succeeds, wrong passwords fail, logout
revokes, and anonymous calls stay 401 (no demo auto-login).
"""
from __future__ import annotations

import sqlite3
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
    database.configure_database(tmp_path / "loginfix.db")
    database.initialize_database()
    from app.main import app
    yield TestClient(app)
    database.configure_database(None)
    security.reset_rate_limiter()


def _register(client: TestClient, email: str) -> dict:
    r = client.post("/api/enterprise/auth/register", json={
        "email": email, "password": "correct horse battery",
    })
    assert r.status_code == 200, r.text
    return r.json()


def test_admin_overview_empty_db_returns_200_zeros(client: TestClient) -> None:
    assert _register(client, "owner@gmail.com")["global_role"] == "admin"
    token = client.post("/api/enterprise/auth/login", json={
        "email": "owner@gmail.com", "password": "correct horse battery",
    }).json()["token"]
    r = client.get("/api/admin/overview",
                   headers={"X-Session-Token": token})
    assert r.status_code == 200, r.text
    assert r.json() == {"total_clients": 0, "pending_requests": 0,
                        "live_threats_today": 0, "revenue_paid": 0.0,
                        "pending_payment": 0.0, "currency": "INR"}


def test_admin_overview_legacy_db_without_status_column(
        client: TestClient, tmp_path: Path) -> None:
    """Old sales_leads (no status cols) must migrate, not 500."""
    db = tmp_path / "loginfix.db"
    with sqlite3.connect(str(db)) as conn:
        conn.execute(
            "CREATE TABLE sales_leads(lead_id TEXT PRIMARY KEY,"
            " name TEXT NOT NULL, company TEXT NOT NULL,"
            " email TEXT NOT NULL, phone TEXT NOT NULL DEFAULT '',"
            " plan_id TEXT NOT NULL, message TEXT NOT NULL DEFAULT '',"
            " tenant_id TEXT, created_by TEXT, created_at TEXT NOT NULL)")
        conn.execute(
            "INSERT INTO sales_leads(lead_id, name, company, email,"
            " plan_id, created_at) VALUES (?,?,?,?,?,?)",
            ("legacy1", "Old", "Old Co", "old@co.test", "pro",
             "2026-01-01T00:00:00+00:00"))
    assert _register(client, "owner@gmail.com")["global_role"] == "admin"
    token = client.post("/api/enterprise/auth/login", json={
        "email": "owner@gmail.com", "password": "correct horse battery",
    }).json()["token"]
    r = client.get("/api/admin/overview",
                   headers={"X-Session-Token": token})
    assert r.status_code == 200, r.text
    assert r.json()["pending_requests"] == 1
    with sqlite3.connect(str(db)) as conn:
        cols = [row[1] for row in conn.execute("PRAGMA table_info(sales_leads)")]
        assert "status" in cols
        assert conn.execute(
            "SELECT status FROM sales_leads WHERE lead_id='legacy1'"
        ).fetchone()[0] == "pending"


def test_no_demo_login_artifacts(client: TestClient) -> None:
    from app.dashboard_api import _CONSOLE_FILES

    banned = ("Demo Login", "Try Demo", "Login as Demo", "demo admin",
              "demo user", "auto-login", "kryomshield_role",
              "demo@", "Login as Guest", "Guest Login")
    for name in _CONSOLE_FILES:
        if not name.endswith(".js"):
            continue
        body = client.get(f"/dashboard/{name}").text
        for marker in banned:
            assert marker not in body, f"{name}: {marker}"
        assert "localStorage" not in body, name
    from pathlib import Path as _Path

    engine = _Path("app/threat_lab_page.py").read_text(encoding="utf-8")
    for marker in ("kryomshield_role", "localStorage", "Demo Login",
                   "def render_threat_lab_page"):
        assert marker not in engine, marker
    router = client.get("/dashboard/console.js").text
    assert 'global_role === "admin"' in router
    assert "#/admin-command-center" in router
    assert "#/dashboard/console" in router


def test_real_login_succeeds_wrong_password_fails(
        client: TestClient, tmp_path: Path) -> None:
    _register(client, "owner@gmail.com")
    bad = client.post("/api/enterprise/auth/login", json={
        "email": "owner@gmail.com", "password": "wrong wrong wrong!!"})
    assert bad.status_code == 401
    good = client.post("/api/enterprise/auth/login", json={
        "email": "owner@gmail.com", "password": "correct horse battery"})
    assert good.status_code == 200
    assert good.json()["token"]
    me = client.get("/api/enterprise/me", headers={
        "X-Session-Token": good.json()["token"]})
    assert me.status_code == 200
    assert me.json()["email"] == "owner@gmail.com"
    with sqlite3.connect(str(tmp_path / "loginfix.db")) as conn:
        stored = conn.execute(
            "SELECT password_hash FROM users WHERE email='owner@gmail.com'"
        ).fetchone()[0]
    assert stored.startswith("pbkdf2$")
    assert "correct horse battery" not in stored


def test_logout_revokes_and_anon_stays_401(client: TestClient) -> None:
    _register(client, "owner@gmail.com")
    token = client.post("/api/enterprise/auth/login", json={
        "email": "owner@gmail.com", "password": "correct horse battery",
    }).json()["token"]
    headers = {"X-Session-Token": token}
    assert client.get("/api/enterprise/me", headers=headers).status_code == 200
    assert client.post("/api/enterprise/auth/logout",
                       headers=headers).status_code == 200
    assert client.get("/api/enterprise/me", headers=headers).status_code == 401
    assert client.get("/api/enterprise/me").status_code == 401
    assert client.get("/api/admin/overview").status_code == 401
    assert client.get("/api/orgs").status_code == 401
