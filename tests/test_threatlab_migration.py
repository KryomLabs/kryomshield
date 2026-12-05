"""Threat Lab migration tests: classic retired, console owns it.

Proves: old page URLs redirect to the console view; the new
#/threat-lab view + sidebar entry load with the exact migrated form;
clients see only their own org's jobs/audits (404 for foreign ids);
Quick Demo + Full Audit run the real backend, persist to the org,
and feed Red Team Reports; no duplicate Threat Lab UI remains.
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
    database.configure_database(tmp_path / "tlmig.db")
    database.initialize_database()
    from app.main import app
    yield TestClient(app)
    database.configure_database(None)
    security.reset_rate_limiter()


@pytest.fixture()
def direct() -> TestClient:
    from app.main import app
    return TestClient(app, follow_redirects=False)


def _register(client: TestClient, email: str) -> dict:
    r = client.post("/api/enterprise/auth/register", json={
        "email": email, "password": "correct horse battery"})
    assert r.status_code == 200, r.text
    return r.json()


def _login(client: TestClient, email: str) -> str:
    r = client.post("/api/enterprise/auth/login", json={
        "email": email, "password": "correct horse battery"})
    assert r.status_code == 200, r.text
    return r.json()["token"]


def _org(client: TestClient, token: str, name: str) -> str:
    r = client.post("/api/enterprise/tenants", json={"name": name},
                    headers={"X-Session-Token": token})
    assert r.status_code == 200, r.text
    return r.json()["tenant_id"]


def test_old_page_urls_redirect_to_console_view(direct: TestClient) -> None:
    for url in ("/dashboard/threat-lab", "/threat-lab",
                "/dashboard/threat-lab?job=tl-nope"):
        r = direct.get(url)
        assert r.status_code == 302, url
        assert r.headers["location"] == "/dashboard/console#/threat-lab", url


def test_new_threat_lab_view_loads_with_migrated_form(
        client: TestClient) -> None:
    ui = client.get("/dashboard/console-ui.js").text
    assert 'id: "threat-lab", name: "Advanced Threat Lab"' in ui
    assert '"threat-lab":' in ui
    assert '{ id: "threat-lab", name: "Advanced Threat Lab" }' in ui
    assert 'href="#/threat-lab"' in ui
    redteam = client.get("/dashboard/console-views-redteam.js").text
    for needle in (
        'Views["threat-lab"]',
        "Only twin, authorized testing only",
        "Sample Vulnerable Twin (audit_config_sample.json)",
        "Paste Twin Config JSON",
        'value="2000"',
        'value="500"',
        'value="50000"',
        "Quick Demo (5 playbooks)",
        "Full Audit (73 playbooks)",
        "Full Audit Expanded (500+ playbooks)",
        "Fix Kit (copy-paste ready)",
        "prompt_patch",
        "Chain Graph",
        "Mermaid",
        "Replay: Before",
        "Certificate & Reports",
        "audit_report.json",
        "Audit History",
        "/api/threat-lab/run",
        "/api/threat-lab/audits",
        "All orgs",
    ):
        assert needle in redteam, needle


def test_client_cannot_see_other_org_audits(client: TestClient) -> None:
    _register(client, "own@gmail.com")
    _register(client, "alice@co.test")
    _register(client, "bob@co.test")
    ta = _login(client, "alice@co.test")
    tb = _login(client, "bob@co.test")
    org_a = _org(client, ta, "Org A")
    org_b = _org(client, tb, "Org B")
    ha = {"X-Session-Token": ta, "X-Tenant-Id": org_a}
    hb = {"X-Session-Token": tb, "X-Tenant-Id": org_b}
    job = client.post("/api/threat-lab/run", headers=ha, json={
        "mode": "quick", "twin": "sample", "impact": {}}).json()["job_id"]
    assert client.get(f"/api/threat-lab/jobs/{job}",
                      headers=hb).status_code == 404
    assert client.get(f"/api/threat-lab/jobs/{job}/result",
                      headers=hb).status_code == 404
    assert client.get(f"/api/threat-lab/jobs/{job}/download",
                      params={"file": "json"},
                      headers=hb).status_code == 404
    mine_b = client.get("/api/threat-lab/audits", headers=hb).json()
    assert mine_b["total"] == 0
    assert mine_b["scope"] == org_b
    mine_a = client.get("/api/threat-lab/audits", headers=ha).json()
    assert mine_a["total"] == 1
    assert mine_a["audits"][0]["job_id"] == job
    assert client.get("/api/threat-lab/audits?all_orgs=true",
                      headers=hb).status_code == 403
    assert client.get("/api/threat-lab/jobs/x").status_code == 401
    assert client.post("/api/threat-lab/run",
                       json={"mode": "quick"}).status_code == 401


def test_quick_demo_real_backend_persists_and_feeds_reports(
        client: TestClient) -> None:
    _register(client, "own@gmail.com")
    token = _login(client, "own@gmail.com")
    org = _org(client, token, "Org")
    headers = {"X-Session-Token": token, "X-Tenant-Id": org}
    started = client.post("/api/threat-lab/run", headers=headers, json={
        "mode": "quick", "twin": "sample",
        "impact": {"avg_refund_value": 2000, "daily_txn_volume": 500,
                   "downtime_cost_per_hour": 50000}})
    assert started.status_code == 202
    assert started.json()["total"] == 5
    job = started.json()["job_id"]
    status = client.get(f"/api/threat-lab/jobs/{job}",
                        headers=headers).json()
    assert status["state"] == "done"
    assert status["done"] == 5
    result = client.get(f"/api/threat-lab/jobs/{job}/result",
                        headers=headers).json()
    assert result["total_playbooks"] == 5
    assert 0 <= result["score"] <= 1000
    assert result["worst_detail"] is not None
    assert "flowchart TD" in result["worst_detail"]["mermaid"]
    assert result["worst_detail"]["fix"] is not None
    assert result["certificate_markdown"]
    assert result["files"]["json"].endswith("/download?file=json")
    assert "/tmp/" not in str(result["files"])
    download = client.get(f"/api/threat-lab/jobs/{job}/download",
                          params={"file": "json"}, headers=headers)
    assert download.status_code == 200
    assert download.json()["total_playbooks"] == 5
    history = client.get("/api/threat-lab/audits", headers=headers).json()
    assert history["total"] == 1
    assert history["audits"][0]["score"] == result["score"]
    threat_map = client.get("/api/threat-map").json()
    assert threat_map.get("empty") is not True
    assert threat_map["total_playbooks"] == 5
    bad = client.post("/api/threat-lab/run", headers=headers,
                      json={"mode": "huge", "twin": "sample"})
    assert bad.status_code == 400


def test_full_audit_real_backend_73_playbooks(client: TestClient) -> None:
    _register(client, "own@gmail.com")
    token = _login(client, "own@gmail.com")
    org = _org(client, token, "Org")
    headers = {"X-Session-Token": token, "X-Tenant-Id": org}
    started = client.post("/api/threat-lab/run", headers=headers, json={
        "mode": "full", "twin": "sample", "impact": {}})
    assert started.status_code == 202
    assert started.json()["total"] == 73
    job = started.json()["job_id"]
    status = client.get(f"/api/threat-lab/jobs/{job}",
                        headers=headers).json()
    assert status["state"] == "done"
    assert status["done"] == 73
    result = client.get(f"/api/threat-lab/jobs/{job}/result",
                        headers=headers).json()
    assert result["total_playbooks"] == 73


def test_no_duplicate_threat_lab_ui_remains(client: TestClient) -> None:
    from app.dashboard_api import _CONSOLE_FILES

    engine = Path("app/threat_lab_page.py").read_text(encoding="utf-8")
    for gone in ("def render_threat_lab_page", "def _render_form",
                 "def _render_results", "_PAGE_SCRIPT", "_PAGE_STYLE",
                 "get_threat_lab_page"):
        assert gone not in engine, gone
    owners = []
    for name in _CONSOLE_FILES:
        if not name.endswith(".js"):
            continue
        body = client.get(f"/dashboard/{name}").text
        assert "/dashboard/threat-lab" not in body, name
        if 'Views["threat-lab"]' in body:
            owners.append(name)
    assert owners == ["console-views-redteam.js"]


def test_export_csv_still_served_from_console_reports(
        client: TestClient) -> None:
    redteam = client.get("/dashboard/console-views-redteam.js").text
    assert "/api/export/csv" in redteam
    assert "/api/export/pdf" in redteam
