"""Phase 3C tests: export PDF/CSV, audit log view, roles UI (new only)."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import database, security, threat_lab_wiring as wiring
from app.main import app


@pytest.fixture()
def client(tmp_path: Path, monkeypatch) -> TestClient:
    monkeypatch.delenv("AGENTSHIELD_API_KEY", raising=False)
    monkeypatch.delenv("KRYOMSHIELD_API_KEY", raising=False)
    monkeypatch.setenv("AGENTSHIELD_ENV", "test")
    monkeypatch.setenv(
        "KRYOMSHIELD_FRAMEWORK_STORE", str(tmp_path / "tags.json")
    )
    monkeypatch.setenv("KRYOMSHIELD_TIER", "enterprise")
    monkeypatch.setattr(wiring, "LAST_AUDIT_PATH", tmp_path / "audit.json")
    wiring.reset_last_audit()
    security.reset_rate_limiter()
    database.configure_database(tmp_path / "test_3c.db")
    database.initialize_database()
    yield TestClient(app)
    wiring.reset_last_audit()
    database.configure_database(None)
    security.reset_rate_limiter()


def _sample_audit() -> dict:
    return {
        "level": "HIGH",
        "score": 420,
        "results": [
            {"playbook_id": "TL-INJ-001", "status": "FAIL"},
            {"playbook_id": "TL-MEM-002", "status": "PASS"},
        ],
        "impacts": [
            {"playbook_id": "TL-INJ-001", "estimated_loss_max": 250000.0}
        ],
        "fixes": [
            {
                "playbook_id": "TL-INJ-001",
                "guardrail_rule": "deny direct tool exec",
                "prompt_patch": "adddeny",
            }
        ],
    }


# --- Export PDF ---


def test_export_pdf_empty_honest(client: TestClient) -> None:
    resp = client.get("/api/export/pdf")
    assert resp.status_code == 200
    assert resp.content.startswith(b"%PDF")
    assert b"Not yet audited" in resp.content


def test_export_pdf_with_audit(client: TestClient) -> None:
    wiring.record_last_audit(_sample_audit())
    resp = client.get("/api/export/pdf")
    assert resp.status_code == 200
    assert resp.content.startswith(b"%PDF")
    for needle in (b"HIGH", b"420", b"TL-INJ-001", b"Rs", b"deny"):
        assert needle in resp.content, needle


def test_export_pdf_locked_off_enterprise(
    client: TestClient, monkeypatch
) -> None:
    monkeypatch.setenv("KRYOMSHIELD_TIER", "startup")
    resp = client.get("/api/export/pdf")
    assert resp.status_code == 403
    assert "Upgrade to Enterprise" in resp.json()["detail"]


# --- Export CSV ---


def test_export_csv_empty_honest(client: TestClient) -> None:
    resp = client.get("/api/export/csv")
    assert resp.status_code == 200
    assert "agent,framework,risk,trust,last_scan,status" in resp.text
    assert "Not yet audited" in resp.text


def test_export_csv_agents_and_tags(client: TestClient) -> None:
    agent = database.save_agent(name="csv-bot", endpoint_url="mock")
    database.update_agent(agent.agent_id, status="connected", risk_score=30.0)
    tag = client.post(
        "/api/export/framework-tags",
        json={"agent_id": agent.agent_id, "framework": "crewai"},
    )
    assert tag.status_code == 200
    resp = client.get("/api/export/csv")
    assert resp.status_code == 200
    assert "csv-bot" in resp.text
    assert "CrewAI" in resp.text
    assert "30.0" in resp.text
    assert "70.0" in resp.text  # trust = 100 - risk


def test_export_csv_locked_off_enterprise(
    client: TestClient, monkeypatch
) -> None:
    monkeypatch.setenv("KRYOMSHIELD_TIER", "growth")
    resp = client.get("/api/export/csv")
    assert resp.status_code == 403


def test_framework_tags_roundtrip(client: TestClient) -> None:
    posted = client.post(
        "/api/export/framework-tags",
        json={
            "agent_id": 7,
            "framework": "openai_agents",
            "model": "gpt-4o-mini",
            "agent_count": 2,
        },
    )
    assert posted.status_code == 200
    assert posted.json()["tag"]["framework"] == "openai_agents"
    read = client.get("/api/export/framework-tags")
    assert read.json()["tags"]["7"]["model"] == "gpt-4o-mini"


# --- Audit log view ---


def test_audit_log_empty(client: TestClient) -> None:
    resp = client.get("/api/audit-log")
    assert resp.status_code == 200
    assert resp.json() == {"rows": [], "total": 0}


def test_audit_log_rows_search_filter(client: TestClient) -> None:
    database.log_audit_event(
        "agent.created", "success", actor="admin",
        details={"agent_id": 3},
    )
    database.log_audit_event("scan.created", "success", actor="admin")
    all_rows = client.get("/api/audit-log")
    assert all_rows.json()["total"] == 2
    row = all_rows.json()["rows"][0]
    assert set(row) == {"id", "time", "user", "action", "agent", "result"}
    assert client.get("/api/audit-log", params={"agent": "3"}).json()[
        "total"
    ] == 1
    assert client.get("/api/audit-log", params={"action": "scan"}).json()[
        "total"
    ] == 1
    assert client.get("/api/audit-log", params={"search": "agent.created"}).json()[
        "total"
    ] == 1


def test_audit_log_locked_off_enterprise(
    client: TestClient, monkeypatch
) -> None:
    monkeypatch.setenv("KRYOMSHIELD_TIER", "startup")
    resp = client.get("/api/audit-log")
    assert resp.status_code == 403
    assert "Upgrade to Enterprise" in resp.json()["detail"]


# --- Threat Lab export buttons + dashboard markers ---


def test_console_export_card_tier_copy() -> None:
    """Classic page retired: tier-gated export lives in Red Team Reports."""
    from pathlib import Path as _Path

    redteam = _Path("app/dashboard_web/console-views-redteam.js").read_text(
        encoding="utf-8"
    )
    assert "/api/export/pdf" in redteam
    assert "/api/export/csv" in redteam
    assert "Server tier-gated (403 when locked)" in redteam


def test_threat_lab_export_buttons_enterprise(monkeypatch) -> None:
    from app import threat_lab_page  # noqa: F401  (engine module kept)

    monkeypatch.setenv("KRYOMSHIELD_TIER", "enterprise")
    from pathlib import Path as _Path

    redteam = _Path("app/dashboard_web/console-views-redteam.js").read_text(
        encoding="utf-8"
    )
    assert "/api/export/pdf" in redteam
    assert "/api/export/csv" in redteam


def test_dashboard_retired_redirects_to_console(client: TestClient) -> None:
    """Classic export/audit panel deleted 2026-12-02: URL redirects.

    Exports live on console screen 12 + org profile S6; the audit
    vault is console screen 22. Backend export/audit APIs above are
    unchanged.
    """
    response = client.get("/dashboard", follow_redirects=False)
    assert response.status_code == 302
    assert response.headers["location"] == "/dashboard/console"
