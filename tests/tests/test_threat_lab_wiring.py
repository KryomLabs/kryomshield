"""Threat Lab dashboard wiring tests (routes, threat map, agent rows)."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import database, security, threat_lab_wiring as wiring
from app.main import app
from app.threat_lab_page import register_routes, run_quick_demo

client = TestClient(app)


@pytest.fixture(autouse=True)
def _clean_last_audit(tmp_path: Path, monkeypatch) -> None:
    """Isolate last-audit store, DB, and rate limiter per test."""
    monkeypatch.delenv("AGENTSHIELD_RATE_LIMIT_REQUESTS", raising=False)
    monkeypatch.delenv(
        "AGENTSHIELD_RATE_LIMIT_WINDOW_SECONDS", raising=False
    )
    security.reset_rate_limiter()
    database.configure_database(tmp_path / "test_wiring.db")
    database.initialize_database()
    wiring.reset_last_audit()
    monkeypatch.setattr(
        wiring, "LAST_AUDIT_PATH", tmp_path / "audit_report.json"
    )
    yield
    wiring.reset_last_audit()
    database.configure_database(None)
    security.reset_rate_limiter()


def _record_demo_audit(tmp_path: Path) -> dict:
    audit = run_quick_demo(output_dir=str(tmp_path / "audit"))
    return wiring.record_last_audit(audit)


def test_dashboard_threat_lab_page_200() -> None:
    response = client.get("/dashboard/threat-lab")
    assert response.status_code == 200
    assert "Threat Lab" in response.text
    assert "KryomShield Advanced Threat Lab" in response.text
    assert "text/html" in response.headers.get("content-type", "")
    assert response.headers.get("content-type", "") != "application/json"


def test_threat_lab_alias_200() -> None:
    response = client.get("/threat-lab")
    assert response.status_code == 200
    assert "KryomShield Advanced Threat Lab" in response.text
    assert "Quick Demo (5 playbooks)" in response.text


def test_threat_map_empty() -> None:
    payload = client.get("/api/threat-map").json()
    assert payload == {"empty": True, "message": "Run Quick Demo"}


def test_threat_map_after_audit(tmp_path: Path) -> None:
    audit = _record_demo_audit(tmp_path)
    payload = client.get("/api/threat-map").json()
    assert payload.get("empty") is not True
    assert set(payload) >= {
        "nodes",
        "edges",
        "last_audit_at",
        "total_playbooks",
        "fail_count",
        "worst_attack",
    }
    assert payload["total_playbooks"] == 5
    assert payload["fail_count"] == audit["fail_count"]
    assert isinstance(payload["nodes"], list) and payload["nodes"]
    assert payload["last_audit_at"]
    worst = payload["worst_attack"]
    assert worst is not None
    assert set(worst) >= {"playbook_id", "title"}
    assert payload["twin_id"] == audit["twin_id"]


def test_threat_map_file_fallback(tmp_path: Path) -> None:
    _record_demo_audit(tmp_path)
    wiring.reset_last_audit()  # drop memory: file must still serve
    payload = client.get("/api/threat-map").json()
    assert payload.get("empty") is not True
    assert payload["total_playbooks"] == 5


def test_build_agent_rows_dedupes() -> None:
    scans = [
        {
            "target_name": "KryomShield Mock Agent",
            "overall_risk": 40.0,
            "started_at": "2026-01-01T00:00:00",
        },
        {
            "target_name": "KryomShield Mock Agent",
            "overall_risk": 30.0,
            "started_at": "2026-01-02T00:00:00",
        },
        {
            "target_name": "Shop Bot",
            "overall_risk": 10.0,
            "started_at": "2026-01-03T00:00:00",
        },
    ]
    rows = wiring.build_agent_rows(scans, None)
    assert [row["agent_id"] for row in rows] == [
        "KryomShield Mock Agent",
        "Shop Bot",
    ]
    mock = rows[0]
    assert mock["risk"] == 30.0  # latest scan wins
    assert mock["trust"] == 70.0


def test_build_agent_rows_twin_fallback(tmp_path: Path) -> None:
    audit = run_quick_demo(output_dir=str(tmp_path / "audit"))
    rows = wiring.build_agent_rows([], audit)
    assert len(rows) == 1
    (row,) = rows
    assert row["agent_id"] == "audit-demo-twin"
    assert row["name"] == "Sample Vulnerable Twin"
    assert row["score"] == audit["score"]
    assert row["source"] == "threat-lab"


def test_build_agent_rows_empty() -> None:
    assert wiring.build_agent_rows([], None) == []


def test_agent_risk_endpoint_shape() -> None:
    response = client.get("/dashboard/agent-risk")
    assert response.status_code == 200
    payload = response.json()
    assert set(payload) >= {"agents"}
    assert isinstance(payload["agents"], list)
    names = [
        row["agent_id"]
        for row in payload["agents"]
        if isinstance(row, dict) and "agent_id" in row
    ]
    assert len(names) == len(set(names))  # distinct agents only


def test_quick_demo_run_updates_last_audit_file(tmp_path: Path) -> None:
    started = client.post(
        "/dashboard/threat-lab/api/run",
        json={"mode": "quick", "twin": "sample", "impact": {}},
    )
    assert started.status_code == 202
    assert wiring.LAST_AUDIT_PATH.is_file()
    stored = json.loads(wiring.LAST_AUDIT_PATH.read_text(encoding="utf-8"))
    assert stored["total_playbooks"] == 5
    assert stored["recorded_at"]
    payload = client.get("/api/threat-map").json()
    assert payload["total_playbooks"] == 5


def test_no_duplicate_wiring_routes() -> None:
    paths = [getattr(route, "path", "") for route in app.routes]
    for expected in ("/threat-lab", "/api/threat-map", "/dashboard/agent-risk"):
        assert paths.count(expected) == 1, expected
    register_routes(app)  # second call must not duplicate
    again = [getattr(route, "path", "") for route in app.routes]
    for expected in (
        "/dashboard/threat-lab",
        "/threat-lab",
        "/api/threat-map",
        "/dashboard/agent-risk",
    ):
        assert again.count(expected) == 1, expected


def test_existing_routes_intact() -> None:
    response = client.get("/dashboard")
    assert response.status_code == 200
    assert "My Agents" in response.text
    assert client.get("/dashboard/layers").status_code == 200
    assert "Run Quick Demo" in Path("app/dashboard_web/app.js").read_text(
        encoding="utf-8"
    )


def test_dashboard_js_wiring_pins() -> None:
    source = Path("app/dashboard_web/app.js").read_text(encoding="utf-8")
    for needle in (
        "/api/threat-map",
        "Run Quick Demo",
        "/dashboard/agent-risk",
        "/dashboard/threat-lab/api/run",
        "threat-map-quick-btn",
    ):
        assert needle in source, needle


def test_wiring_has_no_networking_imports() -> None:
    forbidden = re.compile(
        r"^\s*(?:import|from)\s+"
        r"(socket|ssl|urllib|http\.client|http\.server|requests|httpx|urllib3|aiohttp)\b",
        re.MULTILINE,
    )
    source = (Path("app") / "threat_lab_wiring.py").read_text(
        encoding="utf-8"
    )
    assert forbidden.search(source) is None
