"""Retired resizable grid: redirect to console + threat-map API shape.

The classic draggable/resizable grid was deleted 2026-12-02 (the
console uses a fixed layout by design). Its URL must 302 to
/dashboard/console. The /api/threat-map backend contract stays
pinned here.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import database, security, threat_lab_wiring as wiring
from app.main import app
from app.threat_lab_page import run_quick_demo

client = TestClient(app)


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("AGENTSHIELD_RATE_LIMIT_REQUESTS", raising=False)
    monkeypatch.delenv(
        "AGENTSHIELD_RATE_LIMIT_WINDOW_SECONDS", raising=False
    )
    security.reset_rate_limiter()
    database.configure_database(tmp_path / "test_resizable.db")
    database.initialize_database()
    wiring.reset_last_audit()
    monkeypatch.setattr(
        wiring, "LAST_AUDIT_PATH", tmp_path / "audit_report.json"
    )
    yield
    wiring.reset_last_audit()
    database.configure_database(None)
    security.reset_rate_limiter()


def test_old_dashboard_redirects_to_console() -> None:
    response = client.get("/dashboard", follow_redirects=False)
    assert response.status_code == 302
    assert response.headers["location"] == "/dashboard/console"
    followed = TestClient(app).get("/dashboard")
    assert followed.status_code == 200
    assert 'id="view"' in followed.text


def test_api_threat_map_shape_unchanged(tmp_path: Path) -> None:
    audit = run_quick_demo(output_dir=str(tmp_path / "audit"))
    wiring.record_last_audit(audit)
    payload = client.get("/api/threat-map").json()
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
    assert isinstance(payload["nodes"], list)
    assert payload["nodes"]
    node = payload["nodes"][0]
    assert set(node) >= {"id", "type", "label", "compromised"}


def test_api_threat_map_empty_shape() -> None:
    payload = client.get("/api/threat-map").json()
    assert payload == {"empty": True, "message": "Run Quick Demo"}
