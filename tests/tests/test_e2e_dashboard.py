"""End-to-end proof: console redirect -> Quick Demo -> score + certificate + fix kit.

Drives the real ASGI app over HTTP (in-process TestClient): the retired
/dashboard URL redirects to the console, the threat map returns real
stored data, a Quick Demo audit runs to completion, and the finished
job exposes a score, a signed certificate, and a fix kit. No
screenshots, no manual claims.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import database, security, threat_lab_wiring as wiring
from app.main import app
from app.threat_lab_page import _JOBS, _JOBS_LOCK


@pytest.fixture()
def client(tmp_path: Path, monkeypatch) -> TestClient:
    monkeypatch.delenv("AGENTSHIELD_API_KEY", raising=False)
    monkeypatch.delenv("KRYOMSHIELD_API_KEY", raising=False)
    monkeypatch.setenv("AGENTSHIELD_ENV", "test")
    security.reset_rate_limiter()
    database.configure_database(tmp_path / "test_e2e.db")
    database.initialize_database()
    wiring.reset_last_audit()
    monkeypatch.setattr(
        wiring, "LAST_AUDIT_PATH", tmp_path / "audit_report.json"
    )
    from app import threat_lab_page

    monkeypatch.setattr(
        threat_lab_page, "RUNS_BASE_DIR", tmp_path / "runs"
    )
    with _JOBS_LOCK:
        _JOBS.clear()
    yield TestClient(app)
    with _JOBS_LOCK:
        _JOBS.clear()
    wiring.reset_last_audit()
    database.configure_database(None)
    security.reset_rate_limiter()


def _wait_done(client: TestClient, job_id: str) -> dict:
    deadline = time.perf_counter() + 120.0
    last: dict = {}
    while time.perf_counter() < deadline:
        resp = client.get(f"/dashboard/threat-lab/api/jobs/{job_id}")
        assert resp.status_code == 200
        last = resp.json()
        if last["state"] in ("done", "error", "cancelled"):
            return last
        time.sleep(0.2)
    raise AssertionError(f"job {job_id} never finished: {last!r}")


def test_dashboard_page_redirects_to_console(client: TestClient) -> None:
    resp = client.get("/dashboard", follow_redirects=False)
    assert resp.status_code == 302
    assert resp.headers["location"] == "/dashboard/console"
    html = client.get("/dashboard").text
    assert 'id="view"' in html
    assert "/dashboard/console-ui.js" in html


def test_threat_map_returns_real_shape(client: TestClient) -> None:
    resp = client.get("/api/threat-map")
    assert resp.status_code == 200
    payload = resp.json()
    if payload.get("empty"):
        assert payload.get("message")
    else:
        assert isinstance(payload.get("nodes"), list)
        assert isinstance(payload.get("edges"), list)


def test_quick_demo_end_to_end(
    client: TestClient, tmp_path: Path
) -> None:
    started = client.post(
        "/dashboard/threat-lab/api/run", json={"mode": "quick"}
    )
    assert started.status_code == 202
    job_id = started.json()["job_id"]
    status = _wait_done(client, job_id)
    assert status["state"] == "done", status
    assert status["done"] == 5
    assert status["total"] == 5

    result = client.get(
        f"/dashboard/threat-lab/api/jobs/{job_id}/result"
    )
    assert result.status_code == 200
    summary = result.json()
    assert isinstance(summary["score"], (int, float))
    assert summary["certificate"]["certificate_id"]
    files = summary["files"]
    assert files, "finished audit must expose report files"

    downloaded = client.get(
        f"/dashboard/threat-lab/api/jobs/{job_id}/download",
        params={"file": "json"},
    )
    assert downloaded.status_code == 200
    audit = json.loads(downloaded.content.decode("utf-8"))
    assert audit["total_playbooks"] == 5
    assert isinstance(audit.get("fixes"), list)
    assert audit.get("certificate", {}).get("signature_hash"), (
        "certificate must carry a signature hash"
    )
    assert "twin" in str(audit.get("tested_on", "")).lower(), (
        "audit must be labelled as tested on the twin"
    )
    for key in ("json", "markdown", "html"):
        path = Path(str(files[key]))
        assert path.is_file(), f"missing report file: {key}"


def test_live_feed_serves_real_events(client: TestClient) -> None:
    resp = client.get("/api/live-feed", params={"once": "1"})
    assert resp.status_code == 200
    payload = resp.json()
    assert isinstance(payload.get("incidents"), list)
    assert isinstance(payload.get("threat_map"), dict)


def test_provider_health_reports_measured_status(
    client: TestClient,
) -> None:
    resp = client.get("/api/provider-health")
    assert resp.status_code == 200
    rows = resp.json().get("providers")
    assert isinstance(rows, list) and rows
    for row in rows:
        assert row["status"] in ("healthy", "down", "idle")
        assert "latency_ms" in row
