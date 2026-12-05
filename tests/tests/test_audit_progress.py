"""Audit progress + cancel tests: counts, ETA, cancel flow."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from agentshield.threat_lab.audit_runner import (
    CancelledAudit,
    FullAuditRunner,
)
from app import database, security, threat_lab_wiring as wiring
from app.main import app
from app.threat_lab_page import (
    _JOBS,
    _JOBS_LOCK,
    _run_job,
    build_audit_config,
)

client = TestClient(app)
PAGE_SOURCE = Path("app/threat_lab_page.py").read_text(encoding="utf-8")


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("AGENTSHIELD_API_KEY", raising=False)
    monkeypatch.delenv("KRYOMSHIELD_API_KEY", raising=False)
    monkeypatch.setenv("AGENTSHIELD_ENV", "test")
    security.reset_rate_limiter()
    database.configure_database(tmp_path / "test_prog.db")
    database.initialize_database()
    wiring.reset_last_audit()
    monkeypatch.setattr(
        wiring, "LAST_AUDIT_PATH", tmp_path / "audit_report.json"
    )
    with _JOBS_LOCK:
        _JOBS.clear()
    yield
    with _JOBS_LOCK:
        _JOBS.clear()
    wiring.reset_last_audit()
    database.configure_database(None)
    security.reset_rate_limiter()


def _config(tmp_path: Path, ids: list[str]):
    out = str(tmp_path / "prog")
    return build_audit_config("sample", None, out, ids)


def test_progress_callback_counts(tmp_path: Path) -> None:
    seen: list[tuple[int, int]] = []
    config = _config(tmp_path, ["TL-MEM-002", "TL-RAG-001", "TL-INJ-001"])
    FullAuditRunner().run_audit(
        config, on_progress=lambda d, t: seen.append((d, t))
    )
    assert seen == [(1, 3), (2, 3), (3, 3)]


def test_progress_cancel_stops_run(tmp_path: Path) -> None:
    def _cancel_after_one(done: int, total: int) -> None:
        if done >= 1:
            raise CancelledAudit("stop")

    config = _config(tmp_path, ["TL-MEM-002", "TL-RAG-001", "TL-INJ-001"])
    with pytest.raises(CancelledAudit):
        FullAuditRunner().run_audit(config, on_progress=_cancel_after_one)


def test_run_job_honors_cancel_flag(tmp_path: Path) -> None:
    config = _config(tmp_path, ["TL-MEM-002", "TL-RAG-001"])
    job_id = "tl-cancelme"
    with _JOBS_LOCK:
        _JOBS[job_id] = {
            "job_id": job_id,
            "mode": "quick",
            "total": 2,
            "done": 0,
            "state": "queued",
            "error": "",
            "audit": None,
            "started_at": None,
            "cancel_requested": True,
        }
    _run_job(job_id, config)
    with _JOBS_LOCK:
        assert _JOBS[job_id]["state"] == "cancelled"


def test_run_job_records_progress(tmp_path: Path) -> None:
    config = _config(tmp_path, ["TL-MEM-002", "TL-RAG-001"])
    job_id = "tl-progress"
    with _JOBS_LOCK:
        _JOBS[job_id] = {
            "job_id": job_id,
            "mode": "quick",
            "total": 2,
            "done": 0,
            "state": "queued",
            "error": "",
            "audit": None,
            "started_at": None,
            "cancel_requested": False,
        }
    _run_job(job_id, config)
    with _JOBS_LOCK:
        job = _JOBS[job_id]
    assert job["state"] == "done"
    assert job["done"] == 2
    assert job["started_at"] is not None


def test_cancel_endpoint_404_and_409(tmp_path: Path, monkeypatch) -> None:
    from app import threat_lab_page

    monkeypatch.setattr(
        threat_lab_page, "RUNS_BASE_DIR", tmp_path / "runs"
    )
    missing = client.delete("/dashboard/threat-lab/api/jobs/tl-nope")
    assert missing.status_code == 404
    started = client.post(
        "/dashboard/threat-lab/api/run", json={"mode": "quick"}
    )
    assert started.status_code == 202
    finished = client.delete(
        f"/dashboard/threat-lab/api/jobs/{started.json()['job_id']}"
    )
    assert finished.status_code == 409
    assert finished.json()["state"] == "done"


def test_job_status_has_eta_key(tmp_path: Path, monkeypatch) -> None:
    from app import threat_lab_page

    monkeypatch.setattr(
        threat_lab_page, "RUNS_BASE_DIR", tmp_path / "runs"
    )
    started = client.post(
        "/dashboard/threat-lab/api/run", json={"mode": "quick"}
    )
    status = client.get(
        f"/dashboard/threat-lab/api/jobs/{started.json()['job_id']}"
    ).json()
    assert "eta_seconds" in status
    assert status["done"] == 5


def test_progress_ui_elements_present() -> None:
    """Progress + cancel UI now lives in the console Threat Lab view."""
    view = Path("app/dashboard_web/console-views-redteam.js").read_text(
        encoding="utf-8"
    )
    for needle in (
        'Views["threat-lab"]',
        'id="tl-progress"',
        'id="tl-progress-label"',
        'id="tl-cancel"',
        "tlProgress",
        "eta_seconds",
        "cancelled",
        "/api/threat-lab/run",
        "/api/threat-lab/jobs/",
    ):
        assert needle in view, needle
