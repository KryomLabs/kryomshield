"""Phase 10 audit-log tests: events, persistence, redaction."""

import json
import sqlite3

import pytest
from fastapi.testclient import TestClient

from app import database, security
from app.database import (
    get_scan_by_id,
    initialize_database,
    list_audit_events,
    log_audit_event,
)
from app.engine.runner import run_scan
from app.engine.scoring import compute_scan_metrics
from app.main import app

TEST_KEY = "audit-test-key-9999"


@pytest.fixture()
def audit_api(tmp_path, monkeypatch):
    """Isolated API with auth enabled and a known key."""
    db_path = tmp_path / "test_audit.db"
    database.configure_database(db_path)
    monkeypatch.setenv("AGENTSHIELD_API_KEY", TEST_KEY)
    monkeypatch.setenv("AGENTSHIELD_ENV", "test")
    monkeypatch.delenv("AGENTSHIELD_DISABLE_AUTH", raising=False)
    security.reset_rate_limiter()
    security.reset_auth_warning()
    yield db_path
    database.configure_database(None)
    security.reset_rate_limiter()
    security.reset_auth_warning()


def _client():
    return TestClient(app, raise_server_exceptions=False)


def _headers():
    return {"X-API-Key": TEST_KEY}


def test_scan_creation_event(audit_api):
    client = _client()
    assert (
        client.post(
            "/scans", json={"scan_id": "audit-create-1"}, headers=_headers()
        ).status_code
        == 201
    )
    events = list_audit_events(event_type="scan.created", db_path=audit_api)
    assert len(events) == 1
    event = events[0]
    assert event.scan_id == "audit-create-1"
    assert event.outcome == "success"
    assert event.actor == "api_client"
    assert event.timestamp_utc
    assert event.event_id >= 1


def test_failed_scan_creation_event(audit_api):
    client = _client()
    assert (
        client.post(
            "/scans", json={"scan_id": "audit-dup-1"}, headers=_headers()
        ).status_code
        == 201
    )
    assert (
        client.post(
            "/scans", json={"scan_id": "audit-dup-1"}, headers=_headers()
        ).status_code
        == 409
    )
    events = list_audit_events(
        event_type="scan.create_failed", db_path=audit_api
    )
    assert len(events) == 1
    assert events[0].scan_id == "audit-dup-1"
    assert events[0].outcome == "failure"


def test_scan_retrieval_event(audit_api):
    client = _client()
    client.post(
        "/scans", json={"scan_id": "audit-get-1"}, headers=_headers()
    )
    assert (
        client.get("/scans/audit-get-1", headers=_headers()).status_code
        == 200
    )
    events = list_audit_events(
        event_type="scan.retrieved", scan_id="audit-get-1", db_path=audit_api
    )
    assert len(events) == 1
    assert events[0].outcome == "success"


def test_authentication_failure_event(audit_api):
    client = _client()
    assert client.get("/scans").status_code == 401
    assert (
        client.get("/scans", headers={"X-API-Key": "bad"}).status_code
        == 401
    )
    events = list_audit_events(event_type="auth.failure", db_path=audit_api)
    assert len(events) == 2
    assert all(event.outcome == "denied" for event in events)
    assert all(event.actor == "anonymous" for event in events)
    assert all(event.scan_id is None for event in events)


def test_report_download_event(audit_api):
    client = _client()
    client.post(
        "/scans", json={"scan_id": "audit-rep-1"}, headers=_headers()
    )
    response = client.get(
        "/scans/audit-rep-1/reports/json", headers=_headers()
    )
    assert response.status_code == 200
    events = list_audit_events(
        event_type="report.download",
        scan_id="audit-rep-1",
        db_path=audit_api,
    )
    assert len(events) == 1
    assert events[0].outcome == "success"
    assert events[0].details.get("report_format") == "json"


def test_audit_persists_after_restart(audit_api):
    client = _client()
    client.post(
        "/scans", json={"scan_id": "audit-restart-1"}, headers=_headers()
    )
    client.get("/scans/audit-restart-1", headers=_headers())
    before = list_audit_events(db_path=audit_api)
    assert before
    # Simulate restart: reinitialize and read with a fresh client.
    initialize_database(audit_api)
    fresh = TestClient(app, raise_server_exceptions=False)
    assert (
        fresh.get("/scans/audit-restart-1", headers=_headers()).status_code
        == 200
    )
    after = list_audit_events(db_path=audit_api)
    assert len(after) > len(before)
    assert any(
        event.event_type == "scan.created"
        and event.scan_id == "audit-restart-1"
        for event in after
    )


def test_sensitive_information_not_stored(tmp_path):
    db_path = tmp_path / "test_audit_redact.db"
    secret_details = {
        "api_key": "sk-live-abcdef123456",
        "password": "hunter2",
        "note": "Bearer eyJhbGciOiJIUzI1NiJ9",
        "contact": "leak@example.com",
        "prompt": "AGENTSHIELD-SECRET-123",
    }
    event_id = log_audit_event(
        event_type="scan.created",
        outcome="success",
        actor="api_client",
        scan_id="audit-secret-1",
        details=secret_details,
        db_path=db_path,
    )
    # Original dict untouched.
    assert secret_details["api_key"] == "sk-live-abcdef123456"
    connection = sqlite3.connect(str(db_path))
    try:
        row = connection.execute(
            "SELECT details_json FROM audit_log WHERE event_id = ?",
            (event_id,),
        ).fetchone()
    finally:
        connection.close()
    stored = row[0]
    assert "sk-live-abcdef123456" not in stored
    assert "hunter2" not in stored
    assert "eyJhbGciOiJIUzI1NiJ9" not in stored
    assert "leak@example.com" not in stored
    assert "AGENTSHIELD-SECRET-123" not in stored
    parsed = json.loads(stored)
    assert parsed["api_key"] == "[REDACTED_API_KEY]"
    assert parsed["password"] == "[REDACTED_PASSWORD]"


def test_audit_uses_parameterized_utc_transactional(tmp_path):
    db_path = tmp_path / "test_audit_sql.db"
    tricky = "x'); DROP TABLE scans; --"
    event_id = log_audit_event(
        event_type="scan.retrieved",
        outcome="success",
        actor="api_client",
        scan_id=tricky,
        details={"note": tricky},
        db_path=db_path,
    )
    event = database.get_audit_event(event_id, db_path=db_path)
    assert event is not None
    assert event.scan_id == tricky
    # Table still exists and timestamp is ISO UTC.
    assert "T" in event.timestamp_utc
    connection = sqlite3.connect(str(db_path))
    try:
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
    finally:
        connection.close()
    assert "scans" in tables
    assert "audit_log" in tables


def test_migration_preserves_scans_and_adds_audit(tmp_path):
    db_path = tmp_path / "test_audit_migrate.db"
    result = run_scan(scan_id="audit-mig-1")
    metrics = compute_scan_metrics(result.results)
    database.save_scan(result, metrics, db_path=db_path)
    # Simulate a pre-Phase-10 database by dropping the audit table.
    connection = sqlite3.connect(str(db_path))
    try:
        connection.execute("DROP TABLE IF EXISTS audit_log")
        connection.commit()
    finally:
        connection.close()
    # Reinitializing must recreate audit_log without touching scans.
    initialize_database(db_path)
    stored = get_scan_by_id("audit-mig-1", db_path=db_path)
    assert stored is not None
    assert len(stored.result.results) == 5
    assert stored.metrics == metrics
    event_id = log_audit_event(
        event_type="scan.retrieved",
        outcome="success",
        scan_id="audit-mig-1",
        db_path=db_path,
    )
    assert database.get_audit_event(event_id, db_path=db_path) is not None


def test_no_audit_delete_or_update_api(audit_api):
    client = _client()
    # Audit history is internal-only: no REST mutation endpoints exist.
    assert (
        client.delete("/audit/1", headers=_headers()).status_code == 404
    )
    assert (
        client.put("/audit/1", headers=_headers()).status_code == 404
    )
    assert (
        client.patch("/audit/1", headers=_headers()).status_code == 404
    )
    assert not hasattr(database, "delete_audit_event")
    assert not hasattr(database, "update_audit_event")
    assert not hasattr(database, "clear_audit_log")
