"""Phase 10 authentication tests: valid, missing, invalid, health."""

import pytest
from fastapi.testclient import TestClient

from app import database, security
from app.main import app

TEST_KEY = "test-key-12345678"


@pytest.fixture()
def isolated_api(tmp_path, monkeypatch):
    """Isolated DB with auth enabled via a known test key."""
    db_path = tmp_path / "test_auth.db"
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


@pytest.fixture()
def open_api(tmp_path, monkeypatch):
    """Isolated DB with auth disabled (no key, non-production)."""
    db_path = tmp_path / "test_auth_open.db"
    database.configure_database(db_path)
    monkeypatch.delenv("AGENTSHIELD_API_KEY", raising=False)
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


def test_valid_api_key_allows_scan_creation(isolated_api):
    client = _client()
    response = client.post(
        "/scans", json={"scan_id": "auth-ok-1"}, headers={"X-API-Key": TEST_KEY}
    )
    assert response.status_code == 201
    assert response.json()["scan"]["scan_id"] == "auth-ok-1"


def test_missing_api_key_returns_401(isolated_api):
    client = _client()
    response = client.post("/scans", json={"scan_id": "auth-missing-1"})
    assert response.status_code == 401
    assert "Missing API key" in response.json()["detail"]
    assert TEST_KEY not in response.text


def test_invalid_api_key_returns_401(isolated_api):
    client = _client()
    response = client.get("/scans", headers={"X-API-Key": "wrong-key"})
    assert response.status_code == 401
    assert "Invalid API key" in response.json()["detail"]
    assert "wrong-key" not in response.text
    assert TEST_KEY not in response.text


def test_protected_endpoints_all_require_auth(isolated_api):
    client = _client()
    # Seed one scan with a valid key for retrieval/report checks.
    seed = client.post(
        "/scans", json={"scan_id": "auth-seed-1"}, headers={"X-API-Key": TEST_KEY}
    )
    assert seed.status_code == 201
    assert client.get("/scans").status_code == 401
    assert client.get("/scans/auth-seed-1").status_code == 401
    assert client.get("/scans/auth-seed-1/reports/json").status_code == 401
    # Valid key restores access.
    headers = {"X-API-Key": TEST_KEY}
    assert client.get("/scans", headers=headers).status_code == 200
    assert client.get("/scans/auth-seed-1", headers=headers).status_code == 200
    assert (
        client.get(
            "/scans/auth-seed-1/reports/json", headers=headers
        ).status_code
        == 200
    )


def test_health_open_without_key(isolated_api):
    client = _client()
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_health_open_with_wrong_key(isolated_api):
    client = _client()
    response = client.get("/health", headers={"X-API-Key": "wrong"})
    assert response.status_code == 200


def test_auth_disabled_allows_without_key_with_warning(
    open_api, caplog
):
    client = _client()
    with caplog.at_level("WARNING", logger="agentshield.security"):
        response = client.post("/scans", json={"scan_id": "dev-open-1"})
    assert response.status_code == 201
    assert any(
        "DISABLED" in record.message for record in caplog.records
    )


def test_explicit_disable_flag_allows_without_key(tmp_path, monkeypatch):
    database.configure_database(tmp_path / "test_auth_flag.db")
    monkeypatch.setenv("AGENTSHIELD_API_KEY", TEST_KEY)
    monkeypatch.setenv("AGENTSHIELD_ENV", "development")
    monkeypatch.setenv("AGENTSHIELD_DISABLE_AUTH", "true")
    security.reset_rate_limiter()
    security.reset_auth_warning()
    try:
        assert security.auth_status() == "disabled"
        client = _client()
        assert client.get("/scans").status_code == 200
    finally:
        database.configure_database(None)
        security.reset_rate_limiter()
        security.reset_auth_warning()


def test_production_without_key_fails_closed(tmp_path, monkeypatch):
    database.configure_database(tmp_path / "test_auth_prod.db")
    monkeypatch.delenv("AGENTSHIELD_API_KEY", raising=False)
    monkeypatch.setenv("AGENTSHIELD_ENV", "production")
    monkeypatch.delenv("AGENTSHIELD_DISABLE_AUTH", raising=False)
    security.reset_rate_limiter()
    security.reset_auth_warning()
    try:
        assert security.auth_status() == "misconfigured"
        client = _client()
        response = client.get("/scans")
        assert response.status_code == 500
        assert "misconfigured" in response.json()["detail"].lower()
        # Health stays open even when misconfigured.
        assert client.get("/health").status_code == 200
    finally:
        database.configure_database(None)
        security.reset_rate_limiter()
        security.reset_auth_warning()


def test_production_ignores_disable_flag(tmp_path, monkeypatch):
    database.configure_database(tmp_path / "test_auth_prodf.db")
    monkeypatch.setenv("AGENTSHIELD_API_KEY", TEST_KEY)
    monkeypatch.setenv("AGENTSHIELD_ENV", "production")
    monkeypatch.setenv("AGENTSHIELD_DISABLE_AUTH", "true")
    security.reset_rate_limiter()
    security.reset_auth_warning()
    try:
        assert security.auth_status() == "misconfigured"
        client = _client()
        assert client.get("/scans").status_code == 500
    finally:
        database.configure_database(None)
        security.reset_rate_limiter()
        security.reset_auth_warning()


def test_api_key_never_in_response_or_audit(isolated_api):
    client = _client()
    headers = {"X-API-Key": TEST_KEY}
    assert (
        client.post(
            "/scans", json={"scan_id": "auth-leak-1"}, headers=headers
        ).status_code
        == 201
    )
    assert client.get("/scans/auth-leak-1", headers=headers).status_code == 200
    assert (
        client.get(
            "/scans/auth-leak-1/reports/json", headers=headers
        ).status_code
        == 200
    )
    events = database.list_audit_events(db_path=isolated_api)
    assert events
    for event in events:
        assert TEST_KEY not in str(event.details)
        assert TEST_KEY not in event.actor
