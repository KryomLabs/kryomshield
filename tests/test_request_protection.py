"""Phase 10 request protection: validation, 413, 429, headers, errors."""

import pytest
from fastapi.testclient import TestClient

from app import database, security
from app.main import app


@pytest.fixture()
def protected_api(tmp_path, monkeypatch):
    """Isolated DB with auth disabled for protection-focused tests."""
    db_path = tmp_path / "test_protect.db"
    database.configure_database(db_path)
    monkeypatch.delenv("AGENTSHIELD_API_KEY", raising=False)
    monkeypatch.setenv("AGENTSHIELD_ENV", "test")
    monkeypatch.delenv("AGENTSHIELD_DISABLE_AUTH", raising=False)
    monkeypatch.delenv("AGENTSHIELD_MAX_BODY_BYTES", raising=False)
    monkeypatch.delenv("AGENTSHIELD_RATE_LIMIT_REQUESTS", raising=False)
    monkeypatch.delenv("AGENTSHIELD_RATE_LIMIT_WINDOW_SECONDS", raising=False)
    security.reset_rate_limiter()
    security.reset_auth_warning()
    yield db_path
    database.configure_database(None)
    security.reset_rate_limiter()
    security.reset_auth_warning()


def _client():
    return TestClient(app, raise_server_exceptions=False)


def test_invalid_input_wrong_type(protected_api):
    client = _client()
    response = client.post("/scans", json={"scan_id": 123})
    assert response.status_code == 422


def test_invalid_input_malicious_scan_id_rejected(protected_api):
    client = _client()
    response = client.post("/scans", json={"scan_id": "../../evil"})
    assert response.status_code == 422


def test_invalid_input_path_separators_rejected(protected_api):
    client = _client()
    assert (
        client.post("/scans", json={"scan_id": "a/b"}).status_code == 422
    )
    assert (
        client.post("/scans", json={"scan_id": "a\\b"}).status_code == 422
    )


def test_malformed_json_does_not_crash(protected_api):
    client = _client()
    response = client.post(
        "/scans",
        content="{not-valid-json",
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code in (400, 422)
    assert "traceback" not in response.text.lower()
    assert ".py" not in response.text.lower()
    # App still works afterwards.
    assert client.post("/scans", json={}).status_code == 201


def test_validation_boundaries(protected_api):
    client = _client()
    assert client.post("/scans", json={"scan_id": "x" * 100}).status_code == 201
    assert client.post("/scans", json={"scan_id": "y" * 101}).status_code == 422
    assert client.post("/scans", json={"scan_id": ""}).status_code == 201
    assert client.post("/scans", json={"scan_id": "   "}).status_code == 201
    # Overlong path params are rejected, not passed to the database.
    assert client.get("/scans/" + "z" * 101).status_code == 422
    assert (
        client.get("/scans/scan-001/reports/" + "f" * 21).status_code == 422
    )


def test_oversized_request_returns_413(tmp_path, monkeypatch):
    db_path = tmp_path / "test_413.db"
    database.configure_database(db_path)
    monkeypatch.delenv("AGENTSHIELD_API_KEY", raising=False)
    monkeypatch.setenv("AGENTSHIELD_ENV", "test")
    monkeypatch.setenv("AGENTSHIELD_MAX_BODY_BYTES", "100")
    security.reset_rate_limiter()
    security.reset_auth_warning()
    try:
        client = _client()
        big_body = {"scan_id": "x" * 500}
        response = client.post("/scans", json=big_body)
        assert response.status_code == 413
        assert "too large" in response.json()["detail"].lower()
        # Small requests still pass under the same limit.
        assert client.post("/scans", json={}).status_code == 201
    finally:
        database.configure_database(None)
        security.reset_rate_limiter()
        security.reset_auth_warning()


def test_rate_limit_returns_429(tmp_path, monkeypatch):
    db_path = tmp_path / "test_429.db"
    database.configure_database(db_path)
    monkeypatch.delenv("AGENTSHIELD_API_KEY", raising=False)
    monkeypatch.setenv("AGENTSHIELD_ENV", "test")
    monkeypatch.setenv("AGENTSHIELD_RATE_LIMIT_REQUESTS", "3")
    monkeypatch.setenv("AGENTSHIELD_RATE_LIMIT_WINDOW_SECONDS", "60")
    security.reset_rate_limiter()
    security.reset_auth_warning()
    try:
        client = _client()
        assert client.post("/scans", json={}).status_code == 201
        assert client.get("/scans").status_code == 200
        assert client.get("/scans/scan-001").status_code == 200
        limited = client.get("/scans")
        assert limited.status_code == 429
        assert "rate limit" in limited.json()["detail"].lower()
        assert "Retry-After" in limited.headers
        # Health stays exempt from rate limiting.
        assert client.get("/health").status_code == 200
    finally:
        database.configure_database(None)
        security.reset_rate_limiter()
        security.reset_auth_warning()


def test_rate_limiter_resets_between_windows():
    security.reset_rate_limiter()
    try:
        assert security.check_rate_limit("unit-test-client")
        security.reset_rate_limiter()
        assert security.check_rate_limit("unit-test-client")
    finally:
        security.reset_rate_limiter()


def test_security_headers_present(protected_api):
    client = _client()
    for response in (
        client.get("/health"),
        client.post("/scans", json={}),
        client.get("/scans"),
        client.get("/scans/does-not-exist"),
    ):
        assert response.headers.get("X-Content-Type-Options") == "nosniff"
        assert response.headers.get("X-Frame-Options") == "DENY"
        assert response.headers.get("Referrer-Policy") == "no-referrer"


def test_security_headers_on_errors(tmp_path, monkeypatch):
    db_path = tmp_path / "test_headers_err.db"
    database.configure_database(db_path)
    monkeypatch.setenv("AGENTSHIELD_API_KEY", "header-key-123")
    monkeypatch.setenv("AGENTSHIELD_ENV", "test")
    security.reset_rate_limiter()
    security.reset_auth_warning()
    try:
        client = _client()
        denied = client.get("/scans")
        assert denied.status_code == 401
        assert denied.headers.get("X-Content-Type-Options") == "nosniff"
        assert denied.headers.get("X-Frame-Options") == "DENY"
        assert denied.headers.get("Referrer-Policy") == "no-referrer"
    finally:
        database.configure_database(None)
        security.reset_rate_limiter()
        security.reset_auth_warning()


def test_no_wildcard_cors(protected_api):
    client = _client()
    response = client.options(
        "/scans",
        headers={
            "Origin": "https://example.com",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert response.headers.get("Access-Control-Allow-Origin") != "*"


def test_error_responses_hide_internals(protected_api, monkeypatch):
    monkeypatch.setenv("AGENTSHIELD_TEST_SECRET", "super-secret-xyz-789")
    client = _client()
    response = client.get("/scans/does-not-exist")
    assert response.status_code == 404
    body = response.text.lower()
    assert "traceback" not in body
    assert "super-secret-xyz-789" not in response.text
    assert ".py" not in body
    assert "select " not in body
    bad_format = client.get("/scans/scan-001/reports/csv")
    # scan-001 does not exist yet in this isolated DB, so seed first.
    if bad_format.status_code == 404:
        assert client.post("/scans", json={}).status_code == 201
        bad_format = client.get("/scans/scan-001/reports/csv")
    assert bad_format.status_code == 400
    assert "traceback" not in bad_format.text.lower()


def test_unhandled_errors_return_safe_500(protected_api, monkeypatch):
    import app.main as main_module

    def _boom(scan_id="x"):
        raise RuntimeError("boom-secret-marker-123")

    monkeypatch.setattr(main_module, "run_scan", _boom)
    client = _client()
    response = client.post("/scans", json={"scan_id": "err-500-1"})
    assert response.status_code == 500
    assert response.json() == {"detail": "Internal server error"}
    assert "boom-secret-marker-123" not in response.text
    assert "traceback" not in response.text.lower()
