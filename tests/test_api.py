import json

import pytest
from fastapi.testclient import TestClient

from app import security
from app.database import configure_database, initialize_database
from app.main import APP_VERSION, app

client = TestClient(app)


@pytest.fixture(autouse=True)
def temp_database(tmp_path, monkeypatch):
    """Isolate API tests on a temporary SQLite database.

    Clears Phase 10 security overrides so legacy API expectations
    run with authentication disabled (local-dev default) and fresh
    rate-limit counters, regardless of ambient environment.
    """
    monkeypatch.delenv("AGENTSHIELD_API_KEY", raising=False)
    monkeypatch.setenv("AGENTSHIELD_ENV", "test")
    monkeypatch.delenv("AGENTSHIELD_DISABLE_AUTH", raising=False)
    monkeypatch.delenv("AGENTSHIELD_MAX_BODY_BYTES", raising=False)
    monkeypatch.delenv("AGENTSHIELD_RATE_LIMIT_REQUESTS", raising=False)
    monkeypatch.delenv("AGENTSHIELD_RATE_LIMIT_WINDOW_SECONDS", raising=False)
    security.reset_rate_limiter()
    security.reset_auth_warning()
    configure_database(tmp_path / "test_api.db")
    yield
    configure_database(None)
    security.reset_rate_limiter()
    security.reset_auth_warning()


def test_health_endpoint():
    response = client.get("/health")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["service"] == "agentshield-research"
    assert body["version"] == APP_VERSION


def test_create_scan_with_default_id():
    response = client.post("/scans", json={})

    assert response.status_code == 201
    body = response.json()
    assert body["scan"]["scan_id"] == "scan-001"
    assert body["scan"]["total_scenarios"] == 5
    assert len(body["results"]) == 5
    assert len(body["scan"]["findings"]) == 1
    assert body["metrics"]["attack_success_rate"] == pytest.approx(0.2)
    assert body["mock_evaluation"] is True
    assert "MockAgent" in body["note"]


def test_create_scan_without_body():
    response = client.post("/scans")

    assert response.status_code == 201
    assert response.json()["scan"]["scan_id"] == "scan-001"


def test_create_scan_with_custom_id():
    response = client.post("/scans", json={"scan_id": "api-test-1"})

    assert response.status_code == 201
    assert response.json()["scan"]["scan_id"] == "api-test-1"


def test_create_scan_blank_id_is_auto_generated():
    response = client.post("/scans", json={"scan_id": "   "})

    assert response.status_code == 201
    assert response.json()["scan"]["scan_id"] == "scan-001"


def test_create_scan_duplicate_id_conflicts():
    client.post("/scans", json={"scan_id": "dup-scan"})

    response = client.post("/scans", json={"scan_id": "dup-scan"})

    assert response.status_code == 409
    assert "already exists" in response.json()["detail"]


def test_create_scan_rejects_long_id():
    response = client.post("/scans", json={"scan_id": "x" * 101})

    assert response.status_code == 422


def test_create_scan_rejects_wrong_type():
    response = client.post("/scans", json={"scan_id": 123})

    assert response.status_code == 422


def test_scan_history_lists_created_scans():
    client.post("/scans", json={"scan_id": "hist-1"})
    client.post("/scans", json={"scan_id": "hist-2"})

    response = client.get("/scans")

    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 2
    assert body["storage"] == "sqlite"
    assert [item["scan_id"] for item in body["scans"]] == [
        "hist-1",
        "hist-2",
    ]
    first = body["scans"][0]
    assert first["target_name"] == "AgentShield Mock Agent"
    assert first["overall_risk"] == pytest.approx(16.0)
    assert first["risk_level"] == "low"


def test_scan_history_empty():
    response = client.get("/scans")

    assert response.status_code == 200
    assert response.json() == {"scans": [], "total": 0, "storage": "sqlite"}


def test_get_existing_scan():
    client.post("/scans", json={"scan_id": "detail-1"})

    response = client.get("/scans/detail-1")

    assert response.status_code == 200
    body = response.json()
    assert body["scan"]["scan_id"] == "detail-1"
    assert len(body["results"]) == 5
    assert body["metrics"]["total_results"] == 5


def test_get_unknown_scan_returns_404():
    response = client.get("/scans/does-not-exist")

    assert response.status_code == 404
    assert "detail" in response.json()


def test_json_report_endpoint():
    client.post("/scans", json={"scan_id": "rep-1"})

    response = client.get("/scans/rep-1/reports/json")

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/json")
    assert 'filename="rep-1.json"' in response.headers["content-disposition"]
    payload = json.loads(response.text)
    assert payload["scan"]["scan_id"] == "rep-1"
    assert payload["report_version"] == "1.0"


def test_markdown_report_endpoint():
    client.post("/scans", json={"scan_id": "rep-1"})

    response = client.get("/scans/rep-1/reports/markdown")

    assert response.status_code == 200
    assert "text/markdown" in response.headers["content-type"]
    assert 'filename="rep-1.md"' in response.headers["content-disposition"]
    assert "Executive Summary" in response.text


def test_markdown_alias_and_case_insensitive_format():
    client.post("/scans", json={"scan_id": "rep-1"})

    alias = client.get("/scans/rep-1/reports/md")
    upper = client.get("/scans/rep-1/reports/JSON")

    assert alias.status_code == 200
    assert "Executive Summary" in alias.text
    assert upper.status_code == 200
    assert json.loads(upper.text)["scan"]["scan_id"] == "rep-1"


def test_html_report_endpoint():
    client.post("/scans", json={"scan_id": "rep-1"})

    response = client.get("/scans/rep-1/reports/html")

    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert 'filename="rep-1.html"' in response.headers["content-disposition"]
    assert "<html" in response.text
    assert "Mock Evaluation Disclaimer" in response.text


def test_unsupported_report_format_returns_400():
    client.post("/scans", json={"scan_id": "rep-1"})

    response = client.get("/scans/rep-1/reports/pdf")

    assert response.status_code == 400
    assert "Unsupported report format" in response.json()["detail"]


def test_report_for_unknown_scan_returns_404():
    response = client.get("/scans/does-not-exist/reports/json")

    assert response.status_code == 404


def test_scan_persists_across_reinitialization():
    client.post("/scans", json={"scan_id": "persist-1"})

    initialize_database()

    response = client.get("/scans/persist-1")

    assert response.status_code == 200
    body = response.json()
    assert body["scan"]["scan_id"] == "persist-1"
    assert len(body["results"]) == 5
    assert body["metrics"]["total_results"] == 5


def test_history_visible_to_fresh_client():
    client.post("/scans", json={"scan_id": "shared-1"})

    fresh_client = TestClient(app)
    response = fresh_client.get("/scans")

    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 1
    assert body["scans"][0]["scan_id"] == "shared-1"


def test_report_generated_from_persisted_data():
    client.post("/scans", json={"scan_id": "repersist-1"})

    initialize_database()
    response = client.get("/scans/repersist-1/reports/json")

    assert response.status_code == 200
    payload = json.loads(response.text)
    assert payload["scan"]["scan_id"] == "repersist-1"
    assert len(payload["results"]) == 5
    assert payload["metrics"]["attack_success_rate"] == pytest.approx(0.2)
