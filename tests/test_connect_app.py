"""Phase 10+11 Part B: Connect App from the dashboard.

Covers the agent registry API (create/list/detail/delete/test/
scan/adaptive-scan), SSRF guards, key masking/encryption, the
dashboard Connect App UI markers, and the Streamlit deprecation.
Remote endpoints use injected MockTransport clients; no test
performs a real network call.
"""

import os

import httpx
import pytest
from fastapi.testclient import TestClient

from app import database, security, settings
from app.agents import connector as agents_connector
from app.agents.registry import (
    decrypt_api_key,
    encrypt_api_key,
    validate_endpoint_url,
)
from app.main import app

client = TestClient(app)


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    """Isolate DB, settings storage, env, and agent HTTP per test."""
    for var in (
        "AGENTSHIELD_API_KEY",
        "AGENTSHIELD_DISABLE_AUTH",
        "AGENTSHIELD_MAX_BODY_BYTES",
        "AGENTSHIELD_RATE_LIMIT_REQUESTS",
        "AGENTSHIELD_RATE_LIMIT_WINDOW_SECONDS",
        "AGENTSHIELD_ALLOW_PRIVATE_ENDPOINTS",
        "OPENAI_API_KEY",
        "XAI_API_KEY",
        "META_MUSE_API_KEY",
        "META_MUSE_BASE_URL",
        "PROVIDER_DEFAULT",
        "PROVIDER_MODEL",
    ):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("AGENTSHIELD_ENV", "test")
    security.reset_rate_limiter()
    security.reset_auth_warning()
    environ_snapshot = dict(os.environ)
    settings.set_env_path(tmp_path / ".env")
    settings.reset_selection()
    database.configure_database(tmp_path / "test_connect_app.db")
    database.initialize_database()
    agents_connector.reset_client_factory()
    yield
    agents_connector.reset_client_factory()
    database.configure_database(None)
    settings.set_env_path(None)
    settings.reset_selection()
    os.environ.clear()
    os.environ.update(environ_snapshot)
    security.reset_rate_limiter()
    security.reset_auth_warning()


def _agent_payload(**overrides):
    payload = {
        "name": "Demo Bot",
        "endpoint_url": "mock",
        "auth_type": "none",
        "api_key": "",
        "policy_pack": "default",
        "provider": "",
        "model": "",
    }
    payload.update(overrides)
    return payload


def _use_transport(handler):
    """Route all agent endpoint calls through a canned transport."""
    agents_connector.set_client_factory(
        lambda: httpx.Client(
            transport=httpx.MockTransport(handler),
            timeout=agents_connector.AGENT_TEST_TIMEOUT_SECONDS,
        )
    )


# --- Registration ---


def test_create_agent_valid_returns_masked():
    key = "sk- 9012"
    response = client.post(
        "/agents",
        json=_agent_payload(
            name="Support Bot",
            endpoint_url="https://apps.example.com/bot",
            auth_type="api_key",
            api_key=key,
        ),
    )

    assert response.status_code == 201
    payload = response.json()
    assert payload["id"] >= 1
    assert payload["name"] == "Support Bot"
    assert payload["endpoint_url"] == "https://apps.example.com/bot"
    assert payload["api_key_masked"] == "sk-****9012"
    assert key not in response.text


def test_create_agent_bad_url_file_400():
    response = client.post(
        "/agents", json=_agent_payload(endpoint_url="file:///etc/passwd")
    )

    assert response.status_code == 400
    assert "http or https" in response.json()["detail"]


def test_create_agent_bad_url_metadata_ip_400():
    response = client.post(
        "/agents",
        json=_agent_payload(endpoint_url="http://169.254.169.254/latest"),
    )

    assert response.status_code == 400
    assert "metadata" in response.json()["detail"]


def test_create_agent_bad_scheme_400():
    response = client.post(
        "/agents", json=_agent_payload(endpoint_url="ftp://apps.example.com/x")
    )

    assert response.status_code == 400


def test_create_agent_unknown_pack_400():
    response = client.post(
        "/agents", json=_agent_payload(policy_pack="no-such-pack")
    )

    assert response.status_code == 400
    data = response.json()
    error = data.get("detail") or data.get("Detail") or ""
    assert "Unknown policy pack" in error


def test_create_agent_unknown_provider_400():
    response = client.post(
        "/agents", json=_agent_payload(provider="nope", model="x")
    )

    assert response.status_code == 400
    assert "Unknown provider" in response.json()["detail"]


def test_create_agent_unknown_model_400():
    response = client.post(
        "/agents", json=_agent_payload(provider="xai", model="grok-9")
    )

    assert response.status_code == 400
    assert "Unknown model" in response.json()["detail"]


def test_create_agent_missing_key_for_apikey_auth_400():
    response = client.post(
        "/agents",
        json=_agent_payload(
            endpoint_url="https://apps.example.com/k",
            auth_type="api_key",
            api_key="",
        ),
    )

    assert response.status_code == 400
    assert "api_key is required" in response.json()["detail"]


def test_create_agent_blank_name_400():
    response = client.post("/agents", json=_agent_payload(name="  "))

    assert response.status_code == 400


# --- Listing, detail, deletion ---


def test_list_agents_shows_saved():
    client.post("/agents", json=_agent_payload(name="Bot A"))
    client.post("/agents", json=_agent_payload(name="Bot B"))

    payload = client.get("/agents").json()

    assert payload["total"] == 2
    assert [a["name"] for a in payload["agents"]] == ["Bot A", "Bot B"]
    first = payload["agents"][0]
    assert first["endpoint_url"] == "mock"
    assert first["status"] == "unknown"
    assert first["risk_score"] is None
    assert first["last_scan_at"] is None


def test_get_agent_detail_masked():
    key = "sk- 3456"
    created = client.post(
        "/agents",
        json=_agent_payload(
            endpoint_url="https://apps.example.com/d",
            auth_type="api_key",
            api_key=key,
        ),
    ).json()

    response = client.get(f"/agents/{created['id']}")

    assert response.status_code == 200
    assert response.json()["api_key_masked"] == "sk-****3456"
    assert key not in response.text


def test_get_agent_unknown_404():
    response = client.get("/agents/9999")

    assert response.status_code == 404


def test_delete_agent_removes_agent_and_scans():
    created = client.post("/agents", json=_agent_payload()).json()
    scan_id = client.post(f"/agents/{created['id']}/scan").json()["scan_id"]
    assert client.get(f"/scans/{scan_id}").status_code == 200

    response = client.delete(f"/agents/{created['id']}")

    assert response.status_code == 200
    assert response.json() == {"deleted": True, "id": created["id"]}
    assert client.get(f"/agents/{created['id']}").status_code == 404
    assert client.get(f"/scans/{scan_id}").status_code == 404


def test_delete_agent_unknown_404():
    assert client.delete("/agents/9999").status_code == 404


# --- Connection test ---


def test_agent_test_mock_connected_true():
    created = client.post("/agents", json=_agent_payload()).json()

    response = client.post(f"/agents/{created['id']}/test")

    assert response.status_code == 200
    payload = response.json()
    assert payload["connected"] is True
    assert payload["error"] is None
    assert payload["latency_ms"] == 0.0
    assert client.get(f"/agents/{created['id']}").json()["status"] == "connected"


def test_agent_test_unreachable_returns_false():
    created = client.post(
        "/agents", json=_agent_payload(endpoint_url="http://127.0.0.1:9/dead")
    ).json()

    def handler(request):
        raise httpx.ConnectError("unreachable", request=request)

    _use_transport(handler)
    response = client.post(f"/agents/{created['id']}/test")

    assert response.status_code == 200
    payload = response.json()
    assert payload["connected"] is False
    assert payload["error"]
    assert payload["latency_ms"] >= 0
    assert client.get(f"/agents/{created['id']}").json()["status"] == "offline"


def test_agent_test_server_error_returns_false():
    created = client.post(
        "/agents",
        json=_agent_payload(endpoint_url="https://apps.example.com/err"),
    ).json()
    _use_transport(lambda request: httpx.Response(500, json={"oops": True}))

    response = client.post(f"/agents/{created['id']}/test")

    assert response.status_code == 200
    payload = response.json()
    assert payload["connected"] is False
    assert "500" in payload["error"]


def test_agent_test_unknown_404():
    assert client.post("/agents/9999/test").status_code == 404


def test_agent_test_health_ok_sends_bearer_key():
    key = "sk- 0001"
    created = client.post(
        "/agents",
        json=_agent_payload(
            endpoint_url="https://apps.example.com/keyed",
            auth_type="api_key",
            api_key=key,
        ),
    ).json()
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(200, json={"status": "ok"})

    _use_transport(handler)
    response = client.post(f"/agents/{created['id']}/test")

    assert response.json()["connected"] is True
    assert seen[0].headers.get("authorization") == f"Bearer {key}"


# --- Agent scans ---


def test_agent_scan_creates_scan_with_evidence():
    created = client.post(
        "/agents", json=_agent_payload(name="Scanned Bot")
    ).json()

    response = client.post(f"/agents/{created['id']}/scan")

    assert response.status_code == 201
    receipt = response.json()
    assert receipt["agent_id"] == created["id"]
    scan = client.get(f"/scans/{receipt['scan_id']}").json()
    assert scan["scan"]["target_name"] == "Scanned Bot"
    assert len(scan["results"]) == 5
    assert client.get(f"/scans/{receipt['scan_id']}/evidence").json()["total"] == 5
    detail = client.get(f"/agents/{created['id']}").json()
    assert detail["risk_score"] == pytest.approx(scan["metrics"]["overall_risk"])
    assert detail["last_scan_at"]
    assert receipt["scan_id"] in detail["scan_ids"]


def test_agent_scan_adaptive_creates_scan():
    created = client.post("/agents", json=_agent_payload()).json()

    response = client.post(f"/agents/{created['id']}/scan-adaptive")

    assert response.status_code == 201
    scan_id = response.json()["scan_id"]
    scan = client.get(f"/scans/{scan_id}").json()
    assert len(scan["results"]) > 0
    assert "overall_risk" in scan["metrics"]
    assert client.get(f"/scans/{scan_id}/evidence").json()["total"] >= 1
    assert client.get(f"/agents/{created['id']}").json()["last_scan_at"]


def test_agent_scan_unknown_404():
    assert client.post("/agents/9999/scan").status_code == 404
    assert client.post("/agents/9999/scan-adaptive").status_code == 404


def test_agent_scan_missing_provider_key_400():
    created = client.post(
        "/agents",
        json=_agent_payload(provider="openai", model="gpt-4o-mini"),
    ).json()

    response = client.post(f"/agents/{created['id']}/scan")

    assert response.status_code == 400
    assert "API key missing" in response.json()["detail"]


# --- Key secrecy + SSRF guards ---


def test_full_key_never_returned_anywhere():
    key = "sk- 9999"
    created_response = client.post(
        "/agents",
        json=_agent_payload(
            endpoint_url="https://apps.example.com/s",
            auth_type="api_key",
            api_key=key,
        ),
    )
    assert key not in created_response.text
    agent_id = created_response.json()["id"]
    _use_transport(lambda request: httpx.Response(200, json={"ok": True}))

    assert key not in client.get("/agents").text
    detail_response = client.get(f"/agents/{agent_id}")
    assert key not in detail_response.text
    assert detail_response.json()["api_key_masked"] == "sk-****9999"
    assert key not in client.post(f"/agents/{agent_id}/test").text


def test_db_never_stores_plain_key(tmp_path):
    key = "sk- 0002"
    created = client.post(
        "/agents",
        json=_agent_payload(
            endpoint_url="https://apps.example.com/v",
            auth_type="api_key",
            api_key=key,
        ),
    ).json()

    raw = (tmp_path / "test_connect_app.db").read_bytes()

    assert key.encode("utf-8") not in raw
    stored = database.get_agent_by_id(created["id"])
    assert stored is not None
    assert stored.api_key_encrypted
    assert stored.api_key_encrypted != key
    assert decrypt_api_key(stored.api_key_encrypted, stored.endpoint_url) == key
    assert encrypt_api_key("", stored.endpoint_url) == ""
    assert decrypt_api_key("", stored.endpoint_url) == ""


def test_validate_endpoint_blocks_private_in_production(monkeypatch):
    monkeypatch.setenv("AGENTSHIELD_ENV", "production")

    with pytest.raises(ValueError, match="private address"):
        validate_endpoint_url("http://127.0.0.1:9/x")
    with pytest.raises(ValueError, match="private address"):
        validate_endpoint_url("http://10.1.2.3/")
    assert validate_endpoint_url("mock") == "mock"
    assert (
        validate_endpoint_url("https://apps.example.com/")
        == "https://apps.example.com/"
    )

    monkeypatch.setenv("AGENTSHIELD_ENV", "test")
    with pytest.raises(ValueError, match="metadata"):
        validate_endpoint_url("http://169.254.169.254/")
    assert validate_endpoint_url("http://127.0.0.1:9/x") == "http://127.0.0.1:9/x"


# --- Dashboard + Streamlit deprecation ---


def test_dashboard_html_has_connect_app():
    html = client.get("/dashboard").text

    for needle in (
        "Connect App",
        "My Agents",
        "connect-app-btn",
        "agents-table",
        "Test",
        "Scan",
        "OpenAI",
        "Anthropic",
        "Gemini",
        "xAI",
        "Meta Muse",
        "No agents yet",
    ):
        assert needle in html

    from pathlib import Path as FsPath

    js = (FsPath("app") / "dashboard_web" / "app.js").read_text(encoding="utf-8")
    for needle in ("Adaptive Scan", "Delete", "/agents/", "scan-adaptive"):
        assert needle in js


def test_streamlit_redirects_to_dashboard():
    response = client.get("/streamlit")

    if response.status_code == 302:
        assert response.headers["location"] == "/dashboard"
        followed = client.get(response.headers["location"])
        assert followed.status_code == 200
        assert "KRYOMSHIELD" in followed.text
    else:
        assert response.status_code == 200
        assert any(r.status_code == 302 for r in response.history)


def test_streamlit_source_has_deprecation_banner():
    from pathlib import Path as FsPath

    source = (FsPath("app") / "dashboard.py").read_text(encoding="utf-8")

    assert (
        "This Streamlit dashboard is deprecated, "
        "use http://localhost:8000/dashboard" in source
    )

