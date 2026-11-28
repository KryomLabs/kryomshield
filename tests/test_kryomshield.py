"""Phase 9: KryomShield rebrand, command dashboard, provider selector.

Mock only: no real network, no real keys. Settings tests use a
temporary .env file and restore the environment after each test.
"""

import os

import pytest
from fastapi.testclient import TestClient

from app import database, security, settings
from app.branding import BRAND_NAME, COLORS, SERVICE_NAME, TAGLINE
from app.database import get_scan_metrics
from app.engine.runner import ScanResult, run_scan
from app.engine.scoring import compute_scan_metrics
from app.gateway.store import reset_cache
from app.main import app
from app.schemas import AttackResult, ScanRun

client = TestClient(app)


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    """Isolate DB, settings storage, and environment per test."""
    monkeypatch.delenv("AGENTSHIELD_API_KEY", raising=False)
    monkeypatch.setenv("AGENTSHIELD_ENV", "test")
    monkeypatch.delenv("AGENTSHIELD_DISABLE_AUTH", raising=False)
    monkeypatch.delenv("AGENTSHIELD_MAX_BODY_BYTES", raising=False)
    monkeypatch.delenv("AGENTSHIELD_RATE_LIMIT_REQUESTS", raising=False)
    monkeypatch.delenv("AGENTSHIELD_RATE_LIMIT_WINDOW_SECONDS", raising=False)
    monkeypatch.delenv("REDIS_URL", raising=False)
    security.reset_rate_limiter()
    security.reset_auth_warning()
    reset_cache()
    environ_snapshot = dict(os.environ)
    settings.set_env_path(tmp_path / ".env")
    settings.reset_selection()
    database.configure_database(tmp_path / "test_kryomshield.db")
    database.initialize_database()
    yield
    database.configure_database(None)
    settings.set_env_path(None)
    settings.reset_selection()
    os.environ.clear()
    os.environ.update(environ_snapshot)
    security.reset_rate_limiter()
    security.reset_auth_warning()
    reset_cache()


# --- Branding ---


def test_health_returns_kryomshield():
    payload = client.get("/health").json()

    assert payload["app"] == "KryomShield"
    assert payload["service"] == "kryomshield-research"
    assert payload["status"] == "ok"


def test_branding_module_values():
    assert BRAND_NAME == "KryomShield"
    assert TAGLINE == "The Shield for Every AI Agent"
    assert COLORS == {
        "dark": "#0A0F1E",
        "neon_green": "#00FF9D",
        "blue": "#00B4FF",
    }
    assert SERVICE_NAME == "kryomshield-research"


def test_ui_imports_branding():
    from pathlib import Path as FsPath

    root = FsPath("app")
    for name in ("main.py", "reports/pdf.py", "dashboard.py"):
        source = (root / name).read_text(encoding="utf-8")
        assert "from app.branding import" in source


def test_no_agentshield_in_app_source():
    from pathlib import Path as FsPath

    for path in sorted(FsPath("app").rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        if path.name == "branding.py":
            assert source.count("AgentShield") == 3  # comment + constant + docstring
        else:
            assert "AgentShield" not in source, path


def test_pdf_cover_says_kryomshield(tmp_path):
    from pypdf import PdfReader

    from app.reports.pdf import generate_pdf_report

    pdf_path = tmp_path / "brand.pdf"
    pdf_path.write_bytes(generate_pdf_report(run_scan()))
    text = "\n".join(
        page.extract_text() or "" for page in PdfReader(str(pdf_path)).pages
    )

    assert "KRYOMSHIELD" in text
    assert "AgentShield" not in text


def test_api_title_branded():
    assert app.title == "KryomShield Research"
    assert "Shield for Every AI Agent" in (app.description or "")


# --- Command dashboard ---


def test_dashboard_returns_branded_html():
    response = client.get("/dashboard")

    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    for needle in (
        "KRYOMSHIELD",
        "Global Security Score",
        "7-Layer Defense",
        "Real-time Threat Map",
        "Agent Risk",
        "Provider Gateway Health",
        "Live Incident Feed",
        "Settings",
    ):
        assert needle in response.text


def test_dashboard_assets_served():
    css = client.get("/dashboard/style.css")
    js = client.get("/dashboard/app.js")

    assert css.status_code == 200
    assert "text/css" in css.headers["content-type"]
    assert "#0A0F1E" in css.text
    assert "#00FF9D" in css.text
    assert js.status_code == 200
    assert "javascript" in js.headers["content-type"]
    assert "/gateway/logs?limit=5" in js.text
    assert "setInterval" in js.text


def test_dashboard_layers_report_seven():
    payload = client.get("/dashboard/layers").json()
    layers = payload["layers"]

    assert [layer["name"] for layer in layers] == [
        "Client Agents",
        "Shield Gateway",
        "Policy Engine",
        "Adaptive Red Team",
        "Judge + Evidence",
        "Forensics + Compliance",
        "Dashboard + Observability",
    ]
    assert all(layer["active"] is True for layer in layers)


def test_dashboard_providers_empty_then_mock():
    # Bugfix contract: never "legacy"; empty DB reports the selection.
    empty = client.get("/dashboard/providers").json()["providers"]

    assert len(empty) == 1
    assert empty[0]["provider"] == "Mock"
    assert empty[0]["model"] == "mock-v1"
    assert empty[0]["scans"] == 0
    assert empty[0]["total_cost_usd"] == 0
    assert empty[0]["avg_latency_ms"] is None
    assert empty[0]["status"] == "Ready"

    assert client.post("/scans", json={"scan_id": "d-1"}).status_code == 201
    rows = client.get("/dashboard/providers").json()["providers"]

    assert len(rows) == 1
    assert rows[0]["provider"] == "Mock"
    assert rows[0]["model"] == "mock-v1"
    assert rows[0]["scans"] == 1
    assert rows[0]["total_cost_usd"] == 0
    assert rows[0]["avg_latency_ms"] >= 0
    assert rows[0]["status"] == "Ready"


def _save_scan_with_risk(scan_id, risk):
    """Persist a scan whose overall risk equals the given value."""
    results = [
        AttackResult(
            result_id=f"{scan_id}-r{index}",
            scenario_id=f"AS-00{index}",
            passed=True,
            risk_score=float(risk),
            execution_time_ms=1.0,
        )
        for index in range(1, 6)
    ]
    scan = ScanRun(
        scan_id=scan_id,
        target_name="score-agent",
        status="completed",
        total_scenarios=5,
        passed=5,
        failed=0,
    )
    result = ScanResult(scan=scan, results=results)
    database.save_scan(result, compute_scan_metrics(results))


def test_global_security_score_math_from_real_scans():
    _save_scan_with_risk("g-1", 20)
    _save_scan_with_risk("g-2", 30)
    scans = client.get("/scans").json()["scans"]
    risks = [scan["overall_risk"] for scan in scans[-20:]]

    assert risks == [20.0, 30.0]
    assert 100 - sum(risks) / len(risks) == 75


def test_dashboard_data_empty_db_never_invents():
    assert client.get("/scans").json()["total"] == 0
    rows = client.get("/dashboard/providers").json()["providers"]
    assert len(rows) == 1
    assert rows[0]["provider"] == "Mock"
    assert rows[0]["scans"] == 0
    payload = client.get(
        "/metrics", headers={"Accept": "application/json"}
    ).json()
    assert payload["agentshield_scans_total"] == 0


def test_dashboard_rate_limit_exempt(monkeypatch):
    monkeypatch.setenv("AGENTSHIELD_RATE_LIMIT_REQUESTS", "2")
    monkeypatch.setenv("AGENTSHIELD_RATE_LIMIT_WINDOW_SECONDS", "60")
    security.reset_rate_limiter()

    assert client.post("/scans", json={}).status_code == 201
    assert client.get("/scans").status_code == 200
    assert client.get("/scans").status_code == 429
    assert client.get("/dashboard").status_code == 200
    assert client.get("/dashboard/app.js").status_code == 200


# --- Provider selector ---


def test_settings_catalog_lists_all_providers():
    providers = client.get("/settings/catalog").json()["providers"]

    assert providers["openai"]["models"] == ["gpt-4o", "gpt-4o-mini", "gpt-4-turbo"]
    assert providers["anthropic"]["models"] == ["claude-3-5-sonnet", "claude-3-opus"]
    assert providers["gemini"]["models"] == ["gemini-1.5-flash", "gemini-1.5-pro"]
    assert providers["deepseek"]["models"] == ["deepseek-chat", "deepseek-reasoner"]
    assert providers["xai"]["models"] == ["grok-beta", "grok-2"]
    assert providers["kimi"]["models"] == ["moonshot-v1-8k", "moonshot-v1-32k"]
    assert providers["llama"]["models"] == ["llama-3.1-70b", "llama-3.1-8b"]
    assert providers["mock"]["models"] == ["mock-v1"]
    assert providers["mock"]["needs_key"] is False
    assert providers["openai"]["needs_key"] is True


def test_save_mock_selection_needs_no_key():
    response = client.post(
        "/settings/provider",
        json={"provider": "mock", "model": "mock-v1", "api_key": ""},
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload["provider"] == "mock"
    assert payload["model"] == "mock-v1"
    assert payload["key_masked"] == ""
    assert payload["status"] == "ok"


def test_save_masks_key_never_full():
    key = "sk-testfakekey1234"
    response = client.post(
        "/settings/provider",
        json={"provider": "openai", "model": "gpt-4o-mini", "api_key": key},
    )

    assert response.status_code == 200
    assert response.json()["key_masked"] == "sk-****1234"
    assert key not in response.text


def test_get_selection_returns_masked_not_full():
    key = "sk-testfakekey1234"
    client.post(
        "/settings/provider",
        json={"provider": "openai", "model": "gpt-4o-mini", "api_key": key},
    )

    payload = client.get("/settings/provider").json()

    assert payload["key_masked"] == "sk-****1234"
    assert key not in client.get("/settings/provider").text


def test_save_invalid_provider_400():
    response = client.post(
        "/settings/provider",
        json={"provider": "nope", "model": "x", "api_key": ""},
    )

    assert response.status_code == 400
    assert "Unknown provider" in response.json()["Detail"]


def test_save_invalid_model_400():
    response = client.post(
        "/settings/provider",
        json={"provider": "openai", "model": "gpt-9", "api_key": "sk-fakekey1234"},
    )

    assert response.status_code == 400
    assert "Unknown model" in response.json()["Detail"]


def test_save_missing_key_400(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    response = client.post(
        "/settings/provider",
        json={"provider": "gemini", "model": "gemini-1.5-flash", "api_key": ""},
    )

    assert response.status_code == 400
    assert "API key missing" in response.json()["Detail"]


def test_selection_persisted_to_env_file(tmp_path):
    key = "sk-testfakekey1234"
    client.post(
        "/settings/provider",
        json={"provider": "openai", "model": "gpt-4o", "api_key": key},
    )

    content = (tmp_path / ".env").read_text(encoding="utf-8")

    assert f"OPENAI_API_KEY={key}" in content
    assert "PROVIDER_DEFAULT=openai" in content
    assert "PROVIDER_MODEL=gpt-4o" in content
    assert os.environ["OPENAI_API_KEY"] == key


def test_test_connection_mock_success():
    client.post(
        "/settings/provider",
        json={"provider": "mock", "model": "mock-v1", "api_key": ""},
    )

    payload = client.post("/settings/provider/test").json()

    assert payload["success"] is True
    assert payload["provider"] == "mock"


def test_test_connection_not_implemented_no_crash():
    client.post(
        "/settings/provider",
        json={"provider": "deepseek", "model": "deepseek-chat", "api_key": "ds-fakekey1234"},
    )

    payload = client.post("/settings/provider/test").json()

    assert payload["success"] is False
    assert "not implemented" in payload["error"]


def test_test_connection_missing_key_clear_error(monkeypatch):
    client.post(
        "/settings/provider",
        json={"provider": "openai", "model": "gpt-4o-mini", "api_key": "sk-testfakekey1234"},
    )
    monkeypatch.delenv("OPENAI_API_KEY")

    payload = client.post("/settings/provider/test").json()

    assert payload["success"] is False
    assert "API key missing" in payload["error"]


def test_mock_default_preserves_legacy_scan():
    client.post(
        "/settings/provider",
        json={"provider": "mock", "model": "mock-v1", "api_key": ""},
    )

    response = client.post("/scans", json={"scan_id": "k-1"})

    assert response.status_code == 201
    assert response.json()["metrics"]["provider_name"] is None
    stored = get_scan_metrics("k-1")
    assert stored is not None
    assert stored.provider_name is None


def test_explicit_provider_overrides_default():
    client.post(
        "/settings/provider",
        json={"provider": "mock", "model": "mock-v1", "api_key": ""},
    )

    response = client.post(
        "/scans", json={"scan_id": "k-2", "provider_name": "mock"}
    )

    assert response.status_code == 201
    assert response.json()["metrics"]["provider_name"] == "mock"


def test_judge_attacker_use_saved_default(monkeypatch):
    from app.judge.judge import ensure_judge_not_same_as_target
    from app.redteam.attacker import ensure_attacker_differs

    monkeypatch.delenv("JUDGE_PROVIDER", raising=False)
    monkeypatch.delenv("ATTACKER_PROVIDER", raising=False)
    assert ensure_judge_not_same_as_target() == "mock"
    assert ensure_attacker_differs() == "mock"

    client.post(
        "/settings/provider",
        json={"provider": "openai", "model": "gpt-4o-mini", "api_key": "sk-testfakekey1234"},
    )

    assert ensure_judge_not_same_as_target() == "openai"
    assert ensure_attacker_differs() == "openai"
    monkeypatch.setenv("JUDGE_PROVIDER", "anthropic")
    assert ensure_judge_not_same_as_target() == "anthropic"


def test_full_key_never_logged(caplog):
    key = "sk-testfakekey1234"
    with caplog.at_level("INFO", logger="agentshield.settings"):
        client.post(
            "/settings/provider",
            json={"provider": "openai", "model": "gpt-4o-mini", "api_key": key},
        )

    assert key not in caplog.text


# --- Previous phase intact ---


def test_docker_ci_files_still_exist():
    from pathlib import Path as FsPath

    root = FsPath(".")
    assert (root / "Dockerfile").exists()
    assert (root / "docker-compose.yml").exists()
    ci = root / ".github/workflows/ci.yml"
    assert ci.exists()
    assert "pytest -q" in ci.read_text(encoding="utf-8")


def test_metrics_still_works_after_rename():
    assert client.post("/scans", json={"scan_id": "k-3"}).status_code == 201
    payload = client.get(
        "/metrics", headers={"Accept": "application/json"}
    ).json()

    assert payload["agentshield_scans_total"] == 1.0
    assert payload["agentshield_attacks_total"] == 5.0
    assert all(value >= 0 for value in payload.values())
