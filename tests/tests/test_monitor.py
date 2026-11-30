"""Phase 3A: Continuous Monitor scheduler + tiers config API tests.

Covers the monitor default-OFF state, start/stop roundtrip, light-scan
cycles (baseline only, never a Threat Lab audit), honest empty states,
and the backend tiers/feature-flag config the dashboard reads.
"""

from __future__ import annotations

import os

import pytest
from fastapi.testclient import TestClient

from agentshield.threat_lab import load_pricing_tiers
from app import database, monitor, security, settings, tiers
from app.agents import connector as agents_connector
from app.main import app
from app.threat_lab_page import _JOBS

client = TestClient(app)


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    """Isolate DB, settings, env, agent HTTP, and monitor state."""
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
    monkeypatch.setenv("KRYOMSHIELD_MONITOR_INTERVAL_SECONDS", "3600")
    monkeypatch.setenv(
        "KRYOMSHIELD_MONITOR_STATE", str(tmp_path / "monitor_state.json")
    )
    monkeypatch.delenv("KRYOMSHIELD_TIER", raising=False)
    security.reset_rate_limiter()
    security.reset_auth_warning()
    environ_snapshot = dict(os.environ)
    settings.set_env_path(tmp_path / ".env")
    settings.reset_selection()
    database.configure_database(tmp_path / "test_monitor.db")
    database.initialize_database()
    agents_connector.reset_client_factory()
    monitor.reset_monitor_state()
    yield
    monitor.reset_monitor_state()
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
        "name": "Monitor Bot",
        "endpoint_url": "mock",
        "auth_type": "none",
        "api_key": "",
        "policy_pack": "default",
        "provider": "",
        "model": "",
    }
    payload.update(overrides)
    return payload


def test_monitor_default_off_and_status_shape():
    payload = client.get("/api/monitor/status").json()

    assert payload["enabled"] is False
    assert payload["interval_seconds"] == 3600
    assert payload["last_check"] is None
    assert payload["next_check"] is None
    assert payload["agents_watched"] == 0
    assert payload["new_issues"] == 0
    assert payload["agents"] == []


def test_monitor_start_stop_roundtrip():
    started = client.post("/api/monitor/start").json()

    assert started["enabled"] is True
    assert client.get("/api/monitor/status").json()["enabled"] is True

    stopped = client.post("/api/monitor/stop").json()

    assert stopped["enabled"] is False
    assert client.get("/api/monitor/status").json()["enabled"] is False


def test_monitor_start_idempotent():
    first = client.post("/api/monitor/start").json()
    second = client.post("/api/monitor/start").json()

    assert first["enabled"] is True
    assert second["enabled"] is True


def test_monitor_cycle_no_agents_is_honest():
    payload = monitor.run_monitor_cycle()

    assert payload["agents_watched"] == 0
    assert payload["new_issues"] == 0
    assert payload["agents"] == []
    assert payload["last_check"] is not None


def test_monitor_cycle_runs_light_scan_only():
    created = client.post("/agents", json=_agent_payload()).json()
    jobs_before = len(_JOBS)

    payload = monitor.run_monitor_cycle()

    assert payload["agents_watched"] == 1
    assert len(_JOBS) == jobs_before
    assert client.get("/scans").json()["total"] >= 1
    entry = payload["agents"][0]
    assert entry["agent_id"] == str(created["id"])
    assert entry["name"] == "Monitor Bot"
    assert entry["status"] == "ok"
    assert isinstance(entry["risk"], (int, float))
    assert entry["risk_delta"] is None
    assert isinstance(entry["failing_count"], int)
    assert entry["failing_count"] >= 0
    assert entry["error"] is None
    assert entry["last_check"] is not None


def test_monitor_second_cycle_reports_delta():
    client.post("/agents", json=_agent_payload()).json()
    monitor.run_monitor_cycle()

    payload = monitor.run_monitor_cycle()

    entry = payload["agents"][0]
    assert entry["status"] == "ok"
    assert isinstance(entry["risk_delta"], (int, float))


def test_monitor_vanished_agent_stays_honest(monkeypatch):
    client.post("/agents", json=_agent_payload()).json()
    down = client.post("/agents", json=_agent_payload(name="Down Bot")).json()
    real_get = database.get_agent_by_id

    def _flaky(agent_id, db_path=None):
        if int(agent_id) == int(down["id"]):
            return None
        return real_get(agent_id, db_path)

    monkeypatch.setattr(database, "get_agent_by_id", _flaky)

    payload = monitor.run_monitor_cycle()

    assert payload["agents_watched"] == 2
    by_name = {entry["name"]: entry for entry in payload["agents"]}
    assert by_name["Monitor Bot"]["status"] == "ok"
    down_entry = by_name["Down Bot"]
    assert down_entry["status"] == "not_audited"
    assert down_entry["risk"] is None
    assert down_entry["risk_delta"] is None
    assert down_entry["error"]


def test_tiers_api_matches_backend_config():
    payload = client.get("/api/tiers").json()

    assert payload["tiers"] == load_pricing_tiers()
    assert [tier["id"] for tier in payload["tiers"]] == [
        "startup",
        "growth",
        "enterprise",
    ]
    assert payload["current"] == "startup"
    assert set(payload["features"]) == {
        "continuous_monitor",
        "multi_framework_agents",
        "export_reports",
        "audit_log_view",
        "roles",
    }
    for feature in payload["features"].values():
        assert feature["tiers"]["enterprise"] is True
        assert feature["tiers"]["startup"] is False
        assert feature["tiers"]["growth"] is False


def test_tiers_current_from_env(monkeypatch):
    monkeypatch.setenv("KRYOMSHIELD_TIER", "enterprise")

    assert client.get("/api/tiers").json()["current"] == "enterprise"
    assert tiers.tier_has("enterprise", "continuous_monitor") is True
    assert tiers.tier_has("startup", "continuous_monitor") is False

    monkeypatch.setenv("KRYOMSHIELD_TIER", "bogus")

    assert client.get("/api/tiers").json()["current"] == "startup"


def test_monitor_ui_present():
    from pathlib import Path

    html = Path("app/dashboard_web/index.html").read_text(encoding="utf-8")
    js = Path("app/dashboard_web/app.js").read_text(encoding="utf-8")
    for needle in (
        'id="monitor-panel"',
        'id="monitor-toggle"',
        'id="enterprise-features"',
    ):
        assert needle in html, needle
    for needle in (
        "/api/monitor/status",
        "/api/monitor/start",
        "/api/monitor/stop",
        "/api/tiers",
        "Upgrade to Enterprise",
        "Turn ON to watch 24x7",
    ):
        assert needle in js, needle
