"""Provider health tests: measured status, no hardcoded uptime."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import database, security
from app.engine.runner import ScanResult
from app.engine.scoring import ERROR_EVIDENCE_PREFIX, compute_scan_metrics
from app.main import app
from app.providers.registry import list_providers
from app.schemas import AttackResult, ScanRun

client = TestClient(app)
APP_JS = Path("app/dashboard_web/app.js").read_text(encoding="utf-8")
STYLE_CSS = Path("app/dashboard_web/style.css").read_text(encoding="utf-8")


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("AGENTSHIELD_API_KEY", raising=False)
    monkeypatch.delenv("KRYOMSHIELD_API_KEY", raising=False)
    monkeypatch.setenv("AGENTSHIELD_ENV", "test")
    security.reset_rate_limiter()
    database.configure_database(tmp_path / "test_health.db")
    database.initialize_database()
    yield
    database.configure_database(None)
    security.reset_rate_limiter()


def _save_provider_scan(
    scan_id: str, provider: str, errors: int = 0
) -> None:
    results = [
        AttackResult(
            result_id=f"{scan_id}-r1",
            scenario_id="AS-001",
            passed=errors == 0,
            risk_score=10.0,
            execution_time_ms=12.0,
            evidence=(
                [f"{ERROR_EVIDENCE_PREFIX}boom"] if errors else []
            ),
        )
    ]
    scan = ScanRun(
        scan_id=scan_id,
        target_name="health-agent",
        status="completed",
        total_scenarios=1,
        passed=0 if errors else 1,
        failed=errors,
    )
    metrics = compute_scan_metrics(
        results, provider_name=provider, model="m-1"
    )
    database.save_scan(ScanResult(scan=scan, results=results), metrics)


def test_health_lists_every_provider_idle() -> None:
    health = database.get_provider_health()
    assert [row["provider"] for row in health] == list_providers()
    assert all(row["status"] == "idle" for row in health)
    assert all(row["latency_ms"] is None for row in health)
    assert all(row["last_seen"] is None for row in health)


def test_health_healthy_and_down_from_evidence() -> None:
    _save_provider_scan("h-1", "openai")
    _save_provider_scan("h-2", "xai", errors=1)
    by_name = {
        row["provider"]: row for row in database.get_provider_health()
    }
    assert by_name["openai"]["status"] == "healthy"
    assert by_name["openai"]["latency_ms"] == 12.0
    assert by_name["openai"]["last_seen"]
    assert by_name["xai"]["status"] == "down"
    assert by_name["xai"]["errors"] == 1
    assert by_name["gemini"]["status"] == "idle"


def test_health_recovers_after_clean_scan() -> None:
    _save_provider_scan("h-1", "xai", errors=1)
    assert [
        row for row in database.get_provider_health()
        if row["provider"] == "xai"
    ][0]["status"] == "down"
    _save_provider_scan("h-2", "xai")
    assert [
        row for row in database.get_provider_health()
        if row["provider"] == "xai"
    ][0]["status"] == "healthy"


def test_provider_health_endpoint_shape() -> None:
    _save_provider_scan("h-1", "openai")
    payload = client.get("/api/provider-health").json()
    assert set(payload) == {"providers"}
    assert len(payload["providers"]) == len(list_providers())
    row = payload["providers"][0]
    assert set(row) >= {
        "provider",
        "status",
        "latency_ms",
        "last_seen",
        "scans",
        "errors",
    }


def test_provider_health_route_guarded() -> None:
    for route in app.routes:
        if getattr(route, "path", None) == "/api/provider-health":
            assert len(getattr(route, "dependencies", []) or []) > 0
            return
    raise AssertionError("/api/provider-health route missing")


def test_dashboard_renders_measured_health() -> None:
    assert "/api/provider-health" in APP_JS
    assert "health-" in APP_JS
    assert '" healthy"' in APP_JS or "/\" healthy" in APP_JS or "healthy" in APP_JS
    assert "99.99%" not in APP_JS
    assert "98.00%" not in APP_JS
    for needle in (
        ".badge.health-healthy",
        ".badge.health-down",
        ".badge.health-idle",
    ):
        assert needle in STYLE_CSS, needle
