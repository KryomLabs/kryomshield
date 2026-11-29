"""Live feed tests: SSE endpoint streams real stored data."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import database, security, threat_lab_wiring as wiring
from app.gateway.store import reset_cache, save_decision
from app.main import app

client = TestClient(app)
APP_JS = Path("app/dashboard_web/app.js").read_text(encoding="utf-8")


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("AGENTSHIELD_API_KEY", raising=False)
    monkeypatch.delenv("KRYOMSHIELD_API_KEY", raising=False)
    monkeypatch.setenv("AGENTSHIELD_ENV", "test")
    security.reset_rate_limiter()
    reset_cache()
    db = tmp_path / "test_live.db"
    database.configure_database(db)
    database.initialize_database()
    monkeypatch.setenv("AGENTSHIELD_GATEWAY_DB", str(db))
    wiring.reset_last_audit()
    monkeypatch.setattr(
        wiring, "LAST_AUDIT_PATH", tmp_path / "audit_report.json"
    )
    yield
    wiring.reset_last_audit()
    database.configure_database(None)
    reset_cache()
    security.reset_rate_limiter()


def _seed_decision() -> None:
    save_decision(
        agent_id="agent-1",
        session_id="s-1",
        user_id="u-1",
        tool_call="refund_tool",
        args={"amount": 10},
        decision="block",
        policy_id="default",
        reason="test block",
        risk_score=90.0,
        latency_ms=3.0,
    )


def test_live_feed_once_returns_real_shape() -> None:
    _seed_decision()
    payload = client.get("/api/live-feed?once=1").json()
    assert set(payload) >= {"ts", "incidents", "threat_map"}
    assert payload["incidents"]
    row = payload["incidents"][0]
    assert row["tool_call"] == "refund_tool"
    assert row["decision"] == "block"
    assert set(payload["threat_map"]) >= {"empty", "message"}


def test_live_feed_stream_events() -> None:
    _seed_decision()
    with client.stream("GET", "/api/live-feed?events=2") as response:
        assert response.status_code == 200
        assert "text/event-stream" in response.headers["content-type"]
        body = response.read().decode("utf-8")
    frames = [
        line for line in body.splitlines() if line.startswith("data: ")
    ]
    assert len(frames) == 2
    first = json.loads(frames[0][len("data: "):])
    assert first["incidents"][0]["tool_call"] == "refund_tool"


def test_live_feed_route_guarded() -> None:
    for route in app.routes:
        if getattr(route, "path", None) == "/api/live-feed":
            assert len(getattr(route, "dependencies", []) or []) > 0
            return
    raise AssertionError("/api/live-feed route missing")


def test_dashboard_uses_event_source_with_fallback() -> None:
    for needle in (
        "initLiveFeed",
        "renderLiveFeed",
        "startLiveFeedPolling",
        "new EventSource",
        "/api/live-feed",
        "/api/live-feed?once=1",
        "3000",
        "isDemoMode",
    ):
        assert needle in APP_JS, needle


def test_live_render_never_mixes_demo() -> None:
    start = APP_JS.index("function renderLiveFeed")
    end = APP_JS.index("function startLiveFeedPolling")
    body = APP_JS[start:end]
    assert "isDemoMode" in body
    assert "SIMULATED" not in body
