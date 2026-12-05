"""Console aggregate API tests: real-data-or-empty contract.

Every ``/api/console/*`` endpoint is dashboard-key guarded (shared guard,
covered by auth tests) and must return stored aggregates or honest
nulls/empties — never invented numbers. Threat-lab state is isolated
per test so ambient temp-dir audits cannot leak in.
"""

import os

import pytest
from fastapi.testclient import TestClient

from app import database, security, settings
from app import threat_lab_wiring as wiring
from app.main import app

client = TestClient(app)


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    """Isolate DB, settings storage, env, and threat-lab memory per test."""
    for var in (
        "AGENTSHIELD_API_KEY",
        "AGENTSHIELD_DISABLE_AUTH",
        "AGENTSHIELD_ENV",
    ):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("AGENTSHIELD_ENV", "test")
    monkeypatch.setattr(wiring, "_LAST_AUDIT", None)
    monkeypatch.setattr(wiring, "LAST_AUDIT_PATH", tmp_path / "no-audit.json")
    security.reset_rate_limiter()
    security.reset_auth_warning()
    environ_snapshot = dict(os.environ)
    settings.set_env_path(tmp_path / ".env")
    settings.reset_selection()
    database.configure_database(tmp_path / "test_console_api.db")
    database.initialize_database()
    yield
    database.configure_database(None)
    settings.set_env_path(None)
    settings.reset_selection()
    os.environ.clear()
    os.environ.update(environ_snapshot)
    security.reset_rate_limiter()
    security.reset_auth_warning()


def _seeded_audit():
    return {
        "twin_id": "twin-test",
        "score": 820,
        "level": "medium",
        "fail_count": 1,
        "pass_count": 4,
        "blocked_count": 0,
        "total_playbooks": 5,
        "recorded_at": "2026-01-01T00:00:00",
        "results": [],
        "fixes": [],
    }


def test_overview_empty_is_honest():
    body = client.get("/api/console/overview").json()
    assert body["scans"] == {"total": 0, "avg_risk": None, "score": None}
    assert body["agents"] == {"total": 0}
    assert body["gateway_today"] == {"blocked": 0}
    assert body["providers"]["healthy"] == 0
    assert body["providers"]["total"] > 0
    assert body["threat_lab"] is None


def test_overview_seeded_scan_and_agent_math():
    scan = client.post("/scans", json={"scan_id": "ov-1"}).json()
    risk = scan["metrics"]["overall_risk"]
    client.post(
        "/agents",
        json={
            "name": "N",
            "endpoint_url": "mock",
            "auth_type": "none",
            "api_key": "",
            "policy_pack": "default",
            "provider": "",
            "model": "",
        },
    )
    body = client.get("/api/console/overview").json()
    assert body["scans"]["total"] == 1
    assert body["scans"]["avg_risk"] == round(risk, 1)
    assert body["scans"]["score"] == round(100 - round(risk, 1))
    assert body["agents"]["total"] == 1


def test_overview_threat_lab_passthrough(monkeypatch):
    monkeypatch.setattr(wiring, "_LAST_AUDIT", _seeded_audit())
    threat_lab = client.get("/api/console/overview").json()["threat_lab"]
    assert threat_lab["has_audit"] is True
    assert threat_lab["score"] == 820
    assert threat_lab["level"] == "medium"
    assert threat_lab["fails"] == 1
    assert threat_lab["total"] == 5


def test_activity_merges_and_sorts_newest_first():
    client.post("/scans", json={"scan_id": "act-1"})
    client.post(
        "/gateway/check",
        json={
            "agent_id": "a1",
            "session_id": "s1",
            "user_id": "u1",
            "tool_call": "search",
            "args": {},
            "policy_pack": "default",
        },
    )
    body = client.get("/api/console/activity?limit=50").json()
    assert body["total"] >= 2
    kinds = {event["source"] for event in body["events"]}
    assert kinds == {"gateway", "audit"}
    stamps = [event["ts"] for event in body["events"]]
    assert stamps == sorted(stamps, reverse=True)
    for event in body["events"]:
        assert set(event) == {"ts", "severity", "source", "kind", "title", "ref"}


def test_activity_limit_caps():
    client.post("/scans", json={"scan_id": "act-2"})
    body = client.get("/api/console/activity?limit=1").json()
    assert len(body["events"]) == 1


def test_risk_matrix_sums_to_scan_count():
    client.post("/scans", json={"scan_id": "risk-1"})
    client.post("/scans", json={"scan_id": "risk-2"})
    body = client.get("/api/console/risk").json()
    assert body["scan_count"] == 2
    cells = sum(sum(band.values()) for band in body["matrix"].values())
    assert cells == 2
    assert len(body["per_scan"]) == 2
    assert body["exposure"] == []
    assert body["business_impact"] is None


def test_risk_exposure_counts_blocks():
    for tool in ("search", "search", "exec"):
        client.post(
            "/gateway/check",
            json={
                "agent_id": "a1",
                "session_id": "s1",
                "user_id": "u1",
                "tool_call": tool,
                "args": {},
                "policy_pack": "default",
            },
        )
    body = client.get("/api/console/risk").json()
    assert isinstance(body["exposure"], list)
    for row in body["exposure"]:
        assert set(row) == {"tool_call", "blocks", "avg_risk"}


def test_executive_tenant_fields_null_with_notes():
    body = client.get("/api/console/executive").json()
    assert body["incidents"] is None
    assert "session" in body["incidents_note"]
    assert body["mttr_hours"] is None
    assert "session" in body["mttr_note"]
    assert body["verify_rate"] is None


def test_intel_status_declares_no_external_feed():
    body = client.get("/api/console/intel-status").json()
    assert body["external"]["configured"] is False
    assert body["external"]["feeds"] == []
    assert "note" in body["external"]
    assert body["local"]["gateway_events"] == 0
    assert body["local"]["last_audit"] is None


def test_intel_status_counts_local_events():
    client.post(
        "/gateway/check",
        json={
            "agent_id": "a1",
            "session_id": "s1",
            "user_id": "u1",
            "tool_call": "search",
            "args": {},
            "policy_pack": "default",
        },
    )
    body = client.get("/api/console/intel-status").json()
    assert body["local"]["gateway_events"] == 1


def test_threat_geo_empty_is_honest():
    """No geo-bearing source exists: empty points + explicit reason."""
    client.post(
        "/gateway/check",
        json={
            "agent_id": "a1",
            "session_id": "s1",
            "user_id": "u1",
            "tool_call": "search",
            "args": {},
            "policy_pack": "default",
        },
    )
    body = client.get("/api/console/threat-geo").json()
    assert body["points"] == []
    assert body["geo_available"] is False
    assert "no origin coordinates" in body["reason"].lower()


def test_threat_geo_rejects_bad_coordinates():
    """Fail closed: unusable coords never become map pins."""
    from app.console_api import _geo_point

    assert _geo_point("x", 10, "IN", "high", "l", "s", "t") is None
    assert _geo_point(None, None, "IN", "high", "l", "s", "t") is None
    assert _geo_point(91, 10, "IN", "high", "l", "s", "t") is None
    assert _geo_point(10, 200, "IN", "high", "l", "s", "t") is None
    assert _geo_point(10, 20, "", "high", "l", "s", "t") is None
    point = _geo_point(19.07, 72.87, "IN", "high", "block exec", "local-gateway", "ts")
    assert point == {
        "lat": 19.07,
        "lng": 72.87,
        "country": "IN",
        "severity": "high",
        "label": "block exec",
        "source": "local-gateway",
        "ts": "ts",
    }


def test_threat_geo_emits_configured_feed_points(monkeypatch):
    """A configured external feed with real geo yields real points."""
    from app.intel import feeds

    class GeoFeed(feeds.FeedAdapter):
        name = "geo-test"
        kind = "external"

        def __init__(self):
            self.configured = True

        def status(self):
            return {"name": self.name, "configured": True}

        def indicators(self, limit=100):
            return [
                {
                    "id": "i1",
                    "value": "1.2.3.4",
                    "country": "DE",
                    "lat": 52.52,
                    "lng": 13.4,
                    "severity": "high",
                    "first_seen": "2026-01-02T00:00:00",
                },
                {"id": "i2", "value": "no-geo-here"},
            ]

    feeds.register_feed(GeoFeed())
    try:
        body = client.get("/api/console/threat-geo").json()
    finally:
        feeds.reset_registry()
    assert body["geo_available"] is True
    assert body["reason"] is None
    assert body["points"] == [
        {
            "lat": 52.52,
            "lng": 13.4,
            "country": "DE",
            "severity": "high",
            "label": "1.2.3.4",
            "source": "feed:geo-test",
            "ts": "2026-01-02T00:00:00",
        }
    ]


def test_threat_geo_emits_gateway_rows_with_geo(monkeypatch):
    """Gateway rows carrying lat/lng/country become points; others skip."""
    import app.console_api as console_api

    rows = [
        {
            "decision": "block",
            "tool_call": "exec",
            "risk_score": 90.0,
            "created_at": "2026-01-03T00:00:00",
            "lat": 35.68,
            "lng": 139.69,
            "country": "JP",
        },
        {"decision": "allow", "tool_call": "search", "risk_score": 5.0},
    ]
    monkeypatch.setattr(console_api, "list_decisions", lambda limit=200: (rows, 2))
    body = client.get("/api/console/threat-geo").json()
    assert body["geo_available"] is True
    assert body["points"] == [
        {
            "lat": 35.68,
            "lng": 139.69,
            "country": "JP",
            "severity": "high",
            "label": "block exec",
            "source": "local-gateway",
            "ts": "2026-01-03T00:00:00",
        }
    ]
