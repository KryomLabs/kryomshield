"""Phase 6 Autonomous Defense tests: ingestion/dedupe, correlation,
policy, gateway, incidents, approvals (SoD/expiry), remediation
verification + rollback, connectors, API RBAC, secret rejection."""
from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import database, security
from app.defense import engine
from app.defense.connectors import CONNECTORS, LocalTwinConnector
from app.defense.models import (ConnectorConfig, DefenseEvent,
                                RemediationAction)
from app.defense.store import DefenseStore
from app.twin.models import TwinAsset
from app.twin.store import TwinStore


@pytest.fixture()
def stores(tmp_path: Path):
    db = tmp_path / "d.db"
    return DefenseStore(db), TwinStore(db)


def _event(tenant: str = "t1", ext: str = "e1", asset: str = "a1",
           kind: str = "sensitive_data_access") -> DefenseEvent:
    return DefenseEvent(event_id=f"ev-{ext}", tenant_id=tenant, source="test",
                        external_id=ext, kind=kind, asset_id=asset,
                        severity="high", confidence=0.9)


def test_ingest_dedupe_and_cross_tenant(stores) -> None:
    d, _t = stores
    ev, created = d.ingest_event(_event())
    assert created is True
    again, created2 = d.ingest_event(_event())
    assert created2 is False and again.event_id == ev.event_id  # replay-safe
    assert d.list_events("t2") == []
    with pytest.raises(Exception):
        DefenseEvent(event_id="x", tenant_id="t1", source="s", kind="tool_invocation",
                     payload={"api_key": "sk-secret-value"})


def test_detection_and_correlation(stores) -> None:
    d, _t = stores
    for i, kind in enumerate(["tool_invocation", "privilege_change",
                              "sensitive_data_access"]):
        d.ingest_event(_event(ext=f"e{i}", kind=kind))
    det = engine.detect(_event())
    assert det["detected"] and det["classification"] == "observed"
    groups = engine.correlate(d, "t1")
    assert groups and groups[0]["risk_score"] >= 70
    assert engine.correlate(d, "t2") == []


def test_policy_dry_run_and_versioning(stores) -> None:
    d, _t = stores
    v = d.save_policy("t1", {"rules": [{"id": "r", "when_risk_gte": 10,
                                        "require_approval": True}]})
    assert v == 1
    out = engine.evaluate_policy(d, "t1", 50.0, dry_run=True)
    assert out["decision"] == "REQUIRE_APPROVAL" and out["dry_run"]
    assert engine.evaluate_policy(d, "t1", 5.0)["decision"] == "ALLOW"


def test_gateway_fail_closed_and_decisions(stores, tmp_path: Path) -> None:
    database.configure_database(tmp_path / "gw.db")
    database.initialize_database()
    out = engine.gateway_decision("t1", "agent-1", "payment_transfer", {})
    assert out["decision"] in ("REQUIRE_APPROVAL", "DENY")
    bad = engine.gateway_decision("t1", "", "search", {})
    assert bad["decision"] == "DENY" and bad["fail_mode"] == "closed"
    database.configure_database(None)


def test_incident_lifecycle_audit(stores) -> None:
    d, _t = stores
    inc = engine.create_incident(d, "t1", "test", {"asset_id": "a1",
                                                   "risk_score": 80}, "test")
    assert inc.status == "detected"
    with pytest.raises(ValueError):
        engine.transition_incident(d, "t1", inc.incident_id, "closed-x", "alice")
    engine.transition_incident(d, "t1", inc.incident_id, "triaged", "alice")
    assert d.get_incident("t2", inc.incident_id) is None
    assert any(e["entry"].get("type") == "incident.transition"
               for e in d.list_audit("t1"))


def test_remediation_approval_sod_verify_rollback(stores) -> None:
    d, twin = stores
    twin.upsert_asset(TwinAsset(asset_id="agent-1", tenant_id="t1",
                                kind="ai_agent", name="bot"))
    action = RemediationAction(
        action_id="act-1", tenant_id="t1", kind="disable_agent",
        target_id="agent-1", high_impact=True,
        rollback_plan="restore prior_state")
    d.save_action(action)
    with pytest.raises(PermissionError):
        engine.execute_action(d, twin, "t1", "act-1")  # not approved
    ap = engine.request_approval(d, "t1", action, "alice")
    with pytest.raises(PermissionError, match="separation of duties"):
        engine.decide_approval(d, "t1", ap.approval_id, "alice", True)
    engine.decide_approval(d, "t1", ap.approval_id, "bob", True)
    done = engine.execute_action(d, twin, "t1", "act-1")
    assert done.status == "verified"
    assert twin.get_asset("t1", "agent-1").status.value == "inactive"
    rolled = engine.rollback_action(d, twin, "t1", "act-1")
    assert rolled.status == "rolled_back"
    assert twin.get_asset("t1", "agent-1").status.value == "active"


def test_local_twin_connector_real_fixture_others(stores) -> None:
    d, twin = stores
    twin.upsert_asset(TwinAsset(asset_id="a1", tenant_id="t1", kind="asset", name="x"))
    cfg = ConnectorConfig(connector_id="c1", tenant_id="t1", kind="local_twin",
                          enabled=True, authorized_by="alice")
    conn = LocalTwinConnector(twin)
    assert conn.status(cfg)["status"] == "connected"
    assert conn.health(cfg)["asset_count"] == 1
    assert CONNECTORS["splunk"].status(cfg)["status"] == "not_configured"
    assert CONNECTORS["splunk"].capabilities()["live"] is False
    with pytest.raises(Exception):
        ConnectorConfig(connector_id="c", tenant_id="t", kind="aws",
                        credential_ref="sk-live-secret")


@pytest.fixture()
def client(tmp_path: Path, monkeypatch) -> TestClient:
    monkeypatch.delenv("AGENTSHIELD_API_KEY", raising=False)
    monkeypatch.delenv("KRYOMSHIELD_API_KEY", raising=False)
    monkeypatch.setenv("AGENTSHIELD_ENV", "test")
    security.reset_rate_limiter()
    database.configure_database(tmp_path / "api.db")
    database.initialize_database()
    from app.main import app
    yield TestClient(app)
    database.configure_database(None)
    security.reset_rate_limiter()


def _login(client: TestClient, email: str) -> dict:
    client.post("/api/enterprise/auth/register",
                json={"email": email, "password": "correct horse battery"})
    token = client.post("/api/enterprise/auth/login",
                        json={"email": email,
                              "password": "correct horse battery"}).json()["token"]
    h = {"X-Session-Token": token}
    tenant = client.post("/api/enterprise/tenants", json={"name": "Acme"},
                         headers=h).json()["tenant_id"]
    return {**h, "X-Tenant-Id": tenant}


def test_defense_api_rbac_dashboard_and_flow(client: TestClient) -> None:
    retired = client.get("/dashboard", follow_redirects=False)
    assert retired.status_code == 302
    assert retired.headers["location"] == "/dashboard/console"
    script = client.get("/dashboard/console-views-defense.js").text
    assert "/api/defense/overview" in script
    assert client.get("/api/defense/overview").status_code == 401
    h = _login(client, "alice@example.com")
    assert client.get("/api/defense/overview", headers=h).status_code == 200
    ev = client.post("/api/defense/events", headers=h, json={"event": {
        "event_id": "ev1", "tenant_id": h["X-Tenant-Id"], "source": "test",
        "external_id": "x1", "kind": "policy_violation", "asset_id": "a1",
        "severity": "high", "confidence": 0.9}})
    assert ev.status_code == 200 and ev.json()["created"] is True
    other_tenant = client.get("/api/defense/events",
                              headers={"X-Session-Token": h["X-Session-Token"],
                                       "X-Tenant-Id": "other"})
    assert other_tenant.status_code == 403
