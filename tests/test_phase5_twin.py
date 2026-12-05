"""Phase 5 Digital Twin tests: tenant isolation, graph, paths, blast,
adapters (fixture honesty), simulation scope, evidence integrity, API RBAC.
"""
from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import database, security
from app.twin import adapters as adapters_mod
from app.twin.analysis import analyze_security, blast_radius, build_attack_paths
from app.twin.graph import SecurityGraph
from app.twin.models import (AgentRecord, BlastRadiusInput, Relationship,
                              TwinAsset)
from app.twin.simulation import KILL_SWITCH, SimulationDenied, run_simulation
from app.twin.store import TwinStore


@pytest.fixture()
def store(tmp_path: Path) -> TwinStore:
    s = TwinStore(tmp_path / "twin.db")
    s.initialize()
    return s


def _seed(store: TwinStore, tenant: str = "t1") -> None:
    store.upsert_asset(TwinAsset(asset_id="agent-1", tenant_id=tenant,
                                 kind="ai_agent", name="support-agent"))
    store.upsert_asset(TwinAsset(asset_id="tool-1", tenant_id=tenant,
                                 kind="mcp_tool", name="payment-tool"))
    store.upsert_asset(TwinAsset(asset_id="data-1", tenant_id=tenant,
                                 kind="data_source", name="customer-pii-db",
                                 data_classification="sensitive"))
    store.upsert_relationship(Relationship(
        relationship_id="r1", tenant_id=tenant, source_id="agent-1",
        target_id="tool-1", rel_type="CAN_INVOKE", permissions=["payment"]))
    store.upsert_relationship(Relationship(
        relationship_id="r2", tenant_id=tenant, source_id="tool-1",
        target_id="data-1", rel_type="HAS_ACCESS_TO",
        crosses_trust_boundary=True))


def test_tenant_isolation_and_soft_delete(store: TwinStore) -> None:
    _seed(store, "t1")
    _seed(store, "t2")
    assert store.get_asset("t1", "agent-1") is not None
    assert store.get_asset("t2", "agent-1") is not None
    assert [a.asset_id for a in store.list_assets("t1")] == [
        "agent-1", "data-1", "tool-1"]
    assert store.soft_delete_asset("t1", "agent-1") is True
    assert store.get_asset("t1", "agent-1").status.value == "deleted"
    assert store.get_asset("t2", "agent-1").status.value == "active"


def test_relationship_cross_tenant_endpoint_rejected(store: TwinStore) -> None:
    _seed(store, "t1")
    with pytest.raises(ValueError, match="not owned"):
        store.upsert_relationship(Relationship(
            relationship_id="rx", tenant_id="t2", source_id="agent-1",
            target_id="tool-1", rel_type="CALLS"))


def test_secret_metadata_rejected() -> None:
    with pytest.raises(ValueError):
        TwinAsset(asset_id="a", tenant_id="t", kind="asset", name="x",
                  metadata={"api_key": "sk-live-123456"})
    with pytest.raises(ValueError):
        AgentRecord(asset_id="a", tenant_id="t", name="x",
                    system_prompt_fingerprint="raw prompt text")


def test_graph_reachability_cycles_and_paths(store: TwinStore) -> None:
    _seed(store)
    g = SecurityGraph.from_store(store, "t1")
    reach = g.reachable("agent-1")
    assert {r["asset_id"] for r in reach["reached"]} == {"tool-1", "data-1"}
    assert reach["reached"][-1]["path"][-1]["rel_type"] == "HAS_ACCESS_TO"
    assert len(g.all_paths("agent-1", "data-1")) == 1
    store.upsert_relationship(Relationship(
        relationship_id="r3", tenant_id="t1", source_id="data-1",
        target_id="agent-1", rel_type="DEPENDS_ON"))
    assert SecurityGraph.from_store(store, "t1").find_cycles()


def test_attack_paths_inferred_not_confirmed(store: TwinStore) -> None:
    _seed(store)
    g = SecurityGraph.from_store(store, "t1")
    paths = build_attack_paths(store, g, "t1")
    assert paths and paths[0].classification.value == "inferred"
    assert paths[0].trust_boundary_crossings == 1
    findings = analyze_security(store, g, "t1")
    assert any("Sensitive data" in f.title for f in findings)


def test_blast_radius_no_invented_financials(store: TwinStore) -> None:
    _seed(store)
    g = SecurityGraph.from_store(store, "t1")
    out = blast_radius(g, BlastRadiusInput(compromised_asset_id="agent-1"))
    assert out["financial_estimate"] is None
    assert out["affected_count"] == 2
    paid = blast_radius(g, BlastRadiusInput(
        compromised_asset_id="agent-1", downtime_hours=2,
        downtime_cost_per_hour=100, recovery_cost=50))
    assert paid["financial_estimate"]["estimated_total"] == 250.0


def test_snapshot_drift(store: TwinStore) -> None:
    _seed(store)
    s1 = store.create_snapshot("t1", "before")
    store.upsert_asset(TwinAsset(asset_id="new-1", tenant_id="t1",
                                 kind="asset", name="new"))
    s2 = store.create_snapshot("t1", "after")
    drift = store.drift("t1", s1["snapshot_id"], s2["snapshot_id"])
    assert drift["added_assets"] == ["new-1"]
    assert store.get_snapshot("t2", s1["snapshot_id"]) is None


def test_evidence_hash_integrity(store: TwinStore) -> None:
    ref = store.add_evidence_ref("t1", "f1", {"verdict": "FAIL"})
    assert store.verify_evidence_ref("t1", ref, {"verdict": "FAIL"}) is True
    assert store.verify_evidence_ref("t1", ref, {"verdict": "PASS"}) is False
    assert store.verify_evidence_ref("t2", ref, {"verdict": "FAIL"}) is False


def test_adapter_fixture_honest_and_secret_safe(store: TwinStore) -> None:
    out = adapters_mod.import_inventory(store, "t1", {
        "framework": "crewai",
        "agents": [{"name": "researcher", "tools": ["search"],
                    "model": "gpt-x"}]})
    assert out["live_discovery"] is False and out["mode"] == "fixture_parsing"
    with pytest.raises(ValueError, match="raw secret"):
        adapters_mod.ADAPTERS["langgraph"].parse_fixture(
            "t1", {"agents": [{"name": "x", "api_key": "sk-12345678"}]})


def test_simulation_scope_and_kill_switch(store: TwinStore) -> None:
    _seed(store)
    with pytest.raises(SimulationDenied):
        run_simulation(store, "t1", "prompt_injection", ["agent-1"], "",
                       lambda p: True)
    with pytest.raises(SimulationDenied):
        run_simulation(store, "t1", "prompt_injection", ["nope"], "alice",
                       lambda p: True)
    rec = run_simulation(store, "t1", "tool_misuse", ["agent-1"], "alice",
                         lambda p: True)
    assert rec.result["classification"] == "simulated"
    KILL_SWITCH.engage("t1", "test")
    try:
        with pytest.raises(SimulationDenied, match="kill switch"):
            run_simulation(store, "t1", "tool_misuse", ["agent-1"], "alice",
                           lambda p: True)
    finally:
        KILL_SWITCH.release("t1")


@pytest.fixture()
def client(tmp_path: Path, monkeypatch) -> TestClient:
    monkeypatch.delenv("AGENTSHIELD_API_KEY", raising=False)
    monkeypatch.delenv("KRYOMSHIELD_API_KEY", raising=False)
    monkeypatch.setenv("AGENTSHIELD_ENV", "test")
    security.reset_rate_limiter()
    database.configure_database(tmp_path / "api.db")
    database.initialize_database()
    yield TestClient(app_client())
    database.configure_database(None)
    security.reset_rate_limiter()


def app_client():
    from app.main import app
    return app


def _login(client: TestClient, email: str) -> str:
    client.post("/api/enterprise/auth/register",
                json={"email": email, "password": "correct horse battery"})
    return client.post("/api/enterprise/auth/login",
                       json={"email": email,
                             "password": "correct horse battery"}).json()["token"]


def test_console_twin_screens_use_twin_api(client: TestClient) -> None:
    page = client.get("/dashboard", follow_redirects=False)
    assert page.status_code == 302
    assert page.headers["location"] == "/dashboard/console"
    retired = client.get("/dashboard/twin.js", follow_redirects=False)
    assert retired.status_code == 302
    script = client.get("/dashboard/console-views-twin.js")
    assert script.status_code == 200
    assert "/api/twin/overview" in script.text
    assert "/api/twin/attack-paths/analyze" in script.text


def test_twin_api_rbac_and_tenant_isolation(client: TestClient) -> None:
    token = _login(client, "alice@example.com")
    h = {"X-Session-Token": token}
    tenant = client.post("/api/enterprise/tenants", json={"name": "Acme"},
                         headers=h).json()["tenant_id"]
    ht = {**h, "X-Tenant-Id": tenant}
    created = client.post("/api/twin/assets", headers=ht, json={"asset": {
        "asset_id": "a1", "tenant_id": tenant, "kind": "ai_agent",
        "name": "agent-one"}})
    assert created.status_code == 200
    assert client.get("/api/twin/assets", headers=ht).json()["total"] == 1
    assert client.get("/api/twin/assets").status_code == 401
    other = _login(client, "bob@example.com")
    denied = client.get("/api/twin/assets",
                        headers={"X-Session-Token": other,
                                 "X-Tenant-Id": tenant})
    assert denied.status_code == 403
