"""Digital Twin API (Phase 5.10): session auth + tenant RBAC.

Tenant is resolved from the session user's verified membership via
``X-Tenant-Id`` + EnterpriseStore (same pattern as enterprise_api);
permissions: reads ``findings:read``, asset writes ``assets:manage``,
simulations ``redteam:execute``. Unassigned/legacy rows are never
exposed: the twin store only returns rows created under a tenant.
Dashboard pages consume these JSON endpoints (no disconnected data).
"""
from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel, Field

from app import database
from app.enterprise.store import EnterpriseStore
from app.twin import analysis, adapters as adapters_mod
from app.twin.graph import SecurityGraph
from app.twin.models import (AgentRecord, BlastRadiusInput, Relationship,
                              TwinAsset)
from app.twin.simulation import (KILL_SWITCH, SimulationDenied,
                                  run_simulation)
from app.twin.store import TwinStore

logger = logging.getLogger("kryomshield.twin_api")
router = APIRouter(prefix="/api/twin", tags=["digital-twin"])


def _enterprise() -> EnterpriseStore:
    store = EnterpriseStore(database.get_db_path())
    store.initialize()
    return store


def _twin() -> TwinStore:
    store = TwinStore()
    store.initialize()
    return store


def _ctx(x_session_token: str | None, x_tenant_id: str | None,
         permission: str) -> tuple[str, str]:
    ent = _enterprise()
    user_id = ent.validate_session(x_session_token or "")
    if not user_id:
        raise HTTPException(401, "Invalid or expired session")
    if not x_tenant_id or not ent.has_permission(x_tenant_id, user_id, permission):
        raise HTTPException(403, "Permission denied")
    return user_id, x_tenant_id


class AssetIn(BaseModel):
    asset: TwinAsset


class AgentIn(BaseModel):
    agent: AgentRecord


class RelIn(BaseModel):
    relationship: Relationship


class ImportIn(BaseModel):
    fixture: dict[str, Any]
    environment: str = "default"


class BlastIn(BaseModel):
    input: BlastRadiusInput


class SimIn(BaseModel):
    scenario: str
    target_allowlist: list[str] = Field(min_length=1, max_length=20)
    environment: str = "default"


def _hdr(token: str | None, tenant: str | None, perm: str):
    return _ctx(token, tenant, perm)


@router.get("/overview")
def overview(x_session_token: str | None = Header(default=None),
             x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, tenant = _hdr(x_session_token, x_tenant_id, "findings:read")
    store = _twin()
    assets = store.list_assets(tenant)
    return {"tenant_id": tenant, "capability": "REAL (tenant twin data)",
            "asset_count": len(assets),
            "by_kind": _counts(a.kind.value for a in assets),
            "relationship_count": len(store.list_relationships(tenant)),
            "finding_count": len(store.list_findings(tenant)),
            "simulation_count": len(store.list_simulations(tenant)),
            "snapshot_count": len(store.list_snapshots(tenant))}


def _counts(values: Any) -> dict[str, int]:
    out: dict[str, int] = {}
    for v in values:
        out[v] = out.get(v, 0) + 1
    return out


@router.get("/assets")
def list_assets(kind: str | None = None,
                x_session_token: str | None = Header(default=None),
                x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, tenant = _hdr(x_session_token, x_tenant_id, "findings:read")
    items = _twin().list_assets(tenant, kind=kind)
    return {"assets": [a.model_dump(mode="json") for a in items],
            "total": len(items)}


@router.post("/assets")
def upsert_asset(body: AssetIn,
                 x_session_token: str | None = Header(default=None),
                 x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, tenant = _hdr(x_session_token, x_tenant_id, "assets:manage")
    if body.asset.tenant_id != tenant:
        raise HTTPException(403, "asset tenant does not match session tenant")
    from app.organization import OrgStore, check_entitlement
    store = _twin()
    if store.get_asset(tenant, body.asset.asset_id) is None:
        verdict = check_entitlement(OrgStore(), tenant, "assets",
                                    len(store.list_assets(tenant)))
        if not verdict["allowed"]:
            raise HTTPException(403, "plan asset entitlement limit reached")
    return store.upsert_asset(body.asset).model_dump(mode="json")


@router.delete("/assets/{asset_id}")
def delete_asset(asset_id: str,
                 x_session_token: str | None = Header(default=None),
                 x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, tenant = _hdr(x_session_token, x_tenant_id, "assets:manage")
    if not _twin().soft_delete_asset(tenant, asset_id):
        raise HTTPException(404, "asset not found")
    return {"deleted": True, "asset_id": asset_id, "mode": "soft"}


@router.post("/agents")
def register_agent(body: AgentIn,
                   x_session_token: str | None = Header(default=None),
                   x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, tenant = _hdr(x_session_token, x_tenant_id, "assets:manage")
    if body.agent.tenant_id != tenant:
        raise HTTPException(403, "agent tenant does not match session tenant")
    return _twin().upsert_asset(body.agent).model_dump(mode="json")


@router.get("/agents")
def list_agents(x_session_token: str | None = Header(default=None),
                x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, tenant = _hdr(x_session_token, x_tenant_id, "findings:read")
    items = _twin().list_agents(tenant)
    return {"agents": [a.model_dump(mode="json") for a in items]}


@router.post("/relationships")
def add_relationship(body: RelIn,
                     x_session_token: str | None = Header(default=None),
                     x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, tenant = _hdr(x_session_token, x_tenant_id, "assets:manage")
    if body.relationship.tenant_id != tenant:
        raise HTTPException(403, "relationship tenant mismatch")
    try:
        rel = _twin().upsert_relationship(body.relationship)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return rel.model_dump(mode="json")


@router.post("/import")
def import_inventory(body: ImportIn,
                     x_session_token: str | None = Header(default=None),
                     x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, tenant = _hdr(x_session_token, x_tenant_id, "assets:manage")
    try:
        return adapters_mod.import_inventory(_twin(), tenant, body.fixture,
                                             body.environment)
    except (ValueError, TypeError) as exc:
        raise HTTPException(400, str(exc)) from exc


@router.get("/frameworks")
def frameworks(x_session_token: str | None = Header(default=None),
               x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _hdr(x_session_token, x_tenant_id, "findings:read")
    return {"frameworks": [a.capabilities()
                           for a in adapters_mod.ADAPTERS.values()],
            "note": "FIXTURE parsing only; no live discovery claimed"}


@router.get("/mcp")
def mcp_inventory(x_session_token: str | None = Header(default=None),
                  x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, tenant = _hdr(x_session_token, x_tenant_id, "findings:read")
    store = _twin()
    return {"servers": [a.model_dump(mode="json") for a in
                        store.list_assets(tenant, kind="mcp_server")],
            "tools": [a.model_dump(mode="json") for a in
                      store.list_assets(tenant, kind="mcp_tool")]}


@router.get("/rag")
def rag_inventory(x_session_token: str | None = Header(default=None),
                  x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, tenant = _hdr(x_session_token, x_tenant_id, "findings:read")
    store = _twin()
    return {"pipelines": [a.model_dump(mode="json") for a in
                          store.list_assets(tenant, kind="rag_pipeline")],
            "vector_databases": [a.model_dump(mode="json") for a in
                                 store.list_assets(tenant, kind="vector_database")]}


@router.get("/graph")
def graph(x_session_token: str | None = Header(default=None),
          x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, tenant = _hdr(x_session_token, x_tenant_id, "findings:read")
    g = SecurityGraph.from_store(_twin(), tenant)
    data = g.to_dict()
    data["cycles"] = g.find_cycles()
    return data


@router.post("/attack-paths/analyze")
def attack_paths(x_session_token: str | None = Header(default=None),
                 x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, tenant = _hdr(x_session_token, x_tenant_id, "findings:read")
    store = _twin()
    g = SecurityGraph.from_store(store, tenant)
    paths = analysis.build_attack_paths(store, g, tenant)
    for p in paths:
        store.save_attack_path(p)
    findings = analysis.analyze_security(store, g, tenant)
    for f in findings:
        store.save_finding(f)
    return {"attack_paths": [p.model_dump(mode="json") for p in paths],
            "findings": [f.model_dump(mode="json") for f in findings],
            "note": "INFERRED unless all hops verified; never CONFIRMED here"}


@router.post("/blast-radius")
def blast(body: BlastIn,
          x_session_token: str | None = Header(default=None),
          x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, tenant = _hdr(x_session_token, x_tenant_id, "findings:read")
    g = SecurityGraph.from_store(_twin(), tenant)
    return analysis.blast_radius(g, body.input)


@router.post("/simulations")
def simulate(body: SimIn,
             x_session_token: str | None = Header(default=None),
             x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    user, tenant = _hdr(x_session_token, x_tenant_id, "redteam:execute")
    ent = _enterprise()
    try:
        rec = run_simulation(
            _twin(), tenant, body.scenario, body.target_allowlist,
            authorized_by=user,
            has_permission=lambda p: ent.has_permission(tenant, user, p),
            environment=body.environment)
    except SimulationDenied as exc:
        raise HTTPException(403, str(exc)) from exc
    out = rec.model_dump(mode="json")
    try:  # self-learning hook: never fails the simulation
        from app.learning_engine import learn_from_simulation

        learn_from_simulation(out, tenant)
    except Exception as exc:
        logger.warning("Learning hook failed for sim %s: %s",
                       rec.simulation_id, exc)
    return out


@router.get("/kill-switch")
def kill_switch_status(x_session_token: str | None = Header(default=None),
                       x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, tenant = _hdr(x_session_token, x_tenant_id, "findings:read")
    engaged = KILL_SWITCH.engaged(tenant)
    return {"tenant_id": tenant, "armed": not engaged,
            "kill_switch_engaged": engaged}


@router.post("/simulations/kill-switch")
def kill_switch(x_session_token: str | None = Header(default=None),
                x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, tenant = _hdr(x_session_token, x_tenant_id, "redteam:execute")
    KILL_SWITCH.engage(tenant, "api")
    return {"tenant_id": tenant, "kill_switch_engaged": True}


@router.get("/findings")
def findings(x_session_token: str | None = Header(default=None),
             x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, tenant = _hdr(x_session_token, x_tenant_id, "findings:read")
    items = _twin().list_findings(tenant)
    return {"findings": [f.model_dump(mode="json") for f in items]}


@router.get("/snapshots")
def snapshots(x_session_token: str | None = Header(default=None),
              x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, tenant = _hdr(x_session_token, x_tenant_id, "findings:read")
    return {"snapshots": _twin().list_snapshots(tenant)}


@router.post("/snapshots")
def create_snapshot(label: str = "snapshot",
                    x_session_token: str | None = Header(default=None),
                    x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, tenant = _hdr(x_session_token, x_tenant_id, "assets:manage")
    return _twin().create_snapshot(tenant, label)


@router.get("/drift")
def drift(before: str, after: str,
          x_session_token: str | None = Header(default=None),
          x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, tenant = _hdr(x_session_token, x_tenant_id, "findings:read")
    try:
        return _twin().drift(tenant, before, after)
    except ValueError as exc:
        raise HTTPException(404, str(exc)) from exc


__all__ = ["router"]
