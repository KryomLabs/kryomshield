"""Defense API (Phase 6.11): session auth + tenant RBAC, same pattern
as enterprise/twin APIs. Reads: findings:read. Ingest/incidents:
incidents:manage. Policy: policies:manage. Approvals:
remediation:approve. Execution: twins:operate."""
from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel, Field

from app import database
from app.defense import connectors as conn_mod
from app.defense import engine
from app.defense.models import (ConnectorConfig, DefenseEvent,
                                RemediationAction)
from app.defense.store import DefenseStore
from app.enterprise.store import EnterpriseStore
from app.twin.store import TwinStore

router = APIRouter(prefix="/api/defense", tags=["autonomous-defense"])


def _ent() -> EnterpriseStore:
    s = EnterpriseStore(database.get_db_path()); s.initialize(); return s


def _def() -> DefenseStore:
    s = DefenseStore(); s.initialize(); return s


def _ctx(token: str | None, tenant: str | None, perm: str) -> tuple[str, str]:
    ent = _ent()
    user = ent.validate_session(token or "")
    if not user:
        raise HTTPException(401, "Invalid or expired session")
    if not tenant or not ent.has_permission(tenant, user, perm):
        raise HTTPException(403, "Permission denied")
    return user, tenant


class EventIn(BaseModel):
    event: DefenseEvent


class ConnectorIn(BaseModel):
    connector: ConnectorConfig


class PolicyIn(BaseModel):
    policy: dict[str, Any]


class IncidentIn(BaseModel):
    title: str = Field(min_length=1, max_length=300)
    asset_id: str = ""


class TransitionIn(BaseModel):
    status: str


class ActionIn(BaseModel):
    action: RemediationAction


class ApprovalDecisionIn(BaseModel):
    approve: bool
    reason: str = ""


class GatewayIn(BaseModel):
    agent_id: str
    tool: str
    args: dict[str, Any] = Field(default_factory=dict)
    data_classification: str = "internal"


@router.get("/overview")
def overview(x_session_token: str | None = Header(default=None),
             x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, t = _ctx(x_session_token, x_tenant_id, "findings:read")
    s = _def()
    return {"tenant_id": t, "events": len(s.list_events(t)),
            "incidents": len(s.list_incidents(t)),
            "approvals_pending": len([a for a in s.list_approvals(t)
                                      if a.status == "pending"]),
            "actions": len(s.list_actions(t)),
            "connectors": len(s.list_connectors(t)),
            "monitoring": "active_only_when_connector_connected",
            "audit_entries": len(s.list_audit(t, limit=500))}


@router.post("/events")
def ingest(body: EventIn, x_session_token: str | None = Header(default=None),
           x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, t = _ctx(x_session_token, x_tenant_id, "incidents:manage")
    if body.event.tenant_id != t:
        raise HTTPException(403, "event tenant mismatch")
    ev, created = _def().ingest_event(body.event)
    return {"event": ev.model_dump(mode="json"), "created": created,
            "detection": engine.detect(ev)}


@router.get("/events")
def events(x_session_token: str | None = Header(default=None),
           x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, t = _ctx(x_session_token, x_tenant_id, "findings:read")
    items = _def().list_events(t)
    return {"events": [e.model_dump(mode="json") for e in items],
            "detections": [engine.detect(e) for e in items]}


@router.post("/connectors")
def register_connector(body: ConnectorIn,
                       x_session_token: str | None = Header(default=None),
                       x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, t = _ctx(x_session_token, x_tenant_id, "incidents:manage")
    if body.connector.tenant_id != t:
        raise HTTPException(403, "connector tenant mismatch")
    s = _def(); s.save_connector(body.connector)
    s.audit(t, {"type": "connector.registered", "kind": body.connector.kind})
    return {**body.connector.model_dump(mode="json"),
            "status": conn_mod.connector_status(s, body.connector)}


@router.get("/connectors")
def connectors(x_session_token: str | None = Header(default=None),
               x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, t = _ctx(x_session_token, x_tenant_id, "findings:read")
    s = _def()
    items = s.list_connectors(t)
    return {"connectors": [{**c.model_dump(mode="json"),
                            "status": conn_mod.connector_status(s, c),
                            "capabilities": conn_mod.CONNECTORS.get(
                                c.kind, conn_mod.FixtureConnector(c.kind, [])).capabilities()}
                           for c in items],
            "available_kinds": sorted(conn_mod.CONNECTORS)}


@router.post("/connectors/{connector_id}/collect")
def collect(connector_id: str,
            x_session_token: str | None = Header(default=None),
            x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, t = _ctx(x_session_token, x_tenant_id, "incidents:manage")
    s = _def()
    cfg = s.get_connector(t, connector_id)
    if cfg is None:
        raise HTTPException(404, "connector not found")
    conn = conn_mod.CONNECTORS.get(cfg.kind)
    if conn is None:
        raise HTTPException(400, "unknown connector kind")
    produced = conn.collect(cfg)  # type: ignore[attr-defined]
    created = 0
    for ev in produced:
        _e, was = s.ingest_event(ev)
        created += int(was)
    return {"collected": len(produced), "new_events": created,
            "mode": conn.capabilities()["mode"]}  # type: ignore[attr-defined]


@router.post("/correlate")
def correlate(x_session_token: str | None = Header(default=None),
              x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, t = _ctx(x_session_token, x_tenant_id, "findings:read")
    return {"groups": engine.correlate(_def(), t)}


@router.post("/gateway/check")
def gateway(body: GatewayIn,
            x_session_token: str | None = Header(default=None),
            x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, t = _ctx(x_session_token, x_tenant_id, "findings:read")
    return engine.gateway_decision(t, body.agent_id, body.tool,
                                   body.args, body.data_classification)


@router.get("/policy")
def get_policy(x_session_token: str | None = Header(default=None),
               x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, t = _ctx(x_session_token, x_tenant_id, "findings:read")
    return _def().get_policy(t)


@router.put("/policy")
def put_policy(body: PolicyIn,
               x_session_token: str | None = Header(default=None),
               x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, t = _ctx(x_session_token, x_tenant_id, "policies:manage")
    version = _def().save_policy(t, body.policy)
    return {"version": version, "policy": _def().get_policy(t)}


@router.post("/policy/evaluate")
def eval_policy(risk_score: float = 50.0, dry_run: bool = True,
                x_session_token: str | None = Header(default=None),
                x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, t = _ctx(x_session_token, x_tenant_id, "findings:read")
    return engine.evaluate_policy(_def(), t, risk_score, dry_run=dry_run)


@router.post("/incidents")
def create_incident(body: IncidentIn,
                    x_session_token: str | None = Header(default=None),
                    x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, t = _ctx(x_session_token, x_tenant_id, "incidents:manage")
    group = {"asset_id": body.asset_id, "risk_score": 50.0,
             "explanation": "manual incident"}
    return engine.create_incident(_def(), t, body.title, group,
                                  "manual").model_dump(mode="json")


@router.get("/incidents")
def incidents(x_session_token: str | None = Header(default=None),
              x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, t = _ctx(x_session_token, x_tenant_id, "findings:read")
    return {"incidents": [i.model_dump(mode="json")
                          for i in _def().list_incidents(t)]}


@router.post("/incidents/{incident_id}/transition")
def transition(incident_id: str, body: TransitionIn,
               x_session_token: str | None = Header(default=None),
               x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    user, t = _ctx(x_session_token, x_tenant_id, "incidents:manage")
    try:
        inc = engine.transition_incident(_def(), t, incident_id,
                                         body.status, user)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return inc.model_dump(mode="json")


@router.post("/actions")
def create_action(body: ActionIn,
                  x_session_token: str | None = Header(default=None),
                  x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, t = _ctx(x_session_token, x_tenant_id, "incidents:manage")
    if body.action.tenant_id != t:
        raise HTTPException(403, "action tenant mismatch")
    a = body.action
    a.high_impact = a.kind in engine.HIGH_IMPACT_KINDS
    if not a.rollback_plan and a.kind in ("disable_agent", "apply_policy_restriction"):
        a.rollback_plan = "restore prior_state recorded at execution"
    _def().save_action(a)
    return a.model_dump(mode="json")


@router.post("/actions/{action_id}/request-approval")
def request_approval(action_id: str,
                     x_session_token: str | None = Header(default=None),
                     x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    user, t = _ctx(x_session_token, x_tenant_id, "incidents:manage")
    s = _def()
    action = s.get_action(t, action_id)
    if action is None:
        raise HTTPException(404, "action not found")
    return engine.request_approval(s, t, action, user).model_dump(mode="json")


@router.get("/approvals")
def approvals(x_session_token: str | None = Header(default=None),
              x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, t = _ctx(x_session_token, x_tenant_id, "findings:read")
    return {"approvals": [a.model_dump(mode="json")
                          for a in _def().list_approvals(t)]}


@router.post("/approvals/{approval_id}/decide")
def decide(approval_id: str, body: ApprovalDecisionIn,
           x_session_token: str | None = Header(default=None),
           x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    user, t = _ctx(x_session_token, x_tenant_id, "remediation:approve")
    try:
        ap = engine.decide_approval(_def(), t, approval_id, user,
                                    body.approve, body.reason)
    except PermissionError as exc:
        raise HTTPException(403, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return ap.model_dump(mode="json")


@router.post("/actions/{action_id}/execute")
def execute(action_id: str,
            x_session_token: str | None = Header(default=None),
            x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, t = _ctx(x_session_token, x_tenant_id, "twins:operate")
    try:
        a = engine.execute_action(_def(), TwinStore(), t, action_id)
    except (ValueError, PermissionError) as exc:
        raise HTTPException(400, str(exc)) from exc
    try:  # self-learning hook: never fails the execute
        from app.learning_engine import learn_from_fix

        verified = str(a.status) == "verified"
        learn_from_fix(t, action_id, str(a.kind), str(a.target_id),
                       1, 0 if verified else 1, source="defense")
    except Exception:
        pass
    return a.model_dump(mode="json")


@router.post("/actions/{action_id}/rollback")
def rollback(action_id: str,
             x_session_token: str | None = Header(default=None),
             x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, t = _ctx(x_session_token, x_tenant_id, "twins:operate")
    try:
        a = engine.rollback_action(_def(), TwinStore(), t, action_id)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return a.model_dump(mode="json")


@router.get("/actions")
def actions(x_session_token: str | None = Header(default=None),
            x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, t = _ctx(x_session_token, x_tenant_id, "findings:read")
    s = _def()
    return {"actions": [a.model_dump(mode="json") for a in s.list_actions(t)],
            "approvals": [a.model_dump(mode="json") for a in s.list_approvals(t)]}


@router.get("/metrics")
def metrics(x_session_token: str | None = Header(default=None),
            x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, t = _ctx(x_session_token, x_tenant_id, "findings:read")
    s = _def()
    acts = s.list_actions(t)
    verified = len([a for a in acts if a.status == "verified"])
    return {"events_ingested": len(s.list_events(t)),
            "incidents_open": len([i for i in s.list_incidents(t)
                                    if i.status != "closed"]),
            "remediation_verification_rate":
                (verified / len(acts)) if acts else None,
            "failed_actions": len([a for a in acts if a.status == "failed"]),
            "audit_entries": len(s.list_audit(t, limit=500)),
            "note": "latency metrics derive from gateway trace records"}


@router.get("/audit")
def audit(x_session_token: str | None = Header(default=None),
          x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, t = _ctx(x_session_token, x_tenant_id, "evidence:read")
    return {"audit": _def().list_audit(t)}


# keep uuid import used for future correlation ids
_ = uuid
__all__ = ["router"]
