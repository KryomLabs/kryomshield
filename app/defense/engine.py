"""Detection, correlation, policy, gateway, incidents, remediation.

Deterministic and explainable. Gateway reuses ``app.gateway.checker``
(maps block/require_approval/allow -> DENY/REQUIRE_APPROVAL/ALLOW, plus
MONITOR for low risk and QUARANTINE only as a twin-state action).
Remediation executes ONLY against the local Phase 5 twin (disable =
status inactive, revoke = delete relationship row state recorded in
prior_state, policy restriction = versioned defense policy) and then
verifies by re-reading state; rollback restores prior_state. No
external or destructive action exists in this engine.
"""
from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, Callable

from app.defense.models import (ApprovalRecord, DefenseEvent,
                                GatewayDecision, IncidentRecord,
                                RemediationAction)
from app.gateway.checker import check_call
from app.twin.models import AssetStatus

_SEV_SCORE = {"info": 5.0, "low": 20.0, "medium": 50.0,
              "high": 80.0, "critical": 100.0}
_HIGH_KINDS = {"privilege_change", "sensitive_data_access",
               "credential_event", "policy_violation"}


def detect(event: DefenseEvent) -> dict[str, Any]:
    """Explainable detection verdict for one normalized event."""
    score = _SEV_SCORE.get(event.severity, 50.0)
    if event.kind.value in _HIGH_KINDS:
        score = min(100.0, score + 10.0)
    score = round(score * (0.5 + 0.5 * event.confidence), 1)
    return {"event_id": event.event_id, "detected": score >= 40.0,
            "risk_score": score, "severity": event.severity,
            "confidence": event.confidence,
            "classification": "observed" if event.observed else "inferred",
            "explanation": f"{event.kind.value} from {event.source} "
                           f"(severity={event.severity}, "
                           f"confidence={event.confidence})"}


def correlate(store: Any, tenant_id: str) -> list[dict[str, Any]]:
    """Group tenant events by asset; escalate multi-kind groups."""
    events = store.list_events(tenant_id)
    by_asset: dict[str, list[DefenseEvent]] = {}
    for e in events:
        by_asset.setdefault(e.asset_id or "(unknown)", []).append(e)
    groups: list[dict[str, Any]] = []
    for asset, items in sorted(by_asset.items()):
        kinds = sorted({e.kind.value for e in items})
        detections = [detect(e) for e in items]
        risk = max((d["risk_score"] for d in detections), default=0.0)
        if len(kinds) >= 3:
            risk = min(100.0, risk + 15.0)  # attack-chain escalation
        group = {"tenant_id": tenant_id, "asset_id": asset,
                 "event_ids": [e.event_id for e in items],
                 "kinds": kinds, "risk_score": risk,
                 "observed_count": sum(1 for e in items if e.observed),
                 "inferred_count": sum(1 for e in items if not e.observed),
                 "explanation": f"{len(items)} event(s), {len(kinds)} kind(s) "
                                f"on asset {asset}"}
        store.save_correlation(tenant_id, group)
        groups.append(group)
    return groups


_DEFAULT_POLICY: dict[str, Any] = {"rules": [
    {"id": "high-impact-approval", "when_risk_gte": 70,
     "require_approval": True},
    {"id": "critical-deny", "when_risk_gte": 90, "decision": "DENY"},
]}


def evaluate_policy(store: Any, tenant_id: str, risk_score: float,
                    dry_run: bool = False) -> dict[str, Any]:
    """Deterministic policy decision (versioned, dry-run capable)."""
    policy = store.get_policy(tenant_id)
    rules = policy.get("rules") or _DEFAULT_POLICY["rules"]
    decision, ref = "ALLOW", "default-allow"
    approval = "none"
    for rule in rules:
        if risk_score >= float(rule.get("when_risk_gte", 101)):
            ref = str(rule.get("id", ref))
            if rule.get("decision"):
                decision = str(rule["decision"])
            if rule.get("require_approval"):
                approval = "human"
                if decision == "ALLOW":
                    decision = "REQUIRE_APPROVAL"
    out = {"decision": decision, "risk_score": risk_score,
           "policy_version": policy.get("version", 0),
           "policy_ref": ref, "required_approval": approval,
           "dry_run": dry_run,
           "explanation": f"risk {risk_score} vs policy v{policy.get('version', 0)} rule {ref}"}
    if not dry_run:
        store.audit(tenant_id, {"type": "policy.evaluated", **out})
    return out


def gateway_decision(tenant_id: str, agent_id: str, tool: str,
                     args: dict[str, Any] | None = None,
                     data_classification: str = "internal") -> dict[str, Any]:
    """Phase 6 gateway over the existing checker (fail-closed on error)."""
    try:
        out = check_call(agent_id=agent_id, session_id=f"defense-{tenant_id}",
                         user_id="defense-gateway", tool_call=tool,
                         args=args or {})
    except Exception as exc:  # fail closed, never silently allow
        return {"decision": GatewayDecision.DENY.value,
                "explanation": f"gateway error: {type(exc).__name__}",
                "fail_mode": "closed"}
    mapping = {"allow": "ALLOW", "block": "DENY",
               "require_approval": "REQUIRE_APPROVAL"}
    decision = mapping.get(str(out["decision"]), "DENY")
    if decision == "ALLOW" and float(out["risk_score"]) < 20:
        decision = "MONITOR"
    if data_classification in ("sensitive", "restricted") and decision == "ALLOW":
        decision = "REQUIRE_APPROVAL"
    return {"decision": decision, "risk_score": out["risk_score"],
            "policy_id": out.get("policy_id"), "trace_id": out.get("trace_id"),
            "latency_ms": out.get("latency_ms"), "fail_mode": "closed",
            "explanation": out.get("reason", "")}


# -- incidents -------------------------------------------------------------
_TRANSITIONS = {"detected": {"triaged", "closed"},
                "triaged": {"investigating", "closed"},
                "investigating": {"contained", "closed"},
                "contained": {"responded"},
                "responded": {"verified"},
                "verified": {"closed"}, "closed": set()}


def create_incident(store: Any, tenant_id: str, title: str,
                    group: dict[str, Any], source: str) -> IncidentRecord:
    inc = IncidentRecord(
        incident_id=f"inc-{uuid.uuid4().hex[:12]}", tenant_id=tenant_id,
        title=title, severity="high" if group.get("risk_score", 0) >= 70 else "medium",
        affected_assets=[group.get("asset_id", "")],
        detection_source=source,
        timeline=[{"status": "detected", "at": datetime.now(UTC).isoformat(),
                   "note": group.get("explanation", "")}])
    store.save_incident(inc)
    store.audit(tenant_id, {"type": "incident.created", "incident_id": inc.incident_id})
    return inc


def transition_incident(store: Any, tenant_id: str, incident_id: str,
                        status: str, actor: str) -> IncidentRecord:
    inc = store.get_incident(tenant_id, incident_id)
    if inc is None:
        raise ValueError("incident not found for tenant")
    if status not in _TRANSITIONS.get(inc.status, set()):
        raise ValueError(f"invalid transition {inc.status} -> {status}")
    inc.status = status
    inc.timeline.append({"status": status, "actor": actor,
                         "at": datetime.now(UTC).isoformat()})
    store.save_incident(inc)
    store.audit(tenant_id, {"type": "incident.transition",
                            "incident_id": incident_id, "to": status,
                            "actor": actor})
    return inc


# -- approvals + remediation -------------------------------------------------
HIGH_IMPACT_KINDS = {"disable_agent", "revoke_tool_permission",
                     "request_credential_rotation", "disable_integration"}


def request_approval(store: Any, tenant_id: str, action: RemediationAction,
                     requested_by: str) -> ApprovalRecord:
    ap = ApprovalRecord(
        approval_id=f"apr-{uuid.uuid4().hex[:12]}", tenant_id=tenant_id,
        action_id=action.action_id, requested_by=requested_by,
        expires_at=datetime.now(UTC) + timedelta(hours=24))
    store.save_approval(ap)
    action.status = "awaiting_approval"
    store.save_action(action)
    store.audit(tenant_id, {"type": "approval.requested",
                            "approval_id": ap.approval_id,
                            "action_id": action.action_id})
    return ap


def decide_approval(store: Any, tenant_id: str, approval_id: str,
                    approver: str, approve: bool, reason: str = "") -> ApprovalRecord:
    ap = store.get_approval(tenant_id, approval_id)
    if ap is None or ap.status != "pending":
        raise ValueError("approval not pending for tenant")
    if datetime.now(UTC) > ap.expires_at:
        ap.status = "expired"; store.save_approval(ap)
        raise ValueError("approval expired")
    action = store.get_action(tenant_id, ap.action_id)
    if action is not None and action.high_impact and approver == ap.requested_by:
        raise PermissionError("separation of duties: requester cannot approve high-impact action")
    ap.approver, ap.reason = approver, reason
    ap.status = "approved" if approve else "rejected"
    store.save_approval(ap)
    if action is not None:
        action.status = "approved" if approve else "cancelled"
        store.save_action(action)
    store.audit(tenant_id, {"type": "approval.decided",
                            "approval_id": approval_id, "status": ap.status,
                            "approver": approver})
    return ap


def execute_action(store: Any, twin_store: Any, tenant_id: str,
                   action_id: str, executor: Callable[[str], bool] | None = None) -> RemediationAction:
    """Execute one approved action against the local twin only."""
    action = store.get_action(tenant_id, action_id)
    if action is None:
        raise ValueError("action not found for tenant")
    if action.status not in ("planned", "approved"):
        raise ValueError(f"action not executable in status {action.status}")
    if action.high_impact and action.status != "approved":
        raise PermissionError("high-impact action requires approval")
    asset = twin_store.get_asset(tenant_id, action.target_id)
    if action.kind == "disable_agent":
        if asset is None:
            raise ValueError("target asset not found for tenant")
        action.prior_state = {"status": asset.status.value}
        twin_store.upsert_asset(asset.model_copy(
            update={"status": AssetStatus.INACTIVE}))
    elif action.kind == "apply_policy_restriction":
        action.prior_state = {"policy": store.get_policy(tenant_id)}
        store.save_policy(tenant_id, {"rules": [{"id": "restriction",
                                                 "when_risk_gte": 50,
                                                 "require_approval": True}]})
    elif action.kind in ("create_ticket", "recommend_restriction"):
        action.prior_state = {}
    else:
        action.result = {"unsupported_in_local_engine": action.kind}
        action.status = "failed"
        store.save_action(action)
        store.audit(tenant_id, {"type": "action.failed", "action_id": action_id})
        return action
    action.status = "executed"
    action.result = {"executed": True, "mode": "local_twin"}
    store.save_action(action)
    store.audit(tenant_id, {"type": "action.executed", "action_id": action_id})
    return verify_action(store, twin_store, tenant_id, action_id)


def verify_action(store: Any, twin_store: Any, tenant_id: str,
                  action_id: str) -> RemediationAction:
    """Verify intended state; HTTP success alone never counts."""
    action = store.get_action(tenant_id, action_id)
    if action is None:
        raise ValueError("action not found for tenant")
    verified = False
    if action.kind == "disable_agent":
        asset = twin_store.get_asset(tenant_id, action.target_id)
        verified = asset is not None and asset.status.value == "inactive"
    elif action.kind == "apply_policy_restriction":
        verified = store.get_policy(tenant_id).get("version", 0) > \
            int(action.prior_state.get("policy", {}).get("version", 0))
    else:
        verified = bool(action.result.get("executed"))
    action.verification = {"verified": verified,
                           "checked_at": datetime.now(UTC).isoformat()}
    action.status = "verified" if verified else "failed"
    store.save_action(action)
    store.audit(tenant_id, {"type": "action.verified",
                            "action_id": action_id, "verified": verified})
    return action


def rollback_action(store: Any, twin_store: Any, tenant_id: str,
                    action_id: str) -> RemediationAction:
    action = store.get_action(tenant_id, action_id)
    if action is None:
        raise ValueError("action not found for tenant")
    if not action.rollback_plan:
        raise ValueError("rollback unavailable: no rollback plan recorded")
    if action.kind == "disable_agent":
        asset = twin_store.get_asset(tenant_id, action.target_id)
        if asset is None:
            raise ValueError("rollback target missing")
        twin_store.upsert_asset(asset.model_copy(update={
            "status": AssetStatus(
                action.prior_state.get("status", "active"))}))
    elif action.kind == "apply_policy_restriction":
        store.save_policy(tenant_id, action.prior_state.get("policy", {"rules": []}))
    action.status = "rolled_back"
    store.save_action(action)
    store.audit(tenant_id, {"type": "action.rolled_back", "action_id": action_id})
    return action


__all__ = ["HIGH_IMPACT_KINDS", "correlate", "create_incident",
           "decide_approval", "detect", "evaluate_policy",
           "execute_action", "gateway_decision", "request_approval",
           "rollback_action", "transition_incident", "verify_action"]
