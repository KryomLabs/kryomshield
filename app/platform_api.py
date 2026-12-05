"""Phase 7 platform API: screen registry, global search, notifications,
billing foundation. Plan data comes from the existing tier catalog;
payments are NOT_IMPLEMENTED (no provider configured) and invoices are
never fabricated. Search/notifications read only tenant-owned twin and
defense rows behind session RBAC."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel

from app import database, tiers
from app.defense import connectors as defense_connectors
from app.defense.store import DefenseStore
from app.organization import (PAYMENTS_STATE, PLAN_CATALOG, CompanyProfile,
                              OrgStore, check_entitlement, profile_complete)
from app.enterprise.store import EnterpriseStore
from app.twin.store import TwinStore

router = APIRouter(prefix="/api/platform", tags=["platform"])

SCREENS: list[dict[str, str]] = [
    {"id": "01", "name": "Main Command Center", "group": "Command Center", "source": "/api/twin/overview + /api/defense/overview", "status": "implemented"},
    {"id": "02", "name": "Security Posture", "group": "Command Center", "source": "/api/twin/findings + /api/defense/overview", "status": "implemented"},
    {"id": "03", "name": "Live Activity Center", "group": "Command Center", "source": "/api/defense/events", "status": "implemented"},
    {"id": "04", "name": "Risk Intelligence", "group": "Command Center", "source": "/api/twin/findings + /api/defense/correlate", "status": "implemented"},
    {"id": "05", "name": "Digital Twin Overview", "group": "Digital Twin", "source": "/api/twin/overview", "status": "implemented"},
    {"id": "06", "name": "Asset Intelligence", "group": "Digital Twin", "source": "/api/twin/assets", "status": "implemented"},
    {"id": "07", "name": "Attack Path Explorer", "group": "Digital Twin", "source": "/api/twin/attack-paths/analyze", "status": "implemented"},
    {"id": "08", "name": "Exposure Management", "group": "Digital Twin", "source": "/api/twin/mcp + /api/twin/rag + /api/twin/frameworks", "status": "implemented"},
    {"id": "09", "name": "Red Team Command", "group": "Red Team", "source": "#/threat-lab (console)", "status": "implemented_link"},
    {"id": "10", "name": "Attack Simulation Lab", "group": "Red Team", "source": "/api/twin/simulations", "status": "implemented"},
    {"id": "11", "name": "AI Vulnerability Intelligence", "group": "Red Team", "source": "/api/twin/findings", "status": "implemented"},
    {"id": "12", "name": "Red Team Reports", "group": "Red Team", "source": "/api/export/pdf + /api/export/csv", "status": "implemented_link"},
    {"id": "13", "name": "Defense Command", "group": "Autonomous Defense", "source": "/api/defense/overview", "status": "implemented"},
    {"id": "14", "name": "Incident Response", "group": "Autonomous Defense", "source": "/api/defense/incidents", "status": "implemented"},
    {"id": "15", "name": "Autonomous Remediation", "group": "Autonomous Defense", "source": "/api/defense/actions", "status": "implemented"},
    {"id": "16", "name": "Defense Policy Center", "group": "Autonomous Defense", "source": "/api/defense/policy", "status": "implemented"},
    {"id": "17", "name": "Global Threat Intelligence", "group": "Threat Intelligence", "source": "internal only; external feeds", "status": "unavailable_external"},
    {"id": "18", "name": "Digital Forensics", "group": "Threat Intelligence", "source": "/api/defense/audit", "status": "implemented"},
    {"id": "19", "name": "AI Agent Intelligence", "group": "Threat Intelligence", "source": "/api/twin/agents", "status": "implemented"},
    {"id": "20", "name": "Threat Correlation Center", "group": "Threat Intelligence", "source": "/api/defense/correlate", "status": "implemented"},
    {"id": "21", "name": "Compliance Center", "group": "Governance", "source": "mapping docs only", "status": "mapping_only"},
    {"id": "22", "name": "Audit & Evidence Vault", "group": "Governance", "source": "/api/defense/audit + /api/audit-log", "status": "implemented"},
    {"id": "23", "name": "Executive Reports", "group": "Governance", "source": "/api/export/pdf + /api/export/csv", "status": "implemented_link"},
    {"id": "24", "name": "Enterprise Administration", "group": "Governance", "source": "/api/enterprise/me + /api/platform/billing", "status": "implemented_partial"},
]


def _ctx(token: str | None, tenant: str | None,
         permission: str = "findings:read") -> tuple[str, str]:
    ent = EnterpriseStore(database.get_db_path()); ent.initialize()
    user = ent.validate_session(token or "")
    if not user:
        raise HTTPException(401, "Invalid or expired session")
    if not tenant or not ent.has_permission(tenant, user, permission):
        raise HTTPException(403, "Permission denied")
    return user, tenant


@router.get("/screens")
def screens(x_session_token: str | None = Header(default=None)) -> dict[str, Any]:
    ent = EnterpriseStore(database.get_db_path()); ent.initialize()
    if not ent.validate_session(x_session_token or ""):
        raise HTTPException(401, "Invalid or expired session")
    return {"screens": SCREENS, "total": len(SCREENS)}


@router.get("/search")
def search(q: str = "", x_session_token: str | None = Header(default=None),
           x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, t = _ctx(x_session_token, x_tenant_id)
    needle = q.strip().lower()
    twin, defense = TwinStore(), DefenseStore()
    results: list[dict[str, Any]] = []
    for a in twin.list_assets(t):
        if not needle or needle in a.name.lower() or needle in a.asset_id.lower():
            results.append({"type": "asset", "id": a.asset_id, "label": a.name})
    for i in defense.list_incidents(t):
        if not needle or needle in i.title.lower():
            results.append({"type": "incident", "id": i.incident_id, "label": i.title})
    for f in twin.list_findings(t):
        if not needle or needle in f.title.lower():
            results.append({"type": "finding", "id": f.finding_id, "label": f.title})
    return {"results": results[:100], "total": len(results),
            "note": "tenant-scoped; capped at 100"}


@router.get("/notifications")
def notifications(x_session_token: str | None = Header(default=None),
                  x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, t = _ctx(x_session_token, x_tenant_id)
    defense = DefenseStore()
    items = [{"kind": "approval_pending", "id": a.approval_id,
              "label": f"Approval pending for action {a.action_id}"}
             for a in defense.list_approvals(t) if a.status == "pending"]
    items += [{"kind": "incident_open", "id": i.incident_id, "label": i.title}
              for i in defense.list_incidents(t) if i.status not in ("closed",)]
    return {"notifications": items[:50], "total": len(items)}


@router.get("/billing/plans")
def billing_plans(x_session_token: str | None = Header(default=None)) -> dict[str, Any]:
    ent = EnterpriseStore(database.get_db_path()); ent.initialize()
    if not ent.validate_session(x_session_token or ""):
        raise HTTPException(401, "Invalid or expired session")
    cfg = tiers.tier_config()
    return {"plans": cfg["tiers"], "current_tier": cfg["current"],
            "features": cfg["features"],
            "plan_catalog": PLAN_CATALOG,
            "payment": "NOT_IMPLEMENTED",
            "payment_display": PAYMENTS_STATE,
            "note": "Plan configuration only; no payment provider is "
                    "configured and no payment has been executed. "
                    "Prices come from the existing catalog and are not "
                    "validated market pricing."}


class ProfileIn(BaseModel):
    profile: CompanyProfile


class PlanIn(BaseModel):
    plan_id: str


class UpgradeRequestIn(BaseModel):
    plan_id: str


class PreferencesIn(BaseModel):
    preferences: dict[str, Any]


@router.get("/org/profile")
def org_profile(x_session_token: str | None = Header(default=None),
                x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, t = _ctx(x_session_token, x_tenant_id)
    store = OrgStore()
    p = store.get_profile(t)
    return {"profile": p.model_dump() if p else None,
            "complete": bool(p and profile_complete(p)),
            "state": "NO DATA / NOT CONNECTED" if p is None else "profile_saved",
            "updated_at": store.profile_updated_at(t)}


@router.put("/org/profile")
def put_org_profile(body: ProfileIn,
                    x_session_token: str | None = Header(default=None),
                    x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    user, t = _ctx(x_session_token, x_tenant_id, "assets:manage")
    if body.profile.tenant_id != t:
        raise HTTPException(403, "profile tenant mismatch")
    store = OrgStore()
    before = store.get_profile(t)
    saved = store.save_profile(
        body.profile.model_copy(update={"owner_user_id": body.profile.owner_user_id or user}))
    changes = store.log_profile_change(
        t, user, before.model_dump() if before else {}, saved.model_dump()
    )
    return {"profile": saved.model_dump(), "complete": profile_complete(saved),
            "changes": len(changes)}


@router.get("/org/preferences")
def org_preferences(x_session_token: str | None = Header(default=None),
                    x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    """Read notification + scheduled-scan preferences (with defaults)."""
    _u, t = _ctx(x_session_token, x_tenant_id)
    return {"tenant_id": t, "preferences": OrgStore().get_preferences(t)}


@router.put("/org/preferences")
def put_org_preferences(body: PreferencesIn,
                        x_session_token: str | None = Header(default=None),
                        x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    """Persist notification + scheduled-scan preferences.

    Stored honestly; note no scheduler worker or mailer consumes
    these flags yet (see ``consumers``).
    """
    _u, t = _ctx(x_session_token, x_tenant_id, "assets:manage")
    try:
        saved = OrgStore().save_preferences(t, body.preferences)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {"tenant_id": t, "preferences": saved,
            "consumers": "NONE (no scheduler worker or mailer in this build)"}


@router.get("/org/verification")
def org_verification(x_session_token: str | None = Header(default=None),
                     x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    """Domain/email verification state (both unavailable, honestly)."""
    _u, t = _ctx(x_session_token, x_tenant_id)
    profile = OrgStore().get_profile(t)
    domain = (profile.domain or profile.website) if profile else ""
    return {
        "tenant_id": t,
        "domain": domain,
        "domain_verified": False,
        "domain_state": "NOT IMPLEMENTED (no DNS check in this build)",
        "email_verified": False,
        "email_state": "NOT AVAILABLE (no mailer in this build)",
        "trust_badge": "Unverified",
    }


@router.post("/org/verify-domain")
def org_verify_domain(x_session_token: str | None = Header(default=None),
                      x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    """Attempt domain verification: honestly NOT IMPLEMENTED."""
    _u, t = _ctx(x_session_token, x_tenant_id, "assets:manage")
    return {"tenant_id": t, "verified": False, "state": "NOT IMPLEMENTED",
            "detail": "No DNS TXT check exists in this build; nothing was verified."}


@router.get("/org/profile-status")
def org_profile_status(x_session_token: str | None = Header(default=None),
                       x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    """Profile completeness: 6 real checks + percent + missing list."""
    _u, t = _ctx(x_session_token, x_tenant_id)
    org = OrgStore()
    ent = EnterpriseStore(database.get_db_path())
    profile = org.get_profile(t)
    p = profile.model_dump() if profile else {}
    members = ent.list_members(t)
    invites = ent.list_invites(t)
    twin_connected = any(
        c.enabled for c in DefenseStore().list_connectors(t)
    )
    live_keys = [k for k in ent.list_tenant_api_keys(t) if not k.get("revoked_at")]
    tenant_scans = database.list_scans(tenant_id=t)
    system_scans = database.list_scans()
    checks = [
        {"key": "logo", "label": "Logo URL set",
         "done": bool(p.get("logo_url")), "action": "#/organization-profile"},
        {"key": "domain", "label": "Domain or website set",
         "done": bool(p.get("domain") or p.get("website")),
         "action": "#/organization-profile"},
        {"key": "contact", "label": "Contact name + email set",
         "done": bool(p.get("security_contact_email")
                      and (p.get("contact_name") or p.get("security_contact_name"))),
         "action": "#/organization-profile"},
        {"key": "team", "label": "Team invited (invite sent or 2+ members)",
         "done": bool(invites) or len(members) > 1,
         "action": "#/onboarding"},
        {"key": "connected", "label": "App connected (twin, key, or heartbeat)",
         "done": bool(twin_connected or live_keys or ent.tenant_has_heartbeat(t)),
         "action": "#/onboarding"},
        {"key": "first_audit", "label": "First audit done",
         "done": bool(tenant_scans or system_scans),
         "action": "#/onboarding",
         "source": "tenant scans" if tenant_scans else (
             "system scans (not org-scoped)" if system_scans else "none")},
    ]
    done = sum(1 for c in checks if c["done"])
    return {"tenant_id": t, "checks": checks, "done": done,
            "total": len(checks),
            "percent": round(done / len(checks) * 100),
            "missing": [c for c in checks if not c["done"]]}


@router.get("/org/profile-history")
def org_profile_history(x_session_token: str | None = Header(default=None),
                        x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    """Field-level profile change history (no secrets are stored)."""
    _u, t = _ctx(x_session_token, x_tenant_id)
    return {"tenant_id": t,
            "history": OrgStore().list_profile_history(t)}


@router.get("/org/onboarding")
def org_onboarding(x_session_token: str | None = Header(default=None),
                   x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, t = _ctx(x_session_token, x_tenant_id)
    org, twin, defense = OrgStore(), TwinStore(), DefenseStore()
    ent = EnterpriseStore(database.get_db_path())
    profile = org.get_profile(t)
    sub = org.get_subscription(t)
    steps = {
        "1_account": True,
        "2_organization": True,
        "3_company_profile": bool(profile and profile_complete(profile)),
        "4_invite_team": bool(ent.list_invites(t))
        or len(ent.list_members(t)) > 1,
        "5_plan_selected": sub.get("source") == "tenant_selection",
        "6_security_environment": defense.get_policy(t).get("version", 0) > 0,
        "7_integrations_connected": any(
            c.enabled for c in defense.list_connectors(t)),
        "8_initial_discovery": len(twin.list_assets(t)) > 0,
        "9_command_center_ready": bool(profile and profile_complete(profile)),
    }
    saved = org.get_onboarding(t)
    steps.update({k: v for k, v in saved.items() if k.startswith("note")})
    org.save_onboarding(t, steps)
    done = sum(1 for v in steps.values() if v is True)
    return {"tenant_id": t, "steps": steps, "completed": done,
            "resumable": done < 7, "subscription": sub}


@router.post("/org/plan")
def choose_plan(body: PlanIn,
                x_session_token: str | None = Header(default=None),
                x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, t = _ctx(x_session_token, x_tenant_id, "assets:manage")
    try:
        sub = OrgStore().set_plan(t, body.plan_id)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return sub


@router.get("/org/entitlement")
def entitlement(feature: str, count: int = 0,
                x_session_token: str | None = Header(default=None),
                x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, t = _ctx(x_session_token, x_tenant_id)
    return check_entitlement(OrgStore(), t, feature, count)


@router.get("/integrations")
def integrations(x_session_token: str | None = Header(default=None),
                 x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, t = _ctx(x_session_token, x_tenant_id)
    defense = DefenseStore()
    registered = {c.connector_id: c for c in defense.list_connectors(t)}
    cards: list[dict[str, Any]] = []
    for kind, conn in sorted(defense_connectors.CONNECTORS.items()):
        cfg = next((c for c in registered.values() if c.kind == kind), None)
        if cfg is None:
            status = {"status": "not_configured", "detail": "not registered for tenant"}
            state = "NOT CONNECTED"
        else:
            status = conn.status(cfg)  # type: ignore[attr-defined]
            state = ("CONNECTED" if status["status"] == "connected"
                     else "FIXTURE" if not conn.live else "NOT CONNECTED")  # type: ignore[attr-defined]
        cards.append({"kind": kind, "state": state,
                      "live": bool(conn.live),  # type: ignore[attr-defined]
                      "capabilities": conn.capabilities(),  # type: ignore[attr-defined]
                      "status": status,
                      "required_permissions": ["read (default)"],
                      "last_sync": None, "data_freshness": "NO DATA / NOT CONNECTED",
                      "disconnect": "disable connector config (tenant-scoped)"})
    for extra in ("kubernetes", "github_gitlab"):
        cards.append({"kind": extra, "state": "UNAVAILABLE", "live": False,
                      "capabilities": {"supported": [], "unsupported": ["not implemented"]},
                      "status": {"status": "unsupported"}, "required_permissions": [],
                      "last_sync": None, "data_freshness": "NO DATA / NOT CONNECTED",
                      "disconnect": "n/a"})
    return {"integrations": cards,
            "note": "Only local_twin is executable; FIXTURE adapters stay FIXTURE."}


@router.post("/billing/upgrade-request")
def request_upgrade(body: UpgradeRequestIn,
                    x_session_token: str | None = Header(default=None),
                    x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    """Log an upgrade request (no payment, no plan change executed)."""
    user, t = _ctx(x_session_token, x_tenant_id, "assets:manage")
    try:
        logged = OrgStore().log_upgrade_request(t, body.plan_id, user)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    logged["payment"] = "NOT_IMPLEMENTED"
    return logged


@router.get("/billing/upgrade-requests")
def list_upgrade_requests(x_session_token: str | None = Header(default=None),
                          x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    """List this tenant's logged upgrade requests (newest last)."""
    _u, t = _ctx(x_session_token, x_tenant_id)
    return {"tenant_id": t, "requests": OrgStore().list_upgrade_requests(t)}


@router.get("/billing/subscription")
def billing_subscription(x_session_token: str | None = Header(default=None),
                         x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    _u, t = _ctx(x_session_token, x_tenant_id)
    sub = OrgStore().get_subscription(t)
    return {"tenant_id": t, "status": sub["status"], "plan_id": sub["plan_id"],
            "plan": sub["plan"], "payment": "NOT_IMPLEMENTED",
            "payment_display": PAYMENTS_STATE, "invoices": [],
            "note": "No invoices exist; none are fabricated. "
                    "Status is not backed by a verified transaction."}


__all__ = ["router", "SCREENS"]
