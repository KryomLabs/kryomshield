"""Self-learning HTTP API: stats, drafts, approvals, variants.

Session auth like the rest of the console: tenant routes need org
membership (or global Admin). Approving or rejecting a learned
playbook is global-Admin only — clients can only see approved
protections, never drafts, never decide.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Header, HTTPException

from app import database
from app.auth import log_audit_safe
from app.enterprise.store import EnterpriseStore
from app.learning_store import (STATUS_APPROVED, STATUS_DRAFT,
                                STATUS_REJECTED, LearningStore)

router = APIRouter(prefix="/api/learning", tags=["learning"])


def _caller(x_session_token: str | None) -> tuple[str, EnterpriseStore]:
    store = EnterpriseStore(database.get_db_path())
    store.initialize()
    user_id = store.validate_session(x_session_token or "")
    if not user_id:
        raise HTTPException(status_code=401, detail="Invalid or expired session")
    return user_id, store


def _is_admin(store: EnterpriseStore, user_id: str) -> bool:
    profile = store.get_user_profile(user_id) or {}
    return profile.get("global_role") == "admin"


def _tenant(store: EnterpriseStore, user_id: str,
            x_tenant_id: str | None) -> str:
    if not x_tenant_id:
        raise HTTPException(status_code=400, detail="X-Tenant-Id required")
    if x_tenant_id not in store.tenants_for_user(user_id) and not _is_admin(
        store, user_id
    ):
        raise HTTPException(status_code=403, detail="Permission denied")
    return x_tenant_id


def _require_global_admin(store: EnterpriseStore, user_id: str) -> None:
    if not _is_admin(store, user_id):
        raise HTTPException(status_code=403, detail="Admins only")


@router.get("/stats")
def stats(all_orgs: bool = False,
          x_session_token: str | None = Header(default=None),
          x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    """Learning stats: totals, pending approvals, success rate."""
    user_id, store = _caller(x_session_token)
    if all_orgs:
        _require_global_admin(store, user_id)
        return {"scope": "all", **LearningStore().stats(None)}
    tenant_id = _tenant(store, user_id, x_tenant_id)
    return {"scope": tenant_id, **LearningStore().stats(tenant_id)}


@router.get("/playbooks")
def playbooks(status: str = "", all_orgs: bool = False,
              x_session_token: str | None = Header(default=None),
              x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    """List learned playbooks (clients see approved ones only)."""
    user_id, store = _caller(x_session_token)
    admin = _is_admin(store, user_id)
    if all_orgs:
        _require_global_admin(store, user_id)
        org: str | None = None
    else:
        org = _tenant(store, user_id, x_tenant_id)
    wanted = status if status in (STATUS_DRAFT, STATUS_APPROVED,
                                  STATUS_REJECTED) else ""
    if not admin:
        wanted = STATUS_APPROVED
    rows = LearningStore().list_playbooks(org, wanted)
    return {"playbooks": rows, "total": len(rows)}


@router.post("/playbooks/{draft_id}/approve")
def approve_playbook(
    draft_id: str, x_session_token: str | None = Header(default=None),
    x_tenant_id: str | None = Header(default=None),
) -> dict[str, Any]:
    """Activate one draft playbook (global Admin only)."""
    user_id, store = _caller(x_session_token)
    _require_global_admin(store, user_id)
    row = LearningStore().get_playbook(draft_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Unknown playbook.")
    decided = LearningStore().decide_playbook(draft_id, True, user_id)
    log_audit_safe("learning.playbook_approved", "success", user_id,
                   details={"playbook_id": draft_id,
                            "attack_type": (decided or {}).get("attack_type")})
    return {"playbook": decided}


@router.post("/playbooks/{draft_id}/reject")
def reject_playbook(
    draft_id: str, x_session_token: str | None = Header(default=None),
    x_tenant_id: str | None = Header(default=None),
) -> dict[str, Any]:
    """Block one draft playbook forever (global Admin only)."""
    user_id, store = _caller(x_session_token)
    _require_global_admin(store, user_id)
    row = LearningStore().get_playbook(draft_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Unknown playbook.")
    decided = LearningStore().decide_playbook(draft_id, False, user_id)
    log_audit_safe("learning.playbook_rejected", "success", user_id,
                   details={"playbook_id": draft_id,
                            "attack_type": (decided or {}).get("attack_type")})
    return {"playbook": decided}


@router.get("/variants")
def variants(last_run: bool = False,
             x_session_token: str | None = Header(default=None),
             x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    """List red-team variants (optionally only the latest run)."""
    user_id, store = _caller(x_session_token)
    tenant_id = _tenant(store, user_id, x_tenant_id)
    rows = LearningStore().list_variants(tenant_id)
    payload: dict[str, Any] = {"variants": rows, "total": len(rows)}
    if last_run and rows:
        run_id = rows[0].get("run_id", "")
        latest = [r for r in rows if r.get("run_id") == run_id]
        payload["last_run"] = {
            "run_id": run_id, "count": len(latest),
            "message": (f"Red Team learned {len(latest)} new variants"
                        f" from last run"),
        }
    elif last_run:
        payload["last_run"] = {"run_id": "", "count": 0,
                               "message": "No variants learned yet"}
    return payload


@router.get("/memory")
def memory(x_session_token: str | None = Header(default=None),
           x_tenant_id: str | None = Header(default=None)) -> dict[str, Any]:
    """List recent learning entries for my org."""
    user_id, store = _caller(x_session_token)
    tenant_id = _tenant(store, user_id, x_tenant_id)
    rows = LearningStore().list_entries(tenant_id)
    return {"entries": rows, "total": len(rows)}


__all__ = ["router"]
