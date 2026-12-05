"""Org listing API: GET /api/orgs for the signed-in user.

Returns the caller's organizations from verified tenant
memberships (never from client claims). Used to prove the old
company test org is gone after backend delete.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Header, HTTPException

from app import database
from app.enterprise.store import EnterpriseStore

router = APIRouter(tags=["orgs"])


@router.get("/api/orgs")
def list_orgs(
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """List my organizations (session required)."""
    store = EnterpriseStore(database.get_db_path())
    store.initialize()
    user_id = store.validate_session(x_session_token or "")
    if not user_id:
        raise HTTPException(status_code=401, detail="Invalid or expired session")
    profile = store.get_user_profile(user_id) or {}
    orgs = []
    for tenant_id in store.tenants_for_user(user_id):
        info = store.tenant_info(tenant_id) or {}
        orgs.append(
            {
                "tenant_id": tenant_id,
                "name": info.get("name", tenant_id),
                "plan_tier": info.get("plan_tier", "startup"),
                "role": store.role_for(tenant_id, user_id),
            }
        )
    return {
        "orgs": orgs,
        "total": len(orgs),
        "global_role": profile.get("global_role", "client"),
    }


__all__ = ["router"]
