"""Sales-lead API for Plans quote/contact requests (additive).

``POST /api/leads`` accepts public quote requests from the console
``#/plans`` page (validated, rate-limited by the global middleware,
no payment taken). ``GET /api/leads`` lists the vendor-global lead
inbox for org admins only (``users:manage`` in the current tenant).
Errors use lowercase ``{"detail": ...}`` like every other endpoint.
"""

from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Header, HTTPException, Query
from pydantic import BaseModel, Field

from app import database
from app.enterprise.store import EnterpriseStore
from app.organization import LEAD_PLANS, OrgStore

router = APIRouter(tags=["leads"])

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class LeadIn(BaseModel):
    """Quote/contact request from the Plans page."""

    name: str = Field(min_length=1, max_length=100)
    company: str = Field(min_length=1, max_length=200)
    email: str = Field(min_length=3, max_length=200)
    phone: str = Field(default="", max_length=32)
    plan_id: str = Field(min_length=1, max_length=32)
    message: str = Field(default="", max_length=2000)


def _optional_session(
    token: str | None, tenant: str | None
) -> tuple[str | None, str | None]:
    """Return (user_id, tenant_id) when a valid session is sent."""
    if not token:
        return None, None
    store = EnterpriseStore(database.get_db_path())
    store.initialize()
    user = store.validate_session(token)
    if not user:
        return None, None
    return user, tenant or None


@router.post("/api/leads", status_code=201)
def create_lead(
    body: LeadIn,
    x_session_token: str | None = Header(default=None),
    x_tenant_id: str | None = Header(default=None),
) -> dict[str, Any]:
    """Store one quote/contact request (public, validated)."""
    name = body.name.strip()
    company = body.company.strip()
    email = body.email.strip()
    if not name or not company:
        raise HTTPException(400, "name and company are required")
    if not _EMAIL_RE.match(email):
        raise HTTPException(400, "valid email is required")
    if body.plan_id not in LEAD_PLANS:
        raise HTTPException(400, f"unknown plan: {body.plan_id}")
    user, tenant = _optional_session(x_session_token, x_tenant_id)
    lead = OrgStore().save_lead(
        name=name,
        company=company,
        email=email,
        plan_id=body.plan_id,
        phone=body.phone.strip(),
        message=body.message.strip(),
        tenant_id=tenant,
        created_by=user,
    )
    lead["payment"] = "DIRECT ONLY"
    lead["note"] = (
        "Our team will contact you. "
        "Payment via Direct Bank Transfer / Invoice."
    )
    return lead


@router.get("/api/leads")
def list_leads(
    limit: int = Query(default=200, ge=1, le=500),
    x_session_token: str | None = Header(default=None),
    x_tenant_id: str | None = Header(default=None),
) -> dict[str, Any]:
    """List the lead inbox (org admins only, newest first).

    Global Admins see every lead; tenant org admins (global
    clients) see public intake plus their own org's leads only —
    other orgs' attributed leads stay hidden (backend-enforced).
    """
    store = EnterpriseStore(database.get_db_path())
    store.initialize()
    user = store.validate_session(x_session_token or "")
    if not user:
        raise HTTPException(401, "Invalid or expired session")
    if not x_tenant_id or not store.has_permission(
        x_tenant_id, user, "users:manage"
    ):
        raise HTTPException(403, "Permission denied")
    leads = OrgStore().list_leads(limit)
    profile = store.get_user_profile(user) or {}
    if profile.get("global_role") != "admin":
        mine = store.user_email(user) or ""
        leads = [lead for lead in leads
                 if not lead.get("tenant_id") and not lead.get("created_by")
                 or (lead.get("tenant_id") or "") == x_tenant_id
                 or (lead.get("created_by") or "") == user
                 or (lead.get("email") or "").lower() == mine.lower()]
    return {"leads": leads, "total": len(leads),
            "note": "Vendor-global sales inbox; admin-only."}
