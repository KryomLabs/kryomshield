"""Enterprise foundation API (Phase 4, additive router).

Session-token auth (``X-Session-Token``) over the Phase 4 identity
store: registration, login/logout, tenant creation and membership,
tenant-scoped jobs and schedules, and integration/config health.
Tenant context is resolved from the session user's verified
membership on every request — never from client claims alone.
Existing API-key routes in :mod:`app.main` are unchanged.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import urllib.request
from typing import Any

from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel, Field

from app import database
from app.auth import log_audit_safe
from app.enterprise import integrations as integrations_mod
from app.enterprise import observability
from app.enterprise.jobs import JobStore
from app.enterprise.store import EnterpriseStore

logger = logging.getLogger("kryomshield.enterprise_api")

router = APIRouter(prefix="/api/enterprise", tags=["enterprise"])


def _store() -> EnterpriseStore:
    store = EnterpriseStore(database.get_db_path())
    store.initialize()
    return store


def _jobs() -> JobStore:
    store = JobStore(database.get_db_path())
    _store()  # ensure tables exist
    return store


def _current_user(x_session_token: str | None) -> str:
    user_id = _store().validate_session(x_session_token or "")
    if not user_id:
        raise HTTPException(status_code=401, detail="Invalid or expired session")
    return user_id


def _require_permission(tenant_id: str, user_id: str, permission: str) -> None:
    if not _store().has_permission(tenant_id, user_id, permission):
        raise HTTPException(status_code=403, detail="Permission denied")


class RegisterRequest(BaseModel):
    email: str = Field(min_length=3, max_length=200)
    password: str = Field(min_length=12, max_length=200)
    name: str = Field(default="", max_length=200)
    company: str = Field(default="", max_length=200)


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=200)
    password: str = Field(min_length=1, max_length=200)


class TenantRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    plan_tier: str = Field(default="startup", max_length=32)


class MemberRequest(BaseModel):
    user_id: str = Field(min_length=1, max_length=64)
    role: str = Field(min_length=1, max_length=32)


class JobRequest(BaseModel):
    tenant_id: str = Field(min_length=1, max_length=64)
    kind: str = Field(min_length=1, max_length=64)
    payload: dict[str, Any] = Field(default_factory=dict)
    idempotency_key: str | None = Field(default=None, max_length=120)


class ScheduleRequest(BaseModel):
    tenant_id: str = Field(min_length=1, max_length=64)
    kind: str = Field(min_length=1, max_length=64)
    interval_seconds: int = Field(ge=60, le=31_536_000)
    payload: dict[str, Any] = Field(default_factory=dict)


@router.post("/auth/register")
def register(body: RegisterRequest) -> dict[str, Any]:
    """Create a user account (password hashed, never logged).

    First personal signup becomes global Admin when no Admin
    exists yet; every other signup becomes Client. Company email
    never auto-becomes Admin.
    """
    try:
        store = _store()
        user_id = store.create_user(
            body.email, body.password,
            display_name=body.name, company=body.company,
        )
        profile = store.get_user_profile(user_id) or {}
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Registration failed") from exc
    log_audit_safe("auth.registered", "success", user_id,
                   details={"email_domain": body.email.rsplit("@", 1)[-1][:80],
                            "global_role": profile.get("global_role", "client")})
    return {"user_id": user_id,
            "global_role": profile.get("global_role", "client")}


@router.post("/auth/login")
def login(body: LoginRequest) -> dict[str, Any]:
    """Exchange credentials for a session token (401 on failure)."""
    store = _store()
    user_id = store.authenticate(body.email, body.password)
    if not user_id:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    profile = store.get_user_profile(user_id) or {}
    return {"token": store.create_session(user_id), "user_id": user_id,
            "global_role": profile.get("global_role", "client")}


@router.post("/auth/logout")
def logout(x_session_token: str | None = Header(default=None)) -> dict[str, Any]:
    _current_user(x_session_token)
    _store().revoke_session(x_session_token or "")
    return {"revoked": True}


@router.get("/me")
def me(x_session_token: str | None = Header(default=None)) -> dict[str, Any]:
    user_id = _current_user(x_session_token)
    store = _store()
    tenants = []
    for tenant_id in store.tenants_for_user(user_id):
        info = store.tenant_info(tenant_id) or {}
        tenants.append(
            {
                "tenant_id": tenant_id,
                "name": info.get("name", tenant_id),
                "plan_tier": info.get("plan_tier", "startup"),
                "role": store.role_for(tenant_id, user_id),
            }
        )
    profile = store.get_user_profile(user_id) or {}
    return {"user_id": user_id, "email": store.user_email(user_id),
            "display_name": profile.get("display_name", ""),
            "company": profile.get("company", ""),
            "global_role": profile.get("global_role", "client"),
            "tenants": tenants}


class GlobalRoleRequest(BaseModel):
    role: str = Field(min_length=1, max_length=32)


@router.put("/users/{target_user_id}/global-role")
def set_user_global_role(
    target_user_id: str,
    body: GlobalRoleRequest,
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Promote/demote a global role; only an Admin may call it."""
    actor = _current_user(x_session_token)
    store = _store()
    me_profile = store.get_user_profile(actor) or {}
    if me_profile.get("global_role") != "admin":
        raise HTTPException(status_code=403, detail="Admins only")
    try:
        updated = store.set_global_role(target_user_id, body.role.strip().lower())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    log_audit_safe("user.global_role_changed", "success", actor,
                   details={"user_id": target_user_id,
                            "role": updated.get("global_role")})
    return {"user_id": target_user_id,
            "global_role": updated.get("global_role")}


@router.post("/tenants")
def create_tenant(
    body: TenantRequest,
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Create a tenant; the creator becomes its org_admin."""
    user_id = _current_user(x_session_token)
    store = _store()
    tenant_id = store.create_tenant(body.name, body.plan_tier)
    store.add_membership(tenant_id, user_id, "org_admin")
    return {"tenant_id": tenant_id, "role": "org_admin"}


@router.post("/tenants/{tenant_id}/members")
def add_member(
    tenant_id: str,
    body: MemberRequest,
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    user_id = _current_user(x_session_token)
    _require_permission(tenant_id, user_id, "users:manage")
    try:
        _store().add_membership(tenant_id, body.user_id, body.role)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"tenant_id": tenant_id, "user_id": body.user_id, "role": body.role}


class InviteRequest(BaseModel):
    email: str = Field(min_length=3, max_length=200)
    role: str = Field(min_length=1, max_length=32)


class RedeemRequest(BaseModel):
    token: str = Field(min_length=8, max_length=200)


class TenantKeyRequest(BaseModel):
    label: str = Field(default="integration", max_length=80)


class VerifyKeyRequest(BaseModel):
    api_key: str = Field(min_length=8, max_length=200)


class HeartbeatRequest(BaseModel):
    tenant_id: str = Field(min_length=1, max_length=64)
    agent_id: str = Field(min_length=1, max_length=64)
    api_key: str = Field(min_length=8, max_length=200)
    hostname: str = Field(default="", max_length=120)


def _require_member(tenant_id: str, user_id: str) -> None:
    if _store().role_for(tenant_id, user_id) is None:
        raise HTTPException(status_code=403, detail="Not a tenant member")


@router.get("/tenants/{tenant_id}")
def get_tenant(
    tenant_id: str,
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Return tenant directory info for a member (never for outsiders)."""
    user_id = _current_user(x_session_token)
    _require_member(tenant_id, user_id)
    info = _store().tenant_info(tenant_id)
    if info is None:
        raise HTTPException(status_code=404, detail="Unknown tenant")
    info["my_role"] = _store().role_for(tenant_id, user_id)
    return info


@router.get("/tenants/{tenant_id}/members")
def list_members(
    tenant_id: str,
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """List tenant members with roles (member-visible directory)."""
    user_id = _current_user(x_session_token)
    _require_member(tenant_id, user_id)
    return {"tenant_id": tenant_id, "members": _store().list_members(tenant_id)}


@router.post("/tenants/{tenant_id}/invites")
def create_invite(
    tenant_id: str,
    body: InviteRequest,
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Invite by email + role; token returned once for manual sharing.

    No SMTP is configured, so no email is sent: the response states
    ``delivery: manual`` and the admin shares the token out of band.
    """
    user_id = _current_user(x_session_token)
    _require_permission(tenant_id, user_id, "users:manage")
    try:
        invite = _store().create_invite(
            tenant_id, body.email, body.role, user_id
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    invite["delivery"] = "manual (no SMTP configured; share the token out of band)"
    return invite


@router.get("/tenants/{tenant_id}/invites")
def list_invites(
    tenant_id: str,
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """List pending/accepted invites without token hashes."""
    user_id = _current_user(x_session_token)
    _require_permission(tenant_id, user_id, "users:manage")
    return {"tenant_id": tenant_id, "invites": _store().list_invites(tenant_id)}


@router.post("/invites/redeem")
def redeem_invite(
    body: RedeemRequest,
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Accept an invite; session email must match the invite email."""
    user_id = _current_user(x_session_token)
    try:
        return _store().redeem_invite(body.token, user_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/tenants/{tenant_id}/api-keys")
def create_tenant_key(
    tenant_id: str,
    body: TenantKeyRequest,
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Mint a tenant API key; raw key is returned exactly once."""
    user_id = _current_user(x_session_token)
    _require_permission(tenant_id, user_id, "users:manage")
    return _store().create_tenant_api_key(tenant_id, body.label, user_id)


@router.get("/tenants/{tenant_id}/api-keys")
def list_tenant_keys(
    tenant_id: str,
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """List tenant keys masked (prefix + revoked state only)."""
    user_id = _current_user(x_session_token)
    _require_permission(tenant_id, user_id, "users:manage")
    return {"tenant_id": tenant_id, "keys": _store().list_tenant_api_keys(tenant_id)}


@router.delete("/tenants/{tenant_id}/api-keys/{key_id}")
def revoke_tenant_key(
    tenant_id: str,
    key_id: str,
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Revoke a tenant API key (heartbeats + verify fail after)."""
    user_id = _current_user(x_session_token)
    _require_permission(tenant_id, user_id, "users:manage")
    if not _store().revoke_tenant_api_key(tenant_id, key_id):
        raise HTTPException(status_code=404, detail="Unknown or revoked key")
    return {"revoked": True, "key_id": key_id}


@router.post("/tenants/{tenant_id}/api-keys/verify")
def verify_tenant_key(
    tenant_id: str,
    body: VerifyKeyRequest,
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Real key check for the onboarding verify step (member-visible)."""
    user_id = _current_user(x_session_token)
    _require_member(tenant_id, user_id)
    found = _store().verify_tenant_api_key(tenant_id, body.api_key)
    return {"valid": found is not None, "key": found}


@router.post("/agent-heartbeat")
def agent_heartbeat(body: HeartbeatRequest) -> dict[str, Any]:
    """Key-authed agent heartbeat (no session; key proves tenancy)."""
    store = _store()
    if store.verify_tenant_api_key(body.tenant_id, body.api_key) is None:
        raise HTTPException(status_code=401, detail="Invalid tenant API key")
    return store.record_heartbeat(body.tenant_id, body.agent_id, body.hostname)


@router.get("/tenants/{tenant_id}/agent-heartbeat")
def agent_heartbeat_status(
    tenant_id: str,
    agent_id: str,
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Heartbeat freshness for the onboarding verify step."""
    user_id = _current_user(x_session_token)
    _require_member(tenant_id, user_id)
    status = _store().heartbeat_status(tenant_id, agent_id)
    if status is None:
        return {"agent_id": agent_id, "state": "never_seen", "fresh": False}
    return status


class MemberRoleRequest(BaseModel):
    role: str = Field(min_length=1, max_length=32)


class WebhookRequest(BaseModel):
    url: str = Field(min_length=10, max_length=500)
    events: list[str] = Field(default_factory=list, max_length=20)


class WebhookActiveRequest(BaseModel):
    active: bool


class ConfirmNameRequest(BaseModel):
    confirm_name: str = Field(min_length=1, max_length=200)


class TransferRequest(BaseModel):
    new_owner_id: str = Field(min_length=1, max_length=64)
    confirm_name: str = Field(min_length=1, max_length=200)


@router.put("/tenants/{tenant_id}/members/{user_id}")
def change_member_role(
    tenant_id: str,
    user_id: str,
    body: MemberRoleRequest,
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Change a member's role (refuses to strand a tenant adminless)."""
    actor = _current_user(x_session_token)
    _require_permission(tenant_id, actor, "users:manage")
    try:
        _store().update_member_role(tenant_id, user_id, body.role)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    log_audit_safe("tenant.member_role_changed", "success", actor,
                   details={"tenant_id": tenant_id, "user_id": user_id,
                            "role": body.role})
    return {"tenant_id": tenant_id, "user_id": user_id, "role": body.role}


@router.delete("/tenants/{tenant_id}/members/{user_id}")
def remove_member(
    tenant_id: str,
    user_id: str,
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Remove a member (never self, never the last org_admin)."""
    actor = _current_user(x_session_token)
    _require_permission(tenant_id, actor, "users:manage")
    try:
        _store().remove_member(tenant_id, user_id, actor)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    log_audit_safe("tenant.member_removed", "success", actor,
                   details={"tenant_id": tenant_id, "user_id": user_id})
    return {"removed": True, "user_id": user_id}


@router.get("/tenants/{tenant_id}/member-logins")
def member_logins(
    tenant_id: str,
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Last session start per member (None when never logged in)."""
    user_id = _current_user(x_session_token)
    _require_permission(tenant_id, user_id, "users:manage")
    return {"tenant_id": tenant_id,
            "logins": _store().member_last_logins(tenant_id)}


@router.get("/tenants/{tenant_id}/login-history")
def login_history(
    tenant_id: str,
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Member sessions newest-first; IP/device are NOT recorded."""
    user_id = _current_user(x_session_token)
    _require_permission(tenant_id, user_id, "users:manage")
    return {"tenant_id": tenant_id,
            "sessions": _store().list_login_history(tenant_id),
            "ip_device": "NOT RECORDED"}


@router.post("/tenants/{tenant_id}/webhooks")
def create_webhook(
    tenant_id: str,
    body: WebhookRequest,
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Register a tenant webhook (http/https only)."""
    user_id = _current_user(x_session_token)
    _require_permission(tenant_id, user_id, "users:manage")
    try:
        return _store().create_webhook(
            tenant_id, body.url, body.events, user_id
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/tenants/{tenant_id}/webhooks")
def list_webhooks(
    tenant_id: str,
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """List tenant webhooks with recorded test results."""
    user_id = _current_user(x_session_token)
    _require_member(tenant_id, user_id)
    return {"tenant_id": tenant_id,
            "webhooks": _store().list_webhooks(tenant_id)}


@router.put("/tenants/{tenant_id}/webhooks/{webhook_id}")
def set_webhook_active(
    tenant_id: str,
    webhook_id: str,
    body: WebhookActiveRequest,
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Activate or deactivate a webhook."""
    user_id = _current_user(x_session_token)
    _require_permission(tenant_id, user_id, "users:manage")
    if not _store().set_webhook_active(tenant_id, webhook_id, body.active):
        raise HTTPException(status_code=404, detail="Unknown webhook")
    return {"webhook_id": webhook_id, "active": body.active}


@router.delete("/tenants/{tenant_id}/webhooks/{webhook_id}")
def delete_webhook(
    tenant_id: str,
    webhook_id: str,
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Delete a webhook."""
    user_id = _current_user(x_session_token)
    _require_permission(tenant_id, user_id, "users:manage")
    if not _store().delete_webhook(tenant_id, webhook_id):
        raise HTTPException(status_code=404, detail="Unknown webhook")
    return {"deleted": True, "webhook_id": webhook_id}


def _webhook_target_public(url: str) -> bool:
    """Refuse literal private/loopback IPs (basic SSRF guard)."""
    from urllib.parse import urlparse

    try:
        host = urlparse(url).hostname or ""
        addr = ipaddress.ip_address(host)
    except ValueError:
        return True  # DNS name: allowed, documented residual risk
    return not (addr.is_private or addr.is_loopback or addr.is_link_local
                or addr.is_multicast or addr.is_reserved)


@router.post("/tenants/{tenant_id}/webhooks/{webhook_id}/test")
def test_webhook(
    tenant_id: str,
    webhook_id: str,
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """POST a test payload and record the real HTTP result."""
    user_id = _current_user(x_session_token)
    _require_permission(tenant_id, user_id, "users:manage")
    hooks = {h["webhook_id"]: h for h in _store().list_webhooks(tenant_id)}
    hook = hooks.get(webhook_id)
    if hook is None:
        raise HTTPException(status_code=404, detail="Unknown webhook")
    if not _webhook_target_public(hook["url"]):
        status = "refused: private/loopback target"
        _store().record_webhook_test(tenant_id, webhook_id, status)
        return {"webhook_id": webhook_id, "ok": False, "status": status}
    payload = json.dumps(
        {"event": "webhook.test", "tenant_id": tenant_id,
         "webhook_id": webhook_id}
    ).encode("utf-8")
    try:
        request = urllib.request.Request(
            hook["url"], data=payload,
            headers={"Content-Type": "application/json"}, method="POST",
        )
        with urllib.request.urlopen(request, timeout=5) as response:
            status = f"{response.status} {response.reason}"
            ok = 200 <= response.status < 300
    except Exception as exc:  # network truth, not a crash
        status = f"error: {type(exc).__name__}: {exc}"[:200]
        ok = False
    _store().record_webhook_test(tenant_id, webhook_id, status)
    return {"webhook_id": webhook_id, "ok": ok, "status": status}


@router.get("/tenants/{tenant_id}/export")
def export_tenant(
    tenant_id: str,
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Export org data as JSON (keys masked, hashes never exported)."""
    user_id = _current_user(x_session_token)
    _require_permission(tenant_id, user_id, "users:manage")
    from app.organization import OrgStore

    store = _store()
    org = OrgStore()
    profile = org.get_profile(tenant_id)
    data = {
        "tenant": store.tenant_info(tenant_id),
        "profile": profile.model_dump() if profile else None,
        "members": store.list_members(tenant_id),
        "invites": store.list_invites(tenant_id),
        "api_keys": store.list_tenant_api_keys(tenant_id),
        "webhooks": store.list_webhooks(tenant_id),
        "preferences": org.get_preferences(tenant_id),
        "subscription": org.get_subscription(tenant_id),
        "upgrade_requests": org.list_upgrade_requests(tenant_id),
        "profile_history": org.list_profile_history(tenant_id, limit=500),
    }
    log_audit_safe("tenant.exported", "success", user_id,
                   details={"tenant_id": tenant_id})
    return {"tenant_id": tenant_id, "export": data}


@router.post("/tenants/{tenant_id}/transfer")
def transfer_tenant(
    tenant_id: str,
    body: TransferRequest,
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Transfer ownership; requires typing the exact org name."""
    actor = _current_user(x_session_token)
    _require_permission(tenant_id, actor, "users:manage")
    if _store().role_for(tenant_id, actor) != "org_admin":
        raise HTTPException(status_code=403, detail="Only an org_admin can transfer")
    info = _store().tenant_info(tenant_id)
    if info is None:
        raise HTTPException(status_code=404, detail="Unknown tenant")
    if body.confirm_name != info.get("name"):
        raise HTTPException(
            status_code=400, detail="confirm_name must match the org name exactly"
        )
    try:
        result = _store().transfer_ownership(tenant_id, body.new_owner_id, actor)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    log_audit_safe("tenant.ownership_transferred", "success", actor,
                   details={"tenant_id": tenant_id,
                            "new_owner": body.new_owner_id})
    return result


@router.delete("/tenants/{tenant_id}")
def delete_tenant(
    tenant_id: str,
    body: ConfirmNameRequest,
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Delete an org and all its rows; requires the exact org name.

    Removes enterprise rows, org-store rows, tenant leads, and
    tenant-scoped test scans. Global/unassigned scans are kept.
    Audit-logged with who/when/which org.
    """
    actor = _current_user(x_session_token)
    _require_permission(tenant_id, actor, "users:manage")
    store = _store()
    if store.role_for(tenant_id, actor) != "org_admin":
        raise HTTPException(status_code=403, detail="Only an org_admin can delete")
    info = store.tenant_info(tenant_id)
    if info is None:
        raise HTTPException(status_code=404, detail="Unknown tenant")
    if body.confirm_name != info.get("name"):
        raise HTTPException(
            status_code=400, detail="confirm_name must match the org name exactly"
        )
    from app.organization import OrgStore

    members = store.list_members(tenant_id)
    member_ids = [m.get("user_id", "") for m in members if m.get("user_id")]
    org = OrgStore()
    leads_deleted = org.delete_leads_for_tenant(tenant_id, member_ids)
    scans_deleted = database.delete_scans_for_tenant(tenant_id)
    org.delete_tenant_data(tenant_id)
    store.delete_tenant(tenant_id)
    actor_email = store.user_email(actor)
    log_audit_safe("tenant.deleted", "success", actor,
                   details={"tenant_id": tenant_id, "name": info.get("name"),
                            "actor_email": actor_email,
                            "members": len(member_ids),
                            "leads_deleted": leads_deleted,
                            "scans_deleted": scans_deleted})
    return {"deleted": True, "tenant_id": tenant_id}


@router.post("/jobs")
def enqueue_job(
    body: JobRequest,
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    user_id = _current_user(x_session_token)
    _require_permission(body.tenant_id, user_id, "twins:operate")
    job_id = _jobs().enqueue(
        tenant_id=body.tenant_id, kind=body.kind, payload=body.payload,
        idempotency_key=body.idempotency_key,
    )
    return {"job_id": job_id}


@router.get("/jobs")
def list_jobs(
    tenant_id: str,
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    user_id = _current_user(x_session_token)
    if _store().role_for(tenant_id, user_id) is None:
        raise HTTPException(status_code=403, detail="Not a tenant member")
    return {"jobs": _jobs().list_jobs(tenant_id)}


@router.post("/schedules")
def create_schedule(
    body: ScheduleRequest,
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    user_id = _current_user(x_session_token)
    _require_permission(body.tenant_id, user_id, "twins:operate")
    schedule_id = _jobs().create_schedule(
        tenant_id=body.tenant_id, kind=body.kind,
        interval_seconds=body.interval_seconds, payload=body.payload,
    )
    return {"schedule_id": schedule_id}


@router.get("/integrations/langgraph")
def langgraph_status(
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    _current_user(x_session_token)
    connector = integrations_mod.LangGraphInventoryConnector()
    status = connector.status("")
    return {"kind": status.kind, "status": status.status, "detail": status.detail}


@router.get("/config/health")
def enterprise_config_health(
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    _current_user(x_session_token)
    return observability.config_health()


__all__ = ["router"]
