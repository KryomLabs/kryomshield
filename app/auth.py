"""Shared API auth dependencies (single guard home).

:func:`require_dashboard_key` is imported by :mod:`app.main`,
:mod:`app.runtime_api`, and :mod:`app.mcp_api`. Extracted from
:mod:`app.main` to avoid a circular import while adding explicit
per-route auth dependencies.

:func:`require_api_key`, :func:`audit_actor`, and
:func:`log_audit_safe` moved here verbatim during the Phase 0
router split so every guard lives in exactly one module. Behavior
is unchanged; :mod:`app.main` re-exports the guards for
backward compatibility (tests import ``require_dashboard_key``
from ``app.main``).

Multi-worker note (not implemented): ``app.security`` rate
limiting is per-process memory. A managed deployment should back
it with Redis (see ``app.enterprise.ratelimit``) and move SQLite
to a managed database; this module stays the single enforcement
point either way.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import HTTPException, Request

from app import database, security

logger = logging.getLogger("agentshield.api")


def _log_audit_safe(
    event_type: str,
    outcome: str,
    actor: str,
    scan_id: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    """Write an audit event without ever breaking the API path."""
    try:
        database.log_audit_event(
            event_type=event_type,
            outcome=outcome,
            actor=actor,
            scan_id=scan_id,
            details=details or {},
        )
    except Exception:
        logger.warning("Audit logging failed for %s", event_type)


#: Public alias: routers import the audit writer under this name.
log_audit_safe = _log_audit_safe


def audit_actor() -> str:
    """Return the non-secret actor label for the current auth mode."""
    if security.auth_status() == "enabled":
        return "api_client"
    if security.auth_status() == "disabled":
        return "local_dev"
    return "api_client"


def require_dashboard_key(request: Request) -> None:
    """Enforce the dashboard/audit data key (P0 fix).

    Key comes from ``KRYOMSHIELD_API_KEY`` (legacy
    ``AGENTSHIELD_API_KEY`` honored). Without a configured key only
    loopback clients pass; remote clients get 401. In-process test
    clients always pass so the committed suite stays green.
    """
    try:
        security.assert_dashboard_authorized(request)
    except security.DashboardAuthError as exc:
        _log_audit_safe(
            event_type="auth.failure",
            outcome="denied",
            actor="anonymous",
            details={
                "reason": "dashboard_key",
                "method": request.method,
                "path": request.url.path,
            },
        )
        raise HTTPException(status_code=401, detail=str(exc))
    return None


def require_api_key(request: Request) -> None:
    """Enforce API-key authentication on protected endpoints.

    Returns None when allowed. Raises 401 for missing/invalid keys
    and 500 when production config is misconfigured (fail closed).
    ``/health`` does not use this dependency and stays open.
    """
    status = security.auth_status()
    if status == "disabled":
        security.ensure_auth_warning_logged()
        return None
    if status == "misconfigured":
        logger.error(
            "API authentication misconfigured: production without %s",
            security.API_KEY_ENV_VAR,
        )
        raise HTTPException(
            status_code=500,
            detail="Server authentication is misconfigured",
        )
    provided = request.headers.get(security.API_KEY_HEADER)
    if not provided:
        _log_audit_safe(
            event_type="auth.failure",
            outcome="denied",
            actor="anonymous",
            details={
                "reason": "missing_credentials",
                "method": request.method,
                "path": request.url.path,
            },
        )
        raise HTTPException(status_code=401, detail="Missing API key")
    if not security.verify_api_key(provided):
        _log_audit_safe(
            event_type="auth.failure",
            outcome="denied",
            actor="anonymous",
            details={
                "reason": "invalid_credentials",
                "method": request.method,
                "path": request.url.path,
            },
        )
        raise HTTPException(status_code=401, detail="Invalid API key")
    if security.is_production():
        # P0.3: in production the shared key alone is not enough.
        # Legacy routes additionally require an enterprise session
        # whose user holds a tenant permission (reads: findings:read,
        # mutations: twins:operate). Development/test keep the
        # documented key-only compatibility mode.
        token = request.headers.get("X-Session-Token", "")
        tenant_id = request.headers.get("X-Tenant-Id", "")
        try:
            # Local import: keeps this module cycle-free at import time.
            from app.enterprise.store import EnterpriseStore

            store = EnterpriseStore(database.get_db_path())
            store.initialize()
            user_id = store.validate_session(token)
        except Exception:
            user_id = None
        permission = (
            "findings:read"
            if request.method in ("GET", "HEAD")
            else "twins:operate"
        )
        if not user_id or not tenant_id or not store.has_permission(
            tenant_id, user_id, permission
        ):
            raise HTTPException(
                status_code=403,
                detail="Enterprise session with tenant permission required in production",
            )
    return None
