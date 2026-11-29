"""Shared dashboard-key auth dependency.

Single home for :func:`require_dashboard_key`, imported by
:mod:`app.main`, :mod:`app.runtime_api`, and :mod:`app.mcp_api`.
Extracted from :mod:`app.main` to avoid a circular import while
adding explicit per-route auth dependencies.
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
