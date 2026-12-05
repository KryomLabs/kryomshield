"""Audit Log read API (Phase 3C, additive only).

Read-only views over the existing append-only audit log: no new log
writes are created here. Rows render as time, user, action, agent,
and result with search plus agent/action filters. Enterprise only
(``audit_log_view`` flag); other tiers get 403.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Query

from app import database
from app import tiers as tiers_mod

#: Feature flag gating the audit log view.
AUDIT_FEATURE: str = "audit_log_view"

router = APIRouter(prefix="/api/audit-log", tags=["audit-log"])


def _row_to_view(event: database.AuditEvent) -> dict[str, Any]:
    """Render one audit event as a dashboard row (read-only)."""
    details = event.details if isinstance(event.details, dict) else {}
    agent = details.get("agent_id", details.get("agent", ""))
    return {
        "id": event.event_id,
        "time": event.timestamp_utc,
        "user": event.actor,
        "action": event.event_type,
        "agent": str(agent) if agent not in (None, "") else "—",
        "result": event.outcome,
    }


@router.get("")
def list_audit_log(
    search: str = Query(default="", max_length=200),
    agent: str = Query(default="", max_length=100),
    action: str = Query(default="", max_length=100),
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    """List audit rows newest-first with search and filters (403 locked)."""
    tier = tiers_mod.current_tier()
    if not tiers_mod.tier_has(tier, AUDIT_FEATURE):
        raise HTTPException(
            status_code=403, detail="Upgrade to Enterprise"
        )
    events = database.list_audit_events(limit=1000, offset=0)
    rows = [_row_to_view(event) for event in reversed(events)]
    needle = (search or "").strip().lower()
    if needle:
        rows = [
            row
            for row in rows
            if needle in " ".join(
                str(row[key])
                for key in ("time", "user", "action", "agent", "result")
            ).lower()
        ]
    agent_filter = (agent or "").strip().lower()
    if agent_filter:
        rows = [
            row for row in rows if agent_filter in row["agent"].lower()
        ]
    action_filter = (action or "").strip().lower()
    if action_filter:
        rows = [
            row for row in rows if action_filter in row["action"].lower()
        ]
    total = len(rows)
    return {"rows": rows[offset : offset + limit], "total": total}


__all__ = ["router"]
