"""Shield gateway API (moved verbatim from app.main).

Phase 0 router split: route paths, response shapes, and auth are
identical to the original ``@app`` handlers. Guard comes from the
single home :mod:`app.auth`. Gateway engine modules
(:mod:`app.gateway.checker`, :mod:`app.gateway.store`) are untouched.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request

from app.auth import log_audit_safe, require_api_key
from app.gateway.checker import check_call
from app.gateway.models import (
    ApprovalRequest,
    GatewayCheckRequest,
    GatewayCheckResponse,
    GatewayLogDetail,
    GatewayLogListResponse,
    GatewayLogSummary,
)
from app.gateway.store import (
    get_decision,
    list_decisions,
    update_approval,
)
from app.policies.loader import PackNotFoundError, list_packs

router = APIRouter(tags=["gateway"])


@router.post(
    "/gateway/check",
    response_model=GatewayCheckResponse,
    dependencies=[Depends(require_api_key)],
)
def gateway_check(body: GatewayCheckRequest) -> GatewayCheckResponse:
    """Evaluate one tool call through the firewall (allow/block/hold).

    Missing identity fields return 400; unknown policy packs return
    400 with the available names.
    """
    try:
        verdict = check_call(
            agent_id=body.agent_id or "",
            session_id=body.session_id or "",
            user_id=body.user_id or "",
            tool_call=body.tool_call or "",
            args=body.args or {},
            policy_pack=body.policy_pack or "default",
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except PackNotFoundError:
        pack_label = (body.policy_pack or "default").strip() or "default"
        raise HTTPException(
            status_code=400,
            detail=(
                f"Unknown policy pack: {pack_label}. "
                f"Available packs: {', '.join(list_packs())}"
            ),
        )
    return GatewayCheckResponse(**verdict)


@router.post(
    "/gateway/decision/{trace_id}",
    response_model=GatewayLogDetail,
    dependencies=[Depends(require_api_key)],
)
def gateway_decide(
    request: Request,
    body: ApprovalRequest,
    trace_id: str = Path(min_length=1, max_length=64),
) -> GatewayLogDetail:
    """Apply a human verdict to a pending tool call.

    Unknown traces return 404; traces that are no longer pending
    return 409. The approver and timestamp land in the audit log.
    """
    approver = (body.approver_id or "").strip()
    if not approver:
        raise HTTPException(status_code=400, detail="approver_id is required")
    stored = get_decision(trace_id)
    if stored is None:
        raise HTTPException(status_code=404, detail=f"Unknown trace: {trace_id[:64]}")
    if stored["approval_status"] != "pending":
        raise HTTPException(
            status_code=409,
            detail=(
                f"Trace {trace_id[:64]} is no longer pending "
                f"(status: {stored['approval_status']})"
            ),
        )
    updated = update_approval(
        trace_id, body.approved, approver, (body.reason or "").strip()
    )
    if updated is None:  # pragma: no cover - defensive; status just checked
        raise HTTPException(status_code=409, detail="Trace is no longer pending")
    log_audit_safe(
        event_type="gateway.decision",
        outcome="success",
        actor="human_approver",
        details={
            "trace_id": trace_id[:64],
            "approved": bool(body.approved),
            "approver_id": approver[:128],
            "reason": (body.reason or "").strip()[:500],
            "method": request.method,
            "path": request.url.path,
        },
    )
    return GatewayLogDetail(**updated)


@router.get(
    "/gateway/logs",
    response_model=GatewayLogListResponse,
    dependencies=[Depends(require_api_key)],
)
def gateway_logs(
    decision: str | None = Query(default=None, max_length=32),
    agent_id: str | None = Query(default=None, max_length=128),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> GatewayLogListResponse:
    """List firewall decisions newest-first with filters and paging."""
    normalized = (decision or "").strip().lower() or None
    if normalized is not None and normalized not in (
        "allow",
        "block",
        "require_approval",
    ):
        raise HTTPException(
            status_code=400,
            detail=(
                f"Unknown decision filter: {decision}. "
                "Expected allow, block, or require_approval."
            ),
        )
    rows, total = list_decisions(
        decision=normalized,
        agent_id=(agent_id or "").strip() or None,
        limit=limit,
        offset=offset,
    )
    return GatewayLogListResponse(
        decisions=[
            GatewayLogSummary(
                trace_id=row["trace_id"],
                agent_id=row["agent_id"],
                session_id=row["session_id"],
                tool_call=row["tool_call"],
                decision=row["decision"],
                policy_id=row["policy_id"],
                risk_score=row["risk_score"],
                latency_ms=row["latency_ms"],
                created_at=row["created_at"],
                approval_status=row["approval_status"],
            )
            for row in rows
        ],
        total=total,
        limit=min(max(limit, 1), 200),
        offset=max(offset, 0),
    )


@router.get(
    "/gateway/logs/{trace_id}",
    response_model=GatewayLogDetail,
    dependencies=[Depends(require_api_key)],
)
def gateway_log_detail(
    trace_id: str = Path(min_length=1, max_length=64),
) -> GatewayLogDetail:
    """Return one firewall decision with redacted args and latency."""
    stored = get_decision(trace_id)
    if stored is None:
        raise HTTPException(status_code=404, detail=f"Unknown trace: {trace_id[:64]}")
    return GatewayLogDetail(**stored)
