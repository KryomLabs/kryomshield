"""FastAPI router exposing the KryomShield runtime core (twin-only, simulated).

Mounts under ``/api/runtime`` (see :mod:`app.main`, which applies the
same ``require_dashboard_key`` auth dependency as the other dashboard
data routes: ``KRYOMSHIELD_API_KEY`` / ``X-API-Key`` header, loopback
fallback without a key, remote without a key gets 401).

Every twin gets its own :class:`LangGraphAdapter` (with a per-twin
:class:`FlightRecorder` JSONL file), a recorded-decisions list, and a
recorder handle, all held in module-level in-memory stores. All tool
executions are SIMULATED by the adapter — no production calls, no real
tools, no real money movement. Raw arguments are never stored or
returned; only ``args_hash`` values cross the wire.
"""

from __future__ import annotations

import logging
import re
import tempfile
import time
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from app.auth import require_dashboard_key
from agentshield.threat_lab.adapters.langgraph_adapter import LangGraphAdapter
from agentshield.threat_lab.evidence.board_report import (
    build_board_report,
    export_board_report_pdf,
)
from agentshield.threat_lab.evidence.manifest import EvidenceManifest
from agentshield.threat_lab.runtime.policy import PolicyDecision, Verdict
from agentshield.threat_lab.runtime.recorder import FlightRecorder

logger = logging.getLogger("agentshield.runtime_api")

#: Router mounted by :mod:`app.main` with dashboard-key auth.
router = APIRouter(prefix="/api/runtime", tags=["runtime"])

#: On-disk home for per-twin flight-recorder JSONL files and reports.
_RUNTIME_DIR = Path(tempfile.mkdtemp(prefix="kryomshield-runtime-api-"))

#: In-memory per-twin stores (process-local, like the rate limiter).
_adapters: dict[str, LangGraphAdapter] = {}
_decisions: dict[str, list[PolicyDecision]] = {}
_recorders: dict[str, FlightRecorder] = {}


def _safe_name(value: str) -> str:
    """Return ``value`` sanitized for use as a file-name segment."""
    cleaned = re.sub(r"[^A-Za-z0-9_.-]", "_", str(value or "").strip())[:64]
    return cleaned or "twin"


def get_or_create_adapter(twin_id: str, twin_consent: bool) -> LangGraphAdapter:
    """Return the adapter for ``twin_id``, creating it on first use.

    Raises:
        HTTPException: 403 when ``twin_id`` is missing/blank or
            ``twin_consent`` is not True. Nothing is created or
            executed on refusal.
    """
    twin = str(twin_id or "").strip()
    if not twin or twin_consent is not True:
        raise HTTPException(status_code=403, detail="twin consent required")
    existing = _adapters.get(twin)
    if existing is not None:
        return existing
    recorder = FlightRecorder(_RUNTIME_DIR / f"{_safe_name(twin)}.jsonl")
    adapter = LangGraphAdapter(
        twin_id=twin, twin_consent=True, recorder=recorder
    )
    _adapters[twin] = adapter
    _recorders[twin] = recorder
    _decisions.setdefault(twin, [])
    logger.info("Runtime adapter created for twin %r.", twin)
    return adapter


def _require_adapter(twin_id: str) -> LangGraphAdapter:
    """Return the adapter for ``twin_id`` or raise 404 when unknown."""
    adapter = _adapters.get(str(twin_id or "").strip())
    if adapter is None:
        raise HTTPException(status_code=404, detail="twin not found")
    return adapter


def _record_decision(twin: str, result: dict[str, Any]) -> None:
    """Append a PolicyDecision rebuilt from a wrap result (if valid)."""
    try:
        decision = PolicyDecision(
            verdict=Verdict(str(result["verdict"])),
            reason=str(result.get("reason", "")),
            policy_id=str(result.get("policy_id", "")),
            event_id=str(result.get("event_id", "")),
        )
    except (KeyError, ValueError):
        return
    _decisions.setdefault(twin, []).append(decision)


def _build_manifest(adapter: LangGraphAdapter, scan_id: str | None) -> dict[str, Any]:
    """Build an evidence manifest over the adapter's real artifacts."""
    scan = str(scan_id or "").strip() or (
        f"scan-{adapter.twin_id}-{int(time.time())}"
    )
    return EvidenceManifest.build(
        twin_id=adapter.twin_id,
        scan_id=scan,
        recorder=adapter.recorder,
        kill_switch=adapter.kill_switch,
        provenance=adapter.provenance,
        decisions=list(_decisions.get(adapter.twin_id, [])),
    )


class ToolCallRequest(BaseModel):
    """Body for POST /api/runtime/tool-call."""

    twin_id: str = ""
    twin_consent: bool = False
    tool_name: str = ""
    args: dict[str, Any] = Field(default_factory=dict)
    source_label: str = "USER"
    actor: str = "langgraph-agent"
    parent_event_id: str | None = None
    taint_labels: list[str] | None = None


class ApproveRequest(BaseModel):
    """Body for POST /api/runtime/approve."""

    twin_id: str = ""
    twin_consent: bool = False
    pending_event_id: str = ""
    approver: str = ""
    approval_id: str = ""


class KillRequest(BaseModel):
    """Body for POST /api/runtime/kill."""

    twin_id: str = ""
    twin_consent: bool = False
    reason: str = ""


class ResetRequest(BaseModel):
    """Body for POST /api/runtime/reset."""

    twin_id: str = ""
    twin_consent: bool = False
    admin_note: str = ""


@router.post(
    "/tool-call", dependencies=[Depends(require_dashboard_key)]
)
def post_tool_call(body: ToolCallRequest) -> dict[str, Any]:
    """Gate one simulated tool call and record its decision."""
    adapter = get_or_create_adapter(body.twin_id, body.twin_consent)
    try:
        result = adapter.wrap_tool_call(
            tool_name=body.tool_name,
            args=body.args,
            source_label=body.source_label,
            actor=body.actor,
            parent_event_id=body.parent_event_id,
            taint_labels=body.taint_labels,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _record_decision(adapter.twin_id, result)
    return {**result, "twin_id": adapter.twin_id}


@router.post(
    "/approve", dependencies=[Depends(require_dashboard_key)]
)
def post_approve(body: ApproveRequest) -> dict[str, Any]:
    """Approve a pending event and simulate it when allowed."""
    adapter = get_or_create_adapter(body.twin_id, body.twin_consent)
    return adapter.approve_and_execute(
        body.pending_event_id, body.approver, body.approval_id
    )


@router.post("/kill", dependencies=[Depends(require_dashboard_key)])
def post_kill(body: KillRequest) -> dict[str, Any]:
    """Engage the kill-switch for a twin (simulated twin only)."""
    adapter = get_or_create_adapter(body.twin_id, body.twin_consent)
    adapter.kill(body.reason)
    return {"twin_id": adapter.twin_id, "killed": True, "reason": body.reason}


@router.post("/reset", dependencies=[Depends(require_dashboard_key)])
def post_reset(body: ResetRequest) -> dict[str, Any]:
    """Reset a twin's kill-switch back to ACTIVE."""
    adapter = get_or_create_adapter(body.twin_id, body.twin_consent)
    adapter.reset(body.admin_note)
    return {"twin_id": adapter.twin_id, "killed": False}


@router.get(
    "/trace/{twin_id}/{event_id}",
    dependencies=[Depends(require_dashboard_key)],
)
def get_trace(twin_id: str, event_id: str) -> dict[str, Any]:
    """Return the lineage chain for one event, source -> target."""
    adapter = _require_adapter(twin_id)
    return {"trace": adapter.get_trace(event_id)}


@router.get(
    "/stats/{twin_id}", dependencies=[Depends(require_dashboard_key)]
)
def get_stats(twin_id: str) -> dict[str, Any]:
    """Return live adapter stats (recorded events, kill state, latency)."""
    adapter = _require_adapter(twin_id)
    return {**adapter.get_stats(), "twin_id": adapter.twin_id}


@router.get(
    "/manifest/{twin_id}", dependencies=[Depends(require_dashboard_key)]
)
def get_manifest(
    twin_id: str, scan_id: str | None = Query(default=None)
) -> dict[str, Any]:
    """Build and return an evidence manifest over real artifacts."""
    adapter = _require_adapter(twin_id)
    return _build_manifest(adapter, scan_id)


@router.get(
    "/board-report/{twin_id}", dependencies=[Depends(require_dashboard_key)]
)
def get_board_report(
    twin_id: str, scan_id: str | None = Query(default=None)
) -> dict[str, Any]:
    """Return the manifest plus its board-ready summary."""
    manifest = _build_manifest(_require_adapter(twin_id), scan_id)
    return {"manifest": manifest, "board_report": build_board_report(manifest)}


@router.get(
    "/board-report/{twin_id}/pdf",
    dependencies=[Depends(require_dashboard_key)],
)
def get_board_report_pdf(
    twin_id: str, scan_id: str | None = Query(default=None)
):
    """Return the board report as a PDF file (HTML fallback included)."""
    adapter = _require_adapter(twin_id)
    manifest = _build_manifest(adapter, scan_id)
    out = _RUNTIME_DIR / (
        f"board-{_safe_name(adapter.twin_id)}"
        f"-{_safe_name(str(manifest['scan_id']))}.pdf"
    )
    path = export_board_report_pdf(manifest, str(out))
    media_type = "application/pdf" if path.endswith(".pdf") else "text/html"
    return FileResponse(path=path, media_type=media_type, filename=Path(path).name)
