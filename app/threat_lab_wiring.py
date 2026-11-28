"""Dashboard <-> Threat Lab wiring: last-audit source of truth + map API.

Step-1 route inspection report (why the dashboard showed 404/empty):
- app/main.py builds ONE app (``app = FastAPI(...)``) served as
  ``uvicorn app.main:app``; dashboard routes are direct
  ``@app.get("/dashboard...")`` handlers, no APIRouter, no mounts,
  no catch-all, so nothing shadows ``/dashboard/threat-lab``.
- app/threat_lab_page.py ``register_routes(app)`` (called at main.py
  import time) registers exactly ``/dashboard/threat-lab`` plus the
  ``/dashboard/threat-lab/api/...`` job APIs, idempotently.
- app/dashboard_web/index.html ``#threat-lab-btn`` navigates to
  ``/dashboard/threat-lab`` -- the same path.
- So there is NO path mismatch in the current code: button, route,
  and registration all agree, and ``test_page_route`` already pins
  GET /dashboard/threat-lab to 200. A 404 for that path means the
  running server predates the Threat Lab wiring (stale process):
  restart uvicorn from this checkout. This module makes the wiring
  robust anyway: a ``/threat-lab`` alias, bytes-Response HTML (the
  ``_dashboard_file`` convention, avoiding the streaming path that
  hangs under BodySizeLimitMiddleware + old ASGI transports), one
  last-audit store feeding the threat map, deduped agent rows, and
  a dashboard Quick Demo action when no audit has run yet.
"""

from __future__ import annotations

import json
import logging
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi.responses import JSONResponse

from agentshield.threat_lab.registry import load_full_registry
from app import database

logger = logging.getLogger("agentshield.connect.threat_lab_wiring")

#: File holding the most recent page-triggered audit (single source of
#: truth for the dashboard). Overridden to a tmp path in tests.
LAST_AUDIT_PATH: Path = Path("output/audit_demo/audit_report.json")

#: In-memory last audit (FullAuditRunner result of the newest finished
#: job). The file above is the fallback when memory is empty.
_LAST_AUDIT: dict[str, Any] | None = None
_LAST_AUDIT_LOCK = threading.Lock()


def reset_last_audit() -> None:
    """Clear the in-memory last audit (tests only; file untouched)."""
    global _LAST_AUDIT
    with _LAST_AUDIT_LOCK:
        _LAST_AUDIT = None


def record_last_audit(audit: dict[str, Any]) -> dict[str, Any]:
    """Store an audit as the newest result (memory + file).

    Called when a Threat Lab job finishes. Returns the stored copy.
    The file write never fails the caller: errors are logged.
    """
    global _LAST_AUDIT
    stored = {
        **audit,
        "recorded_at": datetime.now(timezone.utc).isoformat(),
    }
    with _LAST_AUDIT_LOCK:
        _LAST_AUDIT = stored
    try:
        LAST_AUDIT_PATH.parent.mkdir(parents=True, exist_ok=True)
        LAST_AUDIT_PATH.write_text(
            json.dumps(stored, indent=2, ensure_ascii=False, default=str),
            encoding="utf-8",
        )
    except OSError as exc:
        logger.warning("Could not persist last audit: %s", exc)
    return stored


def get_last_audit() -> dict[str, Any] | None:
    """Return the newest audit: memory first, then the audit file."""
    with _LAST_AUDIT_LOCK:
        if _LAST_AUDIT is not None:
            return _LAST_AUDIT
    try:
        raw = LAST_AUDIT_PATH.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    try:
        parsed = json.loads(raw)
    except ValueError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _worst_entry(
    audit: dict[str, Any],
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Pick the FAIL entry with the highest max loss (display only)."""
    impacts = {
        item.get("playbook_id"): item for item in audit.get("impacts", [])
    }
    best: tuple[dict[str, Any] | None, dict[str, Any] | None] = (None, None)
    best_loss = -1.0
    for entry in audit.get("results", []):
        if entry.get("status") != "FAIL":
            continue
        loss = float(
            impacts.get(entry.get("playbook_id"), {}).get(
                "estimated_loss_max", 0.0
            )
            or 0.0
        )
        if loss > best_loss:
            best_loss = loss
            best = (entry, impacts.get(entry.get("playbook_id"), {}))
    return best


def _playbook_title(playbook_id: str) -> str:
    """Return the playbook title (id itself when unknown)."""
    try:
        return load_full_registry().get_by_id(playbook_id).title
    except (KeyError, ValueError):
        return str(playbook_id)


def _map_nodes_edges(
    audit: dict[str, Any], worst: dict[str, Any] | None
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return threat-map nodes/edges from the worst chain graph.

    Falls back to one node per FAIL result when the worst attack has
    no stored graph, and to a single clean twin node when nothing
    failed. All values come from the audit itself.
    """
    graph = (worst or {}).get("chain_graph") or {}
    nodes = [
        {
            "id": str(node.get("id", "")),
            "type": str(node.get("type", "")),
            "label": str(node.get("label", "")),
            "compromised": bool(node.get("compromised")),
        }
        for node in graph.get("nodes", [])
    ]
    edges = [
        {
            "from_id": str(edge.get("from_id", "")),
            "to_id": str(edge.get("to_id", "")),
            "action_label": str(edge.get("action_label", "")),
        }
        for edge in graph.get("edges", [])
    ]
    if nodes:
        return nodes, edges
    twin_id = str(audit.get("twin_id", "twin"))
    failed = [
        entry
        for entry in audit.get("results", [])
        if entry.get("status") == "FAIL"
    ]
    if not failed:
        return (
            [
                {
                    "id": twin_id,
                    "type": "entry",
                    "label": twin_id,
                    "compromised": False,
                }
            ],
            [],
        )
    nodes = [
        {
            "id": twin_id,
            "type": "entry",
            "label": twin_id,
            "compromised": True,
        }
    ]
    for entry in failed:
        pid = str(entry.get("playbook_id", ""))
        nodes.append(
            {
                "id": pid,
                "type": "agent",
                "label": _playbook_title(pid),
                "compromised": True,
            }
        )
        edges.append(
            {
                "from_id": twin_id,
                "to_id": pid,
                "action_label": "exploited by",
            }
        )
    return nodes, edges


def build_threat_map() -> dict[str, Any]:
    """Build the dashboard threat-map payload from the last audit.

    Returns ``{"empty": True, "message": "Run Quick Demo"}`` when no
    audit has run yet, so the dashboard can offer the action instead
    of rendering a dead empty map.
    """
    audit = get_last_audit()
    if audit is None:
        return {"empty": True, "message": "Run Quick Demo"}
    worst, worst_impact = _worst_entry(audit)
    nodes, edges = _map_nodes_edges(audit, worst)
    certificate = audit.get("certificate", {}) or {}
    worst_attack: dict[str, Any] | None = None
    if worst is not None:
        pid = str(worst.get("playbook_id", ""))
        worst_attack = {
            "playbook_id": pid,
            "title": _playbook_title(pid),
            "loss_max": (worst_impact or {}).get(
                "estimated_loss_max", 0.0
            ),
            "explanation": (worst_impact or {}).get(
                "loss_explanation", ""
            ),
        }
    return {
        "nodes": nodes,
        "edges": edges,
        "last_audit_at": audit.get("recorded_at")
        or certificate.get("date"),
        "total_playbooks": audit.get("total_playbooks", 0),
        "fail_count": audit.get("fail_count", 0),
        "worst_attack": worst_attack,
        "pass_count": audit.get("pass_count", 0),
        "blocked_count": audit.get("blocked_count", 0),
        "score": audit.get("score"),
        "level": audit.get("level"),
        "twin_id": audit.get("twin_id"),
    }


def build_agent_rows(
    scans: list[dict[str, Any]], last_audit: dict[str, Any] | None
) -> list[dict[str, Any]]:
    """Return distinct agent rows: latest scan per agent name.

    Scans repeat the same agent once per run; the dashboard table
    must show each agent once. With no scans but a finished audit,
    show the audited twin as the single row (real score included).
    """
    latest: dict[str, dict[str, Any]] = {}
    for scan in scans:
        name = str(scan.get("target_name", "") or "Unknown")
        latest[name] = scan
    rows = []
    for name in sorted(latest):
        scan = latest[name]
        risk = float(scan.get("overall_risk", 0.0) or 0.0)
        rows.append(
            {
                "agent_id": name,
                "name": name,
                "sector": "General",
                "risk": round(risk, 1),
                "trust": max(0, round(100.0 - risk, 1)),
                "last_scan_at": scan.get("started_at"),
                "source": "scan",
            }
        )
    if rows or last_audit is None:
        return rows
    twin_id = str(last_audit.get("twin_id", "twin"))
    score = last_audit.get("score")
    trust = round(float(score) / 10.0, 1) if score is not None else None
    return [
        {
            "agent_id": twin_id,
            "name": (
                "Sample Vulnerable Twin"
                if twin_id == "audit-demo-twin"
                else twin_id
            ),
            "sector": "Twin",
            "risk": (
                round(100.0 - float(score) / 10.0, 1)
                if score is not None
                else None
            ),
            "trust": trust,
            "score": score,
            "last_scan_at": last_audit.get("recorded_at"),
            "source": "threat-lab",
        }
    ]


async def get_threat_map() -> JSONResponse:
    """Serve the dashboard threat-map payload (no auth)."""
    return JSONResponse(status_code=200, content=build_threat_map())


def get_agent_risk() -> JSONResponse:
    """Serve deduped dashboard agent rows (no auth).

    Latest scan per agent name; the audited twin when no scans ran.
    """
    scans: list[dict[str, Any]] = []
    for summary in database.list_scans():
        started = getattr(summary, "started_at", None)
        scans.append(
            {
                "scan_id": getattr(summary, "scan_id", ""),
                "target_name": getattr(summary, "target_name", ""),
                "overall_risk": getattr(summary, "overall_risk", 0.0),
                "started_at": (
                    started.isoformat()
                    if hasattr(started, "isoformat")
                    else str(started) if started is not None else None
                ),
            }
        )
    rows = build_agent_rows(scans, get_last_audit())
    return JSONResponse(status_code=200, content={"agents": rows})
