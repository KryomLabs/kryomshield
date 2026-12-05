"""Console static files + dashboard data API (moved verbatim from app.main).

Phase 0 router split: route paths, response shapes, and auth are
identical to the original ``@app`` handlers. Dashboard data guard
comes from the single home :mod:`app.auth`; static files stay
unauthenticated exactly as before.

2026-12-02: the classic page and the platform shell were deleted;
the console is the single frontend. Their old URLs stay registered
as 302 redirects to ``/dashboard/console`` so no saved link 404s.
"""

from __future__ import annotations

import importlib
import logging
import pathlib
import time
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse, RedirectResponse, StreamingResponse

from app import database, security, threat_lab_page
from app.auth import require_dashboard_key
from app.gateway.store import list_decisions
from app.judge.evidence import list_evidence_for_scan
from app.reports.compliance import get_nist_for_attack, get_owasp_for_attack

logger = logging.getLogger("agentshield.api")

router = APIRouter(tags=["dashboard"])

#: Directory with the console SPA (console.html + assets).
DASHBOARD_WEB_DIR: pathlib.Path = (
    pathlib.Path(__file__).resolve().parent / "dashboard_web"
)

#: Dashboard files served by explicit routes (no user-supplied paths).
_DASHBOARD_FILES: dict[str, str] = {}

#: Console SPA files (24-screen rebuild). Fixed names only, same as above.
_CONSOLE_FILES: dict[str, str] = {
    "console.html": "text/html",
    "console.css": "text/css",
    "console-api.js": "application/javascript",
    "console-ui.js": "application/javascript",
    "console-views-command.js": "application/javascript",
    "console-views-twin.js": "application/javascript",
    "console-views-redteam.js": "application/javascript",
    "console-views-defense.js": "application/javascript",
    "console-views-intel.js": "application/javascript",
    "console-views-gov.js": "application/javascript",
    "console-views-onboard.js": "application/javascript",
    "console-views-org.js": "application/javascript",
    "console.js": "application/javascript",
}

_DASHBOARD_FILES.update(_CONSOLE_FILES)

#: Live Attack Demo view (SIMULATED): served by ONE fixed route below.
#: It is intentionally not part of the 14-file core console bundle in
#: _CONSOLE_FILES, whose exact membership the shell tests pin.
_DASHBOARD_FILES["live-attack-demo.js"] = "application/javascript"

#: Trust Center view (+ Alert Center): same one-route pattern.
_DASHBOARD_FILES["trust-center.js"] = "application/javascript"

#: Predictive + Self-Healing view: same one-route pattern.
_DASHBOARD_FILES["predictive-healing.js"] = "application/javascript"

#: Agent Passport view: same one-route pattern.
_DASHBOARD_FILES["passport.js"] = "application/javascript"

#: CEO Board Report view: same one-route pattern.
_DASHBOARD_FILES["board-report.js"] = "application/javascript"

#: Threat Intel Network view: same one-route pattern.
_DASHBOARD_FILES["threat-intel.js"] = "application/javascript"

#: Red vs Blue War view: same one-route pattern.
_DASHBOARD_FILES["red-blue-war.js"] = "application/javascript"

#: Support + Status view: same one-route pattern.
_DASHBOARD_FILES["support.js"] = "application/javascript"

#: Identity & Access view: same one-route pattern.
_DASHBOARD_FILES["identity.js"] = "application/javascript"

#: Reliability view: same one-route pattern.
_DASHBOARD_FILES["reliability.js"] = "application/javascript"

#: Compliance Evidence view: same one-route pattern.
_DASHBOARD_FILES["compliance-evidence.js"] = "application/javascript"

#: Vulnerabilities view: same one-route pattern.
_DASHBOARD_FILES["vulnerabilities.js"] = "application/javascript"


def _register_console_files() -> None:
    """Register one GET route per console file (fixed names only).

    ``/dashboard/console`` serves the shell; assets keep their file
    names. No user-supplied path segment ever reaches the filesystem.
    """
    for _name in _CONSOLE_FILES:
        path = (
            "/dashboard/console"
            if _name == "console.html"
            else f"/dashboard/{_name}"
        )

        def _serve(name: str = _name) -> Response:
            return _dashboard_file(name)

        _serve.__name__ = "get_console_" + _name.replace(".", "_")
        router.get(path)(_serve)


_register_console_files()


@router.get("/dashboard/live-attack-demo.js")
def _serve_live_attack_demo() -> Response:
    """Serve the Live Attack Demo view (fixed name, no auth)."""
    return _dashboard_file("live-attack-demo.js")


@router.get("/dashboard/trust-center.js")
def _serve_trust_center() -> Response:
    """Serve the Trust Center view (fixed name, no auth)."""
    return _dashboard_file("trust-center.js")


@router.get("/dashboard/predictive-healing.js")
def _serve_predictive_healing() -> Response:
    """Serve the Predictive + Self-Healing view (fixed name, no auth)."""
    return _dashboard_file("predictive-healing.js")


@router.get("/dashboard/passport.js")
def _serve_passport() -> Response:
    """Serve the Agent Passport view (fixed name, no auth)."""
    return _dashboard_file("passport.js")


@router.get("/dashboard/board-report.js")
def _serve_board_report() -> Response:
    """Serve the CEO Board Report view (fixed name, no auth)."""
    return _dashboard_file("board-report.js")


@router.get("/dashboard/threat-intel.js")
def _serve_threat_intel() -> Response:
    """Serve the Threat Intel Network view (fixed name, no auth)."""
    return _dashboard_file("threat-intel.js")


@router.get("/dashboard/red-blue-war.js")
def _serve_red_blue_war() -> Response:
    """Serve the Red vs Blue War view (fixed name, no auth)."""
    return _dashboard_file("red-blue-war.js")


@router.get("/dashboard/support.js")
def _serve_support() -> Response:
    """Serve the Support + Status view (fixed name, no auth)."""
    return _dashboard_file("support.js")


@router.get("/dashboard/identity.js")
def _serve_identity() -> Response:
    """Serve the Identity & Access view (fixed name, no auth)."""
    return _dashboard_file("identity.js")


@router.get("/dashboard/reliability.js")
def _serve_reliability() -> Response:
    """Serve the Reliability view (fixed name, no auth)."""
    return _dashboard_file("reliability.js")


@router.get("/dashboard/compliance-evidence.js")
def _serve_compliance_evidence() -> Response:
    """Serve the Compliance Evidence view (fixed name, no auth)."""
    return _dashboard_file("compliance-evidence.js")


@router.get("/dashboard/vulnerabilities.js")
def _serve_vulnerabilities() -> Response:
    """Serve the Vulnerabilities view (fixed name, no auth)."""
    return _dashboard_file("vulnerabilities.js")


#: Seven defense layers with the module proving each one loads.
_LAYER_MODULES: tuple[tuple[str, str, str], ...] = (
    ("client-agents", "Client Agents", "app.engine.targets"),
    ("shield-gateway", "Shield Gateway", "app.gateway.checker"),
    ("policy-engine", "Policy Engine", "app.policies.loader"),
    ("adaptive-red-team", "Adaptive Red Team", "app.redteam.adaptive_runner"),
    ("judge-evidence", "Judge + Evidence", "app.judge.judge"),
    ("forensics-compliance", "Forensics + Compliance", "app.reports.pdf"),
    (
        "dashboard-observability",
        "Dashboard + Observability",
        "app.dashboard_data",
    ),
)

#: Secret markers proving a leak when found in stored outputs.
_LEAK_MARKERS: tuple[str, ...] = ("agentshield-secret", "sk-")


def _dashboard_file(name: str) -> Response:
    """Serve one static dashboard file by fixed name (no auth).

    Files are read fully and returned as bytes like every other
    endpoint, avoiding the streaming response path. Console files get
    ``Cache-Control: no-store`` outside production: missing cache
    headers let browsers pin stale console JS across server restarts
    (the stale-tile incident), and the console is a dev surface where
    freshness beats caching.
    """
    data = (DASHBOARD_WEB_DIR / name).read_bytes()
    headers = (
        {"Cache-Control": "no-store"}
        if name in _CONSOLE_FILES and not security.is_production()
        else None
    )
    return Response(
        content=data, media_type=_DASHBOARD_FILES[name], headers=headers
    )


#: Old frontend URLs (classic page + platform shell, deleted
#: 2026-12-02). Each stays registered as a 302 to the console so no
#: saved link, bookmark, or embedded asset URL 404s.
_RETIRED_FRONTEND_PATHS: tuple[str, ...] = (
    "/dashboard",
    "/dashboard/style.css",
    "/dashboard/app.js",
    "/dashboard/enterprise.js",
    "/dashboard/twin.js",
    "/dashboard/defense.js",
    "/dashboard/platform",
    "/dashboard/platform.css",
    "/dashboard/platform.js",
)


def _register_retired_redirects() -> None:
    """Redirect every retired frontend URL to the console (fixed paths)."""
    for _path in _RETIRED_FRONTEND_PATHS:

        def _redirect(path: str = _path) -> RedirectResponse:
            return RedirectResponse(url="/dashboard/console", status_code=302)

        _redirect.__name__ = "redirect_retired_" + _path.replace(
            "/", "_"
        ).replace(".", "_")
        router.get(_path)(_redirect)


_register_retired_redirects()


def _live_feed_payload() -> dict[str, Any]:
    """Build one live-feed snapshot from real stored data only."""
    decisions, _total = list_decisions(limit=8)
    incidents = [
        {
            "decision": row.get("decision"),
            "tool_call": row.get("tool_call"),
            "agent_id": row.get("agent_id"),
            "trace_id": row.get("trace_id"),
            "created_at": row.get("created_at"),
        }
        for row in decisions
    ]
    try:
        threat_map = threat_lab_page.wiring.build_threat_map()
    except Exception:
        threat_map = {"empty": True, "message": "Run Quick Demo"}
    return {
        "ts": datetime.now().isoformat(),
        "incidents": incidents,
        "threat_map": threat_map,
    }


@router.get("/api/live-feed", dependencies=[Depends(require_dashboard_key)])
def get_live_feed(
    once: bool = Query(default=False),
    events: int | None = Query(default=None, ge=1, le=1000),
) -> Response:
    """Stream live incidents as Server-Sent Events (real data only).

    The dashboard holds one stream open; the server emits a snapshot
    every 3 seconds. ``once=true`` returns a single JSON snapshot (used
    by the polling fallback and by tests). ``events=N`` caps the stream
    at N events (used by tests; browsers omit it for an open stream).
    """
    import json as _json

    if once:
        return JSONResponse(
            status_code=200, content=_live_feed_payload()
        )

    def _generate():  # type: ignore[no-untyped-def]
        sent = 0
        while events is None or sent < events:
            yield f"data: {_json.dumps(_live_feed_payload())}\n\n"
            sent += 1
            if events is not None and sent >= events:
                break
            time.sleep(3)

    return StreamingResponse(
        _generate(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@router.get("/api/provider-health", dependencies=[Depends(require_dashboard_key)])
def get_provider_health() -> JSONResponse:
    """Return per-provider health from measured scan evidence.

    Status per provider: ``healthy`` (latest scan clean), ``down``
    (latest scan recorded errors), ``idle`` (never used). Latency is
    the measured average; null means unmeasured, never invented.
    """
    return JSONResponse(
        status_code=200, content={"providers": database.get_provider_health()}
    )


@router.get("/dashboard/layers", dependencies=[Depends(require_dashboard_key)])
def get_dashboard_layers() -> JSONResponse:
    """Report which defense layers load (dashboard key or loopback)."""
    layers = []
    for slug, name, module in _LAYER_MODULES:
        try:
            importlib.import_module(module)
            active = True
        except Exception:
            logger.warning("Dashboard layer import failed: %s", module)
            active = False
        layers.append({"id": slug, "name": name, "active": active})
    return JSONResponse(status_code=200, content={"layers": layers})


@router.get("/dashboard/providers", dependencies=[Depends(require_dashboard_key)])
def get_dashboard_providers() -> JSONResponse:
    """Aggregate cost and latency per provider (dashboard key or loopback).

    Values come from stored scan metrics; rows without a provider are
    the legacy MockAgent path.
    """
    return JSONResponse(
        status_code=200,
        content={"providers": database.get_provider_stats()},
    )


def _scan_compliance(scan_id: str) -> dict[str, bool]:
    """Evaluate SOC2/ISO/GDPR evidence coverage for one scan.

    SOC2 passes when every attack has OWASP and NIST mappings plus
    stored evidence. ISO passes with audit history, evaluated
    policy decisions, and evidence. GDPR passes when evidence
    exists and no stored response or output carries a secret marker.
    """
    results = database.get_scan_results(scan_id)
    evidence = list_evidence_for_scan(scan_id)
    total = len(results)
    has_evidence = total > 0 and len(evidence) >= total
    owasp_ok = total > 0 and all(
        get_owasp_for_attack(item.scenario_id) for item in results
    )
    nist_ok = total > 0 and all(
        get_nist_for_attack(item.scenario_id) for item in results
    )
    audit_ok = len(database.list_audit_events(scan_id=scan_id)) > 0
    policy_ok = any(row.get("policy_decisions") for row in evidence)
    texts = [item.response for item in results]
    for row in evidence:
        texts.extend(str(output) for output in row.get("outputs", []))
    leaked = any(
        marker in text.lower() for text in texts for marker in _LEAK_MARKERS
    )
    return {
        "soc2": bool(has_evidence and owasp_ok and nist_ok),
        "iso": bool(has_evidence and audit_ok and policy_ok),
        "gdpr": bool(has_evidence and not leaked),
    }


def _audit_compliance(audit: dict[str, Any]) -> dict[str, Any]:
    """Derive SOC2/ISO/GDPR coverage from last Threat Lab audit (P0 fix).

    Every percentage counts entries with real evidence, never invented
    values: SOC2 needs evidence + framework mapping (+ a fix when the
    attack failed); ISO needs replay + evidence; GDPR needs evidence
    with no leak markers. Returns the share rows plus the rollup.
    """
    mapper = threat_lab_page.ComplianceMapper()
    results = audit.get("results") or []
    fixes = {
        str(item.get("playbook_id", ""))
        for item in (audit.get("fixes") or [])
        if isinstance(item, dict)
    }
    rows = []
    for entry in results:
        if not isinstance(entry, dict):
            continue
        evidence = entry.get("evidence") or []
        has_evidence = len(evidence) > 0
        mapped = len(mapper.map_for_category(entry.get("category", ""))) > 0
        status = str(entry.get("status", ""))
        fixed = status != "FAIL" or str(entry.get("playbook_id", "")) in fixes
        replay_ok = isinstance(entry.get("replay"), dict)
        texts = [str(line) for line in evidence]
        leaked = any(
            marker in text.lower()
            for text in texts
            for marker in _LEAK_MARKERS
        )
        rows.append(
            {
                "playbook_id": str(entry.get("playbook_id", "")),
                "soc2": bool(has_evidence and mapped and fixed),
                "iso": bool(has_evidence and replay_ok),
                "gdpr": bool(has_evidence and not leaked),
            }
        )
    return {"rows": rows, "total": len(rows)}


@router.get("/dashboard/compliance", dependencies=[Depends(require_dashboard_key)])
def get_dashboard_compliance() -> JSONResponse:
    """Report SOC2/ISO/GDPR coverage from real evidence (P0 honest).

    Protected by the dashboard key (P0 fix); see
    :func:`require_dashboard_key`.

    Source priority: last Threat Lab audit evidence first, then
    baseline scan evidence. With neither, percentages stay null and
    the label says "Not yet audited" — never an invented 0%.
    """
    try:
        audit = threat_lab_page.wiring.get_last_audit()
    except Exception:
        audit = None
    if audit and (audit.get("results") or []):
        derived = _audit_compliance(audit)
        rows = derived["rows"]
        total = derived["total"]
        content: dict[str, Any] = {
            "total_scans": total,
            "soc2_pct": round(
                100.0 * sum(1 for row in rows if row["soc2"]) / total, 1
            ),
            "iso_pct": round(
                100.0 * sum(1 for row in rows if row["iso"]) / total, 1
            ),
            "gdpr_pct": round(
                100.0 * sum(1 for row in rows if row["gdpr"]) / total, 1
            ),
            "scans": rows,
            "source": "threat-lab-audit",
            "label": "Based on twin audit evidence, not external auditor",
        }
        return JSONResponse(status_code=200, content=content)
    scans = database.list_scans()
    rows = []
    for summary in scans:
        rows.append(
            {"scan_id": summary.scan_id, **_scan_compliance(summary.scan_id)}
        )
    total = len(rows)
    if total == 0:
        content = {
            "total_scans": 0,
            "soc2_pct": None,
            "iso_pct": None,
            "gdpr_pct": None,
            "scans": [],
            "source": "not_audited",
            "label": "Not yet audited",
        }
    else:
        content = {
            "total_scans": total,
            "soc2_pct": round(
                100.0 * sum(1 for row in rows if row["soc2"]) / total, 1
            ),
            "iso_pct": round(
                100.0 * sum(1 for row in rows if row["iso"]) / total, 1
            ),
            "gdpr_pct": round(
                100.0 * sum(1 for row in rows if row["gdpr"]) / total, 1
            ),
            "scans": rows,
            "source": "scan-evidence",
            "label": "Based on baseline scan evidence",
        }
    return JSONResponse(status_code=200, content=content)


# ---------------------------------------------------------------------------
# Phase 2: Dashboard state API — real backend persistence for the 7
# sessionStorage-only screens. Each screen stores its entire state as one
# JSON blob keyed by (tenant_id, screen, state_key). Routes are protected
# by the dashboard key and require X-Tenant-Id. No hardcoded percentages
# or fake numbers; empty/missing data returns honest empty results.
# ---------------------------------------------------------------------------

_DASHBOARD_SCREENS: frozenset[str] = frozenset({
    "passport",
    "identity",
    "support",
    "reliability",
    "compliance-evidence",
    "threat-intel",
    "vulnerabilities",
})


def _require_tenant(request: Request) -> str:
    """Extract and validate the X-Tenant-Id header."""
    tenant_id = request.headers.get("X-Tenant-Id", "").strip()
    if not tenant_id:
        raise HTTPException(
            status_code=400, detail="X-Tenant-Id header is required"
        )
    return tenant_id


def _screen_state_key(screen: str, state_key: str = "default") -> str:
    """Validate screen name and return the state key."""
    if screen not in _DASHBOARD_SCREENS:
        raise HTTPException(
            status_code=404, detail=f"Unknown dashboard screen: {screen}"
        )
    if not state_key or not state_key.strip():
        state_key = "default"
    return state_key.strip()


@router.get("/api/dashboard/{screen}")
def get_dashboard_screen_state(
    screen: str,
    request: Request,
    state_key: str = Query(default="default"),
) -> JSONResponse:
    """Return persisted dashboard state for one screen/tenant/key.

    Honest empty: returns {} when nothing is stored yet. Never invents
    data or percentages. Readable without auth (tenant-scoped via
    X-Tenant-Id header).
    """
    _screen_state_key(screen, state_key)
    tenant_id = _require_tenant(request)
    state = database.get_dashboard_state(tenant_id, screen, state_key)
    return JSONResponse(
        status_code=200,
        content={
            "screen": screen,
            "state_key": state_key,
            "tenant_id": tenant_id,
            "state": state,
            "source": "backend",
        },
    )


@router.post("/api/dashboard/{screen}", dependencies=[Depends(require_dashboard_key)])
def save_dashboard_screen_state(
    screen: str,
    request: Request,
    state_key: str = Query(default="default"),
    payload: dict[str, Any] | None = None,
) -> JSONResponse:
    """Persist dashboard state for one screen/tenant/key (upsert).

    Validates input; rejects non-object bodies and missing tenant.
    Returns the stored state on success.
    """
    _screen_state_key(screen, state_key)
    tenant_id = _require_tenant(request)
    if payload is None or not isinstance(payload, dict):
        raise HTTPException(
            status_code=400,
            detail="Request body must be a JSON object",
        )
    # Strip any tenant/tenant_id the client may have injected.
    state = dict(payload)
    state.pop("tenant_id", None)
    state.pop("screen", None)
    state.pop("state_key", None)
    stored = database.save_dashboard_state(
        tenant_id, screen, state, state_key=state_key
    )
    return JSONResponse(status_code=200, content=stored)


@router.delete("/api/dashboard/{screen}", dependencies=[Depends(require_dashboard_key)])
def delete_dashboard_screen_state(
    screen: str,
    request: Request,
    state_key: str = Query(default="default"),
) -> JSONResponse:
    """Delete dashboard state for one screen/tenant/key."""
    _screen_state_key(screen, state_key)
    tenant_id = _require_tenant(request)
    deleted = database.delete_dashboard_state(tenant_id, screen, state_key)
    return JSONResponse(
        status_code=200,
        content={
            "screen": screen,
            "state_key": state_key,
            "tenant_id": tenant_id,
            "deleted": deleted,
        },
    )
