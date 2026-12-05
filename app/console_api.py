"""Console aggregate API for the 24-screen SPA (additive, Phase 3).

Every endpoint is guarded by the single dashboard-key guard
(:func:`app.auth.require_dashboard_key`) and returns real stored
data or honest nulls/empties — never random or invented numbers.
Tenant-scoped data is NOT laundered through these global endpoints:
fields that need a tenant session return null with a ``*_note``
explaining why, and the SPA reads them from the session-authed
twin/defense/enterprise routers instead.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, Query

from app import database
from app import threat_lab_wiring as wiring
from app.agents import registry as agents_registry
from app.auth import require_dashboard_key
from app.gateway.store import list_decisions
from app.intel import feeds

router = APIRouter(prefix="/api/console", tags=["console"])


def _today_prefix() -> str:
    """Return today's UTC date prefix for created_at filtering."""
    return datetime.now(timezone.utc).date().isoformat()


def _last_audit() -> dict[str, Any] | None:
    """Return the last Threat Lab audit, or None when absent/broken."""
    try:
        return wiring.get_last_audit()
    except Exception:
        return None


def _band(score: float) -> str:
    """Map a 0-100 risk score to a likelihood band."""
    if score >= 70:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


@router.get("/overview", dependencies=[Depends(require_dashboard_key)])
def console_overview() -> dict[str, Any]:
    """Global KPIs for the command screens (scans/agents/gateway/audit)."""
    scans = database.list_scans()
    recent = scans[-20:]
    risks = [float(s.overall_risk) for s in recent]
    avg_risk = sum(risks) / len(risks) if risks else None
    agents = agents_registry.list_agents()
    decisions, _total = list_decisions(limit=1000)
    today = _today_prefix()
    blocked_today = sum(
        1
        for row in decisions
        if row.get("decision") == "block"
        and str(row.get("created_at", "")).startswith(today)
    )
    providers = database.get_provider_health()
    audit = _last_audit()
    threat_lab: dict[str, Any] | None = None
    if audit is not None:
        threat_lab = {
            "has_audit": True,
            "twin_id": audit.get("twin_id"),
            "score": audit.get("score"),
            "level": audit.get("level"),
            "fails": audit.get("fail_count", 0),
            "passes": audit.get("pass_count", 0),
            "blocked": audit.get("blocked_count", 0),
            "total": audit.get("total_playbooks", 0),
            "finished_at": audit.get("recorded_at"),
        }
    return {
        "scans": {
            "total": len(scans),
            "avg_risk": round(avg_risk, 1) if avg_risk is not None else None,
            "score": round(100 - avg_risk) if avg_risk is not None else None,
        },
        "agents": {"total": len(agents)},
        "gateway_today": {"blocked": blocked_today},
        "providers": {
            "healthy": sum(1 for p in providers if p.get("status") == "healthy"),
            "total": len(providers),
        },
        "threat_lab": threat_lab,
    }


@router.get("/activity", dependencies=[Depends(require_dashboard_key)])
def console_activity(
    limit: int = Query(default=100, ge=1, le=500),
) -> dict[str, Any]:
    """Merged newest-first timeline: gateway decisions + audit events."""
    decisions, _total = list_decisions(limit=limit)
    events: list[dict[str, Any]] = []
    for row in decisions:
        decision = row.get("decision", "")
        severity = (
            "high" if decision == "block"
            else "medium" if decision == "require_approval"
            else "info"
        )
        events.append(
            {
                "ts": row.get("created_at", ""),
                "severity": severity,
                "source": "gateway",
                "kind": "decision",
                "title": f"{decision} {row.get('tool_call', 'call')} "
                f"({row.get('agent_id', '?')})",
                "ref": row.get("trace_id", ""),
            }
        )
    for event in database.list_audit_events(limit=limit, offset=0):
        outcome = event.outcome or ""
        severity = (
            "high" if outcome in ("failure", "error")
            else "medium" if outcome == "denied"
            else "info"
        )
        events.append(
            {
                "ts": event.timestamp_utc,
                "severity": severity,
                "source": "audit",
                "kind": event.event_type,
                "title": f"{event.event_type} {outcome} by {event.actor}",
                "ref": event.event_id,
            }
        )
    events.sort(key=lambda e: str(e.get("ts", "")), reverse=True)
    return {"events": events[:limit], "total": len(events)}


@router.get("/risk", dependencies=[Depends(require_dashboard_key)])
def console_risk() -> dict[str, Any]:
    """Risk rollup: score, trend, likelihood/impact matrix, exposure.

    Matrix cells count stored scans. Likelihood = scan risk band;
    impact = band of the scan's failed-attack count (high >= 3,
    medium >= 1, low = 0) — a documented count mapping, not dollars.
    """
    scans = database.list_scans()
    risks = [float(s.overall_risk) for s in scans[-20:]]
    avg_risk = sum(risks) / len(risks) if risks else None
    matrix = {
        likelihood: {"low": 0, "medium": 0, "high": 0}
        for likelihood in ("low", "medium", "high")
    }
    for scan in scans:
        likelihood = _band(float(scan.overall_risk))
        failed = int(scan.failed or 0)
        impact = "high" if failed >= 3 else "medium" if failed >= 1 else "low"
        matrix[likelihood][impact] += 1
    decisions, _total = list_decisions(limit=1000)
    blocks: dict[str, dict[str, float]] = {}
    for row in decisions:
        if row.get("decision") != "block":
            continue
        key = row.get("tool_call", "call") or "call"
        slot = blocks.setdefault(key, {"n": 0, "risk": 0.0})
        slot["n"] += 1
        slot["risk"] += float(row.get("risk_score", 0.0) or 0.0)
    exposure = [
        {
            "tool_call": key,
            "blocks": int(slot["n"]),
            "avg_risk": round(slot["risk"] / slot["n"], 1),
        }
        for key, slot in sorted(
            blocks.items(), key=lambda kv: kv[1]["n"], reverse=True
        )[:10]
    ]
    business_impact: dict[str, Any] | None = None
    try:
        threat_map = wiring.build_threat_map()
        if not threat_map.get("empty"):
            business_impact = threat_map.get("worst_attack")
    except Exception:
        business_impact = None
    return {
        "avg_risk": round(avg_risk, 1) if avg_risk is not None else None,
        "score": round(100 - avg_risk) if avg_risk is not None else None,
        "scan_count": len(scans),
        "per_scan": [
            {
                "scan_id": s.scan_id,
                "started_at": s.started_at.isoformat()
                if hasattr(s.started_at, "isoformat")
                else str(s.started_at),
                "overall_risk": s.overall_risk,
            }
            for s in scans[-20:]
        ],
        "matrix": matrix,
        "exposure": exposure,
        "business_impact": business_impact,
    }


@router.get("/executive", dependencies=[Depends(require_dashboard_key)])
def console_executive() -> dict[str, Any]:
    """Board rollup from global stores; tenant fields stay null+noted."""
    scans = database.list_scans()
    risks = [float(s.overall_risk) for s in scans[-20:]]
    avg_risk = sum(risks) / len(risks) if risks else None
    decisions, _total = list_decisions(limit=1000)
    blocked_total = sum(1 for row in decisions if row.get("decision") == "block")
    return {
        "score": round(100 - avg_risk) if avg_risk is not None else None,
        "scan_count": len(scans),
        "risk_trend": [
            {"scan_id": s.scan_id, "overall_risk": s.overall_risk}
            for s in scans[-12:]
        ],
        "blocked_total": blocked_total,
        "verify_rate": None,
        "verify_note": "tenant remediation data needs an enterprise session",
        "mttr_hours": None,
        "mttr_note": "tenant incident timelines need an enterprise session",
        "incidents": None,
        "incidents_note": "tenant incident data needs an enterprise session",
    }


def _geo_point(
    lat: Any, lng: Any, country: Any, severity: str,
    label: str, source: str, ts: str,
) -> dict[str, Any] | None:
    """Return a validated geo point, or None when coords are unusable.

    Fail closed: non-numeric or out-of-range coordinates never become
    pins (an invented pin is worse than an empty map).
    """
    try:
        flat, flng = float(lat), float(lng)
    except (TypeError, ValueError):
        return None
    if not (-90.0 <= flat <= 90.0 and -180.0 <= flng <= 180.0):
        return None
    place = str(country or "").strip()
    if not place:
        return None
    return {
        "lat": flat,
        "lng": flng,
        "country": place,
        "severity": severity,
        "label": label,
        "source": source,
        "ts": ts,
    }


@router.get("/threat-geo", dependencies=[Depends(require_dashboard_key)])
def console_threat_geo(
    limit: int = Query(default=200, ge=1, le=500),
) -> dict[str, Any]:
    """Geo-plottable threat points for the console world map.

    A point is emitted only when the stored row carries real numeric
    ``lat``/``lng`` plus a country label. Gateway decisions and audit
    rows currently store no origin geo and no external feed is
    configured, so this honestly returns an empty list with
    ``geo_available=false`` and a reason until a geo-bearing source
    exists — never invented pins.
    """
    points: list[dict[str, Any]] = []
    for adapter in feeds.list_adapters(kind="external"):
        if not adapter.configured:
            continue
        try:
            indicators = adapter.indicators(limit=limit)
        except Exception:
            continue
        for ind in indicators:
            point = _geo_point(
                ind.get("lat"), ind.get("lng"), ind.get("country", ""),
                str(ind.get("severity", "info")),
                str(ind.get("value", ind.get("id", "indicator"))),
                f"feed:{adapter.name}",
                str(ind.get("first_seen", "")),
            )
            if point is not None:
                points.append(point)
    decisions, _total = list_decisions(limit=limit)
    for row in decisions:
        point = _geo_point(
            row.get("lat"), row.get("lng"), row.get("country", ""),
            _band(float(row.get("risk_score", 0.0) or 0.0)),
            f"{row.get('decision', '')} {row.get('tool_call', 'call')}",
            "local-gateway",
            str(row.get("created_at", "")),
        )
        if point is not None:
            points.append(point)
    points = points[:limit]
    return {
        "points": points,
        "geo_available": len(points) > 0,
        "reason": None
        if points
        else (
            "No geo-bearing source: gateway decisions store no origin "
            "coordinates and no external feed is configured."
        ),
    }


@router.get("/intel-status", dependencies=[Depends(require_dashboard_key)])
def console_intel_status() -> dict[str, Any]:
    """Declare what intel is local vs unavailable (never imply feeds)."""
    local = feeds.get_adapter("local") or feeds.LocalIntelAdapter()
    externals = feeds.list_adapters(kind="external")
    configured = [adapter for adapter in externals if adapter.configured]
    notes = [
        str(adapter.status().get("note", ""))
        for adapter in externals
        if not adapter.configured
    ]
    return {
        "local": local.status(),
        "external": {
            "configured": len(configured) > 0,
            "feeds": [adapter.name for adapter in configured],
            "note": notes[0]
            if notes
            else "No external threat feed is configured.",
        },
    }
