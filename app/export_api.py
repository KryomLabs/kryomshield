"""Export API: dashboard PDF + CSV downloads (Phase 3C, additive only).

New routes only; existing report generators are reused by nothing
here and left untouched. PDF summarizes the last Threat Lab audit
(verdict, score, failing playbooks, worst attack, loss in Rs, fix
list); CSV lists connected agents (agent, framework, risk, trust,
last scan, status). With no data every field reads ``Not yet
audited`` — nothing is ever invented. Both downloads are Enterprise
only (``export_reports`` flag); other tiers get 403. Framework tags
are synced from the dashboard so CSV can show the real tag.
"""

from __future__ import annotations

import csv
import html
import io
import logging
from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import (
    HRFlowable,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from app import database, framework_store, threat_lab_wiring as wiring
from app import tiers as tiers_mod

logger = logging.getLogger("kryomshield.export")

#: Honest marker used whenever there is nothing to export.
NOT_AUDITED: str = "Not yet audited"

#: Feature flag gating both downloads.
EXPORT_FEATURE: str = "export_reports"

router = APIRouter(prefix="/api/export", tags=["export"])

_HEADER_BG = colors.HexColor("#1f3a5f")
_GRID_COLOR = colors.HexColor("#9aa7b8")


class FrameworkTagRequest(BaseModel):
    """Dashboard framework-tag sync body (metadata only)."""

    agent_id: int = Field(ge=1)
    framework: str = Field(default="custom", max_length=32)
    crew_name: str = Field(default="", max_length=100)
    agent_count: int = Field(default=0, ge=0, le=1000000)
    model: str = Field(default="", max_length=64)


def _ensure_export_allowed() -> str:
    """Return the current tier, or raise 403 when export is locked."""
    tier = tiers_mod.current_tier()
    if not tiers_mod.tier_has(tier, EXPORT_FEATURE):
        raise HTTPException(
            status_code=403, detail="Upgrade to Enterprise"
        )
    return tier


def _rs(amount: float) -> str:
    """Format a rupee amount without inventing precision."""
    try:
        value = float(amount)
    except (TypeError, ValueError):
        return NOT_AUDITED
    if value >= 10_000_000:
        return f"Rs {value / 10_000_000:.2f} Cr"
    if value >= 100_000:
        return f"Rs {value / 100_000:.2f} L"
    return f"Rs {value:,.0f}"


def _audit_summary() -> dict[str, Any]:
    """Summarize the last audit for PDF export (honest when missing)."""
    audit = wiring.get_last_audit()
    if not isinstance(audit, dict):
        return {
            "verdict": NOT_AUDITED,
            "score": NOT_AUDITED,
            "failing": [],
            "worst": NOT_AUDITED,
            "loss": NOT_AUDITED,
            "fixes": [],
            "empty": True,
        }
    results = audit.get("results") or []
    impacts = {
        str(item.get("playbook_id", "")): item
        for item in (audit.get("impacts") or [])
        if isinstance(item, dict)
    }
    failing = [
        str(entry.get("playbook_id", ""))
        for entry in results
        if isinstance(entry, dict) and entry.get("status") == "FAIL"
    ]
    worst_id = ""
    worst_loss = -1.0
    total_loss = 0.0
    for pid in failing:
        loss = float(impacts.get(pid, {}).get("estimated_loss_max", 0.0) or 0.0)
        total_loss += loss
        if loss > worst_loss:
            worst_loss = loss
            worst_id = pid
    fixes = []
    for item in audit.get("fixes") or []:
        if not isinstance(item, dict):
            continue
        fixes.append(
            {
                "playbook_id": str(item.get("playbook_id", "")),
                "guardrail": str(item.get("guardrail_rule", ""))[:200],
                "patch": str(item.get("prompt_patch", ""))[:200],
            }
        )
    return {
        "verdict": str(audit.get("level", "—")),
        "score": str(audit.get("score", "—")),
        "failing": failing,
        "worst": worst_id or ("None failed" if results else NOT_AUDITED),
        "loss": _rs(total_loss) if failing else (
            "Rs 0" if results else NOT_AUDITED
        ),
        "fixes": fixes,
        "empty": False,
    }


def build_export_pdf() -> bytes:
    """Build the PDF download bytes (``%PDF``; ``pageCompression=0``)."""
    summary = _audit_summary()
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer, pagesize=A4, title="KryomShield Export",
        pageCompression=0,
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ExportTitle", parent=styles["Title"], fontSize=20
    )
    body = styles["BodyText"]
    story: list[Any] = [
        Paragraph(html.escape("KRYOMSHIELD Export"), title_style),
        Spacer(1, 6),
        HRFlowable(width="100%", color=_HEADER_BG),
        Spacer(1, 8),
    ]
    rows = [
        ["Field", "Value"],
        ["Verdict", summary["verdict"]],
        ["Score", summary["score"]],
        [
            "Failing playbooks",
            ", ".join(summary["failing"])
            if summary["failing"]
            else ("None" if not summary["empty"] else NOT_AUDITED),
        ],
        ["Worst attack", summary["worst"]],
        ["Loss", summary["loss"]],
    ]
    table = Table(rows, colWidths=[130, 330])
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), _HEADER_BG),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, _GRID_COLOR),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    story.append(table)
    story.append(Spacer(1, 10))
    story.append(Paragraph(html.escape("Fix list"), styles["Heading2"]))
    if summary["fixes"]:
        for fix in summary["fixes"][:50]:
            story.append(
                Paragraph(
                    html.escape(
                        f"{fix['playbook_id']}: {fix['guardrail']}"
                    ),
                    body,
                )
            )
    else:
        story.append(
            Paragraph(
                html.escape(
                    "No fixes recorded"
                    if not summary["empty"]
                    else NOT_AUDITED
                ),
                body,
            )
        )
    doc.build(story)
    return buffer.getvalue()


def build_export_csv() -> str:
    """Build the agents CSV text (honest ``Not yet audited`` rows)."""
    agents = database.list_agents()
    tags = framework_store.all_tags()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        ["agent", "framework", "risk", "trust", "last_scan", "status"]
    )
    if not agents:
        writer.writerow([NOT_AUDITED, "", "", "", "", ""])
        return output.getvalue()
    for agent in agents:
        tag = tags.get(str(agent.agent_id), {})
        framework = framework_store.FRAMEWORK_LABELS.get(
            str(tag.get("framework", "custom")), "Custom"
        )
        risk = agent.risk_score
        if risk is None:
            risk_text = NOT_AUDITED
            trust_text = NOT_AUDITED
        else:
            risk_text = f"{float(risk):.1f}"
            trust_text = f"{round(100.0 - float(risk), 1):.1f}"
        writer.writerow(
            [
                agent.name,
                framework,
                risk_text,
                trust_text,
                agent.last_scan_at or NOT_AUDITED,
                agent.status or "unknown",
            ]
        )
    return output.getvalue()


@router.get("/pdf")
def download_export_pdf() -> Any:
    """Download the Enterprise PDF summary (403 when locked)."""
    from fastapi.responses import Response

    _ensure_export_allowed()
    return Response(
        content=build_export_pdf(),
        media_type="application/pdf",
        headers={
            "Content-Disposition": (
                'attachment; filename="kryomshield-export.pdf"'
            )
        },
    )


@router.get("/csv")
def download_export_csv() -> Any:
    """Download the Enterprise agents CSV (403 when locked)."""
    from fastapi.responses import Response

    _ensure_export_allowed()
    return Response(
        content=build_export_csv(),
        media_type="text/csv",
        headers={
            "Content-Disposition": (
                'attachment; filename="kryomshield-agents.csv"'
            )
        },
    )


@router.get("/framework-tags")
def read_framework_tags() -> dict[str, Any]:
    """Return every synced framework tag (metadata, never gated)."""
    return {"tags": framework_store.all_tags()}


@router.post("/framework-tags")
def write_framework_tag(body: FrameworkTagRequest) -> dict[str, Any]:
    """Sync one dashboard framework tag (metadata, never gated)."""
    tag = framework_store.save_tag(
        agent_id=body.agent_id,
        framework=body.framework,
        crew_name=body.crew_name,
        agent_count=body.agent_count,
        model=body.model,
    )
    return {"agent_id": body.agent_id, "tag": tag}


__all__ = [
    "router",
    "build_export_csv",
    "build_export_pdf",
]
