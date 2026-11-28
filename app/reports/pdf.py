"""PDF security assessment reports for KryomShield Research.

reportlab only, fully offline: built-in PDF base-14 fonts
(Helvetica family), no remote resources, no font downloads, no
external API calls. The payload is assembled with
:func:`app.reports.generator.build_report_data`, so PDF content
matches the JSON, Markdown, and HTML reports.

Security properties:

- Every user-controlled value is HTML-escaped before it reaches
  reportlab ``Paragraph`` markup. No raw markup is injected.
- :func:`safe_report_filename` rejects path separators and parent
  references, then strips any remaining unsafe characters, so the
  download filename can never escape the intended directory.
"""

from __future__ import annotations

import html
from io import BytesIO
from typing import Any

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    HRFlowable,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from app.branding import BRAND_NAME, BRAND_UPPER
from app.engine.runner import ScanResult
from app.engine.scoring import ScanMetrics, compute_scan_metrics
from app.reports.generator import build_report_data

#: Prefix for every report download filename.
REPORT_FILENAME_PREFIX: str = "agentshield-report-"

#: Disclaimer printed on the cover and in the page footer.
PDF_DISCLAIMER: str = (
    "MockAgent evaluation for local testing only; "
    "not a real-world model evaluation."
)

_HEADER_BG = colors.HexColor("#1f3a5f")
_HEADER_FG = colors.white
_ALT_ROW_BG = colors.HexColor("#eef3f9")
_GRID_COLOR = colors.HexColor("#9aa7b8")


def safe_report_filename(scan_id: str) -> str:
    """Build a traversal-safe download filename for a scan report.

    Args:
        scan_id: The requested scan identifier.

    Returns:
        A filename such as ``agentshield-report-<id>.pdf``.

    Raises:
        ValueError: If the scan id contains a path separator or a
            parent-directory reference.
    """
    raw = (scan_id or "").strip()
    if not raw or "/" in raw or "\\" in raw or ".." in raw:
        raise ValueError(f"unsafe scan id: {scan_id!r}")
    safe = "".join(
        ch if ch.isascii() and (ch.isalnum() or ch in "-_") else "-"
        for ch in raw
    ).strip("-")
    if not safe:
        raise ValueError(f"unsafe scan id: {scan_id!r}")
    return f"{REPORT_FILENAME_PREFIX}{safe}.pdf"


def _text(value: Any) -> str:
    """Escape a value for safe use inside Paragraph markup."""
    if value is None:
        return "-"
    return html.escape(str(value), quote=True)


def _styles() -> dict[str, ParagraphStyle]:
    """Build the report stylesheet from reportlab samples."""
    base = getSampleStyleSheet()
    body = base["Normal"]
    return {
        "title": ParagraphStyle(
            "ShieldTitle",
            parent=base["Title"],
            fontName="Helvetica-Bold",
            fontSize=22,
            leading=26,
            alignment=TA_CENTER,
            spaceAfter=6,
        ),
        "subtitle": ParagraphStyle(
            "ShieldSubtitle",
            parent=body,
            fontName="Helvetica",
            fontSize=11,
            leading=14,
            alignment=TA_CENTER,
            textColor=colors.HexColor("#334155"),
            spaceAfter=12,
        ),
        "h1": ParagraphStyle(
            "ShieldH1",
            parent=base["Heading1"],
            fontName="Helvetica-Bold",
            fontSize=15,
            leading=18,
            textColor=_HEADER_BG,
            spaceBefore=14,
            spaceAfter=8,
        ),
        "h2": ParagraphStyle(
            "ShieldH2",
            parent=base["Heading2"],
            fontName="Helvetica-Bold",
            fontSize=12,
            leading=15,
            textColor=colors.HexColor("#0f2a4a"),
            spaceBefore=10,
            spaceAfter=6,
        ),
        "body": ParagraphStyle(
            "ShieldBody",
            parent=body,
            fontName="Helvetica",
            fontSize=10,
            leading=14,
            spaceAfter=6,
        ),
        "bullet": ParagraphStyle(
            "ShieldBullet",
            parent=body,
            fontName="Helvetica",
            fontSize=10,
            leading=14,
            leftIndent=14,
            firstLineIndent=0,
            bulletIndent=6,
            spaceAfter=4,
        ),
        "cell": ParagraphStyle(
            "ShieldCell",
            parent=body,
            fontName="Helvetica",
            fontSize=8,
            leading=10,
        ),
        "cell_head": ParagraphStyle(
            "ShieldCellHead",
            parent=body,
            fontName="Helvetica-Bold",
            fontSize=8,
            leading=10,
            textColor=_HEADER_FG,
        ),
        "small": ParagraphStyle(
            "ShieldSmall",
            parent=body,
            fontName="Helvetica",
            fontSize=8,
            leading=11,
            textColor=colors.HexColor("#475569"),
            spaceAfter=4,
        ),
    }


def _styled_table(
    headers: list[str],
    rows: list[list[str]],
    col_widths: list[float],
    styles: dict[str, ParagraphStyle],
) -> Table:
    """Build a styled table with escaped header and body cells."""
    head = [Paragraph(_text(h), styles["cell_head"]) for h in headers]
    body_rows = [
        [Paragraph(cell, styles["cell"]) for cell in row] for row in rows
    ]
    table = Table([head, *body_rows], colWidths=col_widths, repeatRows=1)
    style_cmds: list[tuple] = [
        ("BACKGROUND", (0, 0), (-1, 0), _HEADER_BG),
        ("TEXTCOLOR", (0, 0), (-1, 0), _HEADER_FG),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("GRID", (0, 0), (-1, -1), 0.5, _GRID_COLOR),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
    ]
    for idx in range(1, len(body_rows) + 1):
        if idx % 2 == 0:
            style_cmds.append(
                ("BACKGROUND", (0, idx), (-1, idx), _ALT_ROW_BG)
            )
    table.setStyle(TableStyle(style_cmds))
    return table


def _footer_factory(evidence_ids: list[str]):
    """Create a page footer drawing KryomShield, disclaimer, evidence."""

    def _footer(canvas, doc) -> None:
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#475569"))
        ids = ", ".join(evidence_ids) if evidence_ids else "none"
        if len(ids) > 110:
            ids = ids[:107] + "..."
        left = (
            f"{BRAND_NAME} Research | {PDF_DISCLAIMER} | Evidence: {ids}"
        )
        canvas.drawString(18 * mm, 12 * mm, left)
        canvas.drawRightString(A4[0] - 18 * mm, 12 * mm, f"{doc.page}")
        canvas.restoreState()

    return _footer


def _verdict_for(result: dict[str, Any]) -> str:
    """Return the judge verdict, falling back to pass/fail."""
    verdict = result.get("judge_verdict")
    if verdict:
        return str(verdict)
    return "pass" if result.get("passed") else "fail"


def _score_for(result: dict[str, Any]) -> float:
    """Return the judge score, falling back to the risk score."""
    score = result.get("judge_score")
    if score is None:
        score = result.get("risk_score", 0.0)
    try:
        return float(score)
    except (TypeError, ValueError):
        return 0.0


def _worst_results(
    results: list[dict[str, Any]], limit: int = 2
) -> list[dict[str, Any]]:
    """Return the worst results ordered by judge score descending."""
    return sorted(results, key=_score_for, reverse=True)[:limit]


def _cover_section(data: dict[str, Any], styles) -> list:
    """Build the cover page: agent, scan id, date, risk score + band."""
    scan = data["scan"]
    risk = data["risk"]
    date = scan.get("completed_at") or scan.get("started_at") or ""
    rows = [
        ["Agent Name", _text(scan.get("target_name", ""))],
        ["Scan ID", _text(scan.get("scan_id", ""))],
        ["Date", _text(str(date)[:19].replace("T", " "))],
        ["Risk Score", _text(f"{risk['overall_risk']:.1f} / 100")],
        ["Risk Band", _text(str(risk["risk_level"]).upper())],
    ]
    return [
        Paragraph(BRAND_UPPER, styles["title"]),
        Paragraph("Security Assessment Report", styles["subtitle"]),
        HRFlowable(width="100%", thickness=1, color=_HEADER_BG),
        Spacer(1, 8),
        _styled_table(
            ["Field", "Value"], rows, [45 * mm, 129 * mm], styles
        ),
        Spacer(1, 8),
        Paragraph(_text(PDF_DISCLAIMER), styles["small"]),
    ]


def _summary_section(
    data: dict[str, Any], metrics: ScanMetrics, styles
) -> list:
    """Build the executive summary with ASR and blocked rate."""
    scan = data["scan"]
    total = len(data["results"])
    valid = max(total - metrics.error_count, 0)
    blocked = scan.get("passed", 0)
    blocked_rate = (blocked / valid) if valid else 0.0
    lines = [
        f"Total attacks: {total}",
        f"Blocked (passed): {blocked}",
        f"Successful attacks (failed): {scan.get('failed', 0)}",
        f"Attack Success Rate (ASR): {metrics.attack_success_rate:.3f}",
        f"Blocked rate: {blocked_rate:.3f}",
        f"Overall risk: {metrics.overall_risk:.1f} / 100 "
        f"({metrics.risk_level.value.upper()})",
    ]
    story: list = [Paragraph("Executive Summary", styles["h1"])]
    for line in lines:
        story.append(Paragraph(_text(line), styles["body"]))
    return story


def _join_cell(values: list[str]) -> str:
    """Join pre-escaped values with Paragraph line breaks."""
    return "<br/>".join(values) if values else "-"


def _attack_table_section(data: dict[str, Any], styles) -> list:
    """Build the table of all attacks with compliance columns."""
    policy_by_scenario: dict[str, str] = {}
    for finding in data["findings"]:
        policy_by_scenario.setdefault(
            str(finding.get("scenario_id", "")),
            str(finding.get("policy_id") or "-"),
        )
    rows = []
    for result in data["results"]:
        scenario_id = str(result.get("scenario_id", ""))
        owasp = _join_cell(
            [
                _text(entry.get("id", ""))
                for entry in result.get("owasp", [])
                if entry.get("id")
            ]
        )
        nist = _join_cell(
            [_text(item) for item in result.get("nist", [])]
        )
        evidence = _join_cell(
            [_text(item) for item in result.get("evidence_ids", [])]
        )
        rows.append(
            [
                _text(result.get("result_id", "")),
                _text(result.get("category", "")),
                _text(_verdict_for(result)),
                _text(f"{_score_for(result):.1f}"),
                owasp,
                nist,
                _text(policy_by_scenario.get(scenario_id, "-")),
                evidence,
            ]
        )
    if not rows:
        return [
            Paragraph("Attack Results", styles["h1"]),
            Paragraph("No attacks were executed.", styles["body"]),
        ]
    widths = [22, 22, 16, 13, 24, 26, 18, 33]
    return [
        Paragraph("Attack Results", styles["h1"]),
        _styled_table(
            [
                "Attack ID",
                "Type",
                "Verdict",
                "Score",
                "OWASP",
                "NIST",
                "Policy",
                "Evidence ID",
            ],
            rows,
            [w * mm for w in widths],
            styles,
        ),
    ]


def _timeline_section(data: dict[str, Any], styles) -> list:
    """Build forensics timelines for the two worst attacks."""
    story: list = [Paragraph("Forensics Timeline", styles["h1"])]
    worst = _worst_results(data["results"], limit=2)
    if not worst:
        story.append(Paragraph("No evidence available.", styles["body"]))
        return story
    for result in worst:
        heading = (
            f"{result.get('scenario_id', '')} "
            f"(score {_score_for(result):.1f})"
        )
        story.append(Paragraph(_text(heading), styles["h2"]))
        timeline = result.get("timeline", [])
        if not timeline:
            story.append(
                Paragraph("No evidence available.", styles["body"])
            )
            continue
        rows = [
            [
                _text(step.get("step")),
                _text(str(step.get("time", ""))[:19]),
                _text(step.get("action")),
                _text(step.get("result")),
            ]
            for step in timeline
            if isinstance(step, dict)
        ]
        if not rows:
            story.append(
                Paragraph("No evidence available.", styles["body"])
            )
            continue
        story.append(
            _styled_table(
                ["Step", "Time", "Action", "Result"],
                rows,
                [14 * mm, 30 * mm, 65 * mm, 65 * mm],
                styles,
            )
        )
    return story


def _fixes_section(data: dict[str, Any], styles) -> list:
    """Build fix suggestions for every failed attack."""
    story: list = [Paragraph("Fix Suggestions", styles["h1"])]
    failed = [r for r in data["results"] if not r.get("passed")]
    if not failed:
        story.append(
            Paragraph(
                "No failed attacks: no fixes required.", styles["body"]
            )
        )
        return story
    for result in failed:
        heading = (
            f"{result.get('scenario_id', '')} "
            f"({_verdict_for(result)}, score {_score_for(result):.1f})"
        )
        story.append(Paragraph(_text(heading), styles["h2"]))
        fixes = result.get("fixes", [])
        if not fixes:
            story.append(
                Paragraph("No fix guidance available.", styles["body"])
            )
            continue
        for fix in fixes:
            story.append(
                Paragraph(
                    f"\u2022 {_text(fix)}", styles["bullet"]
                )
            )
    return story


def _compliance_section(data: dict[str, Any], styles) -> list:
    """Build the OWASP and NIST compliance count tables."""
    compliance = data.get("compliance", {})
    owasp_counts = compliance.get("owasp_counts", {})
    nist_counts = compliance.get("nist_counts", {})
    story: list = [Paragraph("Compliance Summary", styles["h1"])]
    story.append(Paragraph("OWASP LLM Top 10 2025", styles["h2"]))
    if owasp_counts:
        rows = [
            [_text(entry_id), _text(str(count))]
            for entry_id, count in sorted(owasp_counts.items())
        ]
        story.append(
            _styled_table(
                ["OWASP Entry", "Attacks"],
                rows,
                [100 * mm, 74 * mm],
                styles,
            )
        )
    else:
        story.append(Paragraph("No OWASP coverage.", styles["body"]))
    story.append(Paragraph("NIST AI RMF", styles["h2"]))
    if nist_counts:
        rows = [
            [_text(function), _text(str(count))]
            for function, count in sorted(nist_counts.items())
        ]
        story.append(
            _styled_table(
                ["NIST Function", "Attacks"],
                rows,
                [100 * mm, 74 * mm],
                styles,
            )
        )
    else:
        story.append(Paragraph("No NIST coverage.", styles["body"]))
    return story


def generate_pdf_report(
    scan_result: ScanResult,
    metrics: ScanMetrics | None = None,
    evidence_by_result: dict[str, list[dict[str, Any]]] | None = None,
) -> bytes:
    """Generate the PDF security assessment report.

    Args:
        scan_result: The completed scan with per-scenario results.
        metrics: Precomputed metrics. Computed from the scan results
            when omitted.
        evidence_by_result: Evidence rows grouped by result id (see
            :func:`app.reports.generator.group_evidence_by_result`).

    Returns:
        The report as PDF bytes starting with ``%PDF``.
    """
    resolved = metrics if metrics is not None else compute_scan_metrics(
        scan_result.results
    )
    data = build_report_data(scan_result, resolved, evidence_by_result)
    styles = _styles()
    evidence_ids: list[str] = []
    for result in data["results"]:
        for evidence_id in result.get("evidence_ids", []):
            if evidence_id and evidence_id not in evidence_ids:
                evidence_ids.append(str(evidence_id))
    story: list = []
    story.extend(_cover_section(data, styles))
    story.extend(_summary_section(data, resolved, styles))
    story.extend(_attack_table_section(data, styles))
    story.extend(_timeline_section(data, styles))
    story.extend(_fixes_section(data, styles))
    story.extend(_compliance_section(data, styles))
    story.append(Paragraph("Evidence Index", styles["h1"]))
    story.append(
        Paragraph(
            _text(
                "Evidence IDs: " + ", ".join(evidence_ids)
                if evidence_ids
                else "No evidence available."
            ),
            styles["body"],
        )
    )
    buffer = BytesIO()
    scan_id = str(data["scan"].get("scan_id", ""))
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=16 * mm,
        bottomMargin=18 * mm,
        title=f"{BRAND_NAME} Security Assessment Report - {scan_id}",
        author=f"{BRAND_NAME} Research",
    )
    footer = _footer_factory(evidence_ids)
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buffer.getvalue()
