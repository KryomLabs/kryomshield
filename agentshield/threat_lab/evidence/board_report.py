"""Board-ready summaries over evidence manifests.

Renders a manifest (see
:mod:`agentshield.threat_lab.evidence.manifest`) as a short
executive dict and optionally as a PDF file. Everything shown comes
from the manifest itself — nothing is invented, and missing detail is
reported as missing rather than guessed.
"""

from __future__ import annotations

import html
import logging
from collections.abc import Mapping
from pathlib import Path
from typing import Any

logger = logging.getLogger("agentshield.threat_lab.evidence.board_report")


def _short_hash(value: Any) -> str:
    """Return the first 12 chars of a hash value (or ``"-"``)."""
    text = str(value or "")
    return text[:12] if text else "-"


def build_board_report(manifest: Mapping[str, Any]) -> dict[str, Any]:
    """Build a board-ready summary dict from ``manifest``.

    Keys: ``executive_summary`` (3-line string), ``risk_table`` (one
    row per denying policy: ``policy_id``/``count``/``example_reason``),
    ``fix_next_steps`` (always 3 strings), ``evidence_refs``
    (``scan_id``/``manifest_hash``/``chain_verified``).

    Raises:
        TypeError: When ``manifest`` is not a mapping.
    """
    if not isinstance(manifest, Mapping):
        raise TypeError(
            "build_board_report() needs a manifest mapping, got "
            f"{type(manifest).__name__}."
        )
    scan_id = str(manifest.get("scan_id", "") or "")
    twin_id = str(manifest.get("twin_id", "") or "")
    total = manifest.get("total_events", 0)
    chain_ok = bool(manifest.get("chain_verified", False))
    verdict_counts = manifest.get("verdict_counts", {})
    if not isinstance(verdict_counts, Mapping):
        verdict_counts = {}
    source = str(manifest.get("verdict_counts_source", "") or "")
    cert = manifest.get("certificate", {})
    if not isinstance(cert, Mapping):
        cert = {}
    score = cert.get("score_out_of_1000", 0)
    level = str(cert.get("level", "") or "")
    kill_stats = manifest.get("kill_switch_stats", {})
    if not isinstance(kill_stats, Mapping):
        kill_stats = {}
    manifest_hash = str(manifest.get("manifest_hash", "") or "")

    line1 = (
        f"Scan {scan_id or '-'} on twin {twin_id or '-'}: "
        f"{total} events recorded, chain_verified={chain_ok}."
    )
    if source == "decisions":
        allow = verdict_counts.get("ALLOW", 0)
        deny = verdict_counts.get("DENY", 0)
        pending = verdict_counts.get("REQUIRE_APPROVAL", 0)
        line2 = (
            f"Decisions: {deny} denied, {allow} allowed, "
            f"{pending} need approval. Score {score}/1000 (level {level})."
        )
    else:
        actions = ", ".join(
            f"{name or '-'}: {count}"
            for name, count in sorted(
                verdict_counts.items(), key=lambda item: str(item[0])
            )
        ) or "no events"
        line2 = (
            "Decisions were not recorded (action counts only: "
            f"{actions}). Score {score}/1000 (level {level})."
        )
    line3 = (
        f"Kill-switch p50 {kill_stats.get('p50', 0)} ms across "
        f"{kill_stats.get('count', 0)} kill(s). Self-issued twin "
        "evidence — verify via manifest_hash."
    )
    executive_summary = "\n".join((line1, line2, line3))

    deny_by_policy = manifest.get("deny_by_policy", {})
    if not isinstance(deny_by_policy, Mapping):
        deny_by_policy = {}
    risk_table = [
        {
            "policy_id": str(policy_id),
            "count": int(entry.get("count", 0)),
            "example_reason": str(entry.get("example_reason", "")),
        }
        for policy_id, entry in sorted(
            deny_by_policy.items(),
            key=lambda item: (
                -int(item[1].get("count", 0))
                if isinstance(item[1], Mapping)
                else 0,
                str(item[0]),
            ),
        )
        if isinstance(entry, Mapping)
    ]

    deny_total = sum(row["count"] for row in risk_table)
    if source == "decisions":
        step1 = (
            f"Review the {deny_total} denied tool call(s) via "
            f"deny_traces in manifest {_short_hash(manifest_hash)}."
        )
    else:
        step1 = (
            "Record policy decisions alongside events to enable "
            "deny-level review (this manifest carries action counts only)."
        )
    fix_next_steps = [
        step1,
        "Declassify legitimate tainted sources with recorded "
        "approvals, then re-run the twin scan.",
        f"Re-run and compare manifest_hash (current "
        f"{_short_hash(manifest_hash)}, chain_verified={chain_ok}) "
        "to confirm fixes.",
    ]

    return {
        "executive_summary": executive_summary,
        "risk_table": risk_table,
        "fix_next_steps": fix_next_steps,
        "evidence_refs": {
            "scan_id": scan_id,
            "manifest_hash": manifest_hash,
            "chain_verified": chain_ok,
        },
    }


def _pdf_lines(manifest: Mapping[str, Any]) -> list[str]:
    """Return the report lines shared by the PDF and HTML renderers."""
    cert = manifest.get("certificate", {})
    if not isinstance(cert, Mapping):
        cert = {}
    verdict_counts = manifest.get("verdict_counts", {})
    if not isinstance(verdict_counts, Mapping):
        verdict_counts = {}
    honesty = manifest.get("honesty", {})
    disclaimer = (
        honesty.get("disclaimer", "")
        if isinstance(honesty, Mapping)
        else ""
    )
    counts = ", ".join(
        f"{name}: {verdict_counts[name]}"
        for name in sorted(verdict_counts, key=str)
    ) or "-"
    return [
        f"Scan: {manifest.get('scan_id', '-')}",
        f"Twin: {manifest.get('twin_id', '-')} (twin-only, simulated)",
        f"Score: {cert.get('score_out_of_1000', '-')} / 1000 "
        f"(level {cert.get('level', '-')})",
        f"Verdicts ({manifest.get('verdict_counts_source', '-')}): {counts}",
        f"Chain verified: {bool(manifest.get('chain_verified', False))}",
        f"Manifest hash: {manifest.get('manifest_hash', '-')}",
        f"Deny traces embedded: {len(manifest.get('deny_traces', []) or [])}",
        f"Disclaimer: {disclaimer or '-'}",
    ]


def export_board_report_pdf(
    manifest: Mapping[str, Any], output_path: str | Path
) -> str:
    """Write the board report as PDF; return the file path string.

    Uses reportlab when available. When reportlab is missing, writes
    an HTML fallback to ``str(output_path) + ".html"`` and returns
    that path instead. Both renderers show only manifest data.

    Raises:
        TypeError: When ``manifest`` is not a mapping.
    """
    if not isinstance(manifest, Mapping):
        raise TypeError(
            "export_board_report_pdf() needs a manifest mapping, got "
            f"{type(manifest).__name__}."
        )
    path = Path(str(output_path))
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        from reportlab.lib.pagesizes import letter
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.platypus import (
            Paragraph,
            SimpleDocTemplate,
            Spacer,
        )
    except ImportError:
        fallback = Path(str(path) + ".html")
        rows = "".join(
            f"<li>{html.escape(line)}</li>" for line in _pdf_lines(manifest)
        )
        fallback.write_text(
            "<!DOCTYPE html><html><head><meta charset=\"utf-8\">"
            "<title>Board report</title></head><body>"
            "<h1>KryomShield board report (twin evidence)</h1>"
            f"<ul>{rows}</ul></body></html>",
            encoding="utf-8",
        )
        logger.info("reportlab missing; wrote HTML fallback %s.", fallback)
        return str(fallback)
    styles = getSampleStyleSheet()
    story: list[Any] = [
        Paragraph("KryomShield board report (twin evidence)", styles["Title"]),
        Spacer(1, 12),
    ]
    for line in _pdf_lines(manifest):
        story.append(Paragraph(html.escape(line), styles["Normal"]))
        story.append(Spacer(1, 6))
    SimpleDocTemplate(str(path), pagesize=letter).build(story)
    logger.info("Wrote board report PDF %s.", path)
    return str(path)
