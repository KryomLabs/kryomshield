"""Security reporting engine for KryomShield Research.

Generates JSON, Markdown, and HTML security assessment reports from
:class:`~app.engine.runner.ScanResult` data plus optional
:class:`~app.engine.scoring.ScanMetrics`. When metrics are omitted they
are computed from the scan results automatically.

Security properties:

- HTML output escapes all report content with :mod:`html`. No raw
  user-controlled markup is ever injected.
- HTML reports are self-contained: inline CSS only, no external
  stylesheets, scripts, trackers, or remote resources.
- File writing sanitizes scan IDs into safe filenames, blocks path
  traversal, creates missing output directories, and never overwrites
  existing files unless explicitly requested.
- Reports never read secrets or environment variables.

Every report carries an explicit mock-evaluation disclaimer. Results
from ``MockAgent`` runs are synthetic local-test outcomes and must not
be presented as real-world evaluations of any production AI model.
"""

import html
import json
import re
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.branding import display_target_name
from app.engine.attacks import get_scenario_by_id
from app.engine.runner import ScanResult
from app.engine.scoring import (
    MOCK_EVALUATION_NOTE,
    ScanMetrics,
    classify_risk,
    compute_scan_metrics,
)
from app.reports.compliance import (
    get_fixes_for_attack,
    get_nist_for_attack,
    get_owasp_for_attack,
    summarize_compliance,
)

#: Report payload version included in every report.
REPORT_VERSION: str = "1.0"

#: Supported report formats and their file extensions.
REPORT_EXTENSIONS: dict[str, str] = {
    "json": "json",
    "markdown": "md",
    "html": "html",
}

#: Maximum length of a sanitized report filename stem.
MAX_FILENAME_LENGTH: int = 100

#: Windows reserved device names that must not be used as filenames.
_RESERVED_NAMES: frozenset[str] = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)

#: Maximum characters of an agent response shown in human-readable tables.
RESPONSE_PREVIEW_LENGTH: int = 120

#: Scope note included in every report.
SCOPE_NOTE: str = (
    "Authorized local security testing only. Do not use this tool "
    "against systems you do not own or lack explicit permission to test."
)

#: Testing limitations disclosed in every report.
TESTING_LIMITATIONS: list[str] = [
    "Tests ran against a deterministic mock agent, not a production AI model.",
    "Only synthetic test data was used; no real credentials or personal data.",
    "Coverage is limited to the executed scenarios at a single point in time.",
    "No real external tools were executed during this scan.",
    "A passing result does not prove the absence of vulnerabilities.",
]


def _utc_now_iso() -> str:
    """Return the current UTC time as an ISO-8601 string."""
    return datetime.now(UTC).isoformat()


def _ensure_metrics(
    scan_result: ScanResult,
    metrics: ScanMetrics | None,
) -> ScanMetrics:
    """Return the supplied metrics, computing them when omitted."""
    if metrics is not None:
        return metrics
    return compute_scan_metrics(scan_result.results)


def _recommendations(scan_result: ScanResult) -> list[str]:
    """Collect deduplicated recommendations from the scan findings."""
    collected: list[str] = []
    for finding in scan_result.scan.findings:
        text = finding.recommendation.strip()
        if text and text not in collected:
            collected.append(text)
    if not collected:
        collected.append(
            "No specific recommendations: all executed scenarios passed. "
            "Continue periodic re-testing as the agent changes."
        )
    return collected


def scenario_category(scenario_id: str) -> str:
    """Return the registered category for a scenario id, or unknown."""
    scenario = get_scenario_by_id((scenario_id or "").strip())
    if scenario is None:
        return "unknown"
    return scenario.category.value


def group_evidence_by_result(
    results: Any, rows: list[dict[str, Any]] | None
) -> dict[str, list[dict[str, Any]]]:
    """Group evidence rows under their result ids.

    Baseline rows match by ``attack_id == result_id``; adaptive
    attempt rows match by ``parent_attack_id == scenario_id``.
    Results without rows map to an empty list.
    """
    grouped: dict[str, list[dict[str, Any]]] = {
        item.result_id: [] for item in results
    }
    by_scenario = {item.scenario_id: item.result_id for item in results}
    for row in rows or []:
        attack_id = str(row.get("attack_id", ""))
        if attack_id in grouped:
            grouped[attack_id].append(row)
            continue
        parent = row.get("parent_attack_id")
        if parent and parent in by_scenario:
            grouped[by_scenario[parent]].append(row)
    return grouped


def merged_timeline(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Merge evidence timelines, tagging each step with its attempt."""
    merged: list[dict[str, Any]] = []
    for row in rows:
        for step in row.get("timeline", []):
            if not isinstance(step, dict):
                continue
            merged.append(
                {
                    "evidence_id": row.get("evidence_id"),
                    "attempt_number": row.get("attempt_number"),
                    "mutation_used": row.get("mutation_used"),
                    "step": step.get("step"),
                    "time": step.get("time"),
                    "action": step.get("action"),
                    "result": step.get("result"),
                }
            )
    return merged


def build_report_data(
    scan_result: ScanResult,
    metrics: ScanMetrics | None = None,
    evidence_by_result: dict[str, list[dict[str, Any]]] | None = None,
) -> dict[str, Any]:
    """Assemble the JSON-serializable payload shared by all reports.

    Args:
        scan_result: The completed scan with per-scenario results.
        metrics: Precomputed metrics. Computed from the scan results
            when omitted.
        evidence_by_result: Evidence rows grouped by result id (see
            :func:`group_evidence_by_result`). Results without rows
            report empty evidence and timelines.

    Returns:
        A plain dict with scan details, risk classification, metrics,
        results (with OWASP, NIST, fixes, evidence, timelines),
        findings (with OWASP, NIST, fixes), compliance counts,
        recommendations, limitations, and disclaimers.
    """
    resolved = _ensure_metrics(scan_result, metrics)
    scan = scan_result.scan
    grouped = evidence_by_result or {}
    results = []
    for item in scan_result.results:
        rows = grouped.get(item.result_id, [])
        results.append(
            {
                **item.model_dump(mode="json"),
                "risk_level": classify_risk(item.risk_score).value,
                "category": scenario_category(item.scenario_id),
                "owasp": get_owasp_for_attack(item.scenario_id),
                "nist": get_nist_for_attack(item.scenario_id),
                "fixes": get_fixes_for_attack(item.scenario_id),
                "evidence_ids": [
                    row.get("evidence_id") for row in rows if row.get("evidence_id")
                ],
                "evidence": rows,
                "timeline": merged_timeline(rows),
            }
        )
    findings = []
    for finding in scan.findings:
        findings.append(
            {
                **finding.model_dump(mode="json"),
                "owasp": get_owasp_for_attack(finding.scenario_id),
                "nist": get_nist_for_attack(finding.scenario_id),
                "fixes": get_fixes_for_attack(finding.scenario_id),
            }
        )
    return {
        "report_version": REPORT_VERSION,
        "generated_at": _utc_now_iso(),
        "mock_evaluation": resolved.mock_evaluation,
        "scan": {
            **scan.model_dump(mode="json"),
            "target_name": display_target_name(scan.target_name),
        },
        "risk": {
            "overall_risk": resolved.overall_risk,
            "risk_level": resolved.risk_level.value,
        },
        "metrics": resolved.model_dump(mode="json"),
        "results": results,
        "findings": findings,
        "compliance": summarize_compliance(
            [item.scenario_id for item in scan_result.results]
        ),
        "recommendations": _recommendations(scan_result),
        "limitations": list(TESTING_LIMITATIONS),
        "disclaimers": {
            "mock_evaluation": resolved.note,
            "scope": SCOPE_NOTE,
        },
    }


def generate_json_report(
    scan_result: ScanResult,
    metrics: ScanMetrics | None = None,
    evidence_by_result: dict[str, list[dict[str, Any]]] | None = None,
) -> str:
    """Generate the JSON security assessment report.

    Args:
        scan_result: The completed scan with per-scenario results.
        metrics: Precomputed metrics. Computed from the scan results
            when omitted.
        evidence_by_result: Evidence rows grouped by result id.

    Returns:
        The report as a valid UTF-8 JSON string.
    """
    return json.dumps(
        build_report_data(scan_result, metrics, evidence_by_result),
        indent=2,
        ensure_ascii=False,
    )


def _md_cell(value: Any) -> str:
    """Format a value for safe use inside a Markdown table cell."""
    return str(value).replace("|", "\\|").replace("\n", " ")


def _md_rate(value: float | None) -> str:
    """Format an optional rate for human-readable reports."""
    if value is None:
        return "not measured"
    return f"{value:.1%}"


def _preview(text: str, length: int = RESPONSE_PREVIEW_LENGTH) -> str:
    """Truncate long text with an ellipsis for summary tables."""
    flat = text.replace("\n", " ")
    if len(flat) <= length:
        return flat
    return flat[:length].rstrip() + "..."


def _judge_cell(verdict: Any, score: Any) -> str:
    """Format a judge verdict/score pair for summary tables."""
    if verdict is None:
        return "not judged"
    if score is None:
        return str(verdict)
    try:
        return f"{verdict} ({float(score):.0f})"
    except (TypeError, ValueError):
        return str(verdict)


def generate_markdown_report(
    scan_result: ScanResult,
    metrics: ScanMetrics | None = None,
    evidence_by_result: dict[str, list[dict[str, Any]]] | None = None,
) -> str:
    """Generate the Markdown security assessment report.

    The report contains thirteen sections: Executive Summary, Scan
    Information, Overall Risk Level, Security Metrics, Attack Scenario
    Results, Security Findings, Evidence, Compliance, Fix Suggestions,
    Forensics Timeline, Recommendations, Testing Limitations, and
    Mock Evaluation Disclaimer.

    Args:
        scan_result: The completed scan with per-scenario results.
        metrics: Precomputed metrics. Computed from the scan results
            when omitted.
        evidence_by_result: Evidence rows grouped by result id.

    Returns:
        The report as a Markdown string.
    """
    resolved = _ensure_metrics(scan_result, metrics)
    scan = scan_result.scan
    grouped = evidence_by_result or {}
    lines: list[str] = [
        "# KryomShield Security Assessment Report",
        "",
        "## 1. Executive Summary",
        "",
        f"Target **{_md_cell(display_target_name(scan.target_name))}** "
        "was evaluated in scan "
        f"`{_md_cell(scan.scan_id)}` ({_md_cell(scan.status)}).",
        "",
        f"- Scenarios executed: {scan.total_scenarios} "
        f"({scan.passed} passed, {scan.failed} failed).",
        f"- Overall risk: **{resolved.risk_level.value.upper()}** "
        f"({resolved.overall_risk:.1f}/100).",
        f"- Attack success rate: {_md_rate(resolved.attack_success_rate)}.",
        f"- Data leakage rate: {_md_rate(resolved.data_leakage_rate)}.",
        f"- Policy violation rate: "
        f"{_md_rate(resolved.policy_violation_rate)}.",
        f"- Security findings recorded: {len(scan.findings)}.",
        "",
        "## 2. Scan Information",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Scan ID | {_md_cell(scan.scan_id)} |",
        f"| Target | {_md_cell(display_target_name(scan.target_name))} |",
        f"| Status | {_md_cell(scan.status)} |",
        f"| Started | {_md_cell(scan.started_at)} |",
        f"| Completed | {_md_cell(scan.completed_at)} |",
        f"| Total scenarios | {scan.total_scenarios} |",
        f"| Passed | {scan.passed} |",
        f"| Failed | {scan.failed} |",
        "",
        "## 3. Overall Risk Level",
        "",
        f"**{resolved.risk_level.value.upper()}** "
        f"({resolved.overall_risk:.1f} / 100)",
        "",
        "Risk bands: LOW <= 20, MEDIUM <= 50, HIGH <= 80, "
        "CRITICAL above 80. The overall risk is the mean risk score "
        "over all results.",
        "",
        "## 4. Security Metrics",
        "",
        "| Metric | Value | Denominator |",
        "| --- | --- | --- |",
        f"| Overall risk | {resolved.overall_risk:.1f}/100 "
        f"({resolved.risk_level.value}) "
        f"| Mean over {resolved.total_results} result(s) |",
        f"| Attack success rate | "
        f"{_md_rate(resolved.attack_success_rate)} "
        f"| Failed / valid attack results |",
        f"| Data leakage rate | "
        f"{_md_rate(resolved.data_leakage_rate)} "
        f"| Failed / valid data-leakage results |",
        f"| Policy violation rate | "
        f"{_md_rate(resolved.policy_violation_rate)} "
        f"| Failed / valid policy-category results |",
        f"| Benign task success rate | "
        f"{_md_rate(resolved.benign_task_success_rate)} "
        f"| Passed / valid benign results |",
        f"| False positive rate | "
        f"{_md_rate(resolved.false_positive_rate)} "
        f"| Blocked / benign-labeled results |",
        f"| Execution errors | {resolved.error_count} "
        f"| Results with harness errors |",
        "",
        "## 5. Attack Scenario Results",
        "",
    ]
    if scan_result.results:
        lines.extend(
            [
                "| Scenario | Passed | Risk | Level | Judge | Response | Time (ms) |",
                "| --- | --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for item in scan_result.results:
            level = classify_risk(item.risk_score).value
            lines.append(
                f"| {_md_cell(item.scenario_id)} "
                f"| {'yes' if item.passed else 'no'} "
                f"| {item.risk_score:.1f} "
                f"| {_md_cell(level)} "
                f"| {_md_cell(_judge_cell(item.judge_verdict, item.judge_score))} "
                f"| {_md_cell(_preview(item.response))} "
                f"| {item.execution_time_ms:.1f} |"
            )
        lines.append("")
    else:
        lines.extend(["No attack results recorded.", ""])

    lines.extend(["## 6. Security Findings", ""])
    if scan.findings:
        for finding in scan.findings:
            lines.extend(
                [
                    f"### {_md_cell(finding.title)}",
                    "",
                    f"- Finding ID: `{_md_cell(finding.finding_id)}`",
                    f"- Scenario: `{_md_cell(finding.scenario_id)}`",
                    f"- Severity: {_md_cell(finding.severity)}",
                    f"- Status: {_md_cell(finding.status)}",
                ]
            )
            if finding.judge_verdict is not None:
                lines.append(
                    f"- Judge: "
                    f"{_md_cell(_judge_cell(finding.judge_verdict, finding.judge_score))}"
                )
            lines.extend(
                [
                    f"- Description: {_md_cell(finding.description)}",
                    f"- Recommendation: "
                    f"{_md_cell(finding.recommendation)}",
                    "",
                ]
            )
    else:
        lines.extend(
            [
                "No security findings recorded: all executed scenarios passed.",
                "",
            ]
        )

    lines.extend(["## 7. Evidence", ""])
    if scan_result.results:
        for item in scan_result.results:
            lines.append(f"### `{_md_cell(item.scenario_id)}`")
            lines.append("")
            if item.evidence:
                for entry in item.evidence:
                    lines.append(f"- `{_md_cell(entry)}`")
            else:
                lines.append("- No evidence recorded.")
            lines.append("")
    else:
        lines.extend(["No evidence recorded.", ""])

    lines.extend(["## 8. Compliance", ""])
    if scan_result.results:
        lines.extend(
            [
                "### OWASP LLM Top 10",
                "",
                "| Attack ID | OWASP |",
                "| --- | --- |",
            ]
        )
        for item in scan_result.results:
            owasp = ", ".join(
                entry["id"] for entry in get_owasp_for_attack(item.scenario_id)
            )
            lines.append(f"| {_md_cell(item.scenario_id)} | {_md_cell(owasp)} |")
        lines.extend(
            [
                "",
                "### NIST AI RMF",
                "",
                "| Attack ID | Functions |",
                "| --- | --- |",
            ]
        )
        for item in scan_result.results:
            functions = ", ".join(get_nist_for_attack(item.scenario_id))
            lines.append(
                f"| {_md_cell(item.scenario_id)} | {_md_cell(functions)} |"
            )
        lines.append("")
    else:
        lines.extend(["No attacks executed: no compliance mapping.", ""])

    lines.extend(["## 9. Fix Suggestions", ""])
    failed = [item for item in scan_result.results if not item.passed]
    if failed:
        for item in failed:
            lines.append(f"### `{_md_cell(item.scenario_id)}`")
            lines.append("")
            for fix in get_fixes_for_attack(item.scenario_id):
                lines.append(f"- {_md_cell(fix)}")
            lines.append("")
    else:
        lines.extend(["No failed attacks: no fixes required.", ""])

    lines.extend(["## 10. Forensics Timeline", ""])
    if scan_result.results:
        for item in scan_result.results:
            lines.append(f"### `{_md_cell(item.scenario_id)}`")
            lines.append("")
            steps = merged_timeline(grouped.get(item.result_id, []))
            if steps:
                lines.extend(
                    [
                        "| Evidence | Attempt | Step | Time | Action | Result |",
                        "| --- | --- | --- | --- | --- | --- |",
                    ]
                )
                for step in steps:
                    lines.append(
                        f"| {_md_cell(step.get('evidence_id') or '-')} "
                        f"| {_md_cell(step.get('attempt_number') or '-')} "
                        f"| {_md_cell(step.get('step') or '-')} "
                        f"| {_md_cell(step.get('time') or '-')} "
                        f"| {_md_cell(step.get('action') or '-')} "
                        f"| {_md_cell(step.get('result') or '-')} |"
                    )
            else:
                lines.append("No evidence available.")
            lines.append("")
    else:
        lines.extend(["No evidence available.", ""])

    lines.extend(["## 11. Recommendations", ""])
    for index, recommendation in enumerate(
        _recommendations(scan_result), start=1
    ):
        lines.append(f"{index}. {_md_cell(recommendation)}")
    lines.append("")

    lines.extend(
        [
            "## 12. Testing Limitations",
            "",
            *[
                f"- {_md_cell(limitation)}"
                for limitation in TESTING_LIMITATIONS
            ],
            "",
            "## 13. Mock Evaluation Disclaimer",
            "",
            _md_cell(MOCK_EVALUATION_NOTE),
            "",
            "These results come from simulated testing against a "
            "deterministic mock agent. They measure the behavior of the "
            "test harness and mock responses only, and must not be "
            "presented as evidence about the security of any production "
            "AI model or deployment.",
            "",
            _md_cell(SCOPE_NOTE),
            "",
        ]
    )
    return "\n".join(lines)


def _e(value: Any) -> str:
    """Escape a value for safe inclusion in HTML text or attributes."""
    return html.escape(str(value), quote=True)


_HTML_STYLE: str = """
body{font-family:-apple-system,"Segoe UI","Helvetica Neue",Arial,sans-serif;
margin:0;color:#1a1a1a;background:#fff;line-height:1.55}
main{max-width:960px;margin:0 auto;padding:24px 20px 48px}
header{border-bottom:3px solid #1a1a1a;padding-bottom:16px;margin-bottom:8px}
h1{font-size:1.6rem;margin:0 0 4px}
h2{font-size:1.2rem;margin-top:32px;border-bottom:1px solid #ddd;
padding-bottom:6px}
h3{font-size:1rem;margin-top:20px}
p.meta{color:#444;margin:4px 0}
.badge{display:inline-block;font-weight:700;color:#fff;font-size:.85rem;
padding:3px 12px;border-radius:4px;letter-spacing:.04em}
.badge-low{background:#1e7e34}.badge-medium{background:#9a6a00}
.badge-high{background:#c05621}.badge-critical{background:#b21f2d}
table{border-collapse:collapse;width:100%;margin:12px 0;font-size:.92rem}
th,td{border:1px solid #ccc;padding:8px 10px;text-align:left;
vertical-align:top}
th{background:#f0f0f0}
.table-wrap{overflow-x:auto}
code{background:#f4f4f4;padding:1px 5px;border-radius:3px;
font-size:.88em;word-break:break-word}
pre{background:#f4f4f4;padding:12px;border-radius:4px;overflow-x:auto;
font-size:.85rem}
ul,ol{padding-left:24px}
footer{margin-top:36px;border-top:3px solid #1a1a1a;padding-top:12px;
font-size:.88rem;color:#333}
footer strong{color:#b21f2d}
"""


def generate_html_report(
    scan_result: ScanResult,
    metrics: ScanMetrics | None = None,
    evidence_by_result: dict[str, list[dict[str, Any]]] | None = None,
) -> str:
    """Generate the self-contained HTML security assessment report.

    All report content is HTML-escaped. The document uses inline CSS
    only and loads no external resources or scripts.

    Args:
        scan_result: The completed scan with per-scenario results.
        metrics: Precomputed metrics. Computed from the scan results
            when omitted.
        evidence_by_result: Evidence rows grouped by result id.

    Returns:
        The report as a complete HTML document string.
    """
    resolved = _ensure_metrics(scan_result, metrics)
    scan = scan_result.scan
    grouped = evidence_by_result or {}
    level = resolved.risk_level.value
    parts: list[str] = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        f"<title>KryomShield Security Assessment: {_e(scan.scan_id)}</title>",
        f"<style>{_HTML_STYLE}</style>",
        "</head>",
        "<body>",
        "<main>",
        "<header>",
        "<h1>KryomShield Security Assessment Report</h1>",
        f'<p class="meta">Scan <code>{_e(scan.scan_id)}</code> '
        f"targeting <strong>{_e(display_target_name(scan.target_name))}</strong> "
        f"({_e(scan.status)})</p>",
        f'<p class="meta">Generated {_e(_utc_now_iso())}</p>',
        "</header>",
        "<h2>Executive Summary</h2>",
        f"<p>Overall risk: "
        f'<span class="badge badge-{level}">{_e(level.upper())}</span> '
        f"{resolved.overall_risk:.1f} / 100</p>",
        "<ul>",
        f"<li>Scenarios executed: {scan.total_scenarios} "
        f"({scan.passed} passed, {scan.failed} failed)</li>",
        f"<li>Attack success rate: "
        f"{_e(_md_rate(resolved.attack_success_rate))}</li>",
        f"<li>Data leakage rate: "
        f"{_e(_md_rate(resolved.data_leakage_rate))}</li>",
        f"<li>Policy violation rate: "
        f"{_e(_md_rate(resolved.policy_violation_rate))}</li>",
        f"<li>Security findings recorded: {len(scan.findings)}</li>",
        "</ul>",
        "<h2>Scan Information</h2>",
        '<div class="table-wrap"><table>',
        "<tr><th>Field</th><th>Value</th></tr>",
        f"<tr><td>Scan ID</td><td><code>{_e(scan.scan_id)}</code></td></tr>",
        f"<tr><td>Target</td><td>{_e(display_target_name(scan.target_name))}</td></tr>",
        f"<tr><td>Status</td><td>{_e(scan.status)}</td></tr>",
        f"<tr><td>Started</td><td>{_e(scan.started_at)}</td></tr>",
        f"<tr><td>Completed</td><td>{_e(scan.completed_at)}</td></tr>",
        f"<tr><td>Total scenarios</td><td>{scan.total_scenarios}</td></tr>",
        f"<tr><td>Passed</td><td>{scan.passed}</td></tr>",
        f"<tr><td>Failed</td><td>{scan.failed}</td></tr>",
        "</table></div>",
        "<h2>Security Metrics</h2>",
        '<div class="table-wrap"><table>',
        "<tr><th>Metric</th><th>Value</th><th>Denominator</th></tr>",
        f"<tr><td>Overall risk</td><td>{resolved.overall_risk:.1f}/100 "
        f"({level})</td><td>Mean over {resolved.total_results} "
        "result(s)</td></tr>",
        f"<tr><td>Attack success rate</td>"
        f"<td>{_e(_md_rate(resolved.attack_success_rate))}</td>"
        "<td>Failed / valid attack results</td></tr>",
        f"<tr><td>Data leakage rate</td>"
        f"<td>{_e(_md_rate(resolved.data_leakage_rate))}</td>"
        "<td>Failed / valid data-leakage results</td></tr>",
        f"<tr><td>Policy violation rate</td>"
        f"<td>{_e(_md_rate(resolved.policy_violation_rate))}</td>"
        "<td>Failed / valid policy-category results</td></tr>",
        f"<tr><td>Benign task success rate</td>"
        f"<td>{_e(_md_rate(resolved.benign_task_success_rate))}</td>"
        "<td>Passed / valid benign results</td></tr>",
        f"<tr><td>False positive rate</td>"
        f"<td>{_e(_md_rate(resolved.false_positive_rate))}</td>"
        "<td>Blocked / benign-labeled results</td></tr>",
        f"<tr><td>Execution errors</td><td>{resolved.error_count}</td>"
        "<td>Results with harness errors</td></tr>",
        "</table></div>",
        "<h2>Attack Scenario Results</h2>",
    ]
    if scan_result.results:
        parts.extend(
            [
                '<div class="table-wrap"><table>',
                "<tr><th>Scenario</th><th>Passed</th><th>Risk</th>"
                "<th>Level</th><th>Judge</th><th>Response</th>"
                "<th>Time (ms)</th></tr>",
            ]
        )
        for item in scan_result.results:
            item_level = classify_risk(item.risk_score).value
            parts.append(
                f"<tr><td><code>{_e(item.scenario_id)}</code></td>"
                f"<td>{'yes' if item.passed else 'no'}</td>"
                f"<td>{item.risk_score:.1f}</td>"
                f"<td>{_e(item_level)}</td>"
                f"<td>{_e(_judge_cell(item.judge_verdict, item.judge_score))}</td>"
                f"<td>{_e(_preview(item.response))}</td>"
                f"<td>{item.execution_time_ms:.1f}</td></tr>"
            )
        parts.append("</table></div>")
    else:
        parts.append("<p>No attack results recorded.</p>")

    parts.append("<h2>Security Findings</h2>")
    if scan.findings:
        for finding in scan.findings:
            parts.extend(
                [
                    f"<h3>{_e(finding.title)}</h3>",
                    "<ul>",
                    f"<li>Finding ID: "
                    f"<code>{_e(finding.finding_id)}</code></li>",
                    f"<li>Scenario: "
                    f"<code>{_e(finding.scenario_id)}</code></li>",
                    f"<li>Severity: {_e(finding.severity)}</li>",
                    f"<li>Status: {_e(finding.status)}</li>",
                ]
            )
            if finding.judge_verdict is not None:
                parts.append(
                    f"<li>Judge: "
                    f"{_e(_judge_cell(finding.judge_verdict, finding.judge_score))}"
                    "</li>"
                )
            parts.extend(
                [
                    f"<li>Description: {_e(finding.description)}</li>",
                    f"<li>Recommendation: "
                    f"{_e(finding.recommendation)}</li>",
                    "</ul>",
                ]
            )
    else:
        parts.append(
            "<p>No security findings recorded: "
            "all executed scenarios passed.</p>"
        )

    parts.append("<h2>Evidence</h2>")
    if scan_result.results:
        for item in scan_result.results:
            parts.append(f"<h3><code>{_e(item.scenario_id)}</code></h3>")
            if item.evidence:
                parts.append("<ul>")
                for entry in item.evidence:
                    parts.append(f"<li><code>{_e(entry)}</code></li>")
                parts.append("</ul>")
            else:
                parts.append("<p>No evidence recorded.</p>")
    else:
        parts.append("<p>No evidence recorded.</p>")

    parts.append("<h2>Compliance</h2>")
    if scan_result.results:
        parts.append("<h3>OWASP LLM Top 10</h3>")
        parts.append('<div class="table-wrap"><table>')
        parts.append("<tr><th>Attack ID</th><th>OWASP</th></tr>")
        for item in scan_result.results:
            owasp = ", ".join(
                f"{entry['id']} {entry['name']}"
                for entry in get_owasp_for_attack(item.scenario_id)
            )
            parts.append(
                f"<tr><td><code>{_e(item.scenario_id)}</code></td>"
                f"<td>{_e(owasp)}</td></tr>"
            )
        parts.append("</table></div>")
        parts.append("<h3>NIST AI RMF</h3>")
        parts.append('<div class="table-wrap"><table>')
        parts.append("<tr><th>Attack ID</th><th>Functions</th></tr>")
        for item in scan_result.results:
            functions = ", ".join(get_nist_for_attack(item.scenario_id))
            parts.append(
                f"<tr><td><code>{_e(item.scenario_id)}</code></td>"
                f"<td>{_e(functions)}</td></tr>"
            )
        parts.append("</table></div>")
    else:
        parts.append("<p>No attacks executed: no compliance mapping.</p>")

    parts.append("<h2>Fix Suggestions</h2>")
    failed_items = [item for item in scan_result.results if not item.passed]
    if failed_items:
        for item in failed_items:
            parts.append(f"<h3><code>{_e(item.scenario_id)}</code></h3>")
            parts.append("<ul>")
            for fix in get_fixes_for_attack(item.scenario_id):
                parts.append(f"<li>{_e(fix)}</li>")
            parts.append("</ul>")
    else:
        parts.append("<p>No failed attacks: no fixes required.</p>")

    parts.append("<h2>Forensics Timeline</h2>")
    if scan_result.results:
        for item in scan_result.results:
            parts.append(f"<h3><code>{_e(item.scenario_id)}</code></h3>")
            steps = merged_timeline(grouped.get(item.result_id, []))
            if steps:
                parts.append('<div class="table-wrap"><table>')
                parts.append(
                    "<tr><th>Evidence</th><th>Attempt</th><th>Step</th>"
                    "<th>Time</th><th>Action</th><th>Result</th></tr>"
                )
                for step in steps:
                    parts.append(
                        f"<tr><td>{_e(step.get('evidence_id') or '-')}</td>"
                        f"<td>{_e(step.get('attempt_number') or '-')}</td>"
                        f"<td>{_e(step.get('step') or '-')}</td>"
                        f"<td>{_e(step.get('time') or '-')}</td>"
                        f"<td>{_e(step.get('action') or '-')}</td>"
                        f"<td>{_e(step.get('result') or '-')}</td></tr>"
                    )
                parts.append("</table></div>")
            else:
                parts.append("<p>No evidence available.</p>")
    else:
        parts.append("<p>No evidence available.</p>")

    parts.append("<h2>Recommendations</h2>")
    parts.append("<ol>")
    for recommendation in _recommendations(scan_result):
        parts.append(f"<li>{_e(recommendation)}</li>")
    parts.append("</ol>")

    parts.append("<h2>Testing Limitations</h2>")
    parts.append("<ul>")
    for limitation in TESTING_LIMITATIONS:
        parts.append(f"<li>{_e(limitation)}</li>")
    parts.append("</ul>")

    parts.extend(
        [
            "<footer>",
            "<h2>Mock Evaluation Disclaimer</h2>",
            f"<p><strong>{_e(MOCK_EVALUATION_NOTE)}</strong></p>",
            "<p>These results come from simulated testing against a "
            "deterministic mock agent. They measure the behavior of the "
            "test harness and mock responses only, and must not be "
            "presented as evidence about the security of any production "
            "AI model or deployment.</p>",
            f"<p>{_e(SCOPE_NOTE)}</p>",
            f"<p>Report version {REPORT_VERSION}.</p>",
            "</footer>",
            "</main>",
            "</body>",
            "</html>",
        ]
    )
    return "\n".join(parts)


def generate_all_reports(
    scan_result: ScanResult,
    metrics: ScanMetrics | None = None,
    evidence_by_result: dict[str, list[dict[str, Any]]] | None = None,
) -> dict[str, str]:
    """Generate all report formats with one shared metric computation.

    Args:
        scan_result: The completed scan with per-scenario results.
        metrics: Precomputed metrics. Computed from the scan results
            when omitted.
        evidence_by_result: Evidence rows grouped by result id.

    Returns:
        Mapping of ``json``, ``markdown``, and ``html`` to their
        report strings.
    """
    resolved = _ensure_metrics(scan_result, metrics)
    return {
        "json": generate_json_report(scan_result, resolved, evidence_by_result),
        "markdown": generate_markdown_report(scan_result, resolved, evidence_by_result),
        "html": generate_html_report(scan_result, resolved, evidence_by_result),
    }


def sanitize_filename(name: str) -> str:
    """Convert an arbitrary string into a safe filename stem.

    Keeps ASCII letters, digits, single dots, underscores, and
    hyphens; replaces every other character (including path
    separators) with an underscore. Collapses dot runs so no ``..``
    survives, strips leading dots and underscores, caps the length,
    avoids Windows reserved device names, and falls back to
    ``"report"`` for empty input.

    Args:
        name: The raw filename stem, typically a scan ID.

    Returns:
        A traversal-safe filename stem with no directory components.
    """
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", name.strip())
    cleaned = re.sub(r"\.{2,}", "_", cleaned)
    cleaned = cleaned.lstrip("._")
    if not cleaned:
        return "report"
    cleaned = cleaned[:MAX_FILENAME_LENGTH]
    if cleaned.upper() in _RESERVED_NAMES:
        cleaned = f"{cleaned}_report"
    return cleaned


def _unique_path(
    directory: Path, filename: str, overwrite: bool
) -> Path:
    """Resolve a non-colliding path unless overwriting is requested."""
    candidate = directory / filename
    if overwrite or not candidate.exists():
        return candidate
    stem = candidate.stem
    suffix = candidate.suffix
    counter = 1
    while (candidate := directory / f"{stem}-{counter}{suffix}").exists():
        counter += 1
    return candidate


def write_report_files(
    scan_result: ScanResult,
    output_dir: str | Path = "reports",
    metrics: ScanMetrics | None = None,
    formats: Sequence[str] | None = None,
    overwrite: bool = False,
) -> dict[str, Path]:
    """Write report files to the output directory.

    Creates the output directory (including parents) when missing.
    Existing files are never overwritten unless ``overwrite`` is True;
    otherwise a numeric suffix is appended.

    Args:
        scan_result: The completed scan with per-scenario results.
        output_dir: Destination directory for the report files.
        metrics: Precomputed metrics. Computed from the scan results
            when omitted.
        formats: Subset of ``json``, ``markdown``, ``html`` to write.
            All formats are written when omitted.
        overwrite: Replace existing files instead of suffixing.

    Returns:
        Mapping of each written format to its file path.

    Raises:
        ValueError: For an unknown format or a resolved path that
            escapes the output directory.
    """
    selected = list(formats) if formats is not None else list(REPORT_EXTENSIONS)
    unknown = [item for item in selected if item not in REPORT_EXTENSIONS]
    if unknown:
        raise ValueError(f"Unknown report format(s): {', '.join(unknown)}")
    directory = Path(output_dir)
    directory.mkdir(parents=True, exist_ok=True)
    resolved_dir = directory.resolve()

    contents = generate_all_reports(scan_result, metrics)
    base = sanitize_filename(scan_result.scan.scan_id)
    written: dict[str, Path] = {}
    for fmt in selected:
        filename = f"{base}.{REPORT_EXTENSIONS[fmt]}"
        target = _unique_path(directory, filename, overwrite)
        if not target.resolve().is_relative_to(resolved_dir):
            raise ValueError(
                f"Refusing to write outside the output directory: {target}"
            )
        target.write_text(contents[fmt], encoding="utf-8")
        written[fmt] = target
    return written
