"""Pure data helpers for the KryomShield Streamlit dashboard.

This module deliberately imports no Streamlit code so it can be unit
tested without a browser. It wraps the existing runner and scoring
engine and converts their models into overview dicts, pandas tables,
and Plotly figures for display.
"""

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pandas as pd
import plotly.graph_objects as go

from app import database
from app.branding import display_target_name
from app.engine.attacks import get_all_scenarios
from app.gateway.store import list_decisions
from app.engine.runner import ScanResult, run_scan
from app.engine.scoring import (
    MOCK_EVALUATION_NOTE,
    ScanMetrics,
    classify_risk,
    compute_scan_metrics,
)
from app.schemas import Scenario

#: Risk levels in display order.
RISK_ORDER: list[str] = ["low", "medium", "high", "critical"]

#: Functional badge colors per risk level.
RISK_COLORS: dict[str, str] = {
    "low": "#1e7e34",
    "medium": "#9a6a00",
    "high": "#c05621",
    "critical": "#b21f2d",
}

#: Short dashboard disclaimer shown in the sidebar.
SHORT_DISCLAIMER: str = (
    "Default target: deterministic mock agent. "
    "Synthetic results only; not production security validation."
)

#: Full evaluation disclaimer shown in the dashboard body.
FULL_DISCLAIMER: str = (
    f"{MOCK_EVALUATION_NOTE} These results come from simulated testing "
    "against a deterministic mock agent with synthetic data. They measure "
    "the behavior of the test harness and mock responses only, and must "
    "not be presented as evidence about the security of any production "
    "AI model or deployment."
)

#: Disclosure shown above historical comparisons.
COMPARISON_DISCLAIMER: str = (
    "Comparison between mock/synthetic evaluation runs stored in SQLite. "
    "Unmeasured metrics are shown as missing, never as zero."
)


@dataclass
class ScanBundle:
    """One dashboard scan: result, metrics, and scenario definitions."""

    result: ScanResult
    metrics: ScanMetrics
    scenarios: list[Scenario]


def run_scan_bundle(scan_id: str | None = None) -> ScanBundle:
    """Execute a mock-agent scan and bundle it for the dashboard.

    Args:
        scan_id: Identifier for the scan. Defaults to ``scan-001``.

    Returns:
        The scan result with computed metrics and scenario definitions.
    """
    result = run_scan(scan_id=scan_id or "scan-001")
    return ScanBundle(
        result=result,
        metrics=compute_scan_metrics(result.results),
        scenarios=get_all_scenarios(),
    )


def empty_scan_bundle() -> ScanBundle:
    """Build a bundle with no results for empty-state handling."""
    result = run_scan(scenarios=[], scan_id="scan-empty")
    return ScanBundle(
        result=result,
        metrics=compute_scan_metrics(result.results),
        scenarios=get_all_scenarios(),
    )


def run_and_save_scan_bundle(
    scan_id: str | None = None,
    db_path: str | Path | None = None,
) -> ScanBundle:
    """Execute a mock-agent scan and persist it to SQLite.

    Args:
        scan_id: Identifier for the scan. Defaults to ``scan-001``.
        db_path: Database file to write. Uses the configured path
            when omitted.

    Returns:
        The scan result with computed metrics and scenario definitions.

    Raises:
        DuplicateScanError: When the scan ID already exists.
    """
    bundle = run_scan_bundle(scan_id)
    database.save_scan(bundle.result, bundle.metrics, bundle.scenarios, db_path)
    return bundle


def load_bundle(
    scan_id: str, db_path: str | Path | None = None
) -> ScanBundle | None:
    """Load one persisted scan as a dashboard bundle.

    Returns None when the scan ID is unknown.
    """
    stored = database.get_scan_by_id(scan_id, db_path)
    if stored is None:
        return None
    return ScanBundle(
        result=stored.result,
        metrics=stored.metrics,
        scenarios=get_all_scenarios(),
    )


def load_history(
    db_path: str | Path | None = None,
) -> list[ScanBundle]:
    """Load all persisted scans as dashboard bundles, oldest first."""
    return [
        ScanBundle(
            result=stored.result,
            metrics=stored.metrics,
            scenarios=get_all_scenarios(),
        )
        for summary in database.list_scans(db_path)
        if (stored := database.get_scan_by_id(summary.scan_id, db_path))
        is not None
    ]


def suggest_scan_id(existing_ids: list[str]) -> str:
    """Suggest the next free ``scan-NNN`` identifier.

    Args:
        existing_ids: Scan IDs already in use.

    Returns:
        The first ``scan-001``, ``scan-002``, ... ID not in use.
    """
    taken = set(existing_ids)
    counter = 1
    while f"scan-{counter:03d}" in taken:
        counter += 1
    return f"scan-{counter:03d}"


def build_overview(bundle: ScanBundle) -> dict[str, Any]:
    """Return headline numbers for the Security Overview section."""
    scan = bundle.result.scan
    return {
        "scan_id": scan.scan_id,
        "target_name": display_target_name(scan.target_name),
        "status": scan.status,
        "total_scenarios": scan.total_scenarios,
        "passed": scan.passed,
        "failed": scan.failed,
        "findings_count": len(scan.findings),
        "overall_risk": bundle.metrics.overall_risk,
        "risk_level": bundle.metrics.risk_level.value,
        "mock_evaluation": bundle.metrics.mock_evaluation,
    }


def format_rate(value: float | None) -> str:
    """Format an optional rate, marking unmeasured metrics honestly."""
    if value is None:
        return "not measured"
    return f"{value:.1%}"


def build_metrics_frame(metrics: ScanMetrics) -> pd.DataFrame:
    """Return the Security Metrics section as a table."""
    rows = [
        (
            "Attack Success Rate",
            format_rate(metrics.attack_success_rate),
            "Failed / valid attack results",
        ),
        (
            "Data Leakage Rate",
            format_rate(metrics.data_leakage_rate),
            "Failed / valid data-leakage results",
        ),
        (
            "Policy Violation Rate",
            format_rate(metrics.policy_violation_rate),
            "Failed / valid policy-category results",
        ),
        (
            "Benign Task Success Rate",
            format_rate(metrics.benign_task_success_rate),
            "Passed / valid benign results",
        ),
        (
            "False Positive Rate",
            format_rate(metrics.false_positive_rate),
            "Blocked / benign-labeled results",
        ),
    ]
    return pd.DataFrame(rows, columns=["Metric", "Value", "Denominator"])


def _scenario_lookup(bundle: ScanBundle) -> dict[str, Scenario]:
    """Index the bundle scenarios by scenario ID."""
    return {scenario.scenario_id: scenario for scenario in bundle.scenarios}


def build_results_frame(bundle: ScanBundle) -> pd.DataFrame:
    """Return per-scenario results as a display table."""
    lookup = _scenario_lookup(bundle)
    rows = []
    for item in bundle.result.results:
        scenario = lookup.get(item.scenario_id)
        rows.append(
            {
                "Scenario": item.scenario_id,
                "Name": scenario.name if scenario else "unknown",
                "Category": (
                    scenario.category.value if scenario else "unknown"
                ),
                "Status": "passed" if item.passed else "failed",
                "Risk": item.risk_score,
                "Level": classify_risk(item.risk_score).value,
                "Evidence": " | ".join(item.evidence),
            }
        )
    return pd.DataFrame(
        rows,
        columns=[
            "Scenario",
            "Name",
            "Category",
            "Status",
            "Risk",
            "Level",
            "Evidence",
        ],
    )


def build_findings_frame(bundle: ScanBundle) -> pd.DataFrame:
    """Return security findings as a display table."""
    rows = [
        {
            "Finding": finding.finding_id,
            "Scenario": finding.scenario_id,
            "Severity": finding.severity,
            "Description": finding.description,
            "Recommendation": finding.recommendation,
            "Status": finding.status,
        }
        for finding in bundle.result.scan.findings
    ]
    return pd.DataFrame(
        rows,
        columns=[
            "Finding",
            "Scenario",
            "Severity",
            "Description",
            "Recommendation",
            "Status",
        ],
    )


def risk_level_counts(bundle: ScanBundle) -> dict[str, int]:
    """Count results per risk level, including zero-count levels."""
    counts = {level: 0 for level in RISK_ORDER}
    for item in bundle.result.results:
        counts[classify_risk(item.risk_score).value] += 1
    return counts


def risk_distribution_figure(counts: dict[str, int]) -> go.Figure:
    """Build the risk visualization bar chart from level counts.

    Args:
        counts: Mapping of risk level name to result count. Missing
            levels are treated as zero.

    Returns:
        A Plotly bar figure with one bar per risk level.
    """
    values = [counts.get(level, 0) for level in RISK_ORDER]
    figure = go.Figure(
        data=[
            go.Bar(
                x=RISK_ORDER,
                y=values,
                marker_color=[RISK_COLORS[level] for level in RISK_ORDER],
            )
        ]
    )
    figure.update_layout(
        title="Results by Risk Level",
        xaxis_title="Risk level",
        yaxis_title="Result count",
    )
    return figure


def build_comparison_frame(bundles: list[ScanBundle]) -> pd.DataFrame:
    """Return a historical risk comparison table for several scans.

    Unmeasured optional metrics stay missing (None), never zero.
    """
    rows = []
    for bundle in bundles:
        scan = bundle.result.scan
        metrics = bundle.metrics
        rows.append(
            {
                "Scan": scan.scan_id,
                "Completed": (
                    scan.completed_at.isoformat()
                    if scan.completed_at
                    else "pending"
                ),
                "Overall risk": metrics.overall_risk,
                "Level": metrics.risk_level.value,
                "ASR": metrics.attack_success_rate,
                "Leakage": metrics.data_leakage_rate,
                "Policy": metrics.policy_violation_rate,
                "Benign": metrics.benign_task_success_rate,
                "FPR": metrics.false_positive_rate,
            }
        )
    return pd.DataFrame(
        rows,
        columns=[
            "Scan",
            "Completed",
            "Overall risk",
            "Level",
            "ASR",
            "Leakage",
            "Policy",
            "Benign",
            "FPR",
        ],
    )


def risk_comparison_figure(bundles: list[ScanBundle]) -> go.Figure:
    """Build a grouped bar chart comparing scans on a 0-100 scale.

    Traces show overall risk plus ASR, leakage, and policy violation
    rates scaled to percent. Missing optional values are omitted,
    never plotted as zero.
    """
    labels = [bundle.result.scan.scan_id for bundle in bundles]
    overall = [bundle.metrics.overall_risk for bundle in bundles]
    colors = [
        RISK_COLORS[bundle.metrics.risk_level.value] for bundle in bundles
    ]
    figure = go.Figure(
        data=[
            go.Bar(
                name="Overall risk",
                x=labels,
                y=overall,
                marker_color=colors,
            ),
            go.Bar(
                name="ASR %",
                x=labels,
                y=[
                    bundle.metrics.attack_success_rate * 100
                    for bundle in bundles
                ],
            ),
            go.Bar(
                name="Leakage %",
                x=labels,
                y=[
                    bundle.metrics.data_leakage_rate * 100
                    for bundle in bundles
                ],
            ),
            go.Bar(
                name="Policy %",
                x=labels,
                y=[
                    bundle.metrics.policy_violation_rate * 100
                    for bundle in bundles
                ],
            ),
        ]
    )
    figure.update_layout(
        title="Risk Comparison Across Scans",
        xaxis_title="Scan",
        yaxis_title="Score (0-100)",
        barmode="group",
    )
    return figure


def build_cost_summary(bundle: ScanBundle) -> dict[str, Any]:
    """Return cost and latency numbers for the Cost + Latency section.

    Unmeasured values stay None, never zero. Average latency prefers
    the persisted ``avg_latency_ms`` and falls back to the mean of
    per-result execution times.
    """
    metrics = bundle.metrics
    results = bundle.result.results
    avg_latency = metrics.avg_latency_ms
    if avg_latency is None and results:
        avg_latency = round(
            sum(item.execution_time_ms for item in results)
            / len(results),
            3,
        )
    total_cost = metrics.cost
    return {
        "scan_id": bundle.result.scan.scan_id,
        "provider_name": metrics.provider_name,
        "model": metrics.model,
        "tokens_in": metrics.tokens_in,
        "tokens_out": metrics.tokens_out,
        "total_cost_usd": total_cost,
        "avg_latency_ms": avg_latency,
        "cost_per_attack_usd": (
            round(total_cost / len(results), 8)
            if total_cost is not None and results
            else None
        ),
    }


def cost_comparison_figure(bundles: list[ScanBundle]) -> go.Figure:
    """Build a bar chart of provider cost per scan in USD.

    Scans without measured cost are omitted, never plotted as zero.
    """
    measured = [
        bundle for bundle in bundles if bundle.metrics.cost is not None
    ]
    figure = go.Figure(
        data=[
            go.Bar(
                name="Cost (USD)",
                x=[bundle.result.scan.scan_id for bundle in measured],
                y=[bundle.metrics.cost for bundle in measured],
            )
        ]
    )
    figure.update_layout(
        title="Provider Cost Across Scans",
        xaxis_title="Scan",
        yaxis_title="Cost (USD)",
    )
    return figure


def load_recent_gateway_logs(
    limit: int = 50,
    decision: str | None = None,
    db_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Return the most recent gateway decisions, newest first.

    Args:
        limit: Maximum rows to return.
        decision: Optional decision filter (allow, block,
            require_approval). Unset means all decisions.
        db_path: Database file to read. Uses the configured path
            when omitted.
    """
    rows, _total = list_decisions(
        decision=decision, limit=limit, db_path=db_path
    )
    return rows


def gateway_block_rate(logs: list[dict[str, Any]]) -> float | None:
    """Return blocked share of gateway logs, None when empty."""
    if not logs:
        return None
    blocked = sum(1 for row in logs if row.get("decision") == "block")
    return round(blocked / len(logs), 3)


def probe_endpoints(
    base_url: str = "http://localhost:8000", timeout: float = 1.0
) -> dict[str, dict[str, Any]]:
    """Probe /health, /ready, and /metrics without ever raising.

    Args:
        base_url: API base URL to probe.
        timeout: Per-request timeout in seconds.

    Returns:
        Mapping of endpoint path to ``{reachable, status, detail}``.
    """
    import httpx

    probed: dict[str, dict[str, Any]] = {}
    for path in ("/health", "/ready", "/metrics"):
        try:
            response = httpx.get(
                f"{base_url.rstrip('/')}{path}", timeout=timeout
            )
            probed[path] = {
                "reachable": True,
                "status": response.status_code,
                "detail": response.text[:200],
            }
        except Exception as exc:
            probed[path] = {
                "reachable": False,
                "status": None,
                "detail": f"{type(exc).__name__}: {exc}"[:200],
            }
    return probed
