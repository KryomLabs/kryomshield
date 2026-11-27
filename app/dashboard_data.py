"""Pure data helpers for the AgentShield Streamlit dashboard.

This module deliberately imports no Streamlit code so it can be unit
tested without a browser. It wraps the existing runner and scoring
engine and converts their models into overview dicts, pandas tables,
and Plotly figures for display.
"""

from dataclasses import dataclass
from typing import Any

import pandas as pd
import plotly.graph_objects as go

from app.engine.attacks import get_all_scenarios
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


def build_overview(bundle: ScanBundle) -> dict[str, Any]:
    """Return headline numbers for the Security Overview section."""
    scan = bundle.result.scan
    return {
        "scan_id": scan.scan_id,
        "target_name": scan.target_name,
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
