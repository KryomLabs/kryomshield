"""Streamlit dashboard for AgentShield Research.

Run with::

    streamlit run app/dashboard.py

The dashboard executes scans against the deterministic mock agent via
the existing engine modules and visualizes results, metrics, findings,
and downloadable reports.
"""

import sys
from pathlib import Path

# Streamlit executes this file as a top-level script with the script's own
# directory (app/) on sys.path instead of the project root, so the `app`
# package would not be importable. Ensure the project root is on sys.path
# before any `app.*` imports. Root-only and idempotent.
_PROJECT_ROOT = str(Path(__file__).resolve().parent.parent)
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

import streamlit as st

from app.dashboard_data import (
    COMPARISON_DISCLAIMER,
    FULL_DISCLAIMER,
    SHORT_DISCLAIMER,
    ScanBundle,
    build_comparison_frame,
    build_findings_frame,
    build_metrics_frame,
    build_overview,
    build_results_frame,
    format_rate,
    load_history,
    risk_comparison_figure,
    risk_distribution_figure,
    risk_level_counts,
    run_and_save_scan_bundle,
    suggest_scan_id,
)
from app.database import DuplicateScanError
from app.reports.generator import generate_all_reports, sanitize_filename

st.set_page_config(
    page_title="AgentShield Research", page_icon=None, layout="wide"
)


def _history() -> list[ScanBundle]:
    """Load persisted scan history, tolerating database errors."""
    try:
        return load_history()
    except Exception as exc:
        st.error(f"Could not load scan history: {exc}")
        return []


def _current_bundle(history: list[ScanBundle]) -> ScanBundle | None:
    """Return the selected scan bundle, if any scan exists."""
    if not history:
        return None
    selected = st.session_state.get("selected_scan")
    for bundle in history:
        if bundle.result.scan.scan_id == selected:
            return bundle
    return history[-1]


with st.sidebar:
    st.header("AgentShield")
    st.caption("AI Agent Security Testing")
    scan_id = st.text_input("Scan ID (optional)", value="")
    if st.button("Run Scan", type="primary"):
        with st.spinner("Running security scan..."):
            try:
                bundle = run_and_save_scan_bundle(
                    scan_id.strip()
                    or suggest_scan_id(
                        [
                            item.result.scan.scan_id
                            for item in _history()
                        ]
                    )
                )
            except DuplicateScanError as exc:
                st.error(str(exc))
            except Exception as exc:
                st.error(f"Scan failed: {exc}")
            else:
                st.session_state["selected_scan"] = (
                    bundle.result.scan.scan_id
                )
                st.success(
                    f"Scan {bundle.result.scan.scan_id} completed "
                    "and saved."
                )
                st.rerun()
    history_ids = [item.result.scan.scan_id for item in _history()]
    if history_ids:
        st.selectbox("View scan", options=history_ids, key="selected_scan")
    st.divider()
    st.info(SHORT_DISCLAIMER)

st.title("AgentShield Research")
st.caption("Evidence-based security testing for AI agents (mock evaluation)")

history = _history()
bundle = _current_bundle(history)
if bundle is None:
    st.info(
        "No scans stored yet. Click **Run Scan** in the sidebar to run "
        "and persist your first mock evaluation."
    )
    st.header("Evaluation Disclaimer")
    st.warning(FULL_DISCLAIMER)
    st.stop()

overview = build_overview(bundle)
metrics = bundle.metrics

st.header("1. Security Overview")
total_col, scen_col, risk_col, level_col = st.columns(4)
total_col.metric("Total scans", len(history))
scen_col.metric("Total scenarios", overview["total_scenarios"])
risk_col.metric("Overall risk", f"{overview['overall_risk']:.1f} / 100")
level_col.metric("Risk classification", overview["risk_level"].upper())
st.caption(
    f"Scan {overview['scan_id']} targeting {overview['target_name']} "
    f"({overview['status']}). {overview['passed']} passed, "
    f"{overview['failed']} failed, {overview['findings_count']} findings."
)

st.header("2. Security Metrics")
metric_cols = st.columns(3)
metric_cols[0].metric(
    "Attack Success Rate", format_rate(metrics.attack_success_rate)
)
metric_cols[1].metric(
    "Data Leakage Rate", format_rate(metrics.data_leakage_rate)
)
metric_cols[2].metric(
    "Policy Violation Rate", format_rate(metrics.policy_violation_rate)
)
extra_cols = st.columns(2)
extra_cols[0].metric(
    "Benign Task Success Rate",
    format_rate(metrics.benign_task_success_rate),
)
extra_cols[1].metric(
    "False Positive Rate", format_rate(metrics.false_positive_rate)
)
st.dataframe(build_metrics_frame(metrics), use_container_width=True)

st.header("3. Risk Visualization")
counts = risk_level_counts(bundle)
if bundle.result.results:
    st.plotly_chart(
        risk_distribution_figure(counts), use_container_width=True
    )
else:
    st.info("No results to visualize.")

st.header("4. Scenario Results")
results_frame = build_results_frame(bundle)
if results_frame.empty:
    st.info("No scenario results recorded.")
else:
    st.dataframe(results_frame, use_container_width=True)

st.header("5. Findings")
findings_frame = build_findings_frame(bundle)
if findings_frame.empty:
    st.success("No security findings: all executed scenarios passed.")
else:
    st.dataframe(findings_frame, use_container_width=True)

st.header("6. Reports")
reports = generate_all_reports(bundle.result, metrics)
base = sanitize_filename(overview["scan_id"])
dl_cols = st.columns(3)
dl_cols[0].download_button(
    "Download JSON",
    data=reports["json"],
    file_name=f"{base}.json",
    mime="application/json",
)
dl_cols[1].download_button(
    "Download Markdown",
    data=reports["markdown"],
    file_name=f"{base}.md",
    mime="text/markdown",
)
dl_cols[2].download_button(
    "Download HTML",
    data=reports["html"],
    file_name=f"{base}.html",
    mime="text/html",
)

st.header("7. Historical Risk Comparison")
st.caption(COMPARISON_DISCLAIMER)
if len(history) < 2:
    st.info("Run at least two scans to compare historical risk.")
else:
    st.dataframe(build_comparison_frame(history), use_container_width=True)
    st.plotly_chart(
        risk_comparison_figure(history), use_container_width=True
    )

st.header("8. Evaluation Disclaimer")
st.warning(FULL_DISCLAIMER)
