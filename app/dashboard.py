"""Streamlit dashboard for KryomShield Research.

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

from app.branding import BRAND_NAME
from app.dashboard_data import (
    COMPARISON_DISCLAIMER,
    FULL_DISCLAIMER,
    SHORT_DISCLAIMER,
    ScanBundle,
    build_comparison_frame,
    build_cost_summary,
    build_findings_frame,
    build_metrics_frame,
    build_overview,
    build_results_frame,
    cost_comparison_figure,
    format_rate,
    gateway_block_rate,
    load_history,
    load_recent_gateway_logs,
    probe_endpoints,
    risk_comparison_figure,
    risk_distribution_figure,
    risk_level_counts,
    run_and_save_scan_bundle,
    suggest_scan_id,
)
from app.database import DuplicateScanError
from app.reports.generator import generate_all_reports, sanitize_filename

st.set_page_config(
    page_title=f"{BRAND_NAME} Research", page_icon=None, layout="wide"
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
    st.header(BRAND_NAME)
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

st.warning("This Streamlit dashboard is deprecated, use http://localhost:8000/dashboard")
st.title(f"{BRAND_NAME} Research")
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

st.header("9. Cost + Latency")
cost = build_cost_summary(bundle)
cost_cols = st.columns(3)
cost_cols[0].metric(
    "Total cost (USD)",
    f"${cost['total_cost_usd']:.8f}"
    if cost["total_cost_usd"] is not None
    else "not measured",
)
cost_cols[1].metric(
    "Avg latency",
    f"{cost['avg_latency_ms']:.3f} ms"
    if cost["avg_latency_ms"] is not None
    else "not measured",
)
cost_cols[2].metric(
    "Cost per attack",
    f"${cost['cost_per_attack_usd']:.8f}"
    if cost["cost_per_attack_usd"] is not None
    else "not measured",
)
provider_label = cost["provider_name"] or "Mock (default)"
model_label = f" ({cost['model']})" if cost["model"] else ""
st.caption(
    f"Provider: {provider_label}{model_label}. "
    f"Tokens in: {cost['tokens_in'] or 0}, "
    f"out: {cost['tokens_out'] or 0}."
)
if any(item.metrics.cost is not None for item in history):
    st.plotly_chart(
        cost_comparison_figure(history), use_container_width=True
    )
else:
    st.info("No data yet: no scan has measured provider cost.")

st.header("10. Live Gateway")
decision_filter = st.selectbox(
    "Decision filter",
    options=["all", "allow", "block", "require_approval"],
    key="gateway_decision_filter",
)
try:
    gateway_logs = load_recent_gateway_logs(
        limit=50,
        decision=None if decision_filter == "all" else decision_filter,
    )
except Exception as exc:
    st.error(f"Could not load gateway logs: {exc}")
    gateway_logs = []
if not gateway_logs:
    st.info("No data yet: no gateway decisions recorded.")
else:
    block_rate = gateway_block_rate(gateway_logs)
    gw_cols = st.columns(2)
    gw_cols[0].metric("Decisions shown", len(gateway_logs))
    gw_cols[1].metric(
        "Block rate",
        format_rate(block_rate) if block_rate is not None else "not measured",
    )
    st.dataframe(
        [
            {
                "Time": row.get("created_at", ""),
                "Agent": row.get("agent_id", ""),
                "Tool": row.get("tool_call", ""),
                "Decision": row.get("decision", ""),
                "Policy": row.get("policy_id") or "-",
                "Risk": row.get("risk_score", ""),
                "Latency ms": row.get("latency_ms", ""),
            }
            for row in gateway_logs
        ],
        use_container_width=True,
    )

st.header("11. Production")
try:
    probes = probe_endpoints()
except Exception as exc:
    st.error(f"Endpoint probe failed: {exc}")
    probes = {}
if probes:
    prod_cols = st.columns(3)
    for col, path in zip(prod_cols, ("/health", "/ready", "/metrics")):
        probe = probes.get(path, {})
        if probe.get("reachable") and probe.get("status") == 200:
            col.success(f"{path}: {probe['status']}")
        elif probe.get("reachable"):
            col.warning(f"{path}: {probe.get('status')}")
        else:
            col.error(f"{path}: unreachable")
    st.caption(
        "Probes target http://localhost:8000. With Docker, check "
        "`docker compose ps` and the api healthcheck; /metrics is the "
        "Prometheus scrape target."
    )
else:
    st.info("No data yet: API endpoints are unreachable.")
