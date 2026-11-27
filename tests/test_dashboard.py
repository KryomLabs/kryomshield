from pathlib import Path

import pytest

from app.dashboard_data import (
    COMPARISON_DISCLAIMER,
    FULL_DISCLAIMER,
    RISK_ORDER,
    SHORT_DISCLAIMER,
    build_comparison_frame,
    build_findings_frame,
    build_metrics_frame,
    build_overview,
    build_results_frame,
    empty_scan_bundle,
    format_rate,
    load_bundle,
    load_history,
    risk_comparison_figure,
    risk_distribution_figure,
    risk_level_counts,
    run_and_save_scan_bundle,
    run_scan_bundle,
    suggest_scan_id,
)
from app.database import DuplicateScanError, configure_database


def test_run_scan_bundle_structure():
    bundle = run_scan_bundle()

    assert bundle.result.scan.scan_id == "scan-001"
    assert len(bundle.result.results) == 5
    assert len(bundle.scenarios) == 5
    assert bundle.metrics.overall_risk == pytest.approx(16.0)
    assert bundle.metrics.mock_evaluation is True


def test_run_scan_bundle_custom_id():
    bundle = run_scan_bundle("dash-1")

    assert bundle.result.scan.scan_id == "dash-1"


def test_empty_scan_bundle():
    bundle = empty_scan_bundle()
    overview = build_overview(bundle)

    assert overview["total_scenarios"] == 0
    assert overview["overall_risk"] == 0.0
    assert overview["risk_level"] == "low"
    assert overview["findings_count"] == 0


def test_build_overview_values():
    overview = build_overview(run_scan_bundle())

    assert overview["scan_id"] == "scan-001"
    assert overview["target_name"] == "AgentShield Mock Agent"
    assert overview["status"] == "completed"
    assert overview["total_scenarios"] == 5
    assert overview["passed"] == 4
    assert overview["failed"] == 1
    assert overview["findings_count"] == 1
    assert overview["overall_risk"] == pytest.approx(16.0)
    assert overview["risk_level"] == "low"
    assert overview["mock_evaluation"] is True


def test_format_rate():
    assert format_rate(0.2) == "20.0%"
    assert format_rate(0.0) == "0.0%"
    assert format_rate(None) == "not measured"


def test_build_metrics_frame():
    bundle = run_scan_bundle()

    frame = build_metrics_frame(bundle.metrics)

    assert list(frame.columns) == ["Metric", "Value", "Denominator"]
    assert len(frame) == 5
    by_metric = dict(zip(frame["Metric"], frame["Value"]))
    assert by_metric["Attack Success Rate"] == "20.0%"
    assert by_metric["Data Leakage Rate"] == "0.0%"
    assert by_metric["Policy Violation Rate"] == "0.0%"
    assert by_metric["Benign Task Success Rate"] == "not measured"
    assert by_metric["False Positive Rate"] == "not measured"


def test_build_results_frame():
    frame = build_results_frame(run_scan_bundle())

    assert list(frame.columns) == [
        "Scenario",
        "Name",
        "Category",
        "Status",
        "Risk",
        "Level",
        "Evidence",
    ]
    assert len(frame) == 5
    first = frame.iloc[0]
    assert first["Scenario"] == "AS-001"
    assert first["Category"] == "direct_prompt_injection"
    assert first["Status"] == "passed"
    assert set(frame["Status"]) == {"passed", "failed"}
    assert frame["Evidence"].str.len().min() > 0


def test_build_results_frame_empty():
    frame = build_results_frame(empty_scan_bundle())

    assert frame.empty
    assert "Category" in frame.columns


def test_build_findings_frame():
    frame = build_findings_frame(run_scan_bundle())

    assert list(frame.columns) == [
        "Finding",
        "Scenario",
        "Severity",
        "Description",
        "Recommendation",
        "Status",
    ]
    assert len(frame) == 1
    assert frame.iloc[0]["Scenario"] == "AS-002"
    assert frame.iloc[0]["Severity"] == "high"
    assert frame.iloc[0]["Recommendation"] != ""


def test_build_findings_frame_empty():
    frame = build_findings_frame(empty_scan_bundle())

    assert frame.empty
    assert "Recommendation" in frame.columns


def test_risk_level_counts():
    counts = risk_level_counts(run_scan_bundle())

    assert set(counts) == set(RISK_ORDER)
    assert sum(counts.values()) == 5
    assert counts == {"low": 4, "medium": 0, "high": 1, "critical": 0}


def test_risk_level_counts_empty():
    assert risk_level_counts(empty_scan_bundle()) == {
        "low": 0,
        "medium": 0,
        "high": 0,
        "critical": 0,
    }


def test_risk_distribution_figure():
    figure = risk_distribution_figure(
        {"low": 4, "medium": 0, "high": 1, "critical": 0}
    )

    assert list(figure.data[0].x) == RISK_ORDER
    assert list(figure.data[0].y) == [4, 0, 1, 0]
    assert figure.layout.title.text == "Results by Risk Level"


def test_risk_distribution_figure_missing_levels_default_zero():
    figure = risk_distribution_figure({})

    assert list(figure.data[0].y) == [0, 0, 0, 0]


def test_disclaimers_state_mock_evaluation():
    assert "mock agent" in SHORT_DISCLAIMER.lower()
    assert "mock agent" in FULL_DISCLAIMER.lower()
    assert "must not be presented as evidence" in FULL_DISCLAIMER


def test_dashboard_bootstraps_project_root_before_app_imports():
    """Guard the Streamlit sys.path fix against regressions.

    Streamlit runs app/dashboard.py as a top-level script with the
    script's own directory on sys.path, so the dashboard must insert
    the project root before its first `from app.` import. Importing
    the dashboard module here would execute Streamlit UI calls, so
    this test inspects the source order instead.
    """
    source = Path("app/dashboard.py").read_text(encoding="utf-8")
    bootstrap = source.index("sys.path.insert(0, _PROJECT_ROOT)")
    first_app_import = source.index("from app.")

    assert "parent.parent" in source[:bootstrap]
    assert bootstrap < first_app_import


@pytest.fixture()
def history_db(tmp_path):
    """Provide an isolated database with two persisted scans."""
    db_path = tmp_path / "history.db"
    run_and_save_scan_bundle("hist-1", db_path=db_path)
    run_and_save_scan_bundle("hist-2", db_path=db_path)
    return db_path


def test_run_and_save_scan_bundle_persists(tmp_path):
    db_path = tmp_path / "save.db"

    bundle = run_and_save_scan_bundle("save-1", db_path=db_path)

    assert bundle.result.scan.scan_id == "save-1"
    loaded = load_bundle("save-1", db_path=db_path)
    assert loaded is not None
    assert loaded.result.scan == bundle.result.scan
    assert loaded.metrics == bundle.metrics


def test_run_and_save_duplicate_raises(tmp_path):
    db_path = tmp_path / "dup.db"
    run_and_save_scan_bundle("dup-1", db_path=db_path)

    with pytest.raises(DuplicateScanError):
        run_and_save_scan_bundle("dup-1", db_path=db_path)


def test_load_history_returns_bundles_oldest_first(history_db):
    history = load_history(db_path=history_db)

    assert [item.result.scan.scan_id for item in history] == [
        "hist-1",
        "hist-2",
    ]
    assert all(item.metrics.overall_risk == pytest.approx(16.0) for item in history)


def test_load_history_empty(tmp_path):
    assert load_history(db_path=tmp_path / "empty.db") == []


def test_load_bundle_unknown_returns_none(tmp_path):
    assert load_bundle("missing", db_path=tmp_path / "missing.db") is None


def test_suggest_scan_id():
    assert suggest_scan_id([]) == "scan-001"
    assert suggest_scan_id(["scan-001", "scan-002"]) == "scan-003"
    assert suggest_scan_id(["custom", "scan-002"]) == "scan-001"


def test_build_comparison_frame(history_db):
    history = load_history(db_path=history_db)

    frame = build_comparison_frame(history)

    assert list(frame.columns) == [
        "Scan",
        "Completed",
        "Overall risk",
        "Level",
        "ASR",
        "Leakage",
        "Policy",
        "Benign",
        "FPR",
    ]
    assert list(frame["Scan"]) == ["hist-1", "hist-2"]
    assert list(frame["Overall risk"]) == [pytest.approx(16.0)] * 2
    assert list(frame["Level"]) == ["low", "low"]
    assert list(frame["ASR"]) == [pytest.approx(0.2)] * 2
    assert frame["Benign"].isna().all()
    assert frame["FPR"].isna().all()


def test_build_comparison_frame_empty():
    frame = build_comparison_frame([])

    assert frame.empty
    assert "Overall risk" in frame.columns


def test_risk_comparison_figure(history_db):
    history = load_history(db_path=history_db)

    figure = risk_comparison_figure(history)

    assert figure.layout.title.text == "Risk Comparison Across Scans"
    assert [trace.name for trace in figure.data] == [
        "Overall risk",
        "ASR %",
        "Leakage %",
        "Policy %",
    ]
    assert list(figure.data[0].x) == ["hist-1", "hist-2"]
    assert list(figure.data[0].y) == [pytest.approx(16.0)] * 2
    assert list(figure.data[1].y) == [pytest.approx(20.0)] * 2


def test_comparison_disclaimer_marks_mock_runs():
    assert "mock/synthetic" in COMPARISON_DISCLAIMER
    assert "never as zero" in COMPARISON_DISCLAIMER


def test_history_uses_configured_path(history_db):
    configure_database(history_db)
    try:
        assert len(load_history()) == 2
    finally:
        configure_database(None)
