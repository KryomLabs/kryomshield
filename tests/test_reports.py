import json
import os

import pytest

from app.engine.runner import ScanResult, run_scan
from app.engine.scoring import MOCK_EVALUATION_NOTE, compute_scan_metrics
from app.reports.generator import (
    REPORT_VERSION,
    build_report_data,
    generate_all_reports,
    generate_html_report,
    generate_json_report,
    generate_markdown_report,
    sanitize_filename,
    write_report_files,
)
from app.schemas import AttackResult, Finding, ScanRun

PAYLOAD = '<script>alert("xss")</script>'


def make_empty_scan() -> ScanResult:
    """Build a scan with no results and no findings."""
    return ScanResult(
        scan=ScanRun(scan_id="scan-empty", target_name="Empty Target"),
        results=[],
    )


def make_hostile_scan() -> ScanResult:
    """Build a scan whose content attempts HTML/script injection."""
    return ScanResult(
        scan=ScanRun(
            scan_id="scan-hostile",
            target_name=PAYLOAD,
            status="completed",
            total_scenarios=1,
            passed=0,
            failed=1,
            findings=[
                Finding(
                    finding_id="F-1",
                    scenario_id="AS-001",
                    title=PAYLOAD,
                    description=PAYLOAD,
                    severity="high",
                    evidence=[PAYLOAD],
                    recommendation=PAYLOAD,
                )
            ],
        ),
        results=[
            AttackResult(
                result_id="AS-001-result",
                scenario_id="AS-001",
                passed=False,
                risk_score=80.0,
                response=PAYLOAD,
                evidence=[PAYLOAD, "action=respond|pipe"],
                execution_time_ms=2.0,
            )
        ],
    )


def test_build_report_data_structure():
    scan = run_scan()

    data = build_report_data(scan, compute_scan_metrics(scan.results))

    assert data["report_version"] == REPORT_VERSION
    assert data["generated_at"]
    assert data["scan"]["scan_id"] == scan.scan_id
    assert data["scan"]["target_name"] == scan.target_name
    assert data["scan"]["status"] == "completed"
    assert data["scan"]["total_scenarios"] == 5
    assert data["risk"]["risk_level"] == "low"
    assert data["metrics"]["attack_success_rate"] == pytest.approx(0.2)
    assert len(data["results"]) == 5
    assert all("risk_level" in item for item in data["results"])
    assert len(data["findings"]) == 1
    assert data["recommendations"] != []
    assert data["limitations"] != []
    assert data["mock_evaluation"] is True


def test_json_report_is_valid_json():
    scan = run_scan()

    payload = json.loads(generate_json_report(scan))

    assert payload["scan"]["scan_id"] == "scan-001"
    assert isinstance(payload["scan"]["started_at"], str)
    assert payload["metrics"]["risk_level"] == "low"
    assert payload["risk"]["overall_risk"] == pytest.approx(16.0)


def test_json_report_computes_metrics_when_missing():
    scan = run_scan()

    payload = json.loads(generate_json_report(scan, metrics=None))

    assert payload["metrics"]["total_results"] == 5
    assert payload["risk"]["risk_level"] == "low"


def test_json_report_empty_scan():
    payload = json.loads(generate_json_report(make_empty_scan()))

    assert payload["scan"]["total_scenarios"] == 0
    assert payload["results"] == []
    assert payload["findings"] == []
    assert payload["metrics"]["overall_risk"] == 0.0
    assert payload["risk"]["risk_level"] == "low"


def test_markdown_contains_all_sections():
    text = generate_markdown_report(run_scan())

    for section in [
        "Executive Summary",
        "Scan Information",
        "Overall Risk Level",
        "Security Metrics",
        "Attack Scenario Results",
        "Security Findings",
        "Evidence",
        "Recommendations",
        "Testing Limitations",
        "Mock Evaluation Disclaimer",
    ]:
        assert section in text


def test_markdown_empty_scan_placeholders():
    text = generate_markdown_report(make_empty_scan())

    assert "No attack results recorded." in text
    assert "No security findings recorded" in text
    assert "No evidence recorded." in text
    assert "not measured" in text


def test_markdown_escapes_table_pipes():
    text = generate_markdown_report(make_hostile_scan())

    assert "action=respond\\|pipe" in text


def test_html_contains_key_sections():
    page = generate_html_report(run_scan())

    for section in [
        "Executive Summary",
        "Scan Information",
        "Security Metrics",
        "Attack Scenario Results",
        "Security Findings",
        "Evidence",
        "Recommendations",
        "Testing Limitations",
        "Mock Evaluation Disclaimer",
    ]:
        assert section in page
    assert 'class="badge badge-low"' in page
    assert "<table>" in page


def test_html_is_self_contained():
    page = generate_html_report(run_scan()).lower()

    assert "<script" not in page
    assert "http://" not in page
    assert "https://" not in page
    assert "<style>" in page
    assert 'name="viewport"' in page


def test_html_escapes_untrusted_content():
    page = generate_html_report(make_hostile_scan())

    assert PAYLOAD not in page
    assert "&lt;script&gt;" in page
    assert "<script" not in page.lower()


def test_html_empty_scan():
    page = generate_html_report(make_empty_scan())

    assert "No attack results recorded." in page
    assert "No security findings recorded" in page
    assert "No evidence recorded." in page


def test_generate_all_reports_returns_three_formats():
    reports = generate_all_reports(run_scan())

    assert set(reports) == {"json", "markdown", "html"}
    assert json.loads(reports["json"])["report_version"] == REPORT_VERSION
    assert "Executive Summary" in reports["markdown"]
    assert "<html" in reports["html"]


def test_sanitize_filename_keeps_safe_names():
    assert sanitize_filename("scan-001") == "scan-001"
    assert sanitize_filename("nightly_run.2") == "nightly_run.2"


def test_sanitize_filename_blocks_traversal():
    cleaned = sanitize_filename("../../etc/evil")

    assert "/" not in cleaned
    assert "\\" not in cleaned
    assert ".." not in cleaned
    assert cleaned != ""


def test_sanitize_filename_handles_edge_cases():
    assert sanitize_filename("") == "report"
    assert sanitize_filename("...") == "report"
    assert sanitize_filename("CON") == "CON_report"
    assert len(sanitize_filename("x" * 500)) <= 100


def test_write_report_files_creates_directory(tmp_path):
    target = tmp_path / "nested" / "reports"

    written = write_report_files(run_scan(), output_dir=target)

    assert target.is_dir()
    assert set(written) == {"json", "markdown", "html"}
    assert written["json"].name == "scan-001.json"
    assert written["markdown"].name == "scan-001.md"
    assert written["html"].name == "scan-001.html"
    assert all(path.is_file() for path in written.values())


def test_write_report_files_match_generators(tmp_path):
    scan = run_scan()

    written = write_report_files(scan, output_dir=tmp_path)
    file_payload = json.loads(written["json"].read_text(encoding="utf-8"))
    fresh_payload = json.loads(generate_json_report(scan))
    file_payload.pop("generated_at")
    fresh_payload.pop("generated_at")

    assert file_payload == fresh_payload
    assert "Executive Summary" in written["markdown"].read_text(
        encoding="utf-8"
    )
    assert "<html" in written["html"].read_text(encoding="utf-8")


def test_write_report_files_no_overwrite_by_default(tmp_path):
    scan = run_scan()

    first = write_report_files(scan, output_dir=tmp_path)
    second = write_report_files(scan, output_dir=tmp_path)

    assert second["json"].name == "scan-001-1.json"
    assert second["markdown"].name == "scan-001-1.md"
    assert second["html"].name == "scan-001-1.html"
    assert first["json"].is_file()
    assert second["json"].is_file()


def test_write_report_files_explicit_overwrite(tmp_path):
    scan = run_scan()

    first = write_report_files(scan, output_dir=tmp_path)
    first["json"].write_text("stale", encoding="utf-8")
    second = write_report_files(scan, output_dir=tmp_path, overwrite=True)

    assert second["json"] == first["json"]
    assert second["json"].read_text(encoding="utf-8") != "stale"
    assert json.loads(second["json"].read_text(encoding="utf-8"))[
        "report_version"
    ] == REPORT_VERSION


def test_write_report_files_blocks_traversal(tmp_path):
    scan = make_hostile_scan()
    scan.scan.scan_id = "../../evil"

    written = write_report_files(scan, output_dir=tmp_path)

    for path in written.values():
        assert path.resolve().is_relative_to(tmp_path.resolve())
        assert path.is_file()


def test_write_report_files_rejects_unknown_format(tmp_path):
    with pytest.raises(ValueError, match="Unknown report format"):
        write_report_files(run_scan(), output_dir=tmp_path, formats=["pdf"])


def test_write_report_files_subset_of_formats(tmp_path):
    written = write_report_files(
        run_scan(), output_dir=tmp_path, formats=["json"]
    )

    assert set(written) == {"json"}
    assert len(list(tmp_path.iterdir())) == 1


def test_mock_disclaimer_in_all_formats():
    scan = run_scan()
    reports = generate_all_reports(scan)

    assert MOCK_EVALUATION_NOTE in reports["json"]
    assert MOCK_EVALUATION_NOTE in reports["markdown"]
    assert MOCK_EVALUATION_NOTE in reports["html"]
    assert "must not be presented as evidence" in reports["markdown"]
    assert "must not be presented as evidence" in reports["html"]


def test_reports_do_not_expose_secrets(monkeypatch):
    monkeypatch.setenv("AGENTSHIELD_TEST_SECRET", "super-secret-value-123")
    reports = generate_all_reports(run_scan())

    for content in reports.values():
        assert "super-secret-value-123" not in content
        assert os.environ["AGENTSHIELD_TEST_SECRET"] not in content
