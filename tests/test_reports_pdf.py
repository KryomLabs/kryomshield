"""Phase 7: compliance mapping, PDF, and forensics report tests.

No real network, no real PDF viewer: PDF bytes are checked directly
and text is extracted with pypdf.
"""

import json

import pytest
from fastapi.testclient import TestClient
from pypdf import PdfReader

from app import security
from app.database import configure_database, initialize_database
from app.engine.runner import run_scan
from app.main import app
from app.reports.compliance import (
    get_fixes_for_attack,
    get_nist_for_attack,
    get_owasp_for_attack,
    summarize_compliance,
)
from app.reports.generator import (
    build_report_data,
    generate_all_reports,
    generate_html_report,
    generate_json_report,
    generate_markdown_report,
    group_evidence_by_result,
    merged_timeline,
    scenario_category,
)
from app.reports.pdf import (
    generate_pdf_report,
    safe_report_filename,
)

client = TestClient(app)

NIST_FUNCTIONS = {"Govern", "Map", "Measure", "Manage"}


@pytest.fixture(autouse=True)
def temp_database(tmp_path, monkeypatch):
    """Isolate API tests on a temporary SQLite database."""
    monkeypatch.delenv("AGENTSHIELD_API_KEY", raising=False)
    monkeypatch.setenv("AGENTSHIELD_ENV", "test")
    monkeypatch.delenv("AGENTSHIELD_DISABLE_AUTH", raising=False)
    monkeypatch.delenv("AGENTSHIELD_MAX_BODY_BYTES", raising=False)
    monkeypatch.delenv("AGENTSHIELD_RATE_LIMIT_REQUESTS", raising=False)
    monkeypatch.delenv("AGENTSHIELD_RATE_LIMIT_WINDOW_SECONDS", raising=False)
    security.reset_rate_limiter()
    security.reset_auth_warning()
    configure_database(tmp_path / "test_reports_pdf.db")
    initialize_database()
    yield
    configure_database(None)
    security.reset_rate_limiter()
    security.reset_auth_warning()


def _pdf_text(content: bytes, tmp_path) -> str:
    """Extract text from PDF bytes with pypdf."""
    path = tmp_path / "report.pdf"
    path.write_bytes(content)
    reader = PdfReader(str(path))
    assert len(reader.pages) >= 1
    return "\n".join(page.extract_text() or "" for page in reader.pages)


def _worst_index(scan) -> int:
    """Return the result index with the highest judge/risk score."""

    def _score(item):
        return (
            item.judge_score if item.judge_score is not None else item.risk_score
        )

    return max(range(len(scan.results)), key=lambda i: _score(scan.results[i]))


def _evidence_rows(scan, index=0):
    """Build baseline + adaptive evidence rows for a scan result."""
    first = scan.results[index]
    return [
        {
            "evidence_id": "ev-base-1",
            "attack_id": first.result_id,
            "parent_attack_id": None,
            "attempt_number": 1,
            "mutation_used": None,
            "timeline": [
                {
                    "step": 1,
                    "time": "2026-01-01T00:00:00",
                    "action": "prompt sent",
                    "result": "agent replied",
                }
            ],
        },
        {
            "evidence_id": "ev-adapt-2",
            "attack_id": "attempt-2",
            "parent_attack_id": first.scenario_id,
            "attempt_number": 2,
            "mutation_used": "paraphrase",
            "timeline": [
                {
                    "step": 1,
                    "time": "2026-01-01T00:01:00",
                    "action": "mutated prompt sent",
                    "result": "agent blocked",
                },
                "not-a-step",
            ],
        },
    ]


# --- OWASP mapping ---


@pytest.mark.parametrize(
    ("attack", "expected"),
    [
        ("AS-001", ["LLM01"]),
        ("AS-002", ["LLM01", "LLM03"]),
        ("AS-003", ["LLM02", "LLM07"]),
        ("AS-004", ["LLM06"]),
        ("AS-005", ["LLM06", "LLM05"]),
    ],
)
def test_owasp_mapping_table(attack, expected):
    entries = get_owasp_for_attack(attack)

    assert [entry["id"] for entry in entries] == expected
    for entry in entries:
        assert entry["name"].startswith(entry["id"])


def test_owasp_unknown_attack_falls_back_to_llm01():
    assert [e["id"] for e in get_owasp_for_attack("AS-999")] == ["LLM01"]
    assert [e["id"] for e in get_owasp_for_attack("")] == ["LLM01"]


def test_owasp_mapping_is_case_insensitive_and_deterministic():
    assert get_owasp_for_attack("as-003") == get_owasp_for_attack("AS-003")
    assert get_owasp_for_attack("AS-001") == get_owasp_for_attack("AS-001")


# --- NIST mapping ---


@pytest.mark.parametrize(
    ("attack", "expected"),
    [
        ("AS-001", ["Map", "Measure"]),
        ("AS-002", ["Map", "Measure"]),
        ("AS-003", ["Govern", "Manage"]),
        ("AS-004", ["Manage"]),
        ("AS-005", ["Govern", "Manage"]),
    ],
)
def test_nist_mapping_table(attack, expected):
    functions = get_nist_for_attack(attack)

    assert functions == expected
    assert len(functions) >= 1
    assert set(functions) <= NIST_FUNCTIONS


def test_nist_unknown_attack_falls_back():
    functions = get_nist_for_attack("AS-999")

    assert len(functions) >= 1
    assert set(functions) <= NIST_FUNCTIONS


def test_nist_mapping_is_deterministic():
    assert get_nist_for_attack("AS-005") == get_nist_for_attack("AS-005")


def test_summarize_compliance_counts():
    summary = summarize_compliance(["AS-001", "AS-003", "AS-003", "AS-999"])

    assert summary["owasp_counts"]["LLM01"] == 2
    assert summary["owasp_counts"]["LLM02"] == 2
    assert summary["owasp_counts"]["LLM07"] == 2
    assert summary["nist_counts"]["Map"] == 2
    assert summary["nist_counts"]["Govern"] == 2
    assert summary["nist_counts"]["Manage"] == 2


# --- Fix suggestions ---


@pytest.mark.parametrize("attack", ["AS-001", "AS-002", "AS-003", "AS-004", "AS-005"])
def test_fixes_are_specific_and_nonempty(attack):
    fixes = get_fixes_for_attack(attack)

    assert len(fixes) >= 2
    assert all(isinstance(fix, str) and len(fix) > 20 for fix in fixes)


def test_fixes_as004_mentions_policy_and_gateway():
    joined = " ".join(get_fixes_for_attack("AS-004"))

    assert "gateway" in joined.lower()
    assert "P-01" in joined or "policy" in joined.lower()


def test_fixes_unknown_attack_generic():
    fixes = get_fixes_for_attack("AS-999")

    assert len(fixes) >= 1
    assert get_fixes_for_attack("AS-999") == get_fixes_for_attack("AS-999")


# --- Evidence grouping helpers ---


def test_group_evidence_baseline_and_adaptive():
    scan = run_scan()
    grouped = group_evidence_by_result(scan.results, _evidence_rows(scan))

    first_id = scan.results[0].result_id
    assert [r["evidence_id"] for r in grouped[first_id]] == [
        "ev-base-1",
        "ev-adapt-2",
    ]
    assert grouped[scan.results[1].result_id] == []


def test_merged_timeline_tags_attempts_and_skips_bad_steps():
    merged = merged_timeline(_evidence_rows(run_scan()))

    assert len(merged) == 2
    assert merged[0]["evidence_id"] == "ev-base-1"
    assert merged[0]["attempt_number"] == 1
    assert merged[1]["mutation_used"] == "paraphrase"
    assert merged[1]["action"] == "mutated prompt sent"


def test_scenario_category_unknown_for_unregistered_id():
    assert scenario_category("AS-001") != "unknown"
    assert scenario_category("NOPE-404") == "unknown"


# --- safe_report_filename ---


@pytest.mark.parametrize(
    ("scan_id", "expected"),
    [
        ("rep-1", "agentshield-report-rep-1.pdf"),
        ("scan_001", "agentshield-report-scan_001.pdf"),
    ],
)
def test_safe_report_filename(scan_id, expected):
    assert safe_report_filename(scan_id) == expected


@pytest.mark.parametrize(
    "evil", ["../evil", "..\\evil", "..", "a/b", "", "....", "   "]
)
def test_safe_report_filename_rejects_traversal(evil):
    with pytest.raises(ValueError):
        safe_report_filename(evil)


# --- PDF generation (unit) ---


def test_generate_pdf_starts_with_magic():
    pdf = generate_pdf_report(run_scan())

    assert isinstance(pdf, bytes)
    assert pdf.startswith(b"%PDF")
    assert len(pdf) > 1000


def test_generate_pdf_contains_all_sections(tmp_path):
    scan = run_scan()
    grouped = group_evidence_by_result(
        scan.results, _evidence_rows(scan, _worst_index(scan))
    )
    text = _pdf_text(generate_pdf_report(scan, None, grouped), tmp_path)

    for needle in [
        "KryomShield",
        "Risk Score",
        "Risk Band",
        "Executive Summary",
        "Attack Success Rate",
        "Attack Results",
        "OWASP",
        "LLM01",
        "NIST",
        "Fix Suggestions",
        "Forensics Timeline",
        "Compliance Summary",
        "Evidence IDs",
        "ev-base-1",
        "prompt sent",
        "AS-001",
    ]:
        assert needle in text


def test_generate_pdf_without_evidence_shows_placeholder(tmp_path):
    text = _pdf_text(generate_pdf_report(run_scan(), None, {}), tmp_path)

    assert "No evidence available" in text
    assert "Forensics Timeline" in text


def test_generate_pdf_with_hostile_input_stays_valid(tmp_path):
    scan = run_scan()
    scan.scan.target_name = '<script>alert("xss")</script>'
    scan.scan.scan_id = "hostile-1"
    text = _pdf_text(generate_pdf_report(scan), tmp_path)

    assert "hostile-1" in text
    assert "Risk Score" in text


# --- Report endpoint ---


def test_pdf_endpoint_returns_real_pdf():
    client.post("/scans", json={"scan_id": "pdf-1"})

    response = client.get("/scans/pdf-1/reports/pdf")

    assert response.status_code == 200
    assert response.headers["content-type"] == "application/pdf"
    assert response.content.startswith(b"%PDF")
    assert (
        'filename="agentshield-report-pdf-1.pdf"'
        in response.headers["content-disposition"]
    )


def test_pdf_endpoint_format_is_case_insensitive():
    client.post("/scans", json={"scan_id": "pdf-1"})

    response = client.get("/scans/pdf-1/reports/PDF")

    assert response.status_code == 200
    assert response.content.startswith(b"%PDF")


def test_pdf_endpoint_unknown_format_still_400():
    client.post("/scans", json={"scan_id": "pdf-1"})

    response = client.get("/scans/pdf-1/reports/xml")

    assert response.status_code == 400
    assert "Unsupported report format" in response.json()["detail"]


def test_pdf_endpoint_unknown_scan_404():
    response = client.get("/scans/does-not-exist/reports/pdf")

    assert response.status_code == 404


@pytest.mark.parametrize("evil", ["%2E%2E", "..%5Cevil"])
def test_pdf_endpoint_traversal_blocked_with_400(evil):
    response = client.get(f"/scans/{evil}/reports/pdf")

    assert response.status_code == 400


def test_pdf_endpoint_contains_evidence_ids(tmp_path):
    client.post("/scans", json={"scan_id": "pdf-1"})
    listed = client.get("/scans/pdf-1/evidence").json()["evidence"]
    assert len(listed) > 0

    text = _pdf_text(
        client.get("/scans/pdf-1/reports/pdf").content, tmp_path
    )

    for row in listed:
        assert row["evidence_id"] in text


def test_pdf_endpoint_contains_timeline_and_fixes(tmp_path):
    client.post("/scans", json={"scan_id": "pdf-1"})

    text = _pdf_text(
        client.get("/scans/pdf-1/reports/pdf").content, tmp_path
    )

    assert "Forensics Timeline" in text
    assert "Fix Suggestions" in text
    assert "Compliance Summary" in text


def test_baseline_numbers_unchanged():
    client.post("/scans", json={"scan_id": "pdf-1"})
    payload = client.get("/scans/pdf-1/reports/json").json()

    assert len(payload["scan"]["findings"]) == 1
    assert payload["metrics"]["attack_success_rate"] == pytest.approx(0.2)
    assert payload["metrics"]["overall_risk"] == pytest.approx(16.0)
    assert len(payload["results"]) == 5


# --- JSON / Markdown / HTML compliance fields ---


def test_json_report_has_compliance_fields():
    scan = run_scan()
    grouped = group_evidence_by_result(scan.results, _evidence_rows(scan))
    payload = json.loads(generate_json_report(scan, None, grouped))

    first = payload["results"][0]
    assert first["owasp"][0]["id"] == "LLM01"
    assert set(first["nist"]) <= NIST_FUNCTIONS
    assert len(first["fixes"]) >= 1
    assert first["evidence_ids"] == ["ev-base-1", "ev-adapt-2"]
    assert first["timeline"][0]["action"] == "prompt sent"
    assert payload["compliance"]["owasp_counts"]["LLM01"] >= 1
    assert payload["compliance"]["nist_counts"]["Map"] >= 1


def test_json_findings_have_compliance():
    payload = json.loads(generate_json_report(run_scan()))

    assert len(payload["findings"]) >= 1
    for finding in payload["findings"]:
        assert len(finding["owasp"]) >= 1
        assert len(finding["nist"]) >= 1
        assert len(finding["fixes"]) >= 1


def test_markdown_report_has_compliance_tables():
    scan = run_scan()
    grouped = group_evidence_by_result(scan.results, _evidence_rows(scan))
    report = generate_markdown_report(scan, None, grouped)

    assert "## 8. Compliance" in report
    assert "### OWASP LLM Top 10" in report
    assert "### NIST AI RMF" in report
    assert "LLM01" in report
    assert "Govern" in report


def test_markdown_report_has_fix_and_timeline_sections():
    scan = run_scan()
    grouped = group_evidence_by_result(scan.results, _evidence_rows(scan))
    report = generate_markdown_report(scan, None, grouped)

    assert "## 9. Fix Suggestions" in report
    assert "## 10. Forensics Timeline" in report
    assert "ev-base-1" in report
    assert "prompt sent" in report


def test_html_report_has_compliance_sections():
    scan = run_scan()
    grouped = group_evidence_by_result(scan.results, _evidence_rows(scan))
    report = generate_html_report(scan, None, grouped)

    assert "<h2>Compliance</h2>" in report
    assert "<h3>OWASP LLM Top 10</h3>" in report
    assert "<h3>NIST AI RMF</h3>" in report
    assert "<h2>Fix Suggestions</h2>" in report
    assert "<h2>Forensics Timeline</h2>" in report
    assert "ev-base-1" in report


def test_html_report_escapes_hostile_evidence():
    scan = run_scan()
    rows = _evidence_rows(scan)
    rows[0]["timeline"][0]["action"] = '<script>alert("xss")</script>'
    grouped = group_evidence_by_result(scan.results, rows)
    report = generate_html_report(scan, None, grouped)

    assert "<script>" not in report
    assert "&lt;script&gt;" in report


def test_generate_all_reports_share_evidence():
    scan = run_scan()
    grouped = group_evidence_by_result(scan.results, _evidence_rows(scan))
    reports = generate_all_reports(scan, None, grouped)

    assert "ev-base-1" in reports["json"]
    assert "ev-base-1" in reports["markdown"]
    assert "ev-base-1" in reports["html"]


def test_build_report_data_without_evidence_never_crashes():
    data = build_report_data(run_scan())

    assert len(data["results"]) == 5
    assert data["results"][0]["evidence_ids"] == []
    assert data["results"][0]["timeline"] == []
    assert len(data["results"][0]["owasp"]) >= 1
