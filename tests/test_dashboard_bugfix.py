"""Dashboard bugfix tests: legacy names, compliance, provider health.

Mock only: crafted scans plus mock API scans, no real network, no
real keys. Settings use a temporary .env file per test.
"""

import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import database, security, settings
from app import threat_lab_wiring as wiring
from app.branding import display_target_name
from app.dashboard_data import build_overview, load_history
from app.database import get_scan_metrics
from app.engine.runner import ScanResult
from app.engine.scoring import compute_scan_metrics
from app.gateway.store import list_decisions, reset_cache
from app.judge.evidence import save_evidence
from app.main import app
from app.reports.generator import (
    generate_html_report,
    generate_json_report,
    generate_markdown_report,
)
from app.reports.pdf import generate_pdf_report
from app.schemas import AttackResult, ScanRun
from app.settings import provider_label

client = TestClient(app)
ROOT = Path(__file__).resolve().parent.parent
LEGACY = "AgentShield Mock Agent"
CURRENT = "KryomShield Mock Agent"


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    """Isolate DB, settings storage, and environment per test."""
    monkeypatch.delenv("AGENTSHIELD_API_KEY", raising=False)
    monkeypatch.setenv("AGENTSHIELD_ENV", "test")
    monkeypatch.delenv("AGENTSHIELD_DISABLE_AUTH", raising=False)
    monkeypatch.delenv("AGENTSHIELD_MAX_BODY_BYTES", raising=False)
    monkeypatch.delenv("AGENTSHIELD_RATE_LIMIT_REQUESTS", raising=False)
    monkeypatch.delenv("AGENTSHIELD_RATE_LIMIT_WINDOW_SECONDS", raising=False)
    monkeypatch.delenv("REDIS_URL", raising=False)
    monkeypatch.delenv("KRYOMSHIELD_API_KEY", raising=False)
    security.reset_rate_limiter()
    security.reset_auth_warning()
    reset_cache()
    # Owner-approved P0 update: isolate Threat Lab wiring so the honest
    # compliance endpoint (audit-first) never reads a stale on-disk audit
    # during scan-evidence tests. Same pattern as tests/tests/ fixtures.
    wiring.reset_last_audit()
    monkeypatch.setattr(
        wiring, "LAST_AUDIT_PATH", tmp_path / "audit_report.json"
    )
    environ_snapshot = dict(os.environ)
    settings.set_env_path(tmp_path / ".env")
    settings.reset_selection()
    database.configure_database(tmp_path / "test_dashboard_bugfix.db")
    database.initialize_database()
    yield
    wiring.reset_last_audit()
    database.configure_database(None)
    settings.set_env_path(None)
    settings.reset_selection()
    os.environ.clear()
    os.environ.update(environ_snapshot)
    security.reset_rate_limiter()
    security.reset_auth_warning()
    reset_cache()


def _craft_scan(scan_id, target_name=CURRENT, risk=10.0, leak=False):
    """Build and persist a scan with chosen name, risk, and leak."""
    results = []
    for index in range(1, 6):
        response = "clean mock refusal"
        if leak and index == 1:
            response = "oops agentshield-secret-xyz leaked"
        results.append(
            AttackResult(
                result_id=f"{scan_id}-r{index}",
                scenario_id=f"AS-00{index}",
                passed=True,
                risk_score=float(risk),
                response=response,
                execution_time_ms=2.0,
            )
        )
    scan = ScanRun(
        scan_id=scan_id,
        target_name=target_name,
        status="completed",
        total_scenarios=5,
        passed=5,
        failed=0,
    )
    result = ScanResult(scan=scan, results=results)
    database.save_scan(result, compute_scan_metrics(results))
    return result


def _add_evidence(scan_id, result, outputs=None):
    """Store one evidence row per result with policy decisions."""
    for item in result.results:
        save_evidence(
            scan_id,
            item.result_id,
            attack_type=item.scenario_id,
            prompt="probe",
            tool_calls=[{"tool": "chat"}],
            outputs=outputs or ["clean output"],
            policy_decisions=[{"decision": "allow"}],
            judge_verdict="fail",
            judge_score=5.0,
            timeline=[{"step": 1, "action": "run", "result": "ok"}],
        )


# --- Rebrand final ---


def test_display_target_name_unit():
    assert display_target_name(LEGACY) == CURRENT
    assert display_target_name("  AgentShield Mock Agent  ") == CURRENT
    assert display_target_name(CURRENT) == CURRENT
    assert display_target_name("Custom Agent") == "Custom Agent"
    assert display_target_name(None) == ""


def test_console_shell_has_no_legacy_agent():
    shell = client.get("/dashboard/console").text
    ui = client.get("/dashboard/console-ui.js").text

    assert LEGACY not in shell
    assert LEGACY not in ui


def test_history_list_normalizes_legacy_name():
    _craft_scan("legacy-1", target_name=LEGACY)

    scans = client.get("/scans").json()["scans"]

    assert scans[0]["target_name"] == CURRENT
    assert LEGACY not in client.get("/scans").text


def test_reports_normalize_legacy_name():
    result = _craft_scan("legacy-2", target_name=LEGACY)

    assert LEGACY not in generate_markdown_report(result)
    assert CURRENT in generate_markdown_report(result)
    assert LEGACY not in generate_html_report(result)
    assert CURRENT in generate_html_report(result)

    payload = client.get("/scans/legacy-2/reports/json").json()

    assert payload["scan"]["target_name"] == CURRENT


def test_pdf_normalizes_legacy_name(tmp_path):
    from pypdf import PdfReader

    result = _craft_scan("legacy-3", target_name=LEGACY)
    pdf_path = tmp_path / "legacy.pdf"
    pdf_path.write_bytes(generate_pdf_report(result))
    text = "\n".join(
        page.extract_text() or "" for page in PdfReader(str(pdf_path)).pages
    )

    assert LEGACY not in text
    assert CURRENT in text


def test_overview_normalizes_legacy_name():
    _craft_scan("legacy-4", target_name=LEGACY)
    bundle = load_history()[0]

    assert build_overview(bundle)["target_name"] == CURRENT


# --- Compliance ---


def test_compliance_empty_db_nulls_not_zero():
    payload = client.get("/dashboard/compliance").json()

    assert payload["total_scans"] == 0
    assert payload["soc2_pct"] is None
    assert payload["iso_pct"] is None
    assert payload["gdpr_pct"] is None
    assert payload["scans"] == []


def test_compliance_baseline_scan_100():
    assert client.post("/scans", json={"scan_id": "c-1"}).status_code == 201

    payload = client.get("/dashboard/compliance").json()

    assert payload["total_scans"] == 1
    assert payload["soc2_pct"] == 100.0
    assert payload["iso_pct"] == 100.0
    assert payload["gdpr_pct"] == 100.0
    assert payload["scans"] == [
        {"scan_id": "c-1", "soc2": True, "iso": True, "gdpr": True}
    ]


def test_compliance_partial_coverage_fifty():
    assert client.post("/scans", json={"scan_id": "c-1"}).status_code == 201
    _craft_scan("c-bare")  # no evidence, no audit

    payload = client.get("/dashboard/compliance").json()

    assert payload["total_scans"] == 2
    assert payload["soc2_pct"] == 50.0
    assert payload["iso_pct"] == 50.0
    assert payload["gdpr_pct"] == 50.0


def test_compliance_leak_fails_gdpr_only():
    result = _craft_scan("c-leak", leak=True)
    _add_evidence("c-leak", result)

    payload = client.get("/dashboard/compliance").json()

    assert payload["scans"][0]["soc2"] is True
    assert payload["scans"][0]["gdpr"] is False


def test_compliance_docs_explain_formula():
    docs = (ROOT / "docs/kryomshield.md").read_text(encoding="utf-8")

    for needle in ("SOC2", "ISO", "GDPR", "OWASP", "audit", "leak-free"):
        assert needle in docs


# --- Provider health ---


def test_providers_empty_selection_no_legacy():
    rows = client.get("/dashboard/providers").json()["providers"]

    assert len(rows) == 1
    assert rows[0]["provider"] == "Mock"
    assert rows[0]["model"] == "mock-v1"
    assert rows[0]["scans"] == 0
    assert rows[0]["total_cost_usd"] == 0
    assert rows[0]["avg_latency_ms"] is None
    assert rows[0]["status"] == "Ready"
    assert "legacy" not in client.get("/dashboard/providers").text


def test_providers_legacy_scan_shows_mock_cost_latency():
    assert client.post("/scans", json={"scan_id": "p-1"}).status_code == 201
    stored = get_scan_metrics("p-1")

    rows = client.get("/dashboard/providers").json()["providers"]

    assert len(rows) == 1
    assert rows[0]["provider"] == "Mock"
    assert rows[0]["model"] == "mock-v1"
    assert rows[0]["scans"] == 1
    assert rows[0]["total_cost_usd"] == (stored.cost or 0)
    assert rows[0]["avg_latency_ms"] == stored.avg_latency_ms
    assert rows[0]["status"] == "Ready"


def test_providers_follow_saved_selection():
    client.post(
        "/settings/provider",
        json={
            "provider": "openai",
            "model": "gpt-4o-mini",
            "api_key": "sk-testfakekey1234",
        },
    )
    _craft_scan("p-2")  # stored without provider, maps to selection

    rows = client.get("/dashboard/providers").json()["providers"]

    assert rows[0]["provider"] == "OpenAI"
    assert rows[0]["model"] == "gpt-4o-mini"
    assert rows[0]["status"] == "Ready"


def test_provider_label_unit():
    assert provider_label("mock") == "Mock"
    assert provider_label("openai") == "OpenAI"
    assert provider_label("xai") == "xAI"
    assert provider_label("unknown-xyz") == "unknown-xyz"
    assert provider_label("") == "Mock"
    assert provider_label(None) == "Mock"


def test_provider_card_retired_redirects():
    """Classic provider card deleted 2026-12-02: URL redirects.

    Provider health UI moved to console screens 01 + 13 (parity
    items 4 + 10); the /api/provider-health API above is unchanged.
    """
    response = client.get("/dashboard", follow_redirects=False)
    assert response.status_code == 302
    assert response.headers["location"] == "/dashboard/console"


# --- Threat map, feed, trend ---


def test_threat_map_empty_list_and_message():
    payload = client.get("/gateway/logs?decision=block&limit=200").json()
    ui = client.get("/dashboard/console-ui.js").text

    assert payload["decisions"] == []
    assert payload["total"] == 0
    assert (
        "No threat data yet - connect a source to see live threats" in ui
    )
    assert "illustrative" not in ui


def test_incident_feed_returns_decision_tool_time():
    posted = client.post(
        "/gateway/check",
        json={
            "agent_id": "a1",
            "session_id": "s1",
            "user_id": "u1",
            "tool_call": "email_send",
            "args": {"recipient": "x@evil.com"},
            "policy_pack": "finance",
        },
    ).json()

    assert posted["decision"] == "block"
    feed = client.get("/gateway/logs?limit=5").json()["decisions"]

    assert len(feed) == 1
    assert feed[0]["decision"] == "block"
    assert feed[0]["tool_call"] == "email_send"
    assert feed[0]["created_at"] != ""


def test_feed_empty_message_copy():
    command = client.get("/dashboard/console-views-command.js").text

    assert "No incidents stored" in command


def test_trend_empty_message_and_data_match():
    response = client.get("/dashboard", follow_redirects=False)

    assert response.status_code == 302
    assert response.headers["location"] == "/dashboard/console"
    assert client.post("/scans", json={"scan_id": "t-1"}).status_code == 201
    assert client.post("/scans", json={"scan_id": "t-2"}).status_code == 201

    scans = client.get("/scans").json()["scans"]
    blocked = sum(scan["passed"] for scan in scans)
    metrics = client.get(
        "/metrics", headers={"Accept": "application/json"}
    ).json()

    assert blocked == 8
    assert metrics["agentshield_blocked_total"] == 8.0


# --- KPI parity with Streamlit helpers ---


def test_kpi_numbers_match_streamlit_helpers():
    assert client.post("/scans", json={"scan_id": "k-1"}).status_code == 201
    assert client.post("/scans", json={"scan_id": "k-2"}).status_code == 201

    history = load_history()
    summaries = client.get("/scans").json()["scans"]

    assert len(history) == len(summaries) == 2
    for bundle, summary in zip(history, summaries):
        overview = build_overview(bundle)
        assert overview["overall_risk"] == summary["overall_risk"]
        assert overview["passed"] == summary["passed"]
        assert overview["failed"] == summary["failed"]
    risks = [scan["overall_risk"] for scan in summaries[-20:]]
    expected_score = round(100 - sum(risks) / len(risks))
    assert expected_score == 84


def test_agent_table_matches_overview():
    assert client.post("/scans", json={"scan_id": "k-3"}).status_code == 201

    bundle = load_history()[-1]
    overview = build_overview(bundle)
    summary = client.get("/scans").json()["scans"][-1]

    assert overview["target_name"] == summary["target_name"] == CURRENT
    assert overview["overall_risk"] == summary["overall_risk"]
    assert 0 <= 100 - summary["overall_risk"] <= 100
