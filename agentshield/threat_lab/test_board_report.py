"""Board Report tests: real numbers, honest empty, safe share."""

from __future__ import annotations

import json

import pytest

from agentshield.threat_lab.alerts import (
    ALERT_BOARD_REPORT,
    AlertManager,
)
from agentshield.threat_lab.board_report import (
    DISCLAIMER,
    EMPTY_MESSAGE,
    SIMULATED_LABEL,
    CEOBoardReportGenerator,
    summary_preserves_numbers,
)
from agentshield.threat_lab.predictive import get_forecast

NOW = 1_700_000_000.0
DAY = 86400.0


def _pt(source, attack=None, critical=0, blocked=0, days_ago=1.0):
    return {
        "source": source,
        "attack_type": attack,
        "critical": critical,
        "blocked": blocked,
        "at": NOW - days_ago * DAY,
    }


def _sources(**over):
    base = {
        "history": [
            _pt("audit", "prompt_injection", critical=0, days_ago=2.0),
            _pt("audit", None, critical=1, days_ago=3.0),
            _pt("demo", "prompt_injection", blocked=1, days_ago=1.0),
            _pt("demo", "memory_poisoning", blocked=1, days_ago=4.0),
            _pt("learning", "prompt_injection", days_ago=5.0),
        ],
        "healing_actions": [
            {"issue_type": "tighten_prompt_rule", "status": "healed",
             "created_at": "2023-11-14T10:00:00+00:00"},
            {"issue_type": "clear_poisoned_memory_entry",
             "status": "proposed",
             "created_at": "2023-11-14T11:00:00+00:00"},
        ],
        "passports": [
            {"status": "Active"},
            {"status": "Active"},
            {"status": "Revoked"},
        ],
        "invoices_pending": 2,
        "alerts": [
            {"created_at": "2023-11-14T12:00:00+00:00"},
            {"created_at": "2023-11-14T13:00:00+00:00"},
        ],
    }
    base.update(over)
    return base


@pytest.fixture()
def generator():
    alerts = AlertManager(persist=False)
    return CEOBoardReportGenerator(alert_manager=alerts, persist=False)


def test_report_uses_real_numbers(generator) -> None:
    """Distinctive inputs appear exactly; nothing is hardcoded."""
    report = generator.generate_board_report(
        "last_30d", "admin-1", sources=_sources(), now=NOW
    )
    assert report["empty_state"] is False
    assert report["protection_summary"]["audits_run"] == 2
    assert report["protection_summary"]["demos_run"] == 2
    assert report["protection_summary"]["attacks_attempted"] == 4
    assert report["protection_summary"]["alerts_sent"] == 2
    assert report["money_saved"]["demo_loss_prevented_usd"] == (
        15000.0 + 45000.0
    )
    assert report["fixed_summary"]["healed"] == 1
    assert report["fixed_summary"]["pending_approval"] == 1
    assert report["passport_coverage"]["coverage_pct"] == 67
    assert report["invoices_pending_line"] == "2 invoices pending."
    assert "4 audits" not in report["data_sources"]
    assert "2 audits, 2 demos" in report["data_sources"]


def test_empty_period_returns_empty_state(generator) -> None:
    """Old-only data in 30d yields honest empty, not fake numbers."""
    old = _sources(history=[
        _pt("audit", None, critical=1, days_ago=60.0),
        _pt("demo", "prompt_injection", days_ago=61.0),
    ])
    report = generator.generate_board_report(
        "last_30d", "admin-1", sources=old, now=NOW
    )
    assert report["empty_state"] is True
    assert report["safety_score"] is None
    assert report["top_risks"] == []
    assert report["next_month_plan"] == []
    assert report["message"] == EMPTY_MESSAGE
    full = generator.generate_board_report(
        "all_time", "admin-1", sources=old, now=NOW
    )
    assert full["empty_state"] is False


def test_safety_formula_matches_comment(generator) -> None:
    """Weighted terms (renormalized) equal the hand calculation."""
    sources = _sources()
    report = generator.generate_board_report(
        "last_30d", "admin-1", sources=sources, now=NOW
    )
    risk = get_forecast(sources["history"], now=NOW)["risk_score"]
    expect = round(
        (0.5 * (100 - risk) + 0.3 * (100 * 1 / 2) + 0.2 * (100 * 2 / 3))
        / 1.0
    )
    assert report["safety_score"] == expect
    assert "0.5*(100 - predictive_risk)" in report["safety_formula"]
    assert report["safety_label"] in (
        "Excellent", "Good", "Needs Attention", "Critical")
    # Missing passport term renormalizes instead of inventing.
    nopass = _sources(passports=[])
    bare = generator.generate_board_report(
        "last_30d", "admin-1", sources=nopass, now=NOW
    )
    risk2 = get_forecast(nopass["history"], now=NOW)["risk_score"]
    expect2 = round(
        (0.5 * (100 - risk2) + 0.3 * (100 * 1 / 2)) / 0.8
    )
    assert bare["safety_score"] == expect2


def test_money_labels_simulated_portion(generator) -> None:
    """Demo dollars are labeled simulated, never presented as cash."""
    report = generator.generate_board_report(
        "last_30d", "admin-1", sources=_sources(), now=NOW
    )
    money = report["money_saved"]
    assert money["demo_label"] == SIMULATED_LABEL
    assert "does not price" in money["note"]
    assert any(
        "simulated demo loss prevented" in line.lower()
        for line in report["executive_summary"]
    )


def test_top_risks_match_predictive_forecast(generator) -> None:
    """Risks reuse get_forecast top 3 (same labels, plain fields)."""
    sources = _sources()
    report = generator.generate_board_report(
        "last_30d", "admin-1", sources=sources, now=NOW
    )
    expect = get_forecast(sources["history"], now=NOW)["forecast_7d"]
    assert [r["attack_label"] for r in report["top_risks"]] == [
        e["attack_label"] for e in expect[:3]
    ]
    for risk in report["top_risks"]:
        assert risk["means"] and risk["what_to_do"]
        assert risk["confidence"] > 0


def test_next_month_plan_comes_from_real_items(generator) -> None:
    """Plan merges forecast recs + pending healings; never padded."""
    report = generator.generate_board_report(
        "last_30d", "admin-1", sources=_sources(), now=NOW
    )
    plan = report["next_month_plan"]
    assert 1 <= len(plan) <= 3
    assert {p["source"] for p in plan} <= {"forecast", "healing"}
    assert any(p["source"] == "healing" for p in plan)
    assert all(p["owner"] and p["effort"] for p in plan)
    bare = generator.generate_board_report(
        "last_30d", "admin-1",
        sources=_sources(history=[
            _pt("audit", None, days_ago=1.0),
            _pt("audit", None, days_ago=2.0),
            _pt("audit", None, days_ago=3.0),
        ], healing_actions=[]),
        now=NOW,
    )
    assert bare["next_month_plan"] == []


def test_public_share_has_no_secrets_or_admin(generator) -> None:
    """Share payload excludes admin id and scrubs free text."""
    evil = _sources(healing_actions=[{
        "issue_type": "fix https://internal/x?token=sk-live-99",
        "status": "proposed",
        "created_at": "2023-11-14T11:00:00+00:00",
    }])
    report = generator.generate_board_report(
        "last_30d", "admin-007", sources=evil, now=NOW
    )
    public = generator.get_public_board_report(report["report_id"])
    text = json.dumps(public)
    for banned in ("admin-007", "sk-live-99", "https://internal",
                   "secret"):
        assert banned not in text, banned
    assert public["report_id"] == report["report_id"]
    assert public["disclaimer"] == DISCLAIMER


def test_deterministic_for_same_inputs(generator) -> None:
    """Same sources + clock give the same report (id excluded)."""
    first = generator.generate_board_report(
        "last_30d", "admin-1", sources=_sources(), now=NOW
    )
    second = generator.generate_board_report(
        "last_30d", "admin-1", sources=_sources(), now=NOW
    )
    first = dict(first)
    second = dict(second)
    first.pop("report_id")
    second.pop("report_id")
    assert first == second


def test_html_export_printable_and_escaped(generator) -> None:
    """Export is inline-styled, labeled, and HTML-escaped."""
    evil = _sources(healing_actions=[{
        "issue_type": "<script>alert(1)</script>",
        "status": "proposed",
        "created_at": "2023-11-14T11:00:00+00:00",
    }])
    report = generator.generate_board_report(
        "last_30d", "admin-1", sources=evil, now=NOW
    )
    page = generator.export_board_report_html(report["report_id"])
    assert "<style>" in page and SIMULATED_LABEL in page
    assert "http://" not in page and "https://" not in page
    assert "<link" not in page
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;" in page
    assert "Safety Score" in page or "How Safe Are We" in page
    with pytest.raises(KeyError):
        generator.export_board_report_html("BRD-MISSING")


def test_validation_and_period_filtering(generator) -> None:
    """Bad period/admin rejected; old rows excluded from 30d."""
    with pytest.raises(ValueError):
        generator.generate_board_report("last_7d", "admin-1")
    with pytest.raises(ValueError):
        generator.generate_board_report("last_30d", " ")
    mixed = _sources(history=[
        _pt("audit", None, days_ago=10.0),
        _pt("audit", None, days_ago=200.0),
        _pt("demo", "prompt_injection", days_ago=10.0),
        _pt("demo", "memory_poisoning", days_ago=200.0),
    ])
    report = generator.generate_board_report(
        "last_30d", "admin-1", sources=mixed, now=NOW
    )
    assert report["protection_summary"]["audits_run"] == 1
    assert report["money_saved"]["demo_loss_prevented_usd"] == 15000.0


def test_generate_fires_info_alert_and_stores(generator) -> None:
    """Generation stores the report and fires board_report_generated."""
    report = generator.generate_board_report(
        "all_time", "admin-1", sources=_sources(), now=NOW
    )
    assert generator.get_board_report(
        report["report_id"])["report_id"] == report["report_id"]
    assert generator.list_reports()[0]["report_id"] == report["report_id"]
    types = [a["type"] for a in
             generator._alerts.list_alerts(limit=10)]
    assert ALERT_BOARD_REPORT in types


def test_investment_ask_from_gaps(generator) -> None:
    """Gaps name real items; clean state needs no investment."""
    gappy = generator.generate_board_report(
        "last_30d", "admin-1", sources=_sources(), now=NOW
    )
    assert "without Active passports" in gappy["investment_ask"]
    assert "awaiting approval" in gappy["investment_ask"]
    assert "$" not in gappy["investment_ask"]
    clean = generator.generate_board_report(
        "last_30d", "admin-1",
        sources=_sources(passports=[{"status": "Active"}],
                         healing_actions=[]),
        now=NOW,
    )
    assert clean["investment_ask"].startswith("No new investment")


def test_persist_roundtrip_and_empty_invoices(tmp_path) -> None:
    """Reports persist; missing invoice data omits the line."""
    alerts = AlertManager(persist=False)
    first = CEOBoardReportGenerator(
        alert_manager=alerts, persist=True, store_dir=tmp_path
    )
    report = first.generate_board_report(
        "all_time", "admin-1",
        sources=_sources(invoices_pending=None), now=NOW
    )
    assert report["invoices_pending_line"] == ""
    second = CEOBoardReportGenerator(
        alert_manager=alerts, persist=True, store_dir=tmp_path
    )
    assert second.get_board_report(
        report["report_id"])["safety_score"] == report["safety_score"]
