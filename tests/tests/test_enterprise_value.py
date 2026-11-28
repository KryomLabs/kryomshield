"""Enterprise value engine tests: tiers, monitor, ROI, trust, panel."""

from __future__ import annotations

from datetime import date
from pathlib import Path

import pytest

from agentshield.threat_lab import (
    AlertEngine,
    BoardReportGenerator,
    ROICalculator,
    ScanHistory,
    TenantStore,
    can_access,
    filter_audit_view,
    filter_pricing_view,
    get_tier,
    load_pricing_tiers,
    read_events,
    schedule_scan,
    verify_chain,
)
from app.threat_lab_page import run_quick_demo

APP_JS = Path("app/dashboard_web/app.js").read_text(encoding="utf-8")
STYLE_CSS = Path("app/dashboard_web/style.css").read_text(encoding="utf-8")
INDEX_HTML = Path("app/dashboard_web/index.html").read_text(encoding="utf-8")


def _audit(tmp_path: Path) -> dict:
    return run_quick_demo(output_dir=str(tmp_path / "ent"))


# --- Pricing tiers ---


def test_three_tiers_load() -> None:
    tiers = load_pricing_tiers()
    assert [tier["id"] for tier in tiers] == [
        "startup",
        "growth",
        "enterprise",
    ]


def test_tier_prices_correct() -> None:
    assert get_tier("startup")["price_inr"] == 1_000_000
    assert get_tier("growth")["price_inr"] == 2_500_000
    assert get_tier("enterprise")["price_inr"] == 10_000_000


def test_tier_fields_complete() -> None:
    for tier in load_pricing_tiers():
        assert tier["price_inr"] > 0
        assert tier["playbooks_count"] >= 73
        assert tier["scans_per_year"] >= 1
        assert isinstance(tier["deliverables"], list)
        assert len(tier["deliverables"]) >= 4
    assert get_tier("growth")["fix_sla_days"] == 7
    assert get_tier("enterprise")["fix_sla_days"] == 1


def test_unknown_tier_rejected() -> None:
    with pytest.raises(ValueError, match="Unknown tier"):
        get_tier("platinum")


# --- Continuous monitoring ---


def test_schedule_frequencies() -> None:
    assert schedule_scan("t1", "weekly", "2026-01-01")["next_scan_date"] == (
        "2026-01-08"
    )
    assert schedule_scan("t1", "monthly", date(2026, 1, 1))[
        "next_scan_date"
    ] == "2026-01-31"
    assert schedule_scan("t1", "quarterly", "2026-01-01")[
        "next_scan_date"
    ] == "2026-04-02"
    with pytest.raises(ValueError, match="frequency"):
        schedule_scan("t1", "daily")
    with pytest.raises(ValueError, match="twin_id"):
        schedule_scan("", "weekly")


def test_history_keeps_last_10_and_trend(tmp_path: Path) -> None:
    history = ScanHistory(store_dir=tmp_path / "hist")
    for index in range(12):
        history.record("t1", 900 - index * 10, index)
    last = history.last("t1")
    assert len(last) == 10
    assert last[0]["score"] == 790.0
    trend = history.trend("t1")
    assert len(trend) == 10
    assert trend[0] == 880.0
    assert trend[-1] == 790.0
    # Persisted across instances.
    assert ScanHistory(store_dir=tmp_path / "hist").trend("t1") == trend


def test_alert_on_new_fail() -> None:
    alerts = AlertEngine().check(
        "t1",
        900.0,
        [{"playbook_id": "TL-INJ-001", "loss_max": 50000.0}],
    )
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["severity"] == "high"
    assert alert["playbook"] == "TL-INJ-001"
    assert alert["loss_estimate"] == 50000.0


def test_alert_on_score_below_700() -> None:
    alerts = AlertEngine().check("t1", 650.0, [])
    assert len(alerts) == 1
    assert alerts[0]["severity"] == "critical"
    assert alerts[0]["playbook"] == "overall-score"
    assert AlertEngine().check("t1", 800.0, []) == []


# --- ROI + board report ---


def test_roi_20x_startup(tmp_path: Path) -> None:
    result = ROICalculator().calculate(
        _audit(tmp_path), "startup", breach_cost_inr=20_000_000.0
    )
    assert result["audit_cost"] == 1_000_000.0
    assert result["breach_cost_avoided"] == 20_000_000.0
    assert result["roi_multiple"] == 20.0
    assert "20" in result["explanation"]
    assert "guarantee" in result["explanation"].lower()


def test_roi_breach_range_enforced(tmp_path: Path) -> None:
    audit = _audit(tmp_path)
    with pytest.raises(ValueError, match="breach_cost_inr"):
        ROICalculator().calculate(audit, "startup", breach_cost_inr=1_000_000.0)
    with pytest.raises(ValueError, match="breach_cost_inr"):
        ROICalculator().calculate(audit, "startup", breach_cost_inr=60_000_000.0)
    ok = ROICalculator().calculate(audit, "enterprise", 50_000_000.0)
    assert ok["roi_multiple"] == 5.0


def test_board_report_sections(tmp_path: Path) -> None:
    text = BoardReportGenerator().generate_board_md(
        _audit(tmp_path), "growth"
    )
    for needle in (
        "Executive Summary",
        "Risk Before Fix",
        "Risk After Fix",
        "Money Saved",
        "Rules Status",
        "Next Steps",
        "Growth Protection",
    ):
        assert needle in text, needle


def test_board_report_no_jargon(tmp_path: Path) -> None:
    text = BoardReportGenerator().generate_board_md(
        _audit(tmp_path), "startup"
    )
    for jargon in (
        "exfiltration",
        "adversarial",
        "heuristic",
        "CVE",
        "payload",
        "telemetry",
        "SIEM",
        "kill chain",
        "zero-day",
    ):
        assert jargon not in text, jargon


# --- Multi-tenant isolation + RBAC ---


def test_tenant_isolation() -> None:
    store = TenantStore()
    tenant_a = store.create_tenant("Acme Bank", "growth")
    tenant_b = store.create_tenant("Beta Fintech", "startup")
    assert tenant_a["tenant_id"] != tenant_b["tenant_id"]
    store.add_twin_config(tenant_a["tenant_id"], "twin-a", {"k": 1})
    store.add_twin_config(tenant_b["tenant_id"], "twin-b", {"k": 2})
    assert list(store.list_twins(tenant_a["tenant_id"])) == ["twin-a"]
    assert list(store.list_twins(tenant_b["tenant_id"])) == ["twin-b"]
    with pytest.raises(KeyError):
        store.list_twins("tn-unknown")
    with pytest.raises(ValueError, match="company_name"):
        store.create_tenant("", "startup")
    with pytest.raises(ValueError, match="Unknown tier"):
        store.create_tenant("Acme", "platinum")


def test_rbac_viewer_and_developer(tmp_path: Path) -> None:
    audit = _audit(tmp_path)
    assert can_access("Viewer", "score") is True
    assert can_access("Viewer", "certificate") is True
    assert can_access("Viewer", "fix_kit") is False
    assert can_access("Viewer", "pricing") is False
    assert can_access("Developer", "fix_kit") is True
    assert can_access("Developer", "pricing") is False
    assert can_access("Admin", "pricing") is True
    assert can_access("Intruder", "score") is False
    viewer = filter_audit_view("Viewer", audit)
    assert "score" in viewer and "certificate" in viewer
    assert "fixes" not in viewer and "results" not in viewer
    dev = filter_audit_view("Developer", audit)
    assert "fixes" in dev and "results" not in dev
    assert filter_pricing_view("Developer", [{"id": "startup"}]) == []
    assert filter_pricing_view("Admin", [{"id": "startup"}]) != []


def test_tenant_creation_logged(tmp_path: Path) -> None:
    out = tmp_path / "tenants"
    store = TenantStore(output_dir=out)
    record = store.create_tenant("Acme Bank", "enterprise")
    events = read_events(out)
    assert len(events) == 1
    assert events[0]["action"] == "tenant.created"
    assert events[0]["details"]["tenant_id"] == record["tenant_id"]
    assert verify_chain(out) is True


# --- Audit log coverage ---


def test_monitor_scan_logged(tmp_path: Path) -> None:
    out = tmp_path / "monitor"
    ScanHistory().record("t1", 800.0, 2, output_dir=out)
    events = read_events(out)
    assert len(events) == 1
    assert events[0]["action"] == "monitor.scan_recorded"
    assert events[0]["actor"] == "t1"
    assert verify_chain(out) is True


# --- Dashboard enterprise panel ---


def test_enterprise_panel_html() -> None:
    for needle in (
        'id="enterprise-panel"',
        'data-card-id="enterprise-panel"',
        "Enterprise Value",
        "tier-selector",
        'data-tier="startup"',
        'data-tier="growth"',
        'data-tier="enterprise"',
        'id="enterprise-price"',
        'id="enterprise-deliverables"',
        'id="roi-breach-cost"',
        'id="roi-result"',
        'id="roi-bar-audit"',
        'id="roi-bar-breach"',
        'id="monitor-table"',
        'id="monitor-rows"',
        "Score Trend",
        "#enterprise-panel",
    ):
        assert needle in INDEX_HTML, needle


def test_enterprise_panel_js_css() -> None:
    for needle in (
        "TIER_CATALOG",
        "initEnterprisePanel",
        "setEnterpriseTier",
        "calcROI",
        "loadMonitorTable",
        "recordScoreHistory",
        "kryomshield_score_history",
        "formatINR",
    ):
        assert needle in APP_JS, needle
    for needle in (
        ".enterprise-grid",
        ".tier-selector",
        ".tier-btn",
        ".roi-bars",
        ".roi-fill",
    ):
        assert needle in STYLE_CSS, needle


def test_enterprise_tier_prices_match_json() -> None:
    for tier in load_pricing_tiers():
        assert str(tier["price_inr"]) in APP_JS, tier["id"]
    assert "1000000" in APP_JS
    assert "10000000" in APP_JS
