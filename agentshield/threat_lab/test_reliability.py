"""Reliability tests: honest metrics, status reuse, measured DR."""

from __future__ import annotations

import pytest

from agentshield.threat_lab.backup import BackupEngine
from agentshield.threat_lab.reliability import ReliabilityEngine
from agentshield.threat_lab.status import StatusMonitor

T0 = 1_800_000_000.0


def _provider(tenant: str):
    return {
        "audits": [{"id": "a1"}], "passports": [{"id": "p1"}],
        "tickets": [{"id": "t1"}], "identities": [], "settings": [],
    }


@pytest.fixture()
def engines(tmp_path):
    status = StatusMonitor(clock=lambda: T0, persist=False)
    backups = BackupEngine(clock=lambda: T0, store_dir=tmp_path,
                           data_provider=_provider)
    rel = ReliabilityEngine(clock=lambda: T0, persist=False,
                            status_monitor=status, backup_engine=backups)
    return rel, status, backups


def test_record_health_check_updates_status(engines) -> None:
    """Reliability health checks feed the Status Page directly."""
    rel, status, _backups = engines
    assert status.get_status()["overall_status"] == "Unknown"
    for name in ("Dashboard", "Threat Lab", "API", "Payment"):
        rel.record_health_check(name, True, 50.0)
    assert status.get_status()["overall_status"] == "Operational"
    rel.record_health_check("API", False, 0.0)
    assert status.get_status()["overall_status"] == "Outage"


def test_uptime_none_with_no_data(engines) -> None:
    """No checks means None uptime and No-data-yet health labels."""
    rel, _status, _backups = engines
    assert rel.get_uptime_pct(30) is None
    health = rel.get_system_health()
    assert health["uptime_pct_30d"] is None
    assert health["uptime_label"] == "No data yet"
    assert health["backup_last_success_at"] is None
    assert health["overall_status"] == "Unknown"


def test_error_rate_none_with_no_requests(engines) -> None:
    """No requests means None error rate, never an invented 0%."""
    rel, _status, _backups = engines
    assert rel.get_error_rate(24) is None
    assert rel.get_avg_latency(24) is None
    rel.record_metric("API", "request_count", 100.0)
    rel.record_metric("API", "error_count", 5.0)
    rel.record_metric("API", "latency_ms", 40.0)
    rel.record_metric("API", "latency_ms", 60.0)
    assert rel.get_error_rate(24) == 0.05
    assert rel.get_avg_latency(24) == 50.0
    with pytest.raises(ValueError):
        rel.record_metric("API", "user_email_count", 1.0)


def test_uptime_matches_status_logic(engines) -> None:
    """Reliability uptime is the Status Page number, exactly."""
    rel, status, _backups = engines
    for name in ("Dashboard", "API"):
        rel.record_health_check(name, True, 10.0)
    rel.record_health_check("API", False, 0.0)
    assert rel.get_uptime_pct(30) == status.get_uptime_summary(30)[
        "uptime_pct"]
    assert rel.get_uptime_pct(30) == round(100.0 * 2 / 3, 2)


def test_dr_drill_counts_match_measured(engines) -> None:
    """The drill passes on sandbox data with measured RTO/RPO."""
    rel, _status, backups = engines
    report = rel.run_dr_drill("admin-1", "sandbox-demo")
    assert report["status"] == "PASSED"
    assert report["verify_ok"] is True
    assert report["restore_ok"] is True
    assert report["counts_match"] is True
    assert report["source_counts"] == report["drill_counts"]
    assert report["duration_seconds"] >= 0
    assert report["rto_seconds"] >= 0
    assert report["rpo_minutes"] == 0.0  # measured vs drill backup
    assert backups.restored_counts(report["drill_tenant_id"]) is None
    assert rel.get_last_dr_report()["backup_id"] == report["backup_id"]
    with pytest.raises(ValueError):
        rel.run_dr_drill("admin-1", "live-tenant")


def test_dr_drill_failure_is_reported(engines, monkeypatch) -> None:
    """A broken provider yields FAILED + reason, never hidden."""
    rel, _status, backups = engines

    def bad_provider(tenant):
        return {"audits": [{"password_hash": "abc"}], "passports": [],
                "tickets": [], "identities": [], "settings": []}

    backups._provider = bad_provider
    report = rel.run_dr_drill("admin-1", "sandbox-demo")
    assert report["status"] == "FAILED"
    assert report["reason"]
    assert "secrets would leak" in report["reason"]
