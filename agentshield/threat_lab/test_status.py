"""Status tests: Unknown with no data, real uptime, safe incidents."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agentshield.threat_lab.status import (
    NO_MONITORING_MESSAGE,
    StatusMonitor,
)

T0 = 1_800_000_000.0
ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture()
def monitor():
    return StatusMonitor(clock=lambda: T0, persist=False)


def test_status_unknown_with_no_data(monitor) -> None:
    """No checks means Unknown, never Operational or fake uptime."""
    status = monitor.get_status()
    assert status["overall_status"] == "Unknown"
    assert status["message"] == NO_MONITORING_MESSAGE
    assert all(s["status"] == "Unknown" for s in status["services"])
    assert len(status["services"]) == 4


def test_uptime_none_with_no_data(monitor) -> None:
    """Uptime is None (No data yet), never an invented number."""
    summary = monitor.get_uptime_summary(30)
    assert summary["uptime_pct"] is None
    assert summary["label"] == "No data yet"
    assert summary["checks_counted"] == 0


def test_health_checks_drive_status_and_uptime(monitor) -> None:
    """Recorded checks flip services and compute a real percent."""
    for name in ("Dashboard", "Threat Lab", "API",
                 "Payment"):
        monitor.record_health_check(name, True, 120.0)
    assert monitor.get_status()["overall_status"] == "Operational"
    monitor.record_health_check("API", False, 0.0)
    status = monitor.get_status()
    assert status["overall_status"] == "Outage"
    summary = monitor.get_uptime_summary(30)
    assert summary["uptime_pct"] == round(100.0 * 4 / 5, 2)
    with pytest.raises(ValueError):
        monitor.record_health_check("Secret Service", True)


def test_incident_public_safe(monitor) -> None:
    """Incidents scrub secrets and expose no internals."""
    incident = monitor.create_incident(
        "API slow for admin@acme.example with sk-live-999",
        "Users may see delays from 10.0.0.9", "admin-1")
    blob = json.dumps(incident)
    for banned in ("admin@acme.example", "sk-live-999", "10.0.0.9",
                   "created_by_admin"):
        assert banned not in blob, banned
    assert incident["status"] == "Investigating"
    assert incident["public_safe"] is True
    updated = monitor.update_incident_status(
        incident["incident_id"], "Resolved", "admin-1")
    assert updated["status"] == "Resolved"
    listed = monitor.list_incidents()
    assert listed[0]["incident_id"] == incident["incident_id"]
    with pytest.raises(ValueError):
        monitor.create_incident("x", "y", "")


def test_sla_v1_honest_content() -> None:
    """SLA v1 has targets, uptime, exclusions; no fake claims."""
    text = (ROOT / "SLA.md").read_text(encoding="utf-8")
    for needle in (
        "SLA v1", "[EFFECTIVE_DATE]", "owner sign-off",
        "Critical", "4 business hours", "8 business hours",
        "24 business hours", "48 business hours",
        "99.5%", "[MONITORING_START_DATE]", "No data yet",
        "Exclusions", "sole and exclusive remedy",
        "[TO_BE_CONFIRMED_BY_OWNER]", "[SUPPORT_EMAIL]",
        "[STATUS_PAGE_URL]", "Support Ticket",
    ):
        assert needle in text, needle
    for banned in ("100% uptime", "99.9% guaranteed",
                   "24 hours Fix SLA", "We offer 24/7"):
        assert banned not in text, banned
