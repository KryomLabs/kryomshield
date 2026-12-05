"""Support tests: validation, isolation, timers, redaction, alerts."""

from __future__ import annotations

import json
import re

import pytest

from agentshield.threat_lab.alerts import (
    ALERT_SUPPORT_CRITICAL,
    ALERT_SUPPORT_RESOLVED,
    AlertManager,
)
from agentshield.threat_lab.support import SupportDesk

T0 = 1_800_000_000.0
SUP_RE = re.compile(r"^SUP-[A-Z0-9]{4}-[A-Z0-9]{4}$")


@pytest.fixture()
def desk():
    alerts = AlertManager(persist=False)
    engine = SupportDesk(clock=lambda: T0, persist=False,
                         alert_manager=alerts)
    engine._test_alerts = alerts  # type: ignore[attr-defined]
    return engine


def test_create_ticket_validates_inputs(desk) -> None:
    """Blank fields and bad enums are refused; ids are SUP-form."""
    with pytest.raises(ValueError):
        desk.create_ticket("user-1", "", "body")
    with pytest.raises(ValueError):
        desk.create_ticket("user-1", "subject", "  ")
    with pytest.raises(ValueError):
        desk.create_ticket("user-1", "s", "b", severity="Urgent")
    with pytest.raises(ValueError):
        desk.create_ticket("user-1", "s", "b", category="Sales")
    with pytest.raises(ValueError):
        desk.create_ticket("", "s", "b")
    ticket = desk.create_ticket(
        "user-1", "Dashboard broken", "It shows an error.",
        severity="High", category="Bug")
    assert SUP_RE.match(ticket["ticket_id"])
    assert ticket["status"] == "Open"
    assert ticket["first_response_at"] == ""


def test_tenant_isolation(desk) -> None:
    """Clients see only their own tickets; admins see all."""
    mine = desk.create_ticket("user-1", "Mine", "my issue")
    other = desk.create_ticket("user-2", "Other", "their issue")
    assert [t["ticket_id"] for t in desk.list_tickets("user-1")] == [
        mine["ticket_id"]]
    with pytest.raises(KeyError):
        desk.get_ticket(other["ticket_id"], "user-1")
    with pytest.raises(KeyError):
        desk.reply_ticket(other["ticket_id"], "user-1", "sneaky")
    admin_view = desk.list_tickets("admin-1", is_admin=True)
    assert len(admin_view) == 2
    assert desk.get_ticket(
        other["ticket_id"], "admin-1", is_admin=True)["ticket_id"]


def test_reply_sets_first_response_once(desk) -> None:
    """First admin reply stamps the timer; later replies keep it."""
    clock = {"t": T0}
    timed = SupportDesk(clock=lambda: clock["t"], persist=False)
    ticket = timed.create_ticket("user-1", "Help", "need help")
    clock["t"] += 3600.0
    replied = timed.reply_ticket(
        ticket["ticket_id"], "admin-1", "Looking now.", is_admin=True)
    first_at = replied["first_response_at"]
    assert first_at
    assert replied["status"] == "In Progress"
    clock["t"] += 3600.0
    again = timed.reply_ticket(
        ticket["ticket_id"], "admin-1", "Still on it.", is_admin=True)
    assert again["first_response_at"] == first_at
    client = timed.reply_ticket(
        ticket["ticket_id"], "user-1", "Any update?")
    assert client["status"] == "Waiting on Customer"
    stats = timed.get_support_stats()
    assert stats["avg_first_response_hours"] == 1.0


def test_close_sets_resolved_time_and_admin_only(desk) -> None:
    """Close resolves with a timestamp; clients cannot close."""
    ticket = desk.create_ticket("user-1", "Help", "need help",
                                severity="Critical")
    with pytest.raises(PermissionError):
        desk.close_ticket(ticket["ticket_id"], "user-1", "done",
                          is_admin=False)
    closed = desk.close_ticket(
        ticket["ticket_id"], "admin-1", "Fixed by restart.")
    assert closed["status"] == "Resolved"
    assert closed["resolved_at"]
    assert closed["resolution"] == "Fixed by restart."
    with pytest.raises(RuntimeError):
        desk.reply_ticket(ticket["ticket_id"], "user-1", "again?")
    fired = [a["type"] for a in desk._test_alerts.list_alerts()]
    assert ALERT_SUPPORT_CRITICAL in fired
    assert ALERT_SUPPORT_RESOLVED in fired
    severities = {a["type"]: a["severity"]
                  for a in desk._test_alerts.list_alerts()}
    assert severities[ALERT_SUPPORT_CRITICAL] == "critical"
    assert severities[ALERT_SUPPORT_RESOLVED] == "info"


def test_redaction_removes_secrets_from_tickets(desk) -> None:
    """Secrets and emails never reach the stored ticket."""
    ticket = desk.create_ticket(
        "user-1", "Key leak sk-live-12345",
        "Contact admin@acme.example, key sk-live-12345, ip 10.0.0.9")
    blob = json.dumps(ticket)
    for banned in ("sk-live-12345", "admin@acme.example", "10.0.0.9"):
        assert banned not in blob, banned
    assert "[REDACTED]" in ticket["subject"]


def test_stats_no_data_yet(desk) -> None:
    """With no replies, average is None and honestly labeled."""
    stats = desk.get_support_stats()
    assert stats["avg_first_response_hours"] is None
    assert stats["avg_first_response_label"] == "No data yet"
    assert stats["open_count"] == 0
    assert stats["response_targets_hours"]["Critical"] == 4


def test_board_report_critical_line() -> None:
    """Board line appears only with open Critical tickets."""
    from agentshield.threat_lab.board_report import (
        CEOBoardReportGenerator,
    )

    gen = CEOBoardReportGenerator(
        alert_manager=AlertManager(persist=False), persist=False)
    sources = {"history": [], "healing_actions": [], "passports": [],
               "invoices_pending": 0, "alerts": [],
               "critical_tickets_open": 2}
    with_open = gen.generate_board_report(
        "all_time", "admin-1", sources=sources, now=T0)
    assert with_open["support_line"] == "2 Critical support tickets open"
    sources["critical_tickets_open"] = 0
    without = gen.generate_board_report(
        "all_time", "admin-1", sources=sources, now=T0)
    assert without["support_line"] == ""
