"""Support Ticket engine: tenant-isolated help desk for KryomShield.

Clients raise tickets, admins reply and close them, and response
targets come from SLA v1 (business hours; first response means a
human reply, not an auto-reply). Tickets never auto-resolve with AI.

Safety contract (hard rules, no exceptions):

- TENANT ISOLATED. A client sees only their own tickets. Admins see
  all. Every read checks ownership; other tenants' tickets are
  invisible (KeyError-style hiding, never leaked fields).
- REDACTED. Subjects, descriptions, and reply messages are scrubbed
  of secret, email, URL, and IP patterns before storage.
- HONEST STATS. Average first response is computed only from real
  first replies; with no data it is None and labeled "No data yet".
- SEPARATE FROM BILLING. Support never creates invoices or marks
  anything paid; billing stays in Command Center.
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable

from agentshield.threat_lab.alerts import (
    ALERT_SUPPORT_CRITICAL,
    ALERT_SUPPORT_RESOLVED,
    AlertManager,
)
from agentshield.threat_lab.scrubber import scrub_text

logger = logging.getLogger("agentshield.threat_lab.support")

#: Severities, categories, statuses (public contract).
SEVERITY_CRITICAL = "Critical"
SEVERITY_HIGH = "High"
SEVERITY_MEDIUM = "Medium"
SEVERITY_LOW = "Low"
SEVERITIES: tuple[str, ...] = (
    SEVERITY_CRITICAL, SEVERITY_HIGH, SEVERITY_MEDIUM, SEVERITY_LOW,
)
CATEGORIES: tuple[str, ...] = (
    "Bug", "Billing", "Security", "Feature Request", "2FA Recovery",
    "Other",
)
STATUS_OPEN = "Open"
STATUS_IN_PROGRESS = "In Progress"
STATUS_WAITING = "Waiting on Customer"
STATUS_RESOLVED = "Resolved"
STATUS_CLOSED = "Closed"
STATUSES: tuple[str, ...] = (
    STATUS_OPEN, STATUS_IN_PROGRESS, STATUS_WAITING,
    STATUS_RESOLVED, STATUS_CLOSED,
)
CLOSED_STATUSES: frozenset[str] = frozenset(
    {STATUS_RESOLVED, STATUS_CLOSED})

#: SLA v1 first-response targets (business hours, human reply).
RESPONSE_TARGETS_HOURS: dict[str, int] = {
    SEVERITY_CRITICAL: 4, SEVERITY_HIGH: 8,
    SEVERITY_MEDIUM: 24, SEVERITY_LOW: 48,
}
NO_DATA_YET = "No data yet"

SUPPORT_DIR = Path("data/support")
_MAX_TICKETS = 500


def _now_iso(now: float) -> str:
    """Format epoch seconds as UTC ISO."""
    return datetime.fromtimestamp(now, UTC).isoformat()


def _parse_at(value: Any) -> float:
    """Parse ISO to epoch (0.0 when unparseable)."""
    try:
        text = str(value or "").strip()
        if not text:
            return 0.0
        moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=UTC)
        return moment.timestamp()
    except ValueError:
        return 0.0


class SupportDesk:
    """Ticket store with tenant isolation and SLA timers.

    Args:
        clock: Epoch-seconds source (tests inject a fake).
        persist: When False, skip the JSON store entirely (tests).
        store_dir: JSON store location (tests point at tmp).
        alert_manager: Alert sink (defaults to a local manager).
    """

    def __init__(
        self,
        clock: Callable[[], float] | None = None,
        persist: bool = True,
        store_dir: Path | None = None,
        alert_manager: AlertManager | None = None,
    ) -> None:
        self._clock = clock or time.time
        self._persist = persist
        self._store_dir = store_dir or SUPPORT_DIR
        self._alerts = alert_manager or AlertManager(persist=False)
        self._tickets: dict[str, dict[str, Any]] = {}
        self._seq = 0
        self._load()

    # -- create ------------------------------------------------------------
    def create_ticket(
        self,
        user_id: str,
        subject: str,
        description: str,
        severity: str = SEVERITY_MEDIUM,
        category: str = "Other",
        tenant_id: str = "",
    ) -> dict[str, Any]:
        """Create one Open ticket (Critical also fires an alert).

        Raises:
            ValueError: Blank user/subject/description or bad
                severity/category.
        """
        user = str(user_id or "").strip()
        if not user:
            raise ValueError("create_ticket needs a profile user_id.")
        clean_subject = scrub_text(subject).strip()
        clean_body = scrub_text(description).strip()
        if not clean_subject:
            raise ValueError("Ticket subject must be non-blank.")
        if not clean_body:
            raise ValueError("Ticket description must be non-blank.")
        if severity not in SEVERITIES:
            raise ValueError(f"Unknown severity {severity!r}.")
        if category not in CATEGORIES:
            raise ValueError(f"Unknown category {category!r}.")
        now = float(self._clock())
        created = _now_iso(now)
        self._seq += 1
        ticket_id = self._new_id(user, clean_subject, created)
        ticket: dict[str, Any] = {
            "ticket_id": ticket_id,
            "user_id": user,
            "profile_id": user,
            "tenant_id": str(tenant_id or user),
            "subject": clean_subject[:200],
            "description": clean_body[:4000],
            "severity": severity,
            "category": category,
            "status": STATUS_OPEN,
            "created_at": created,
            "updated_at": created,
            "first_response_at": "",
            "resolved_at": "",
            "resolution": "",
            "responses": [],
        }
        self._tickets[ticket_id] = ticket
        self._save()
        if severity == SEVERITY_CRITICAL:
            try:
                self._alerts.fire(
                    ALERT_SUPPORT_CRITICAL,
                    f"Critical support ticket {ticket_id}",
                    f"A Critical ({category}) ticket was opened: "
                    f"{clean_subject[:120]}",
                    target=ticket_id,
                    link="#/support",
                )
            except Exception as exc:
                logger.warning("Support alert failed (%s).",
                               type(exc).__name__)
        logger.info("Support ticket %s created (%s).",
                    ticket_id, severity)
        return self._public(ticket)

    def _new_id(self, user: str, subject: str, created: str) -> str:
        blob = f"{user}|{subject}|{created}|{self._seq}"
        digest = hashlib.sha256(blob.encode("utf-8")).hexdigest()
        chars = "".join(c for c in digest.upper() if c.isalnum())
        ticket_id = f"SUP-{chars[:4]}-{chars[4:8]}"
        while ticket_id in self._tickets:
            self._seq += 1
            blob = f"{user}|{subject}|{created}|{self._seq}"
            digest = hashlib.sha256(blob.encode("utf-8")).hexdigest()
            chars = "".join(c for c in digest.upper() if c.isalnum())
            ticket_id = f"SUP-{chars[:4]}-{chars[4:8]}"
        return ticket_id

    # -- ownership -----------------------------------------------------------
    def _owned(self, ticket_id: str, user_id: str,
               is_admin: bool) -> dict[str, Any]:
        ticket = self._tickets.get(str(ticket_id or ""))
        user = str(user_id or "").strip()
        if ticket is None or (not is_admin and ticket["user_id"] != user):
            # Hiding, not leaking: other tenants' tickets look absent.
            raise KeyError(f"Unknown ticket_id {ticket_id!r}.")
        return ticket

    # -- reply / close ---------------------------------------------------------
    def reply_ticket(
        self,
        ticket_id: str,
        user_id: str,
        message: str,
        is_admin: bool = False,
    ) -> dict[str, Any]:
        """Append one response; first admin reply starts the timer.

        Admin replies move the ticket to In Progress; client replies
        move it to Waiting on Customer. Resolved/Closed tickets
        refuse replies.

        Raises:
            KeyError: Unknown or not-owned ticket.
            ValueError: Blank message.
            RuntimeError: Ticket already resolved/closed.
        """
        ticket = self._owned(ticket_id, user_id, is_admin)
        clean = scrub_text(message).strip()
        if not clean:
            raise ValueError("Reply message must be non-blank.")
        if ticket["status"] in CLOSED_STATUSES:
            raise RuntimeError(
                f"Cannot reply to a {ticket['status']} ticket.")
        now = float(self._clock())
        stamp = _now_iso(now)
        ticket["responses"].append({
            "responder": "admin" if is_admin else "client",
            "user_id": str(user_id or ""),
            "message": clean[:4000],
            "created_at": stamp,
        })
        if is_admin:
            if not ticket["first_response_at"]:
                ticket["first_response_at"] = stamp
            ticket["status"] = STATUS_IN_PROGRESS
        else:
            ticket["status"] = STATUS_WAITING
        ticket["updated_at"] = stamp
        self._save()
        return self._public(ticket)

    def close_ticket(
        self,
        ticket_id: str,
        admin_id: str,
        resolution: str,
        is_admin: bool = True,
    ) -> dict[str, Any]:
        """Resolve one ticket (admin only) and fire an info alert.

        Raises:
            PermissionError: Non-admin close attempt.
            ValueError: Blank admin or blank resolution.
        """
        if not is_admin:
            raise PermissionError("Only admins can close tickets.")
        admin = str(admin_id or "").strip()
        if not admin:
            raise ValueError("close_ticket needs a non-blank admin_id.")
        clean = scrub_text(resolution).strip()
        if not clean:
            raise ValueError("Resolution text must be non-blank.")
        ticket = self._owned(ticket_id, admin, True)
        now = _now_iso(float(self._clock()))
        ticket["status"] = STATUS_RESOLVED
        ticket["resolution"] = clean[:2000]
        ticket["resolved_at"] = now
        ticket["updated_at"] = now
        self._save()
        try:
            self._alerts.fire(
                ALERT_SUPPORT_RESOLVED,
                f"Support ticket resolved {ticket_id}",
                f"Ticket {ticket_id} was resolved by support.",
                target=ticket_id,
                link="#/support",
            )
        except Exception as exc:
            logger.warning("Support resolved alert failed (%s).",
                           type(exc).__name__)
        return self._public(ticket)

    # -- reads -----------------------------------------------------------------
    def get_ticket(
        self, ticket_id: str, user_id: str, is_admin: bool = False
    ) -> dict[str, Any]:
        """Return one ticket (owner or admin only)."""
        return self._public(self._owned(ticket_id, user_id, is_admin))

    def list_tickets(
        self, user_id: str, is_admin: bool = False,
        status: str = "", severity: str = "",
    ) -> list[dict[str, Any]]:
        """Own tickets for clients, all for admins, newest first."""
        user = str(user_id or "").strip()
        rows = [t for t in self._tickets.values()
                if is_admin or t["user_id"] == user]
        if status:
            rows = [t for t in rows if t["status"] == status]
        if severity:
            rows = [t for t in rows if t["severity"] == severity]
        rows.sort(key=lambda t: t.get("created_at", ""), reverse=True)
        return [self._public(t) for t in rows]

    def get_support_stats(self) -> dict[str, Any]:
        """Open/resolved counts and honest avg first response."""
        open_count = sum(1 for t in self._tickets.values()
                         if t["status"] not in CLOSED_STATUSES)
        resolved = sum(1 for t in self._tickets.values()
                       if t["status"] in CLOSED_STATUSES)
        critical_open = sum(
            1 for t in self._tickets.values()
            if t["severity"] == SEVERITY_CRITICAL
            and t["status"] not in CLOSED_STATUSES)
        deltas = []
        for ticket in self._tickets.values():
            if ticket.get("first_response_at"):
                delta = _parse_at(ticket["first_response_at"]) - \
                    _parse_at(ticket["created_at"])
                if delta >= 0:
                    deltas.append(delta / 3600.0)
        avg = round(sum(deltas) / len(deltas), 2) if deltas else None
        return {
            "open_count": open_count,
            "resolved_count": resolved,
            "critical_open": critical_open,
            "total_count": len(self._tickets),
            "avg_first_response_hours": avg,
            "avg_first_response_label": (
                NO_DATA_YET if avg is None else f"{avg} hours"),
            "response_targets_hours": dict(RESPONSE_TARGETS_HOURS),
        }

    def count_open_critical(self) -> int:
        """Open Critical tickets (Board Report line source)."""
        return self.get_support_stats()["critical_open"]

    # -- internals ---------------------------------------------------------------
    @staticmethod
    def _public(ticket: dict[str, Any]) -> dict[str, Any]:
        return json.loads(json.dumps(ticket, default=str))

    def _save(self) -> None:
        """Best-effort persist (never raises)."""
        if not self._persist:
            return
        try:
            self._store_dir.mkdir(parents=True, exist_ok=True)
            tickets = sorted(self._tickets.values(),
                             key=lambda t: t.get("created_at", ""))
            payload = {"tickets": tickets[-_MAX_TICKETS:],
                       "seq": self._seq}
            (self._store_dir / "tickets.json").write_text(
                json.dumps(payload, indent=2, ensure_ascii=False,
                           default=str),
                encoding="utf-8",
            )
        except OSError as exc:
            logger.warning("Could not persist support tickets: %s", exc)

    def _load(self) -> None:
        """Best-effort load (never raises)."""
        if not self._persist:
            return
        try:
            stored = json.loads(
                (self._store_dir / "tickets.json").read_text(
                    encoding="utf-8"))
        except (OSError, ValueError, UnicodeDecodeError):
            return
        if not isinstance(stored, dict):
            return
        for ticket in stored.get("tickets") or []:
            if isinstance(ticket, dict) and ticket.get("ticket_id"):
                self._tickets[str(ticket["ticket_id"])] = ticket
        try:
            self._seq = int(stored.get("seq", 0) or 0)
        except (TypeError, ValueError):
            self._seq = 0


#: Process-wide default desk (lazy; tests reset it).
_DEFAULT_DESK: SupportDesk | None = None


def default_desk() -> SupportDesk:
    """Return the process-wide support desk (first use creates it)."""
    global _DEFAULT_DESK
    if _DEFAULT_DESK is None:
        _DEFAULT_DESK = SupportDesk()
    return _DEFAULT_DESK


def reset_default_desk() -> None:
    """Drop the process-wide desk (tests only)."""
    global _DEFAULT_DESK
    _DEFAULT_DESK = None


def create_ticket(
    user_id: str, subject: str, description: str,
    severity: str = SEVERITY_MEDIUM, category: str = "Other",
    tenant_id: str = "",
) -> dict[str, Any]:
    """Create via the default desk."""
    return default_desk().create_ticket(
        user_id, subject, description, severity, category, tenant_id)


def reply_ticket(
    ticket_id: str, user_id: str, message: str, is_admin: bool = False
) -> dict[str, Any]:
    """Reply via the default desk."""
    return default_desk().reply_ticket(
        ticket_id, user_id, message, is_admin)


def close_ticket(
    ticket_id: str, admin_id: str, resolution: str,
    is_admin: bool = True,
) -> dict[str, Any]:
    """Close via the default desk."""
    return default_desk().close_ticket(
        ticket_id, admin_id, resolution, is_admin)


def get_ticket(
    ticket_id: str, user_id: str, is_admin: bool = False
) -> dict[str, Any]:
    """Return one ticket via the default desk."""
    return default_desk().get_ticket(ticket_id, user_id, is_admin)


def list_tickets(
    user_id: str, is_admin: bool = False, status: str = "",
    severity: str = "",
) -> list[dict[str, Any]]:
    """List via the default desk."""
    return default_desk().list_tickets(
        user_id, is_admin, status, severity)


def get_support_stats() -> dict[str, Any]:
    """Stats via the default desk."""
    return default_desk().get_support_stats()


def count_open_critical() -> int:
    """Open Critical count via the default desk."""
    return default_desk().count_open_critical()


__all__ = [
    "CATEGORIES",
    "CLOSED_STATUSES",
    "NO_DATA_YET",
    "RESPONSE_TARGETS_HOURS",
    "SEVERITIES",
    "SEVERITY_CRITICAL",
    "SEVERITY_HIGH",
    "SEVERITY_LOW",
    "SEVERITY_MEDIUM",
    "STATUSES",
    "STATUS_CLOSED",
    "STATUS_IN_PROGRESS",
    "STATUS_OPEN",
    "STATUS_RESOLVED",
    "STATUS_WAITING",
    "SUPPORT_DIR",
    "SupportDesk",
    "close_ticket",
    "count_open_critical",
    "create_ticket",
    "default_desk",
    "get_support_stats",
    "get_ticket",
    "list_tickets",
    "reply_ticket",
    "reset_default_desk",
]
