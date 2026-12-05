"""Alert engine: WhatsApp / Slack / in-app notifications (safe).

Notifies admin + client the moment something important happens: a
critical threat blocked, an audit with critical findings, a finished
demo, a learning awaiting approval, or an invoice marked paid.

Safety contract (hard rules, no exceptions):

- ALL SEND CHANNELS DISABLED BY DEFAULT. In-app is always on and
  cannot be turned off; every alert is stored locally no matter what.
- NO REAL SENDS IN TESTS: Slack posts through an injectable
  ``post_fn`` (tests pass a mock); WhatsApp sends through an
  injectable :class:`WhatsAppSender` (default: disabled no-op).
- NO SECRETS ANYWHERE: config comes from env vars or admin settings,
  payloads never carry secrets, logs only ever show masked values,
  and :func:`mask_secret` never returns the full value.
- ALERTS NEVER BREAK MAIN FLOWS: every send is wrapped in
  try/except; failures are recorded on the alert and the audit /
  demo / payment flow continues untouched.
- DEDUP: same type + same target within 5 minutes sends once.
"""

from __future__ import annotations

import json
import logging
import os
import time
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Callable, Protocol

logger = logging.getLogger("agentshield.threat_lab.alerts")

#: The 5 automatic triggers for v1 (plus manual test/publish types).
TRIGGER_CRITICAL_THREAT_BLOCKED = "critical_threat_blocked"
TRIGGER_AUDIT_COMPLETED = "audit_completed"
TRIGGER_DEMO_COMPLETED = "demo_completed"
TRIGGER_LEARNING_AWAITING = "learning_awaiting_approval"
TRIGGER_INVOICE_PAID = "invoice_marked_paid"
AUTO_TRIGGERS: tuple[str, ...] = (
    TRIGGER_CRITICAL_THREAT_BLOCKED,
    TRIGGER_AUDIT_COMPLETED,
    TRIGGER_DEMO_COMPLETED,
    TRIGGER_LEARNING_AWAITING,
    TRIGGER_INVOICE_PAID,
)
ALERT_TEST = "test_alert"
ALERT_TRUST_PUBLISHED = "trust_snapshot_published"
ALERT_SELF_HEALING = "self_healing_completed"
ALERT_PASSPORT_REVOKED = "passport_revoked"
ALERT_PASSPORT_SUSPENDED = "passport_suspended"
ALERT_BOARD_REPORT = "board_report_generated"
ALERT_INTEL_APPLIED = "intel_applied"
ALERT_WAR_FINISHED = "war_finished"
ALERT_SUPPORT_CRITICAL = "support_critical_ticket"
ALERT_SUPPORT_RESOLVED = "support_ticket_resolved"
ALERT_IDENTITY_CHANGED = "identity_changed"
ALERT_BACKUP_FAILED = "backup_failed"
ALERT_DR_FAILED = "dr_drill_failed"
ALERT_COMPLIANCE_DOWNGRADED = "compliance_control_downgraded"
ALERT_VULN_CRITICAL = "vulnerability_critical"
ALERT_VULN_OVERDUE = "vulnerability_overdue"
ALERT_VULN_FIXED = "vulnerability_fixed"
ALERT_DEPLOYMENT_PROOF_FAILED = "deployment_proof_failed"
ALL_ALERT_TYPES: tuple[str, ...] = (
    *AUTO_TRIGGERS,
    ALERT_TRUST_PUBLISHED,
    ALERT_TEST,
    ALERT_SELF_HEALING,
    ALERT_PASSPORT_REVOKED,
    ALERT_PASSPORT_SUSPENDED,
    ALERT_BOARD_REPORT,
    ALERT_INTEL_APPLIED,
    ALERT_WAR_FINISHED,
    ALERT_SUPPORT_CRITICAL,
    ALERT_SUPPORT_RESOLVED,
    ALERT_IDENTITY_CHANGED,
    ALERT_BACKUP_FAILED,
    ALERT_DR_FAILED,
    ALERT_COMPLIANCE_DOWNGRADED,
    ALERT_VULN_CRITICAL,
    ALERT_VULN_OVERDUE,
    ALERT_VULN_FIXED,
    ALERT_DEPLOYMENT_PROOF_FAILED,
)

#: Severities.
SEVERITY_CRITICAL = "critical"
SEVERITY_WARNING = "warning"
SEVERITY_INFO = "info"
SEVERITIES: tuple[str, ...] = (
    SEVERITY_CRITICAL,
    SEVERITY_WARNING,
    SEVERITY_INFO,
)

#: Default severity per alert type.
DEFAULT_SEVERITY: dict[str, str] = {
    TRIGGER_CRITICAL_THREAT_BLOCKED: SEVERITY_CRITICAL,
    TRIGGER_AUDIT_COMPLETED: SEVERITY_CRITICAL,
    TRIGGER_DEMO_COMPLETED: SEVERITY_INFO,
    TRIGGER_LEARNING_AWAITING: SEVERITY_WARNING,
    TRIGGER_INVOICE_PAID: SEVERITY_INFO,
    ALERT_TRUST_PUBLISHED: SEVERITY_INFO,
    ALERT_TEST: SEVERITY_INFO,
    ALERT_SELF_HEALING: SEVERITY_INFO,
    ALERT_PASSPORT_REVOKED: SEVERITY_CRITICAL,
    ALERT_PASSPORT_SUSPENDED: SEVERITY_CRITICAL,
    ALERT_BOARD_REPORT: SEVERITY_INFO,
    ALERT_INTEL_APPLIED: SEVERITY_INFO,
    ALERT_WAR_FINISHED: SEVERITY_INFO,
    ALERT_SUPPORT_CRITICAL: SEVERITY_CRITICAL,
    ALERT_SUPPORT_RESOLVED: SEVERITY_INFO,
    ALERT_IDENTITY_CHANGED: SEVERITY_INFO,
    ALERT_BACKUP_FAILED: SEVERITY_CRITICAL,
    ALERT_DR_FAILED: SEVERITY_CRITICAL,
    ALERT_COMPLIANCE_DOWNGRADED: SEVERITY_WARNING,
    ALERT_VULN_CRITICAL: SEVERITY_CRITICAL,
    ALERT_VULN_OVERDUE: SEVERITY_CRITICAL,
    ALERT_VULN_FIXED: SEVERITY_INFO,
    ALERT_DEPLOYMENT_PROOF_FAILED: SEVERITY_CRITICAL,
}

#: Channels.
CHANNEL_SLACK = "slack"
CHANNEL_WHATSAPP = "whatsapp"
CHANNEL_IN_APP = "in_app"
CHANNELS: tuple[str, ...] = (
    CHANNEL_SLACK,
    CHANNEL_WHATSAPP,
    CHANNEL_IN_APP,
)

#: Env vars for channel config (values never logged, never in payloads).
SLACK_WEBHOOK_ENV = "SLACK_WEBHOOK_URL"
WHATSAPP_TO_ENV = "WHATSAPP_TO_NUMBER"
WHATSAPP_PROVIDER_ENV = "WHATSAPP_PROVIDER_NAME"

#: Dedup window: same type + target resends only after 5 minutes.
DEDUP_WINDOW_SEC = 300.0

#: Local alert store (JSON list, best-effort persist).
ALERTS_PATH = Path("data/alerts.json")
_MAX_STORED_ALERTS = 200

#: Fixed test-alert text (plainly a test, never alarming).
TEST_ALERT_TEXT = (
    "Test alert from KryomShield - this is a test, no real threat"
)


def mask_secret(value: Any, keep: int = 4) -> str:
    """Mask a secret for display/logs (never returns the full value).

    Empty/blank -> ``""`` (honest "not set"); anything else ->
    ``"****"`` + last ``keep`` chars. Short values collapse to
    ``"****"`` so nothing leaks through length.
    """
    text = value if isinstance(value, str) else str(value or "")
    if not text.strip():
        return ""
    if len(text) <= keep:
        return "****"
    return "****" + text[-keep:]


class WhatsAppSender(Protocol):
    """Injectable WhatsApp provider (admin plugs their own in)."""

    def send(self, to: str, message: str) -> dict[str, Any]:
        """Send ``message`` to ``to``; return ``{"ok": bool, ...}``."""
        ...


class DisabledWhatsAppSender:
    """Default WhatsApp provider: configured nowhere, sends nothing."""

    name = "disabled"

    def send(self, to: str, message: str) -> dict[str, Any]:
        """Report not-configured (never raises, never sends)."""
        return {"ok": False, "reason": "provider_not_configured"}


def _default_post(url: str, payload: dict[str, Any]) -> dict[str, Any]:
    """POST JSON via stdlib urllib (10s timeout, no new deps)."""
    data = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        body = response.read().decode("utf-8", "replace")[:200]
    return {"ok": True, "status": response.status, "body": body}


class SlackSender:
    """Send alert payloads to a Slack incoming webhook (injectable)."""

    def __init__(
        self,
        webhook_url: str = "",
        post_fn: Callable[
            [str, dict[str, Any]], dict[str, Any]
        ] | None = None,
    ) -> None:
        self.webhook_url = str(webhook_url or "")
        self._post = post_fn or _default_post

    @property
    def configured(self) -> bool:
        """True when a webhook URL is set (value never exposed)."""
        return bool(self.webhook_url.strip())

    def send(self, payload: dict[str, Any]) -> dict[str, Any]:
        """POST the payload (title/message/severity/link, no secrets).

        Raises:
            RuntimeError: When no webhook is configured.
        """
        if not self.configured:
            raise RuntimeError("Slack webhook not configured.")
        return self._post(self.webhook_url, dict(payload))


class AlertManager:
    """Own alert triggers, channels, dedup, and local history.

    Args:
        clock: Time source in epoch seconds (tests inject a fake).
        persist: When False, skip the JSON store entirely (tests).
        store_path: JSON store location (tests point at tmp).
    """

    def __init__(
        self,
        clock: Callable[[], float] | None = None,
        persist: bool = True,
        store_path: Path | None = None,
    ) -> None:
        self._clock = clock or time.time
        self._persist = persist
        self._store_path = store_path or ALERTS_PATH
        self._alerts: list[dict[str, Any]] = []
        self._last_fire: dict[tuple[str, str], float] = {}
        self._channels: dict[str, dict[str, Any]] = {
            CHANNEL_SLACK: {"enabled": False},
            CHANNEL_WHATSAPP: {"enabled": False},
            CHANNEL_IN_APP: {"enabled": True},
        }
        self._slack = SlackSender()
        self._whatsapp: WhatsAppSender = DisabledWhatsAppSender()
        self._whatsapp_to = ""
        self._whatsapp_provider_name = "disabled"

    # -- config -------------------------------------------------------
    def load_config_from_env(self) -> "AlertManager":
        """Fill channel config from env (channels stay as they are)."""
        webhook = os.environ.get(SLACK_WEBHOOK_ENV, "").strip()
        if webhook:
            self._slack = SlackSender(webhook_url=webhook)
        self._whatsapp_to = os.environ.get(WHATSAPP_TO_ENV, "").strip()
        self._whatsapp_provider_name = (
            os.environ.get(WHATSAPP_PROVIDER_ENV, "").strip() or "disabled"
        )
        logger.info(
            "Alert config loaded (slack=%s whatsapp_to=%s).",
            mask_secret(webhook) or "unset",
            mask_secret(self._whatsapp_to) or "unset",
        )
        return self

    def enable(self, channel: str) -> dict[str, Any]:
        """Enable one channel (in_app is already always on)."""
        if channel not in CHANNELS:
            raise ValueError(f"Unknown channel {channel!r}.")
        self._channels[channel]["enabled"] = True
        return self.get_public_config()

    def disable(self, channel: str) -> dict[str, Any]:
        """Disable one channel (in_app refuses: always on).

        Raises:
            ValueError: For unknown channels, or for in_app.
        """
        if channel not in CHANNELS:
            raise ValueError(f"Unknown channel {channel!r}.")
        if channel == CHANNEL_IN_APP:
            raise ValueError("in_app cannot be disabled (always on).")
        self._channels[channel]["enabled"] = False
        return self.get_public_config()

    def set_slack_webhook(self, webhook_url: str) -> dict[str, Any]:
        """Set the Slack webhook (https only; value never logged).

        Raises:
            ValueError: When blank or not an https URL.
        """
        url = str(webhook_url or "").strip()
        if not url or not url.lower().startswith("https://"):
            raise ValueError("Slack webhook must be an https URL.")
        self._slack = SlackSender(webhook_url=url)
        logger.info("Slack webhook updated (%s).", mask_secret(url))
        return self.get_public_config()

    def set_whatsapp_sender(
        self, sender: WhatsAppSender, to: str = "",
        provider_name: str = "custom",
    ) -> dict[str, Any]:
        """Plug in a WhatsApp provider (injectable, never hardcoded)."""
        self._whatsapp = sender
        self._whatsapp_to = str(to or "").strip()
        self._whatsapp_provider_name = str(provider_name or "custom")
        logger.info(
            "WhatsApp provider set to %s (to=%s).",
            self._whatsapp_provider_name,
            mask_secret(self._whatsapp_to) or "unset",
        )
        return self.get_public_config()

    def get_public_config(self) -> dict[str, Any]:
        """Return channel config safe for UI/API (masked, no secrets)."""
        return {
            CHANNEL_SLACK: {
                "enabled": self._channels[CHANNEL_SLACK]["enabled"],
                "webhook_masked": mask_secret(self._slack.webhook_url),
                "webhook_set": self._slack.configured,
            },
            CHANNEL_WHATSAPP: {
                "enabled": self._channels[CHANNEL_WHATSAPP]["enabled"],
                "provider_name": self._whatsapp_provider_name,
                "to_masked": mask_secret(self._whatsapp_to),
                "to_set": bool(self._whatsapp_to.strip()),
            },
            CHANNEL_IN_APP: {"enabled": True},
        }

    # -- firing -------------------------------------------------------
    def fire(
        self,
        trigger_type: str,
        title: str,
        message: str,
        target: str = "",
        severity: str | None = None,
        link: str = "",
    ) -> dict[str, Any]:
        """Fire one alert (deduped; failures recorded, never raised).

        Raises:
            ValueError: For unknown trigger types or severities only
                (programmer errors, never send failures).
        """
        if trigger_type not in ALL_ALERT_TYPES:
            raise ValueError(f"Unknown trigger_type {trigger_type!r}.")
        level = severity or DEFAULT_SEVERITY[trigger_type]
        if level not in SEVERITIES:
            raise ValueError(f"Unknown severity {level!r}.")
        now = float(self._clock())
        dedup_key = (trigger_type, str(target or ""))
        last = self._last_fire.get(dedup_key, 0.0)
        if now - last < DEDUP_WINDOW_SEC:
            logger.info(
                "Alert deduped: %s target=%r fired %.0fs ago (< %ds).",
                trigger_type, target, now - last, DEDUP_WINDOW_SEC,
            )
            return {
                "deduped": True,
                "type": trigger_type,
                "target": str(target or ""),
            }
        self._last_fire[dedup_key] = now
        alert: dict[str, Any] = {
            "id": f"alert-{uuid.uuid4().hex[:12]}",
            "type": trigger_type,
            "severity": level,
            "title": str(title),
            "message": str(message),
            "link": str(link or ""),
            "target": str(target or ""),
            "created_at": time.strftime(
                "%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(now)
            ),
            "channels_attempted": [],
            "delivered": False,
            "deduped": False,
        }
        self._send_all(alert)
        alert["delivered"] = any(
            attempt.get("ok")
            for attempt in alert["channels_attempted"]
        )
        self._alerts.append(alert)
        self._save()
        logger.info(
            "Alert fired: %s (%s) delivered=%s.",
            alert["id"], trigger_type, alert["delivered"],
        )
        return dict(alert)

    def _send_all(self, alert: dict[str, Any]) -> None:
        """Attempt every enabled channel (each failure contained)."""
        if self._channels[CHANNEL_SLACK]["enabled"]:
            alert["channels_attempted"].append(self._try_slack(alert))
        if self._channels[CHANNEL_WHATSAPP]["enabled"]:
            alert["channels_attempted"].append(self._try_whatsapp(alert))
        # In-app always stores (this channel cannot fail by design).
        alert["channels_attempted"].append(
            {"channel": CHANNEL_IN_APP, "ok": True, "reason": "stored"}
        )

    def _try_slack(self, alert: dict[str, Any]) -> dict[str, Any]:
        """Attempt Slack (payload: title/message/severity/link only)."""
        try:
            outcome = self._slack.send({
                "title": alert["title"],
                "message": alert["message"],
                "severity": alert["severity"],
                "link": alert["link"],
            })
            return {"channel": CHANNEL_SLACK, "ok": True,
                    "reason": str(outcome.get("status", "sent"))}
        except Exception as exc:
            logger.warning("Slack alert failed (%s); recorded.",
                           type(exc).__name__)
            return {"channel": CHANNEL_SLACK, "ok": False,
                    "reason": f"{type(exc).__name__}: send failed"}

    def _try_whatsapp(self, alert: dict[str, Any]) -> dict[str, Any]:
        """Attempt WhatsApp (unconfigured provider -> pending)."""
        try:
            outcome = self._whatsapp.send(
                self._whatsapp_to,
                f"{alert['title']}: {alert['message']}",
            )
        except Exception as exc:
            logger.warning("WhatsApp alert failed (%s); recorded.",
                           type(exc).__name__)
            return {"channel": CHANNEL_WHATSAPP, "ok": False,
                    "reason": f"{type(exc).__name__}: send failed"}
        if isinstance(outcome, dict) and outcome.get("ok"):
            return {"channel": CHANNEL_WHATSAPP, "ok": True,
                    "reason": "sent"}
        reason = "pending"
        if isinstance(outcome, dict):
            reason = str(outcome.get("reason", "pending"))
        return {"channel": CHANNEL_WHATSAPP, "ok": False,
                "reason": reason}

    def _save(self) -> None:
        """Best-effort persist (never raises, cap enforced)."""
        if not self._persist:
            return
        try:
            self._store_path.parent.mkdir(parents=True, exist_ok=True)
            trimmed = self._alerts[-_MAX_STORED_ALERTS:]
            self._store_path.write_text(
                json.dumps(trimmed, indent=2, ensure_ascii=False,
                           default=str),
                encoding="utf-8",
            )
        except OSError as exc:
            logger.warning("Could not persist alerts: %s", exc)

    def list_alerts(self, limit: int = 20) -> list[dict[str, Any]]:
        """Return newest-first alerts (in-memory this process)."""
        return [dict(a) for a in self._alerts[-limit:]][::-1]

    # -- trigger helpers ------------------------------------------------
    def fire_test(self) -> dict[str, Any]:
        """Fire the fixed test alert (plainly a test)."""
        return self.fire(
            ALERT_TEST, "KryomShield test alert", TEST_ALERT_TEXT,
            target="test",
        )

    def fire_demo_completed(
        self, attack_label: str, loss_prevented_usd: float,
        target: str = "",
    ) -> dict[str, Any]:
        """Fire demo_completed (info) for one finished demo."""
        return self.fire(
            TRIGGER_DEMO_COMPLETED,
            f"Demo completed: {attack_label}",
            f"Live Attack Demo finished for {attack_label}; loss "
            f"prevented ${loss_prevented_usd:,.0f} (simulated).",
            target=target or attack_label,
            link="#/live-attack-demo",
        )

    def fire_critical_threat_blocked(
        self, attack_label: str, blocked_steps: int, target: str = "",
    ) -> dict[str, Any]:
        """Fire critical_threat_blocked (critical) for blocked steps."""
        return self.fire(
            TRIGGER_CRITICAL_THREAT_BLOCKED,
            f"Critical threat blocked: {attack_label}",
            f"{blocked_steps} critical step(s) blocked for "
            f"{attack_label} (simulated demo).",
            target=target or attack_label,
            link="#/live-attack-demo",
        )

    def fire_audit_completed(
        self, fail_count: int, target: str = "",
    ) -> dict[str, Any]:
        """Fire audit_completed (critical) for critical findings."""
        return self.fire(
            TRIGGER_AUDIT_COMPLETED,
            "Audit completed with critical findings",
            f"Audit finished with {fail_count} critical finding(s). "
            "Open the Threat Lab for details.",
            target=target,
            link="#/threat-lab",
        )

    def fire_learning_awaiting(
        self, pattern: str, target: str = "",
    ) -> dict[str, Any]:
        """Fire learning_awaiting_approval (warning) for one draft."""
        return self.fire(
            TRIGGER_LEARNING_AWAITING,
            "Self-Learning proposal awaiting approval",
            f"New learning proposed: {pattern}. Admin approval required.",
            target=target or pattern,
            link="#/threat-lab",
        )

    def fire_invoice_paid(
        self, invoice_id: str, target: str = "",
    ) -> dict[str, Any]:
        """Fire invoice_marked_paid (info) for one paid invoice."""
        return self.fire(
            TRIGGER_INVOICE_PAID,
            f"Invoice marked paid: {invoice_id}",
            f"Invoice {invoice_id} was marked paid. No action needed.",
            target=target or invoice_id,
            link="#/command-center",
        )

    def fire_trust_published(self, snapshot_id: str) -> dict[str, Any]:
        """Fire trust_snapshot_published (info) for one publish."""
        return self.fire(
            ALERT_TRUST_PUBLISHED,
            "Trust snapshot published",
            f"Trust Center snapshot {snapshot_id} was published.",
            target=snapshot_id,
            link=f"#/trust-center/public/{snapshot_id}",
        )

    def fire_self_healing(
        self, title: str, message: str, target: str = "",
    ) -> dict[str, Any]:
        """Fire self_healing_completed (info) for a heal/rollback."""
        return self.fire(
            ALERT_SELF_HEALING, title, message, target=target,
            link="#/predictive-healing",
        )

    def fire_passport_revoked(
        self, passport_id: str, agent_name: str = "",
    ) -> dict[str, Any]:
        """Fire passport_revoked (critical) for one revoked passport."""
        return self.fire(
            ALERT_PASSPORT_REVOKED,
            f"Passport revoked: {agent_name or passport_id}",
            f"Passport {passport_id} was revoked. Treat this agent "
            "as untrusted.",
            target=passport_id,
            link="#/agent-passport",
        )

    def fire_intel_applied(
        self, intel_id: str, attack_label: str = "",
    ) -> dict[str, Any]:
        """Fire intel_applied (info) for one intel learning proposal."""
        label = f" ({attack_label})" if attack_label else ""
        return self.fire(
            ALERT_INTEL_APPLIED,
            f"Threat intel defense proposed: {intel_id}",
            f"Intel {intel_id}{label} created a Self-Learning "
            "proposal. Admin approval required before anything is "
            "applied.",
            target=intel_id,
            link="#/threat-intel",
        )

    def fire_war_finished(
        self, war_id: str, score_blue: int = 0, score_red: int = 0,
        loss_prevented_usd: float = 0.0,
    ) -> dict[str, Any]:
        """Fire war_finished (info) with score + loss prevented."""
        return self.fire(
            ALERT_WAR_FINISHED,
            f"Red vs Blue War finished: {war_id}",
            f"Blue Team won {score_blue}-{score_red} in war "
            f"{war_id}; loss prevented "
            f"${loss_prevented_usd:,.0f} (simulated).",
            target=war_id,
            link="#/red-blue-war",
        )

    def fire_board_report(
        self, report_id: str, safety_score: int | None = None,
    ) -> dict[str, Any]:
        """Fire board_report_generated (info) for one report."""
        score = "no score" if safety_score is None else str(safety_score)
        return self.fire(
            ALERT_BOARD_REPORT,
            f"Board report generated: {report_id}",
            f"CEO Board Report {report_id} is ready "
            f"(safety score {score}).",
            target=report_id,
            link="#/board-report",
        )


#: Process-wide default manager (lazy; tests reset it).
_DEFAULT_MANAGER: AlertManager | None = None


def default_manager() -> AlertManager:
    """Return the process-wide AlertManager (created on first use)."""
    global _DEFAULT_MANAGER
    if _DEFAULT_MANAGER is None:
        _DEFAULT_MANAGER = AlertManager().load_config_from_env()
    return _DEFAULT_MANAGER


def reset_default_manager() -> None:
    """Drop the process-wide manager (tests only)."""
    global _DEFAULT_MANAGER
    _DEFAULT_MANAGER = None


def demo_event_sink(
    event: dict[str, Any],
    manager: AlertManager | None = None,
    passport_registry: Any | None = None,
) -> dict[str, Any]:
    """Handle one demo-completion event: record + alert (never raises).

    Records the result into the Trust Center store, fires
    demo_completed, and fires critical_threat_blocked when the event
    says critical steps were blocked. When the event carries a
    passport_id and a registry is given, the blocked attack is also
    recorded on that passport. Any failure is swallowed with a log
    line so the demo flow never breaks.
    """
    # Local imports: alerts -> trust_center/passport stay one-way.
    from agentshield.threat_lab import trust_center

    outcome: dict[str, Any] = {
        "recorded": False, "alerts": [], "passport_recorded": False,
    }
    try:
        attack_type = str(event.get("attack_type", ""))
        record = trust_center.record_demo_result(
            attack_type,
            str(event.get("result", "blocked")),
            float(event.get("loss_prevented_usd", 0.0) or 0.0),
            str(event.get("run_id", "")),
        )
        outcome["recorded"] = True
        mgr = manager or default_manager()
        fired = mgr.fire_demo_completed(
            record["attack_label"], record["loss_prevented_usd"],
            target=record["attack_type"],
        )
        outcome["alerts"].append(fired.get("id", ""))
        if event.get("critical_blocked"):
            blocked = mgr.fire_critical_threat_blocked(
                record["attack_label"],
                int(event.get("blocked_steps", 0) or 0),
                target=record["attack_type"],
            )
            outcome["alerts"].append(blocked.get("id", ""))
        passport_id = str(event.get("passport_id", "") or "")
        if passport_id and passport_registry is not None:
            passport_registry.record_attack_attempt(
                passport_id, blocked=True
            )
            outcome["passport_recorded"] = True
    except Exception as exc:  # never break the demo flow
        logger.warning("demo_event_sink failed (%s); swallowed.",
                       type(exc).__name__)
    return outcome


__all__ = [
    "ALERTS_PATH",
    "ALERT_BOARD_REPORT",
    "ALERT_INTEL_APPLIED",
    "ALERT_WAR_FINISHED",
    "ALERT_SUPPORT_CRITICAL",
    "ALERT_SUPPORT_RESOLVED",
    "ALERT_IDENTITY_CHANGED",
    "ALERT_BACKUP_FAILED",
    "ALERT_DR_FAILED",
    "ALERT_COMPLIANCE_DOWNGRADED",
    "ALERT_VULN_CRITICAL",
    "ALERT_VULN_FIXED",
    "ALERT_VULN_OVERDUE",
    "ALERT_DEPLOYMENT_PROOF_FAILED",
    "ALERT_PASSPORT_REVOKED",
    "ALERT_PASSPORT_SUSPENDED",
    "ALERT_SELF_HEALING",
    "ALERT_TEST",
    "ALERT_TRUST_PUBLISHED",
    "ALL_ALERT_TYPES",
    "AUTO_TRIGGERS",
    "CHANNELS",
    "CHANNEL_IN_APP",
    "CHANNEL_SLACK",
    "CHANNEL_WHATSAPP",
    "DEDUP_WINDOW_SEC",
    "DEFAULT_SEVERITY",
    "SEVERITIES",
    "SEVERITY_CRITICAL",
    "SEVERITY_INFO",
    "SEVERITY_WARNING",
    "SLACK_WEBHOOK_ENV",
    "TEST_ALERT_TEXT",
    "TRIGGER_AUDIT_COMPLETED",
    "TRIGGER_CRITICAL_THREAT_BLOCKED",
    "TRIGGER_DEMO_COMPLETED",
    "TRIGGER_INVOICE_PAID",
    "TRIGGER_LEARNING_AWAITING",
    "WHATSAPP_PROVIDER_ENV",
    "WHATSAPP_TO_ENV",
    "AlertManager",
    "DisabledWhatsAppSender",
    "SlackSender",
    "WhatsAppSender",
    "default_manager",
    "demo_event_sink",
    "mask_secret",
    "reset_default_manager",
]
