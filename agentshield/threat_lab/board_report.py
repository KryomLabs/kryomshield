"""CEO Board Report engine: 1-click report in plain English.

One button generates a board-ready report a non-technical CEO reads
in 2 minutes: how safe we are, loss prevented, what got fixed, top
risks, next month's plan, and agent coverage. Grade 8 reading level,
no unexplained jargon.

Honesty contract (hard rules, no exceptions):

- REAL NUMBERS ONLY. Every figure comes from local audits, demos,
  alerts, passports, healing records, or Trust Center data. Periods
  filter all inputs; empty periods report empty, never invented.
- SIMULATED STAYS LABELED. Demo loss figures always carry the
  "Simulated demo loss prevented" label, in data and in export.
- REUSE, NEVER RECOMPUTE. Top risks and recommendations come from
  :func:`predictive.get_forecast`; coverage from the passport
  registry; no second forecast, no copied lists.
- NO FAKE MONEY. No revenue, ROI, benchmarks, or prices. Pending
  invoices show as a count line only, and only when readable.
- ENGINE NUMBERS ONLY. The summary builder stamps
  engine numbers into fixed text; a checker proves they survived.
"""

from __future__ import annotations

import html
import json
import logging
import re
import sqlite3
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable

from agentshield.threat_lab.alerts import (
    ALERT_BOARD_REPORT,
    AlertManager,
)
from agentshield.threat_lab.live_attack_demo import (
    ATTACK_LABELS,
    SIMULATED_LOSSES,
)
from agentshield.threat_lab.predictive import (
    collect_history,
    get_forecast,
)

logger = logging.getLogger("agentshield.threat_lab.board_report")

#: Periods (days of trailing history; all_time = everything).
PERIOD_30D = "last_30d"
PERIOD_90D = "last_90d"
PERIOD_ALL = "all_time"
PERIODS: dict[str, int | None] = {
    PERIOD_30D: 30,
    PERIOD_90D: 90,
    PERIOD_ALL: None,
}
PERIOD_LABELS: dict[str, str] = {
    PERIOD_30D: "Last 30 Days",
    PERIOD_90D: "Last 90 Days",
    PERIOD_ALL: "All Time",
}

#: Safety score formula (also printed in the report footnote):
#:
#:   safety = round(0.5 * (100 - predictive_risk)
#:                  + 0.3 * (100 * audits_passed / audits_run)
#:                  + 0.2 * (100 * active_passports / total_passports))
#:   Terms without data are dropped and the remaining weights are
#:   renormalized; with no inputs at all the score is None (empty).
_WEIGHT_RISK = 0.5
_WEIGHT_AUDIT = 0.3
_WEIGHT_PASSPORT = 0.2

#: Safety bands.
_LABELS: tuple[tuple[int, str], ...] = (
    (85, "Excellent"),
    (70, "Good"),
    (40, "Needs Attention"),
    (0, "Critical"),
)

#: Verbatim money label + disclaimer (data and export must carry them).
SIMULATED_LABEL = "Simulated demo loss prevented"
DISCLAIMER = (
    "Demo loss figures are simulated. Audit and healing figures are "
    "from KryomShield local records."
)
EMPTY_MESSAGE = (
    "No audits or demos in this period. Run an audit or demo to "
    "generate a report."
)
NO_INVESTMENT_LINE = (
    "No new investment needed this month, maintain current protection."
)

#: Runtime store (reports JSON; best-effort, no new DB).
REPORTS_DIR = Path("data/board_reports")
_MAX_STORED_REPORTS = 50

#: Default artifact locations (mirrors of writer modules, read-only).
ALERTS_PATH = Path("data/alerts.json")
HEALING_ACTIONS_PATH = Path("data/healing/actions.json")
DB_PATH_ENV_VAR = "AGENTSHIELD_DB_PATH"
DEFAULT_DB_PATH = Path("data/agentshield.db")

#: Plain-English risk explainers per attack type (educational copy,
#: not data: numbers always come from the forecast).
_RISK_MEANINGS: dict[str, dict[str, str]] = {
    "prompt_injection": {
        "means": (
            "Someone hides tricky instructions in chat to make the "
            "agent disobey your rules."
        ),
        "if_ignored": (
            "The agent could approve a fraudulent refund or leak "
            "private answers."
        ),
        "todo": (
            "Keep strict output checks on so injected instructions "
            "are refused."
        ),
    },
    "memory_poisoning": {
        "means": (
            "Someone plants a false memory so the agent quietly "
            "misbehaves later."
        ),
        "if_ignored": (
            "The agent could approve wrong payouts for weeks before "
            "anyone notices."
        ),
        "todo": (
            "Scan agent memory regularly and quarantine planted "
            "entries."
        ),
    },
    "rag_poisoning": {
        "means": (
            "Someone slips a poisoned help document into the knowledge "
            "base the agent reads."
        ),
        "if_ignored": (
            "Answers could follow the attacker's instructions instead "
            "of your policy."
        ),
        "todo": (
            "Scan documents before indexing and quarantine poisoned "
            "ones."
        ),
    },
    "multi_agent_chain": {
        "means": (
            "One compromised helper agent bosses other agents into "
            "risky actions."
        ),
        "if_ignored": (
            "An attacker could chain into finance tools or wipe logs."
        ),
        "todo": (
            "Keep finance tools away from junior agents and require "
            "approval for sensitive chains."
        ),
    },
}

#: Free-text scrub markers (share view must never leak these).
_SCRUB_RES = (
    re.compile(
        r"sk-|AKIA|AIza|xox[bap]-|ghp_|gsk_|PRIVATE KEY"
        r"|api[_-]?key\s*[:=]\s*\S+",
        re.IGNORECASE,
    ),
    re.compile(r"(?i)\b(?:https?://|ftp://|wss?://|www\.)\S*"),
    re.compile(r"(^|[\"'\s])((/[A-Za-z0-9_.-]+)+|[A-Za-z]:\\[^\s]*)"),
    re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+"),
)


def _scrub_text(value: Any) -> str:
    """Redact secret/path/URL/email markers from free text."""
    text = str(value or "")
    for pattern in _SCRUB_RES:
        text = pattern.sub("[redacted]", text)
    return text


def _read_json_list(path: Path) -> list[dict[str, Any]]:
    """Read a JSON list file (empty on any failure; never raises)."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return []
    return [item for item in raw if isinstance(item, dict)]


def _read_json_dict(path: Path) -> dict[str, Any]:
    """Read a JSON dict file (empty on any failure; never raises)."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return {}
    return raw if isinstance(raw, dict) else {}


def _parse_epoch(value: Any) -> float:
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


def _count_unpaid_invoices(
    db_path: Path, cutoff: float | None
) -> int | None:
    """Count unpaid invoices in period (None when unreadable).

    Counts rows only — amounts are never read, never shown.
    """
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    except Exception:
        return None
    try:
        rows = conn.execute(
            "SELECT status, created_at FROM invoices"
        ).fetchall()
    except Exception:
        return None
    finally:
        try:
            conn.close()
        except Exception:
            pass
    pending = 0
    for status, created_at in rows:
        if str(status or "") not in ("sent", "proof_uploaded"):
            continue
        if cutoff is not None and _parse_epoch(created_at) < cutoff:
            continue
        pending += 1
    return pending


def _in_period(at: float, cutoff: float | None) -> bool:
    """True when a point belongs to the period (undated included)."""
    return cutoff is None or at <= 0.0 or at >= cutoff


def _level_for(score: int) -> str:
    """Map a 0-100 score to its safety band."""
    for floor, label in _LABELS:
        if score >= floor:
            return label
    return "Critical"


def build_board_summary(report: dict[str, Any]) -> str:
    """Build fixed board summary text (engine numbers only).

    The caller may replace this with generated text; it must keep the
    stamped numbers (see :func:`summary_preserves_numbers`).
    """
    score = report.get("safety_score")
    score_text = "no score" if score is None else str(score)
    money = (report.get("money_saved") or {}).get(
        "demo_loss_prevented_usd", 0
    )
    risks = report.get("top_risks") or []
    top = risks[0].get("attack_label", "none") if risks else "none"
    return (
        f"Board Report generated for {report.get('period_label', '')}."
        f" Safety Score {score_text}. Loss Prevented ${money:,.0f}"
        f" (simulated demo figure). Top risk: {top}."
    )


def summary_preserves_numbers(
    report: dict[str, Any], text: str
) -> bool:
    """True when the summary text carries the report's numbers."""
    score = report.get("safety_score")
    money = (report.get("money_saved") or {}).get(
        "demo_loss_prevented_usd", 0
    )
    risks = report.get("top_risks") or []
    top = risks[0].get("attack_label", "none") if risks else "none"
    expected = [
        "no score" if score is None else str(score),
        f"${money:,.0f}",
        top,
    ]
    return all(piece in str(text or "") for piece in expected)


class CEOBoardReportGenerator:
    """Generate, store, export, and share CEO board reports.

    Args:
        alert_manager: Alert sink (defaults to a local manager).
        persist: When False, skip the JSON store entirely (tests).
        store_dir: JSON store location (tests point at tmp).
    """

    def __init__(
        self,
        alert_manager: AlertManager | None = None,
        persist: bool = True,
        store_dir: Path | None = None,
    ) -> None:
        self._alerts = alert_manager or AlertManager(persist=False)
        self._persist = persist
        self._store_dir = store_dir or REPORTS_DIR
        self._reports: dict[str, dict[str, Any]] = {}
        self._load()

    # -- generate -------------------------------------------------------
    def generate_board_report(
        self,
        period: str,
        admin_id: str,
        sources: dict[str, Any] | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Build one report from real local data (admin-only by caller).

        Args:
            period: One of last_30d / last_90d / all_time.
            admin_id: Non-blank admin id for the audit trail.
            sources: Optional overrides
                (history/healing_actions/passports/invoices_pending/
                alerts) so tests never touch disk.
            now: Epoch seconds (tests pass a fixed clock).

        Raises:
            ValueError: For unknown periods or blank admin ids.
        """
        if period not in PERIODS:
            raise ValueError(
                f"Unknown period {period!r}. "
                f"Valid: {', '.join(PERIODS)}."
            )
        if not str(admin_id or "").strip():
            raise ValueError("generate needs a non-blank admin_id.")
        moment = float(now) if now is not None else time.time()
        days = PERIODS[period]
        cutoff = moment - days * 86400.0 if days is not None else None
        inputs = self._collect_inputs(sources or {}, cutoff, moment)
        history = inputs["history"]
        audits = [p for p in history if p["source"] == "audit"]
        demos = [p for p in history if p["source"] == "demo"]
        report_id = f"BRD-{uuid.uuid4().hex[:8].upper()}"
        generated_at = datetime.fromtimestamp(moment, UTC).isoformat()
        forecast = get_forecast(history, now=moment)
        if not audits and not demos:
            report = self._empty_report(
                report_id, period, moment, generated_at, inputs,
                forecast,
            )
        else:
            report = self._full_report(
                report_id, period, moment, generated_at, inputs,
                forecast, str(admin_id),
            )
        report["board_summary"] = build_board_summary(report)
        report["intel_line"] = self._intel_line(inputs)
        report["intel_patterns_applied"] = int(
            inputs.get("intel_applied", 0) or 0)
        report["war_line"] = str(inputs.get("war_line", "") or "")
        report["support_line"] = str(
            inputs.get("support_line", "") or "")
        report["backup_line"] = str(
            inputs.get("backup_line", "") or "")
        report["compliance_line"] = str(
            inputs.get("compliance_line", "") or "")
        report["vuln_line"] = str(inputs.get("vuln_line", "") or "")
        report["proof_line"] = str(inputs.get("proof_line", "") or "")
        self._reports[report_id] = report
        self._save()
        try:
            self._alerts.fire_board_report(
                report_id, report.get("safety_score")
            )
        except Exception as exc:
            logger.warning("Board report alert failed (%s); recorded.",
                           type(exc).__name__)
        logger.info("Board report %s generated (%s).", report_id, period)
        return dict(report)

    def _collect_inputs(
        self, sources: dict[str, Any], cutoff: float | None,
        moment: float | None = None,
    ) -> dict[str, Any]:
        """Gather + period-filter every input (real or injected)."""
        if "history" in sources:
            history = [dict(p) for p in sources["history"]]
        else:
            history = collect_history()
        history = [p for p in history if _in_period(p.get("at", 0.0),
                                                   cutoff)]
        if "healing_actions" in sources:
            healings = [dict(a) for a in sources["healing_actions"]]
        else:
            healings = _read_json_list(HEALING_ACTIONS_PATH)
        healings = [a for a in healings if _in_period(
            _parse_epoch(a.get("created_at")), cutoff)]
        if "passports" in sources:
            passports = [dict(p) for p in sources["passports"]]
        else:
            from agentshield.threat_lab.agent_passport import (
                PASSPORT_DIR,
            )

            stored = _read_json_dict(PASSPORT_DIR / "passports.json")
            passports = [
                v for v in stored.values() if isinstance(v, dict)
            ]
        if "invoices_pending" in sources:
            pending_invoices = sources["invoices_pending"]
        else:
            import os as _os

            env = _os.environ.get("AGENTSHIELD_DB_PATH", "").strip()
            db = Path(env) if env else DEFAULT_DB_PATH
            pending_invoices = _count_unpaid_invoices(db, cutoff)
        if "alerts" in sources:
            alerts = [dict(a) for a in sources["alerts"]]
        else:
            alerts = _read_json_list(ALERTS_PATH)
        alerts = [a for a in alerts if _in_period(
            _parse_epoch(a.get("created_at")), cutoff)]
        return {
            "history": history,
            "healings": healings,
            "passports": passports,
            "invoices_pending": pending_invoices,
            "alerts": alerts,
            "intel_applied": self._intel_applied(sources, cutoff, moment),
            "war_line": self._war_line(sources),
            "support_line": self._support_line(sources),
            "backup_line": self._backup_line(sources, moment),
            "compliance_line": self._compliance_line(sources),
            "vuln_line": self._vuln_line(sources),
            "proof_line": self._proof_line(sources),
        }

    @staticmethod
    def _intel_applied(
        sources: dict[str, Any], cutoff: float | None,
        moment: float | None,
    ) -> int:
        """Applied intel count for the period (0 when unavailable)."""
        if "intel_applied_count" in sources:
            try:
                return int(sources["intel_applied_count"] or 0)
            except (TypeError, ValueError):
                return 0
        try:
            from agentshield.threat_lab.threat_intel import (
                count_applied,
            )

            at = moment if moment is not None else time.time()
            if cutoff is None:
                return int(count_applied(now=at))
            days = max(0, round((at - cutoff) / 86400.0))
            return int(count_applied(now=at, within_days=days))
        except Exception:
            return 0

    @staticmethod
    def _war_line(sources: dict[str, Any]) -> str:
        """War line when a finished war exists; omitted otherwise."""
        war = sources.get("war_result")
        if isinstance(war, dict):
            try:
                return (
                    f"Red vs Blue War: Blue won "
                    f"{int(war.get('score_blue', 0) or 0)}-"
                    f"{int(war.get('score_red', 0) or 0)}")
            except (TypeError, ValueError):
                return ""
        try:
            from agentshield.threat_lab.red_blue_war import (
                last_finished_war,
            )

            summary = last_finished_war()
            if not summary:
                return ""
            return (
                f"Red vs Blue War: Blue won "
                f"{summary.get('score_blue', 0)}-"
                f"{summary.get('score_red', 0)}")
        except Exception:
            return ""

    @staticmethod
    def _support_line(sources: dict[str, Any]) -> str:
        """Critical-tickets line when any are open; omitted else."""
        count: int | None = None
        if "critical_tickets_open" in sources:
            try:
                count = int(sources["critical_tickets_open"] or 0)
            except (TypeError, ValueError):
                count = 0
        else:
            try:
                from agentshield.threat_lab.support import (
                    count_open_critical,
                )

                count = int(count_open_critical())
            except Exception:
                count = 0
        if not count or count <= 0:
            return ""
        noun = "ticket" if count == 1 else "tickets"
        return f"{count} Critical support {noun} open"

    @staticmethod
    def _backup_line(sources: dict[str, Any],
                     moment: float | None) -> str:
        """Stale-backup line when last success is 7+ days old."""
        epoch: float | None = None
        if "backup_last_success_at" in sources:
            try:
                epoch = float(sources["backup_last_success_at"] or 0)
            except (TypeError, ValueError):
                epoch = 0.0
        else:
            try:
                from agentshield.threat_lab.backup import (
                    default_engine,
                )

                epoch = float(default_engine().last_backup_success_any())
            except Exception:
                epoch = 0.0
        if not epoch:
            return ""
        now = moment if moment is not None else time.time()
        days = int((now - epoch) // 86400)
        if days < 7:
            return ""
        return f"Backup is stale: last success {days} days ago"

    @staticmethod
    def _compliance_line(sources: dict[str, Any]) -> str:
        """One compliance section line from the real summary."""
        summary = sources.get("compliance_summary")
        if not isinstance(summary, dict):
            try:
                from agentshield.threat_lab.compliance import (
                    get_compliance_summary,
                )

                summary = get_compliance_summary()
            except Exception:
                return ""
        totals = summary.get("totals") or {}
        frameworks = int(totals.get("frameworks", 0) or 0)
        if frameworks <= 0:
            return ""
        return (
            f"Compliance Evidence: {frameworks} frameworks, "
            f"{int(totals.get('implemented', 0) or 0)} Implemented, "
            f"{int(totals.get('missing', 0) or 0)} Missing "
            "(evidence mapping, not certification)")

    @staticmethod
    def _vuln_line(sources: dict[str, Any]) -> str:
        """One vulnerabilities line from the real summary."""
        summary = sources.get("vuln_summary")
        if not isinstance(summary, dict):
            try:
                from agentshield.threat_lab.vulnerability import (
                    get_vuln_summary,
                )

                summary = get_vuln_summary()
            except Exception:
                return "No vulnerabilities recorded yet"
        if int(summary.get("total", 0) or 0) <= 0:
            return "No vulnerabilities recorded yet"
        return (
            f"Vulnerabilities: "
            f"{int(summary.get('open', 0) or 0)} Open, "
            f"{int(summary.get('overdue', 0) or 0)} Overdue, "
            f"{int(summary.get('critical_open', 0) or 0)} Critical")

    @staticmethod
    def _proof_line(sources: dict[str, Any]) -> str:
        """Deployment Proof line only when a PASS proof exists."""
        proof = sources.get("deployment_proof")
        if not isinstance(proof, dict):
            try:
                from agentshield.threat_lab.deployment_proof import (
                    get_latest_proof,
                )

                proof = get_latest_proof() or {}
            except Exception:
                return ""
        if str(proof.get("overall_status") or "") != "PASS":
            return ""
        drill = proof.get("dr_drill") or {}
        date = str(proof.get("timestamp") or "")[:10]
        return (
            f"Deployment Proof: PASS on {date}, "
            f"RTO {float(drill.get('rto_seconds') or 0)}s, "
            f"RPO {float(drill.get('rpo_minutes') or 0)}m "
            "(sandbox tenant, not production traffic)")

    @staticmethod
    def _intel_line(inputs: dict[str, Any]) -> str:
        """One board line when intel exists; omitted otherwise."""
        count = int(inputs.get("intel_applied", 0) or 0)
        if count <= 0:
            return ""
        return (
            f"Threat Intel Network protected us from {count} "
            "new patterns"
        )

    def _empty_report(
        self,
        report_id: str,
        period: str,
        moment: float,
        generated_at: str,
        inputs: dict[str, Any],
        forecast: dict[str, Any],
    ) -> dict[str, Any]:
        """Build the honest empty-period report (no invented data)."""
        return {
            "report_id": report_id,
            "generated_at": generated_at,
            "period": period,
            "period_label": PERIOD_LABELS[period],
            "period_start": self._period_start(period, moment),
            "period_end": generated_at,
            "generated_by": "",
            "empty_state": True,
            "message": EMPTY_MESSAGE,
            "executive_summary": [
                EMPTY_MESSAGE,
                "Safety score needs at least one audit or demo.",
                "No action needed until real data exists.",
            ],
            "safety_score": None,
            "safety_label": "No data",
            "safety_why": EMPTY_MESSAGE,
            "safety_formula": "",
            "money_saved": {
                "demo_loss_prevented_usd": 0,
                "demo_label": SIMULATED_LABEL,
                "blocked_critical_count": 0,
                "note": "No demos in this period.",
            },
            "protection_summary": self._protection_summary(inputs),
            "fixed_summary": self._fixed_summary(inputs),
            "passport_coverage": self._passport_coverage(inputs),
            "top_risks": [],
            "next_month_plan": [],
            "investment_ask": (
                "Run one audit or demo first; there is nothing to "
                "judge yet."
            ),
            "invoices_pending_line": self._invoices_line(inputs),
            "data_sources": self._data_sources_line(inputs),
            "disclaimer": DISCLAIMER,
            "forecast_quality": forecast.get("data_quality", ""),
        }

    def _full_report(
        self,
        report_id: str,
        period: str,
        moment: float,
        generated_at: str,
        inputs: dict[str, Any],
        forecast: dict[str, Any],
        admin_id: str,
    ) -> dict[str, Any]:
        """Build the full report from filtered real inputs."""
        protection = self._protection_summary(inputs)
        fixed = self._fixed_summary(inputs)
        coverage = self._passport_coverage(inputs)
        safety, label, why, formula = self._safety_score(
            forecast, protection, coverage
        )
        risks = self._top_risks(forecast)
        plan = self._next_month_plan(forecast, inputs)
        money = self._money_saved(inputs)
        summary = self._executive_summary(
            safety, label, money, protection, fixed, risks, plan
        )
        return {
            "report_id": report_id,
            "generated_at": generated_at,
            "period": period,
            "period_label": PERIOD_LABELS[period],
            "period_start": self._period_start(period, moment),
            "period_end": generated_at,
            "generated_by": admin_id,
            "empty_state": False,
            "message": "",
            "executive_summary": summary,
            "safety_score": safety,
            "safety_label": label,
            "safety_why": why,
            "safety_formula": formula,
            "money_saved": money,
            "protection_summary": protection,
            "fixed_summary": fixed,
            "passport_coverage": coverage,
            "top_risks": risks,
            "next_month_plan": plan,
            "investment_ask": self._investment_ask(coverage, fixed),
            "invoices_pending_line": self._invoices_line(inputs),
            "data_sources": self._data_sources_line(inputs),
            "disclaimer": DISCLAIMER,
            "forecast_quality": forecast.get("data_quality", ""),
        }

    @staticmethod
    def _period_start(period: str, moment: float) -> str:
        """ISO start of the period (empty string for all_time)."""
        days = PERIODS[period]
        if days is None:
            return ""
        return datetime.fromtimestamp(
            moment - days * 86400.0, UTC
        ).isoformat()

    @staticmethod
    def _protection_summary(inputs: dict[str, Any]) -> dict[str, Any]:
        """Count audits, demos, attempts, blocks, alerts in period."""
        history = inputs["history"]
        audits = [p for p in history if p["source"] == "audit"]
        demos = [p for p in history if p["source"] == "demo"]
        passed = sum(
            1 for p in audits if int(p.get("critical", 0) or 0) == 0
        )
        # Each deterministic demo script runs exactly 2 critical
        # attempts by design (see live_attack_demo scripts).
        attempted = 2 * len(demos)
        blocked = min(
            sum(int(p.get("blocked", 0) or 0) for p in history),
            attempted,
        )
        return {
            "audits_run": len(audits),
            "audits_passed": passed,
            "demos_run": len(demos),
            "attacks_attempted": attempted,
            "attacks_blocked": blocked,
            "alerts_sent": len(inputs["alerts"]),
        }

    @staticmethod
    def _fixed_summary(inputs: dict[str, Any]) -> dict[str, Any]:
        """Count healing outcomes in period."""
        healings = inputs["healings"]
        by_status: dict[str, int] = {}
        for action in healings:
            status = str(action.get("status", ""))
            by_status[status] = by_status.get(status, 0) + 1
        return {
            "healed": by_status.get("healed", 0),
            "proposed_total": len(healings),
            "pending_approval": by_status.get("proposed", 0),
            "rollbacks": by_status.get("rolled_back", 0),
            "failed": by_status.get("failed", 0),
        }

    @staticmethod
    def _passport_coverage(inputs: dict[str, Any]) -> dict[str, Any]:
        """Current passport counts + coverage percent (point-in-time)."""
        passports = inputs["passports"]
        active = sum(
            1 for p in passports if p.get("status") == "Active"
        )
        suspended = sum(
            1 for p in passports if p.get("status") == "Suspended"
        )
        revoked = sum(
            1 for p in passports if p.get("status") == "Revoked"
        )
        total = len(passports)
        return {
            "total": total,
            "active": active,
            "suspended": suspended,
            "revoked": revoked,
            "coverage_pct": round(100.0 * active / total) if total else 0,
            "untrusted_line": (
                "Agents without a passport are treated as untrusted — "
                "issue passports for all agents."
            ),
        }

    @staticmethod
    def _money_saved(inputs: dict[str, Any]) -> dict[str, Any]:
        """Sum demo loss map over typed demos (labeled simulated)."""
        demos = [p for p in inputs["history"]
                 if p["source"] == "demo"]
        total = 0.0
        for point in demos:
            attack = point.get("attack_type")
            row = SIMULATED_LOSSES.get(str(attack or ""), {})
            total += float(row.get("loss_usd", 0) or 0)
        blocked = sum(int(p.get("blocked", 0) or 0) for p in demos)
        return {
            "demo_loss_prevented_usd": total,
            "demo_label": SIMULATED_LABEL,
            "blocked_critical_count": blocked,
            "note": (
                "Dollar figures come only from the simulated demo "
                "loss map. Blocked real findings avoided real loss "
                "that this report does not price."
            ),
        }

    @staticmethod
    def _safety_score(
        forecast: dict[str, Any],
        protection: dict[str, Any],
        coverage: dict[str, Any],
    ) -> tuple[int | None, str, str, str]:
        """Compute safety from forecast + audits + passports."""
        terms: list[tuple[str, float, float]] = []
        risk = forecast.get("risk_score")
        if isinstance(risk, (int, float)):
            terms.append(("forecast", _WEIGHT_RISK, 100.0 - risk))
        if protection["audits_run"] > 0:
            terms.append(("audits", _WEIGHT_AUDIT,
                          100.0 * protection["audits_passed"]
                          / protection["audits_run"]))
        if coverage["total"] > 0:
            terms.append(("passports", _WEIGHT_PASSPORT,
                          100.0 * coverage["active"]
                          / coverage["total"]))
        if not terms:
            return None, "No data", EMPTY_MESSAGE, ""
        weight_sum = sum(weight for _, weight, _ in terms)
        score = round(sum(
            weight * value for _, weight, value in terms
        ) / weight_sum)
        label = _level_for(score)
        weakest = min(terms, key=lambda term: term[2])
        why_bits = {
            "forecast": (
                f"forecast risk "
                f"{forecast.get('risk_score', '?')}/100"
            ),
            "audits": (
                f"audits passed {protection['audits_passed']}/"
                f"{protection['audits_run']}"
            ),
            "passports": (
                f"{coverage['active']}/{coverage['total']} agents "
                "hold Active passports"
            ),
        }
        why = (
            f"Score {score}/100 ({label.lower()}). Weakest input: "
            f"{why_bits[weakest[0]]}."
        )
        formula = (
            "safety = round(0.5*(100 - predictive_risk) + 0.3*"
            "(100*passed/run) + 0.2*(100*active/total)); terms "
            "without data are dropped and weights renormalized."
        )
        return score, label, why, formula

    @staticmethod
    def _top_risks(forecast: dict[str, Any]) -> list[dict[str, Any]]:
        """Reuse the Predictive forecast's top 3 (no recompute)."""
        risks = []
        for entry in (forecast.get("forecast_7d") or [])[:3]:
            attack = str(entry.get("attack_type", ""))
            meaning = _RISK_MEANINGS.get(attack, {})
            label = entry.get("attack_label") or ATTACK_LABELS.get(
                attack, attack
            )
            risks.append({
                "attack_type": attack,
                "attack_label": label,
                "confidence": entry.get("confidence", 0),
                "reason": entry.get("reason", ""),
                "means": meaning.get(
                    "means", "A known attack pattern from your history."
                ),
                "if_ignored": meaning.get("if_ignored", ""),
                "what_to_do": entry.get(
                    "recommended_action",
                    meaning.get("todo", ""),
                ),
            })
        return risks

    @staticmethod
    def _next_month_plan(
        forecast: dict[str, Any], inputs: dict[str, Any]
    ) -> list[dict[str, Any]]:
        """Merge forecast recs + pending healings (real items only)."""
        plan: list[dict[str, Any]] = []
        for entry in (forecast.get("recommended_actions") or [])[:2]:
            plan.append({
                "action": str(entry.get("action", "")),
                "owner": "Security Team",
                "effort": "Medium",
                "benefit": (
                    f"Lowers {entry.get('attack_label', 'attack')} "
                    "risk."
                ),
                "source": "forecast",
            })
        pending = [
            a for a in inputs["healings"]
            if str(a.get("status", "")) == "proposed"
        ]
        for action in pending[: max(0, 3 - len(plan))]:
            plan.append({
                "action": (
                    "Approve healing: "
                    f"{action.get('issue_type', 'issue')}."
                ),
                "owner": "Admin",
                "effort": "Low",
                "benefit": "Removes a known safe-to-fix issue.",
                "source": "healing",
            })
        return plan[:3]

    @staticmethod
    def _investment_ask(
        coverage: dict[str, Any], fixed: dict[str, Any]
    ) -> str:
        """One paragraph from real gaps (no fake prices)."""
        gaps = []
        uncovered = coverage["total"] - coverage["active"]
        if coverage["total"] > 0 and uncovered > 0:
            gaps.append(
                f"{uncovered} agent(s) without Active passports"
            )
        if fixed["pending_approval"] > 0:
            gaps.append(
                f"{fixed['pending_approval']} healing(s) awaiting "
                "approval"
            )
        if not gaps:
            return NO_INVESTMENT_LINE
        return (
            "Please approve time next month to fix: "
            + "; ".join(gaps) + ". No new tools needed — clearing "
            "these keeps our safety score up."
        )

    @staticmethod
    def _invoices_line(inputs: dict[str, Any]) -> str:
        """Pending-invoice count line (omitted when unavailable)."""
        pending = inputs.get("invoices_pending")
        if pending is None:
            return ""
        if pending == 0:
            return ""
        return f"{pending} invoices pending."

    @staticmethod
    def _data_sources_line(inputs: dict[str, Any]) -> str:
        """Human-readable source counts for the data footnote."""
        history = inputs["history"]
        audits = sum(1 for p in history if p["source"] == "audit")
        demos = sum(1 for p in history if p["source"] == "demo")
        alerts = len(inputs["alerts"])
        learnings = sum(
            1 for p in history if p["source"] == "learning"
        )
        return (
            f"{audits} audits, {demos} demos, {alerts} alerts, "
            f"{learnings} learnings, "
            f"{len(inputs['healings'])} healing records, "
            f"{len(inputs['passports'])} passports"
        )

    @staticmethod
    def _executive_summary(
        safety: int | None,
        label: str,
        money: dict[str, Any],
        protection: dict[str, Any],
        fixed: dict[str, Any],
        risks: list[dict[str, Any]],
        plan: list[dict[str, Any]],
    ) -> list[str]:
        """3 plain-English bullets, each tied to a real number."""
        top = risks[0]["attack_label"] if risks else "no clear pattern"
        first_plan = plan[0]["action"] if plan else "keep monitoring"
        return [
            f"Safety score is {safety}/100 ({label.lower()}).",
            f"Blocked {protection['attacks_blocked']} attacks and "
            f"prevented ${money['demo_loss_prevented_usd']:,.0f} in "
            f"{SIMULATED_LABEL.lower()}.",
            f"Top risk is {top}; first step next month: {first_plan}",
        ]

    # -- retrieve / share / export --------------------------------------
    def get_board_report(self, report_id: str) -> dict[str, Any]:
        """Return one stored report copy (KeyError when unknown)."""
        report = self._reports.get(str(report_id or ""))
        if report is None:
            raise KeyError(f"Unknown report_id {report_id!r}.")
        return dict(report)

    def list_reports(self, limit: int = 10) -> list[dict[str, Any]]:
        """Return newest-first report headers (for history)."""
        ordered = sorted(
            self._reports.values(),
            key=lambda r: r.get("generated_at", ""),
            reverse=True,
        )
        return [
            {
                "report_id": r["report_id"],
                "period": r.get("period", ""),
                "period_label": r.get("period_label", ""),
                "generated_at": r.get("generated_at", ""),
                "safety_score": r.get("safety_score"),
            }
            for r in ordered[:limit]
        ]

    def get_public_board_report(
        self, report_id: str
    ) -> dict[str, Any]:
        """Return the share-safe report (allow-listed + scrubbed).

        Excludes the generating admin id and scrubs free-text fields
        of secret/path/URL/email markers.
        """
        report = self.get_board_report(report_id)
        risks = []
        for entry in report.get("top_risks") or []:
            risks.append({
                "attack_label": _scrub_text(entry.get("attack_label")),
                "confidence": entry.get("confidence", 0),
                "means": _scrub_text(entry.get("means")),
                "if_ignored": _scrub_text(entry.get("if_ignored")),
                "what_to_do": _scrub_text(entry.get("what_to_do")),
            })
        plan = []
        for entry in report.get("next_month_plan") or []:
            plan.append({
                "action": _scrub_text(entry.get("action")),
                "owner": str(entry.get("owner", "")),
                "effort": str(entry.get("effort", "")),
                "benefit": _scrub_text(entry.get("benefit")),
            })
        return {
            "report_id": report["report_id"],
            "generated_at": report.get("generated_at", ""),
            "period_label": report.get("period_label", ""),
            "empty_state": bool(report.get("empty_state", False)),
            "executive_summary": [
                _scrub_text(line)
                for line in (report.get("executive_summary") or [])
            ],
            "safety_score": report.get("safety_score"),
            "safety_label": report.get("safety_label", ""),
            "money_saved": {
                "demo_loss_prevented_usd": (
                    report.get("money_saved") or {}
                ).get("demo_loss_prevented_usd", 0),
                "demo_label": SIMULATED_LABEL,
            },
            "protection_summary": dict(
                report.get("protection_summary") or {}
            ),
            "fixed_summary": dict(report.get("fixed_summary") or {}),
            "passport_coverage": dict(
                report.get("passport_coverage") or {}
            ),
            "top_risks": risks,
            "next_month_plan": plan,
            "investment_ask": _scrub_text(
                report.get("investment_ask")
            ),
            "intel_line": _scrub_text(report.get("intel_line")),
            "intel_patterns_applied": int(
                report.get("intel_patterns_applied", 0) or 0),
            "war_line": _scrub_text(report.get("war_line")),
            "support_line": _scrub_text(report.get("support_line")),
            "backup_line": _scrub_text(report.get("backup_line")),
            "compliance_line": _scrub_text(
                report.get("compliance_line")),
            "vuln_line": _scrub_text(report.get("vuln_line")),
            "proof_line": _scrub_text(report.get("proof_line")),
            "data_sources": str(report.get("data_sources", "")),
            "disclaimer": DISCLAIMER,
        }

    def export_board_report_html(self, report_id: str) -> str:
        """Render a clean printable HTML string (inline styles only).

        Compact 1-2 page layout, no external CSS or CDN, all data
        HTML-escaped.
        """
        report = self.get_board_report(report_id)
        esc = html.escape
        css = (
            "body{font-family:Arial,Helvetica,sans-serif;color:#111;"
            "max-width:700px;margin:24px auto;font-size:13px;"
            "line-height:1.45}"
            "h1{font-size:22px;margin:0 0 4px}"
            "h2{font-size:15px;margin:16px 0 6px;"
            "border-bottom:1px solid #ccc;padding-bottom:4px}"
            "table{border-collapse:collapse;width:100%;font-size:12px}"
            "th,td{border:1px solid #ccc;padding:4px 8px;text-align:left}"
            "th{background:#f2f2f2}"
            ".score{font-size:34px;font-weight:bold}"
            ".label{font-size:14px;font-weight:bold}"
            ".muted{color:#555;font-size:11px}"
            ".box{border:1px solid #ccc;padding:8px 12px;margin:8px 0}"
            "ul{margin:6px 0;padding-left:20px}"
            "@media print{body{margin:0;max-width:none}}"
        )
        protection = report.get("protection_summary") or {}
        fixed = report.get("fixed_summary") or {}
        coverage = report.get("passport_coverage") or {}
        money = report.get("money_saved") or {}
        score = report.get("safety_score")
        score_text = "--" if score is None else str(score)
        bullets = "".join(
            f"<li>{esc(str(line))}</li>"
            for line in (report.get("executive_summary") or [])
        )
        risks = "".join(
            f"<li><b>{esc(str(r.get('attack_label', '')))}</b> "
            f"({esc(str(r.get('confidence', 0)))}) — "
            f"{esc(str(r.get('means', '')))} "
            f"If ignored: {esc(str(r.get('if_ignored', '')))} "
            f"Do: {esc(str(r.get('what_to_do', '')))}</li>"
            for r in (report.get("top_risks") or [])
        )
        plan_rows = "".join(
            f"<tr><td>{esc(str(p.get('action', '')))}</td>"
            f"<td>{esc(str(p.get('owner', '')))}</td>"
            f"<td>{esc(str(p.get('effort', '')))}</td>"
            f"<td>{esc(str(p.get('benefit', '')))}</td></tr>"
            for p in (report.get("next_month_plan") or [])
        )
        invoices = esc(str(report.get("invoices_pending_line", "") or ""))
        summary_text = esc(str(report.get("board_summary", "") or ""))
        intel_line = esc(str(report.get("intel_line", "") or ""))
        war_line = esc(str(report.get("war_line", "") or ""))
        support_line = esc(str(report.get("support_line", "") or ""))
        backup_line = esc(str(report.get("backup_line", "") or ""))
        compliance_line = esc(
            str(report.get("compliance_line", "") or ""))
        vuln_line = esc(str(report.get("vuln_line", "") or ""))
        proof_line = esc(str(report.get("proof_line", "") or ""))
        return (
            "<!DOCTYPE html><html><head><meta charset=\"utf-8\">"
            f"<title>KryomShield Board Report {esc(report['report_id'])}"
            "</title>"
            f"<style>{css}</style></head><body>"
            f"<h1>KryomShield Board Report</h1>"
            f"<p class=\"muted\">{esc(str(report.get('period_label', '')))}"
            f" · Generated {esc(str(report.get('generated_at', '')))}"
            f" · {esc(report['report_id'])}</p>"
            "<h2>Executive Summary</h2>"
            f"<ul>{bullets}</ul>"
            "<h2>How Safe Are We</h2>"
            f"<p><span class=\"score\">{esc(score_text)}</span> "
            f"<span class=\"label\">{esc(str(report.get('safety_label', '')))}</span></p>"
            f"<p>{esc(str(report.get('safety_why', '')))}</p>"
            "<h2>How Much Loss Did We Prevent</h2>"
            f"<div class=\"box\">${money.get('demo_loss_prevented_usd', 0):,.0f}"
            f"<br><span class=\"muted\">{esc(SIMULATED_LABEL)} · "
            f"{esc(str(money.get('blocked_critical_count', 0)))} "
            "blocked critical attacks</span></div>"
            "<h2>What Did We Protect</h2>"
            "<table><tr><th>Audits run</th><th>Audits passed</th>"
            "<th>Demos run</th><th>Attempted</th><th>Blocked</th>"
            "<th>Alerts</th></tr>"
            f"<tr><td>{protection.get('audits_run', 0)}</td>"
            f"<td>{protection.get('audits_passed', 0)}</td>"
            f"<td>{protection.get('demos_run', 0)}</td>"
            f"<td>{protection.get('attacks_attempted', 0)}</td>"
            f"<td>{protection.get('attacks_blocked', 0)}</td>"
            f"<td>{protection.get('alerts_sent', 0)}</td></tr></table>"
            "<h2>What Did We Fix</h2>"
            "<table><tr><th>Healed</th><th>Proposed</th><th>Pending</th>"
            "<th>Rollbacks</th></tr>"
            f"<tr><td>{fixed.get('healed', 0)}</td>"
            f"<td>{fixed.get('proposed_total', 0)}</td>"
            f"<td>{fixed.get('pending_approval', 0)}</td>"
            f"<td>{fixed.get('rollbacks', 0)}</td></tr></table>"
            "<h2>Agent Coverage</h2>"
            f"<p>{coverage.get('active', 0)}/{coverage.get('total', 0)} "
            f"agents hold Active passports "
            f"({coverage.get('coverage_pct', 0)}%). "
            f"{esc(str(coverage.get('untrusted_line', '')))}</p>"
            "<h2>Top Risks</h2>"
            f"<ul>{risks or '<li>No clear pattern yet.</li>'}</ul>"
            "<h2>Next Month Plan</h2>"
            "<table><tr><th>Action</th><th>Owner</th><th>Effort</th>"
            "<th>Benefit</th></tr>"
            f"{plan_rows or '<tr><td colspan=\"4\">Nothing pending.</td></tr>'}"
            "</table>"
            "<h2>Investment Ask</h2>"
            f"<p>{esc(str(report.get('investment_ask', '')))}</p>"
            + (f"<p>{invoices}</p>" if invoices else "") +
            (f"<h2>Compliance Evidence</h2><p>{compliance_line}</p>"
             if compliance_line else "") +
            (f"<h2>Vulnerabilities</h2><p>{vuln_line}</p>"
             if vuln_line else "") +
            (f"<h2>Deployment Proof</h2><p>{proof_line}</p>"
             if proof_line else "") +
            (f"<h2>Backup</h2><p>{backup_line}</p>"
             if backup_line else "") +
            (f"<h2>Support</h2><p>{support_line}</p>"
             if support_line else "") +
            (f"<h2>Red vs Blue War</h2><p>{war_line}</p>"
             if war_line else "") +
            (f"<h2>Threat Intel Network</h2><p>{intel_line}</p>"
               if intel_line else "") +
            (f"<h2>Summary</h2><p>{summary_text}</p>" if summary_text else "") +

            "<h2>Footnotes</h2>"
            f"<p class=\"muted\">Formula: {esc(str(report.get('safety_formula', '')))}</p>"
            f"<p class=\"muted\">Sources: {esc(str(report.get('data_sources', '')))}</p>"
            f"<p class=\"muted\">{esc(DISCLAIMER)}</p>"
            "</body></html>"
        )

    # -- persist --------------------------------------------------------
    def _save(self) -> None:
        """Best-effort persist reports (never raises)."""
        if not self._persist:
            return
        try:
            self._store_dir.mkdir(parents=True, exist_ok=True)
            ordered = sorted(
                self._reports.values(),
                key=lambda r: r.get("generated_at", ""),
            )
            (self._store_dir / "reports.json").write_text(
                json.dumps(
                    {r["report_id"]: r
                     for r in ordered[-_MAX_STORED_REPORTS:]},
                    indent=2, ensure_ascii=False, default=str,
                ),
                encoding="utf-8",
            )
        except OSError as exc:
            logger.warning("Could not persist board reports: %s", exc)

    def _load(self) -> None:
        """Best-effort load persisted reports (never raises)."""
        if not self._persist:
            return
        try:
            stored = json.loads(
                (self._store_dir / "reports.json").read_text(
                    encoding="utf-8"
                )
            )
            if isinstance(stored, dict):
                self._reports = {
                    key: value for key, value in stored.items()
                    if isinstance(value, dict)
                }
        except (OSError, ValueError, UnicodeDecodeError):
            pass


#: Process-wide default generator (lazy; tests use their own).
_DEFAULT_GENERATOR: CEOBoardReportGenerator | None = None


def default_generator() -> CEOBoardReportGenerator:
    """Return the process-wide generator (created on first use)."""
    global _DEFAULT_GENERATOR
    if _DEFAULT_GENERATOR is None:
        _DEFAULT_GENERATOR = CEOBoardReportGenerator()
    return _DEFAULT_GENERATOR


def reset_default_generator() -> None:
    """Drop the process-wide generator (tests only)."""
    global _DEFAULT_GENERATOR
    _DEFAULT_GENERATOR = None


def generate_board_report(
    period: str,
    admin_id: str,
    sources: dict[str, Any] | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Generate via the default generator (see the class)."""
    return default_generator().generate_board_report(
        period, admin_id, sources, now
    )


def get_board_report(report_id: str) -> dict[str, Any]:
    """Retrieve via the default generator."""
    return default_generator().get_board_report(report_id)


def export_board_report_html(report_id: str) -> str:
    """Export via the default generator."""
    return default_generator().export_board_report_html(report_id)


__all__ = [
    "ALERTS_PATH",
    "DEFAULT_DB_PATH",
    "DISCLAIMER",
    "EMPTY_MESSAGE",
    "HEALING_ACTIONS_PATH",
    "NO_INVESTMENT_LINE",
    "PERIODS",
    "PERIOD_30D",
    "PERIOD_90D",
    "PERIOD_ALL",
    "PERIOD_LABELS",
    "REPORTS_DIR",
    "SIMULATED_LABEL",
    "CEOBoardReportGenerator",
    "build_board_summary",
    "default_generator",
    "export_board_report_html",
    "generate_board_report",
    "get_board_report",
    "reset_default_generator",
    "summary_preserves_numbers",
]
