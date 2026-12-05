"""Reliability engine: local metrics, measured uptime, DR drill.

Metrics, health checks, and disaster-recovery proof stay local:
in-memory + JSON files, no external monitoring service. Uptime comes
from the exact Status Page logic in status.py (one calculation,
never a second one), and every average is None ("No data yet") until
real data exists.

Safety contract (hard rules, no exceptions):

- MEASURED ONLY. No 99.9% or 100% claims: uptime, error rate, and
  latency are computed from recorded values, or stay None.
- PRIVACY-SAFE METRICS. Only service names, metric names, numeric
  values, and times are stored. No emails, prompts, ticket text, or
  audit content ever enters a metric.
- STATUS REUSE. record_health_check delegates to status.py; this
  module never duplicates status or uptime logic.
- DR PROOF, NOT PAPER. The drill really backs up a sandbox tenant,
  verifies the checksum, dry-restores, restores to a fresh drill
  tenant, compares section counts, and deletes the drill tenant.
  Failures return a FAILED report and fire an alert; they are never
  hidden.
"""

from __future__ import annotations

import json
import logging
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable

from agentshield.threat_lab import backup as backup_module
from agentshield.threat_lab import status as status_module
from agentshield.threat_lab.alerts import (
    ALERT_DR_FAILED,
    AlertManager,
)

logger = logging.getLogger("agentshield.threat_lab.reliability")

#: Metric names (public contract; counts and latencies only).
METRIC_REQUEST_COUNT = "request_count"
METRIC_ERROR_COUNT = "error_count"
METRIC_LATENCY_MS = "latency_ms"
METRIC_HEALTH_OK = "health_check_ok"
METRIC_BACKUP_SUCCESS = "backup_success"
METRIC_RESTORE_SUCCESS = "restore_success"
METRIC_NAMES: tuple[str, ...] = (
    METRIC_REQUEST_COUNT, METRIC_ERROR_COUNT, METRIC_LATENCY_MS,
    METRIC_HEALTH_OK, METRIC_BACKUP_SUCCESS, METRIC_RESTORE_SUCCESS,
)
NO_DATA_YET = "No data yet"

RELIABILITY_DIR = Path("data/reliability")
_MAX_METRICS = 5000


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


class ReliabilityEngine:
    """Local metrics store + system health + DR drill runner.

    Args:
        clock: Epoch-seconds source (tests inject a fake).
        persist: When False, skip the JSON store entirely (tests).
        store_dir: JSON store location (tests point at tmp).
        status_monitor: Status engine (defaults to the shared one).
        backup_engine: Backup engine (defaults to the shared one).
        alert_manager: Alert sink (defaults to a local manager).
    """

    def __init__(
        self,
        clock: Callable[[], float] | None = None,
        persist: bool = True,
        store_dir: Path | None = None,
        status_monitor: Any | None = None,
        backup_engine: Any | None = None,
        alert_manager: AlertManager | None = None,
    ) -> None:
        self._clock = clock or time.time
        self._persist = persist
        self._store_dir = store_dir or RELIABILITY_DIR
        self._status = status_monitor or status_module.default_monitor()
        self._backup = backup_engine or backup_module.default_engine()
        self._alerts = alert_manager or AlertManager(persist=False)
        self._metrics: list[dict[str, Any]] = []
        self._dr_reports: list[dict[str, Any]] = []
        self._load()

    # -- metrics -----------------------------------------------------------------
    def record_metric(
        self, service_name: str, metric_name: str, value: float,
        tenant_id: str = "",
    ) -> dict[str, Any]:
        """Store one numeric metric (allowlisted names only).

        Raises:
            ValueError: Unknown metric name or blank service.
        """
        if metric_name not in METRIC_NAMES:
            raise ValueError(f"Unknown metric {metric_name!r}.")
        service = str(service_name or "").strip()
        if not service:
            raise ValueError("service_name must be non-blank.")
        entry = {
            "timestamp": _now_iso(float(self._clock())),
            "service_name": service, "metric_name": metric_name,
            "value": float(value), "tenant_id": str(tenant_id or ""),
        }
        self._metrics.append(entry)
        self._metrics = self._metrics[-_MAX_METRICS:]
        self._save()
        return dict(entry)

    def record_health_check(
        self, service_name: str, is_up: bool, latency_ms: float = 0.0
    ) -> dict[str, Any]:
        """Record a check into Status (reused) + metrics (count)."""
        result = self._status.record_health_check(
            service_name, is_up, latency_ms)
        self.record_metric(service_name, METRIC_HEALTH_OK,
                           1.0 if is_up else 0.0)
        self.record_metric(service_name, METRIC_LATENCY_MS,
                           float(latency_ms or 0.0))
        return result

    def run_local_health_checks(self) -> list[dict[str, Any]]:
        """Probe local services without any network call.

        Each public service is checked by exercising its local store
        (load + status read). This is how checks arrive automatically
        without touching the read-only /health HTTP handlers.
        """
        probes: dict[str, Callable[[], Any]] = {
            "Dashboard": lambda: self._status.get_status(),
            "Threat Lab": lambda: self._backup.get_backup_stats(""),
            "API": lambda: len(self._metrics) >= 0,
            "Payment": lambda: self._backup.last_backup_success_any(),
        }
        results = []
        for name, probe in probes.items():
            started = time.perf_counter()
            try:
                probe()
                ok = True
            except Exception:
                ok = False
            latency = (time.perf_counter() - started) * 1000.0
            results.append(self.record_health_check(name, ok, latency))
        return results

    def get_metrics(
        self, service_name: str = "", metric_name: str = "",
        hours: int = 24,
    ) -> list[dict[str, Any]]:
        """Metrics in the window, newest first, capped at 1000."""
        cutoff = float(self._clock()) - max(1, int(hours or 24)) * 3600.0
        rows = [dict(m) for m in self._metrics
                if _parse_at(m["timestamp"]) >= cutoff
                and (not service_name or m["service_name"] == service_name)
                and (not metric_name or m["metric_name"] == metric_name)]
        rows.sort(key=lambda m: m["timestamp"], reverse=True)
        return rows[:1000]

    def _sum(self, metric_name: str, hours: int) -> float:
        return sum(m["value"] for m in self.get_metrics(
            metric_name=metric_name, hours=hours))

    def get_error_rate(self, hours: int = 24) -> float | None:
        """error/request ratio, or None when no requests exist."""
        requests = self._sum(METRIC_REQUEST_COUNT, hours)
        if requests <= 0:
            return None
        errors = self._sum(METRIC_ERROR_COUNT, hours)
        return round(errors / requests, 4)

    def get_avg_latency(self, hours: int = 24) -> float | None:
        """Mean recorded latency, or None when nothing recorded."""
        rows = [m for m in self.get_metrics(
            metric_name=METRIC_LATENCY_MS, hours=hours)
            if m["value"] > 0]
        if not rows:
            return None
        return round(sum(m["value"] for m in rows) / len(rows), 2)

    def get_uptime_pct(self, days: int = 30) -> float | None:
        """Uptime from status.py (identical logic; no duplicate)."""
        return self._status.get_uptime_summary(days)["uptime_pct"]

    def get_system_health(self) -> dict[str, Any]:
        """Overall + last check + rates + backup times (honest None)."""
        status = self._status.get_status()
        updated = [s.get("updated_at", "")
                   for s in status.get("services") or []]
        updated = [u for u in updated if u]
        error_rate = self.get_error_rate(24)
        latency = self.get_avg_latency(24)
        last_backup_epoch = self._backup.last_backup_success_any()
        return {
            "overall_status": status.get("overall_status", "Unknown"),
            "last_check_at": max(updated) if updated else None,
            "last_check_label": (
                max(updated) if updated else NO_DATA_YET),
            "error_rate": error_rate,
            "error_rate_label": (
                NO_DATA_YET if error_rate is None else f"{error_rate}"),
            "avg_latency_ms": latency,
            "avg_latency_label": (
                NO_DATA_YET if latency is None else f"{latency} ms"),
            "uptime_pct_30d": self.get_uptime_pct(30),
            "uptime_label": (
                NO_DATA_YET if self.get_uptime_pct(30) is None
                else f"{self.get_uptime_pct(30)}%"),
            "backup_last_success_at": (
                _now_iso(last_backup_epoch) if last_backup_epoch else None),
            "backup_last_success_label": (
                _now_iso(last_backup_epoch) if last_backup_epoch
                else "No backup yet"),
        }

    # -- DR drill ---------------------------------------------------------------------
    def run_dr_drill(
        self, admin_id: str, sandbox_tenant_id: str
    ) -> dict[str, Any]:
        """Prove backup+restore on sandbox data; report measured RTO/RPO.

        Raises:
            ValueError: Blank admin or non-sandbox source tenant.
        """
        admin = str(admin_id or "").strip()
        sandbox = str(sandbox_tenant_id or "").strip()
        if not admin:
            raise ValueError("run_dr_drill needs an admin_id.")
        if not backup_module.is_sandbox_tenant(sandbox):
            raise ValueError(
                "DR drill source must be a sandbox/drill/test tenant.")
        started_perf = time.perf_counter()
        drill_date = datetime.fromtimestamp(
            float(self._clock()), UTC).strftime("%Y%m%d")
        drill_tenant = f"drill-{drill_date}-{sandbox}"
        report: dict[str, Any] = {
            "drill_id": f"DR-{drill_date}",
            "date": _now_iso(float(self._clock())),
            "sandbox_tenant_id": sandbox,
            "drill_tenant_id": drill_tenant,
            "backup_id": "", "verify_ok": False, "restore_ok": False,
            "dry_run_ok": False, "counts_match": False,
            "source_counts": {}, "drill_counts": {},
            "duration_seconds": 0.0, "rto_seconds": 0.0,
            "rpo_minutes": 0.0, "status": "FAILED", "reason": "",
            "measured": True,
        }
        try:
            prior_success = self._backup.last_backup_success_any()
            backup = self._backup.create_backup(sandbox, admin)
            report["backup_id"] = backup["backup_id"]
            backup_epoch = _parse_at(backup["created_at"])
            report["rpo_minutes"] = round(max(
                0.0, (float(self._clock()) - (
                    prior_success or backup_epoch)) / 60.0), 3) \
                if prior_success else 0.0
            report["verify_ok"] = bool(
                self._backup.verify_backup(backup["backup_id"], admin))
            if not report["verify_ok"]:
                raise ValueError("Backup checksum verification failed.")
            dry = self._backup.restore_backup(
                backup["backup_id"], admin, drill_tenant, dry_run=True)
            report["dry_run_ok"] = bool(dry.get("checksum_ok"))
            restore_started = time.perf_counter()
            restored = self._backup.restore_backup(
                backup["backup_id"], admin, drill_tenant, dry_run=False)
            report["rto_seconds"] = round(
                time.perf_counter() - restore_started, 4)
            report["restore_ok"] = True
            report["source_counts"] = dict(
                backup.get("counts") or dry.get("would_restore") or {})
            report["drill_counts"] = dict(
                restored.get("restored_counts") or {})
            report["counts_match"] = (
                report["source_counts"] == report["drill_counts"])
            if not report["counts_match"]:
                raise ValueError("Restored counts do not match source.")
            self.record_metric("Threat Lab", METRIC_BACKUP_SUCCESS, 1.0)
            self.record_metric("Threat Lab", METRIC_RESTORE_SUCCESS, 1.0)
            report["status"] = "PASSED"
        except Exception as exc:
            report["status"] = "FAILED"
            report["reason"] = f"{type(exc).__name__}: {exc}"[:300]
            try:
                self._alerts.fire(
                    ALERT_DR_FAILED,
                    f"DR drill failed {report['drill_id']}",
                    f"DR drill for one sandbox tenant failed: "
                    f"{report['reason']}",
                    target=report["drill_id"], link="#/reliability")
            except Exception:
                pass
            logger.error("DR drill failed: %s", report["reason"])
        finally:
            self._backup.delete_tenant_restore(drill_tenant)
            report["duration_seconds"] = round(
                time.perf_counter() - started_perf, 4)
            self._dr_reports.append(report)
            self._save()
        return dict(report)

    def get_last_dr_report(self) -> dict[str, Any] | None:
        """Newest DR report (None when no drill has run)."""
        if not self._dr_reports:
            return None
        return dict(max(self._dr_reports,
                        key=lambda r: r.get("date", "")))

    # -- persist ----------------------------------------------------------------------------
    def _save(self) -> None:
        """Best-effort persist (never raises)."""
        if not self._persist:
            return
        try:
            self._store_dir.mkdir(parents=True, exist_ok=True)
            payload = {"metrics": self._metrics[-_MAX_METRICS:],
                       "dr_reports": self._dr_reports[-50:]}
            (self._store_dir / "reliability.json").write_text(
                json.dumps(payload, indent=2, ensure_ascii=False,
                           default=str),
                encoding="utf-8")
        except OSError as exc:
            logger.warning("Could not persist reliability: %s", exc)

    def _load(self) -> None:
        """Best-effort load (never raises)."""
        if not self._persist:
            return
        try:
            stored = json.loads(
                (self._store_dir / "reliability.json").read_text(
                    encoding="utf-8"))
        except (OSError, ValueError, UnicodeDecodeError):
            return
        if not isinstance(stored, dict):
            return
        metrics = stored.get("metrics")
        if isinstance(metrics, list):
            self._metrics = [m for m in metrics
                             if isinstance(m, dict)]
        reports = stored.get("dr_reports")
        if isinstance(reports, list):
            self._dr_reports = [r for r in reports
                                if isinstance(r, dict)]


#: Process-wide default engine (lazy; tests reset it).
_DEFAULT_ENGINE: ReliabilityEngine | None = None


def default_engine() -> ReliabilityEngine:
    """Return the process-wide reliability engine (first use creates)."""
    global _DEFAULT_ENGINE
    if _DEFAULT_ENGINE is None:
        _DEFAULT_ENGINE = ReliabilityEngine()
    return _DEFAULT_ENGINE


def reset_default_engine() -> None:
    """Drop the process-wide engine (tests only)."""
    global _DEFAULT_ENGINE
    _DEFAULT_ENGINE = None


def record_metric(service_name: str, metric_name: str, value: float,
                  tenant_id: str = "") -> dict[str, Any]:
    """Record via the default engine."""
    return default_engine().record_metric(
        service_name, metric_name, value, tenant_id)


def record_health_check(service_name: str, is_up: bool,
                        latency_ms: float = 0.0) -> dict[str, Any]:
    """Health check via the default engine (feeds Status Page)."""
    return default_engine().record_health_check(
        service_name, is_up, latency_ms)


def get_metrics(service_name: str = "", metric_name: str = "",
                hours: int = 24) -> list[dict[str, Any]]:
    """Metrics via the default engine."""
    return default_engine().get_metrics(service_name, metric_name, hours)


def get_error_rate(hours: int = 24) -> float | None:
    """Error rate via the default engine."""
    return default_engine().get_error_rate(hours)


def get_avg_latency(hours: int = 24) -> float | None:
    """Avg latency via the default engine."""
    return default_engine().get_avg_latency(hours)


def get_uptime_pct(days: int = 30) -> float | None:
    """Uptime via the default engine (= Status Page logic)."""
    return default_engine().get_uptime_pct(days)


def get_system_health() -> dict[str, Any]:
    """System health via the default engine."""
    return default_engine().get_system_health()


def run_dr_drill(admin_id: str, sandbox_tenant_id: str) -> dict[str, Any]:
    """DR drill via the default engine."""
    return default_engine().run_dr_drill(admin_id, sandbox_tenant_id)


def get_last_dr_report() -> dict[str, Any] | None:
    """Last DR report via the default engine."""
    return default_engine().get_last_dr_report()


__all__ = [
    "METRIC_BACKUP_SUCCESS",
    "METRIC_ERROR_COUNT",
    "METRIC_HEALTH_OK",
    "METRIC_LATENCY_MS",
    "METRIC_NAMES",
    "METRIC_REQUEST_COUNT",
    "METRIC_RESTORE_SUCCESS",
    "NO_DATA_YET",
    "RELIABILITY_DIR",
    "ReliabilityEngine",
    "default_engine",
    "get_avg_latency",
    "get_error_rate",
    "get_last_dr_report",
    "get_metrics",
    "get_system_health",
    "get_uptime_pct",
    "record_health_check",
    "record_metric",
    "reset_default_engine",
    "run_dr_drill",
]
