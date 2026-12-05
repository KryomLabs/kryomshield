"""Public Status Page engine: honest service health for KryomShield.

The status page answers one question in public: is KryomShield up?
It is fed only by local health checks (the app's /health and /ready
probes, recorded by an operator or scheduler). Until checks exist,
the page says Unknown and "No data yet" - it never invents 100% or
99.9% uptime.

Safety contract (hard rules, no exceptions):

- PUBLIC-SAFE ONLY. Service names, statuses, check times, and
  incident titles cross this boundary. No internal IPs, no secrets,
  no customer names, no internal paths; text is scrubbed on write.
- NO FAKE UPTIME. Uptime is computed only from recorded checks in
  the window. With no checks it is None, and the UI must render
  "No data yet".
- NO EXTERNAL PINGS. record_health_check stores results of the
  existing /health /ready checks; this module calls nothing.
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable

from agentshield.threat_lab.scrubber import scrub_text

logger = logging.getLogger("agentshield.threat_lab.status")

#: Services shown on the public page (public contract).
SERVICE_DASHBOARD = "Dashboard"
SERVICE_THREAT_LAB = "Threat Lab"
SERVICE_API = "API"
SERVICE_PAYMENT = "Payment"
SERVICES: tuple[str, ...] = (
    SERVICE_DASHBOARD, SERVICE_THREAT_LAB,
    SERVICE_API, SERVICE_PAYMENT,
)

#: Service and incident statuses (public contract).
STATUS_OPERATIONAL = "Operational"
STATUS_DEGRADED = "Degraded"
STATUS_OUTAGE = "Outage"
STATUS_MAINTENANCE = "Maintenance"
STATUS_UNKNOWN = "Unknown"
SERVICE_STATUSES: tuple[str, ...] = (
    STATUS_OPERATIONAL, STATUS_DEGRADED, STATUS_OUTAGE,
    STATUS_MAINTENANCE, STATUS_UNKNOWN,
)
INCIDENT_STATUSES: tuple[str, ...] = (
    "Investigating", "Identified", "Monitoring", "Resolved",
)
NO_MONITORING_MESSAGE = (
    "No monitoring data yet. Health checks will populate this page."
)
NO_DATA_YET = "No data yet"

#: Latency above this (ms) counts as Degraded when the check is up.
DEGRADED_LATENCY_MS = 1000.0

STATUS_DIR = Path("data/status")
_MAX_CHECKS_PER_SERVICE = 2000
_MAX_INCIDENTS = 100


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


class StatusMonitor:
    """Health-check store, uptime math, and public incidents.

    Args:
        clock: Epoch-seconds source (tests inject a fake).
        persist: When False, skip the JSON store entirely (tests).
        store_dir: JSON store location (tests point at tmp).
    """

    def __init__(
        self,
        clock: Callable[[], float] | None = None,
        persist: bool = True,
        store_dir: Path | None = None,
    ) -> None:
        self._clock = clock or time.time
        self._persist = persist
        self._store_dir = store_dir or STATUS_DIR
        self._services: dict[str, dict[str, Any]] = {}
        self._incidents: list[dict[str, Any]] = []
        self._seq = 0
        self._load()

    # -- health checks -------------------------------------------------------
    def record_health_check(
        self, service_name: str, is_up: bool, latency_ms: float = 0.0
    ) -> dict[str, Any]:
        """Record one /health or /ready result for a public service.

        Raises:
            ValueError: Unknown service name.
        """
        if service_name not in SERVICES:
            raise ValueError(
                f"Unknown service {service_name!r}. "
                f"Valid: {', '.join(SERVICES)}.")
        now = float(self._clock())
        stamp = _now_iso(now)
        if not is_up:
            status = STATUS_OUTAGE
        elif float(latency_ms or 0.0) > DEGRADED_LATENCY_MS:
            status = STATUS_DEGRADED
        else:
            status = STATUS_OPERATIONAL
        service = self._services.setdefault(service_name, {
            "service_name": service_name, "checks": [],
        })
        service["status"] = status
        service["updated_at"] = stamp
        service["latency_ms"] = float(latency_ms or 0.0)
        service["message"] = (
            "Last check passed." if status == STATUS_OPERATIONAL
            else f"Last check: {status}.")
        service["checks"] = (
            service.get("checks") or [])[-_MAX_CHECKS_PER_SERVICE:]
        service["checks"].append(
            {"at": stamp, "up": bool(is_up)})
        self._save()
        return self._public_service(service)

    def get_status(self) -> dict[str, Any]:
        """All services + overall (Unknown until checks exist)."""
        services = [self._public_service(
            self._services.get(name) or {
                "service_name": name, "status": STATUS_UNKNOWN,
                "updated_at": "", "checks": [],
                "message": NO_MONITORING_MESSAGE,
            }) for name in SERVICES]
        checked = [s for s in services
                   if s["status"] != STATUS_UNKNOWN]
        if not checked:
            overall = STATUS_UNKNOWN
            message = NO_MONITORING_MESSAGE
        elif any(s["status"] == STATUS_OUTAGE for s in services):
            overall = STATUS_OUTAGE
            message = "One or more services are in outage."
        elif any(s["status"] != STATUS_OPERATIONAL for s in services):
            overall = STATUS_DEGRADED
            message = "One or more services are degraded."
        else:
            overall = STATUS_OPERATIONAL
            message = "All services operational."
        return {
            "overall_status": overall,
            "message": message,
            "services": services,
            "public_safe": True,
        }

    def get_uptime_summary(self, days: int = 30) -> dict[str, Any]:
        """Uptime % from recorded checks, or None (No data yet)."""
        window = max(1, int(days or 30))
        cutoff = float(self._clock()) - window * 86400.0
        total = 0
        ups = 0
        for service in self._services.values():
            for check in service.get("checks") or []:
                at = _parse_at(check.get("at"))
                if at >= cutoff:
                    total += 1
                    if check.get("up"):
                        ups += 1
        pct = round(100.0 * ups / total, 2) if total else None
        return {
            "days": window,
            "uptime_pct": pct,
            "checks_counted": total,
            "label": NO_DATA_YET if pct is None else f"{pct}%",
        }

    # -- incidents --------------------------------------------------------------
    def create_incident(
        self, title: str, impact: str, admin_id: str
    ) -> dict[str, Any]:
        """Open one public incident (admin, scrubbed, safe).

        Raises:
            ValueError: Blank admin or title.
        """
        admin = str(admin_id or "").strip()
        if not admin:
            raise ValueError("create_incident needs a non-blank admin.")
        clean_title = scrub_text(title).strip()
        if not clean_title:
            raise ValueError("Incident title must be non-blank.")
        now = float(self._clock())
        self._seq += 1
        blob = f"{clean_title}|{_now_iso(now)}|{self._seq}"
        digest = hashlib.sha256(blob.encode("utf-8")).hexdigest()
        chars = "".join(c for c in digest.upper() if c.isalnum())
        incident: dict[str, Any] = {
            "incident_id": f"INC-{chars[:4]}-{chars[4:8]}",
            "title": clean_title[:200],
            "impact": scrub_text(impact).strip()[:500],
            "status": "Investigating",
            "created_at": _now_iso(now),
            "updated_at": _now_iso(now),
            "created_by_admin": admin,
            "public_safe": True,
        }
        self._incidents.append(incident)
        self._incidents = self._incidents[-_MAX_INCIDENTS:]
        self._save()
        return self._public_incident(incident)

    def update_incident_status(
        self, incident_id: str, status: str, admin_id: str
    ) -> dict[str, Any]:
        """Move an incident along its lifecycle (admin only).

        Raises:
            KeyError: Unknown incident. ValueError: Bad status/admin.
        """
        admin = str(admin_id or "").strip()
        if not admin:
            raise ValueError("update needs a non-blank admin_id.")
        if status not in INCIDENT_STATUSES:
            raise ValueError(f"Unknown incident status {status!r}.")
        for incident in self._incidents:
            if incident["incident_id"] == incident_id:
                incident["status"] = status
                incident["updated_at"] = _now_iso(float(self._clock()))
                self._save()
                return self._public_incident(incident)
        raise KeyError(f"Unknown incident_id {incident_id!r}.")

    def list_incidents(self, limit: int = 10) -> list[dict[str, Any]]:
        """Public incidents, newest first, public-safe only."""
        rows = sorted(self._incidents,
                      key=lambda i: i.get("created_at", ""),
                      reverse=True)
        return [self._public_incident(i)
                for i in rows[:max(1, int(limit or 10))]]

    # -- internals ----------------------------------------------------------------
    @staticmethod
    def _public_service(service: dict[str, Any]) -> dict[str, Any]:
        return {
            "service_name": service.get("service_name", ""),
            "status": service.get("status", STATUS_UNKNOWN),
            "updated_at": service.get("updated_at", ""),
            "message": service.get("message", NO_MONITORING_MESSAGE),
            "latency_ms": service.get("latency_ms"),
        }

    @staticmethod
    def _public_incident(incident: dict[str, Any]) -> dict[str, Any]:
        return {
            "incident_id": incident.get("incident_id", ""),
            "title": incident.get("title", ""),
            "impact": incident.get("impact", ""),
            "status": incident.get("status", ""),
            "created_at": incident.get("created_at", ""),
            "updated_at": incident.get("updated_at", ""),
            "public_safe": True,
        }

    def _save(self) -> None:
        """Best-effort persist (never raises)."""
        if not self._persist:
            return
        try:
            self._store_dir.mkdir(parents=True, exist_ok=True)
            payload = {"services": self._services,
                       "incidents": self._incidents[-_MAX_INCIDENTS:],
                       "seq": self._seq}
            (self._store_dir / "status.json").write_text(
                json.dumps(payload, indent=2, ensure_ascii=False,
                           default=str),
                encoding="utf-8",
            )
        except OSError as exc:
            logger.warning("Could not persist status: %s", exc)

    def _load(self) -> None:
        """Best-effort load (never raises)."""
        if not self._persist:
            return
        try:
            stored = json.loads(
                (self._store_dir / "status.json").read_text(
                    encoding="utf-8"))
        except (OSError, ValueError, UnicodeDecodeError):
            return
        if not isinstance(stored, dict):
            return
        services = stored.get("services")
        if isinstance(services, dict):
            self._services = {
                key: value for key, value in services.items()
                if isinstance(value, dict)
            }
        incidents = stored.get("incidents")
        if isinstance(incidents, list):
            self._incidents = [
                i for i in incidents if isinstance(i, dict)]
        try:
            self._seq = int(stored.get("seq", 0) or 0)
        except (TypeError, ValueError):
            self._seq = 0


#: Process-wide default monitor (lazy; tests reset it).
_DEFAULT_MONITOR: StatusMonitor | None = None


def default_monitor() -> StatusMonitor:
    """Return the process-wide status monitor (first use creates)."""
    global _DEFAULT_MONITOR
    if _DEFAULT_MONITOR is None:
        _DEFAULT_MONITOR = StatusMonitor()
    return _DEFAULT_MONITOR


def reset_default_monitor() -> None:
    """Drop the process-wide monitor (tests only)."""
    global _DEFAULT_MONITOR
    _DEFAULT_MONITOR = None


def get_status() -> dict[str, Any]:
    """Status via the default monitor."""
    return default_monitor().get_status()


def record_health_check(
    service_name: str, is_up: bool, latency_ms: float = 0.0
) -> dict[str, Any]:
    """Record via the default monitor."""
    return default_monitor().record_health_check(
        service_name, is_up, latency_ms)


def get_uptime_summary(days: int = 30) -> dict[str, Any]:
    """Uptime via the default monitor."""
    return default_monitor().get_uptime_summary(days)


def create_incident(
    title: str, impact: str, admin_id: str
) -> dict[str, Any]:
    """Create an incident via the default monitor."""
    return default_monitor().create_incident(title, impact, admin_id)


def list_incidents(limit: int = 10) -> list[dict[str, Any]]:
    """List incidents via the default monitor."""
    return default_monitor().list_incidents(limit)


__all__ = [
    "DEGRADED_LATENCY_MS",
    "INCIDENT_STATUSES",
    "NO_DATA_YET",
    "NO_MONITORING_MESSAGE",
    "SERVICES",
    "SERVICE_API",
    "SERVICE_DASHBOARD",
    "SERVICE_PAYMENT",
    "SERVICE_STATUSES",
    "SERVICE_THREAT_LAB",
    "STATUS_DEGRADED",
    "STATUS_DIR",
    "STATUS_MAINTENANCE",
    "STATUS_OPERATIONAL",
    "STATUS_OUTAGE",
    "STATUS_UNKNOWN",
    "StatusMonitor",
    "create_incident",
    "default_monitor",
    "get_status",
    "get_uptime_summary",
    "list_incidents",
    "record_health_check",
    "reset_default_monitor",
]
