"""Deployment Proof harness: real first-deployment evidence.

Runs the existing Reliability, Backup, and DR engines once, in
order, against a SANDBOX tenant only, and records a signed proof
report a buyer can inspect: health checks recorded, a backup
created and checksum-verified with no secrets inside, and a DR
drill with measured RTO/RPO. This is a harness over existing
engines; it adds no product feature.

Safety contract (hard rules, no exceptions):

- SANDBOX ONLY. The proof rejects any tenant that is not a
  sandbox/drill/test tenant. There is no flag that turns this
  into a live-tenant run; live restore stays behind backup.py's
  own explicit allow_live_restore, which this harness never sets.
- NO FAKE PASS. Overall status is PASS only when every step
  verifies. Any failed step makes the report FAIL with a reason,
  fires a critical alert, and is still saved as evidence.
- HONEST EMPTY STATE. With no proof run, get_latest_proof
  returns None and the label "No deployment proof yet".
- AUDITED, SECRET-FREE. Every run logs a hash-chained audit event
  (deployment_id, admin, status). Secrets never enter the report:
  the backup step relies on backup.py's fail-closed secret scan,
  and the report carries ids and checksums only.
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable

from agentshield.threat_lab import backup as backup_module
from agentshield.threat_lab.alerts import (
    ALERT_DEPLOYMENT_PROOF_FAILED,
    AlertManager,
)
from agentshield.threat_lab.backup import BackupEngine
from agentshield.threat_lab.reliability import ReliabilityEngine

logger = logging.getLogger("agentshield.threat_lab.deployment_proof")

DISCLAIMER = (
    "This is a deployment proof run on sandbox tenant, "
    "not production traffic."
)
NO_PROOF_LABEL = "No deployment proof yet"
STATUS_PASS = "PASS"
STATUS_FAIL = "FAIL"

PROOF_DIR = Path("docs/deployment_proof")


def _now_iso(now: float) -> str:
    """Format epoch seconds as UTC ISO."""
    return datetime.fromtimestamp(now, UTC).isoformat()


class DeploymentProof:
    """First-deployment proof runner + report store.

    Args:
        clock: Epoch-seconds source (tests inject a fake).
        reliability: Reliability engine (defaults to a shared one).
        backup_engine: Backup engine (defaults to a shared one).
        alert_manager: Alert sink (defaults to a local manager).
        proof_dir: Report folder (tests point at tmp; production
            default is docs/deployment_proof).
        persist: When False, reports stay in memory (tests).
    """

    def __init__(
        self,
        clock: Callable[[], float] | None = None,
        reliability: ReliabilityEngine | None = None,
        backup_engine: BackupEngine | None = None,
        alert_manager: AlertManager | None = None,
        proof_dir: Path | None = None,
        persist: bool = True,
    ) -> None:
        self._clock = clock or time.time
        self._alerts = alert_manager or AlertManager(persist=False)
        self._backup = backup_engine or backup_module.default_engine()
        self._reliability = reliability or ReliabilityEngine(
            backup_engine=self._backup, alert_manager=self._alerts)
        self._proof_dir = proof_dir or PROOF_DIR
        self._persist = persist
        self._reports: list[dict[str, Any]] = []
        self._audit: list[dict[str, Any]] = []
        self._seq = 0
        self._load()

    # -- audit -----------------------------------------------------------------
    def _audit_event(self, deployment_id: str, admin_id: str,
                     status: str) -> None:
        prev = self._audit[-1]["hash"] if self._audit else "GENESIS"
        stamp = _now_iso(float(self._clock()))
        blob = f"{prev}|{stamp}|{deployment_id}|{admin_id}|{status}"
        self._audit.append({
            "at": stamp, "deployment_id": deployment_id,
            "admin_id": admin_id, "overall_status": status,
            "prev_hash": prev,
            "hash": hashlib.sha256(blob.encode("utf-8")).hexdigest(),
        })

    def get_audit_log(self) -> list[dict[str, Any]]:
        """Hash-chained deployment-proof audit log."""
        return [dict(e) for e in self._audit]

    @staticmethod
    def _require_admin(admin_id: Any, is_admin: bool) -> str:
        if not is_admin:
            raise PermissionError(
                "Deployment proof runs are admin-only.")
        admin = str(admin_id or "").strip()
        if not admin:
            raise ValueError("An admin_id is required.")
        return admin

    # -- the run -----------------------------------------------------------------
    def run_first_deployment_proof(
        self, admin_id: str, sandbox_tenant_id: str,
        is_admin: bool = True,
    ) -> dict[str, Any]:
        """Run health + backup + DR proof on a sandbox tenant.

        Raises:
            ValueError: Non-sandbox tenant (there is deliberately
                no override flag in this harness).
            PermissionError: Non-admin caller.
        """
        admin = self._require_admin(admin_id, is_admin)
        sandbox = str(sandbox_tenant_id or "").strip()
        if not backup_module.is_sandbox_tenant(sandbox):
            raise ValueError(
                "Deployment proof runs on a sandbox/drill/test "
                "tenant only; live tenants are rejected.")
        self._seq += 1
        now = float(self._clock())
        stamp = datetime.fromtimestamp(now, UTC).strftime(
            "%Y%m%d-%H%M%S")
        deployment_id = f"DEP-{stamp}-{self._seq:02d}"
        report: dict[str, Any] = {
            "deployment_id": deployment_id,
            "timestamp": _now_iso(now),
            "sandbox_tenant_id": sandbox,
            "admin_id": admin,
            "health_checks": {"count": 0, "services_ok": 0,
                              "uptime_pct": None,
                              "overall_status": ""},
            "backup": {"backup_id": "", "checksum": "",
                       "verify_ok": False, "secret_scan_ok": False},
            "dr_drill": {"verify_ok": False, "restore_ok": False,
                         "counts_match": False, "rto_seconds": 0.0,
                         "rpo_minutes": 0.0, "duration_seconds": 0.0},
            "overall_status": STATUS_FAIL,
            "reason": "",
            "disclaimer": DISCLAIMER,
        }
        try:
            checks = self._reliability.run_local_health_checks()
            report["health_checks"]["count"] = len(checks)
            report["health_checks"]["services_ok"] = sum(
                1 for c in checks
                if str(c.get("status", "")) == "Operational")
            report["health_checks"]["uptime_pct"] = \
                self._reliability.get_uptime_pct(30)
            health = self._reliability.get_system_health()
            report["health_checks"]["overall_status"] = str(
                health.get("overall_status_label")
                or health.get("overall_status") or "")
            if not checks:
                raise ValueError("No health checks were recorded.")
            backup = self._backup.create_backup(sandbox, admin)
            report["backup"]["backup_id"] = backup["backup_id"]
            report["backup"]["checksum"] = str(
                backup.get("checksum_sha256") or "")
            # create_backup fails closed when a secret would be
            # included, so reaching this line means the scan passed.
            report["backup"]["secret_scan_ok"] = bool(
                backup.get("status") == "Success")
            if not report["backup"]["secret_scan_ok"]:
                raise ValueError(
                    "Backup did not complete; secret scan or write "
                    "failed.")
            report["backup"]["verify_ok"] = bool(
                self._backup.verify_backup(backup["backup_id"], admin))
            if not report["backup"]["verify_ok"]:
                raise ValueError("Backup checksum verification failed.")
            drill = self._reliability.run_dr_drill(admin, sandbox)
            report["dr_drill"] = {
                "verify_ok": bool(drill.get("verify_ok")),
                "restore_ok": bool(drill.get("restore_ok")),
                "counts_match": bool(drill.get("counts_match")),
                "rto_seconds": float(drill.get("rto_seconds") or 0.0),
                "rpo_minutes": float(drill.get("rpo_minutes") or 0.0),
                "duration_seconds": float(
                    drill.get("duration_seconds") or 0.0),
            }
            if drill.get("status") != "PASSED" or not (
                    report["dr_drill"]["verify_ok"]
                    and report["dr_drill"]["restore_ok"]
                    and report["dr_drill"]["counts_match"]):
                raise ValueError(
                    f"DR drill did not pass: "
                    f"{drill.get('reason') or drill.get('status')}")
            report["overall_status"] = STATUS_PASS
        except Exception as exc:
            report["overall_status"] = STATUS_FAIL
            report["reason"] = f"{type(exc).__name__}: {exc}"[:300]
            try:
                self._alerts.fire(
                    ALERT_DEPLOYMENT_PROOF_FAILED,
                    f"Deployment proof failed {deployment_id}",
                    f"Deployment proof for one sandbox tenant "
                    f"failed: {report['reason']}",
                    target=deployment_id, link="#/reliability")
            except Exception:
                pass
            logger.error("Deployment proof failed: %s",
                         report["reason"])
        self._audit_event(deployment_id, admin,
                          report["overall_status"])
        self._reports.append(report)
        self.save_proof_report(report)
        return dict(report)

    # -- store ---------------------------------------------------------------------
    def save_proof_report(self, report: dict[str, Any]) -> str:
        """Save one report as proof-YYYYMMDD-HHMMSS.json (no overwrite).

        Returns the file name (or "" when persistence is off).
        The stored copy carries a checksum of its canonical body.
        """
        if not self._persist:
            return ""
        try:
            self._proof_dir.mkdir(parents=True, exist_ok=True)
            stamp = datetime.fromtimestamp(
                float(self._clock()), UTC).strftime("%Y%m%d-%H%M%S")
            name = f"proof-{stamp}.json"
            counter = 1
            while (self._proof_dir / name).exists():
                counter += 1
                name = f"proof-{stamp}-{counter}.json"
            stored = dict(report)
            body = json.dumps(stored, sort_keys=True, default=str)
            stored["checksum"] = hashlib.sha256(
                body.encode("utf-8")).hexdigest()
            (self._proof_dir / name).write_text(
                json.dumps(stored, indent=2, ensure_ascii=False,
                           default=str),
                encoding="utf-8")
            return name
        except OSError as exc:
            logger.warning("Could not save proof report: %s", exc)
            return ""

    def list_proof_reports(self) -> list[dict[str, Any]]:
        """All proof reports, newest first (disk + memory merged)."""
        rows: dict[str, dict[str, Any]] = {}
        for report in self._reports:
            rows[str(report.get("deployment_id"))] = report
        if self._persist:
            try:
                for path in sorted(self._proof_dir.glob("proof-*.json")):
                    try:
                        stored = json.loads(
                            path.read_text(encoding="utf-8"))
                    except (OSError, ValueError):
                        continue
                    if isinstance(stored, dict) and stored.get(
                            "deployment_id"):
                        rows.setdefault(
                            str(stored["deployment_id"]), stored)
            except OSError:
                pass
        result = [dict(r) for r in rows.values()]
        # deployment_id carries the run sequence, so it breaks
        # same-timestamp ties deterministically (newest first).
        result.sort(
            key=lambda r: (str(r.get("timestamp", "")),
                           str(r.get("deployment_id", ""))),
            reverse=True)
        return result

    def get_latest_proof(self) -> dict[str, Any] | None:
        """Newest proof report, or None (never a fabricated PASS)."""
        rows = self.list_proof_reports()
        return rows[0] if rows else None

    def get_proof_status(self) -> dict[str, Any]:
        """PASS / FAIL / No proof yet rollup for Trust Center + UI."""
        latest = self.get_latest_proof()
        if latest is None:
            return {"status": NO_PROOF_LABEL, "deployment_id": "",
                    "timestamp": "", "disclaimer": DISCLAIMER}
        return {
            "status": str(latest.get("overall_status") or STATUS_FAIL),
            "deployment_id": str(latest.get("deployment_id") or ""),
            "timestamp": str(latest.get("timestamp") or ""),
            "disclaimer": DISCLAIMER,
        }

    def _load(self) -> None:
        """Load stored reports into memory (best-effort)."""
        if not self._persist:
            return
        for report in self.list_proof_reports():
            self._reports.append(report)
        self._seq = len(self._reports)


#: Process-wide default harness (lazy; tests reset it).
_DEFAULT_PROOF: DeploymentProof | None = None


def default_proof() -> DeploymentProof:
    """Return the process-wide deployment proof harness."""
    global _DEFAULT_PROOF
    if _DEFAULT_PROOF is None:
        _DEFAULT_PROOF = DeploymentProof()
    return _DEFAULT_PROOF


def reset_default_proof() -> None:
    """Drop the process-wide harness (tests only)."""
    global _DEFAULT_PROOF
    _DEFAULT_PROOF = None


def run_first_deployment_proof(admin_id: str,
                               sandbox_tenant_id: str) -> dict[str, Any]:
    """Run via the default harness."""
    return default_proof().run_first_deployment_proof(
        admin_id, sandbox_tenant_id)


def list_proof_reports() -> list[dict[str, Any]]:
    """Reports via the default harness."""
    return default_proof().list_proof_reports()


def get_latest_proof() -> dict[str, Any] | None:
    """Latest via the default harness."""
    return default_proof().get_latest_proof()


def get_proof_status() -> dict[str, Any]:
    """Status via the default harness."""
    return default_proof().get_proof_status()


__all__ = [
    "DISCLAIMER",
    "NO_PROOF_LABEL",
    "PROOF_DIR",
    "STATUS_FAIL",
    "STATUS_PASS",
    "DeploymentProof",
    "default_proof",
    "get_latest_proof",
    "get_proof_status",
    "list_proof_reports",
    "reset_default_proof",
    "run_first_deployment_proof",
]
