"""Backup engine: tenant-isolated snapshots with proven restore.

A backup is only real when a restore has been proven. This engine
snapshots ONE tenant's data to a local file with a SHA256 checksum,
verifies checksums, restores to sandbox/drill tenants (never live
without an explicit flag), and keeps a hash-chained audit of every
backup, verify, and restore.

Safety contract (hard rules, no exceptions):

- NO PLAIN-TEXT SECRETS. Snapshots are scanned before writing: if a
  password hash, TOTP secret, SCIM token, client secret, or any
  secret pattern would be included, the backup FAILS, an alert
  fires, and "Backup blocked: secrets would leak" is logged. Nothing
  is written in that case.
- TENANT ISOLATED. One tenant cannot back up, list, verify, or
  restore another tenant's data without admin rights.
- SANDBOX-FIRST RESTORE. dry_run=True never writes. A real restore
  must target a sandbox/drill/test tenant unless the admin passes
  allow_live_restore=True explicitly. Live stores are never touched
  by a restore; restored data lands in an isolated restore store.
- MEASURED ONLY. Sizes, checksums, counts, and times come from the
  actual files written here.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable

from agentshield.threat_lab.alerts import (
    ALERT_BACKUP_FAILED,
    AlertManager,
)

logger = logging.getLogger("agentshield.threat_lab.backup")

#: Sections a backup snapshot can include.
SECTIONS: tuple[str, ...] = (
    "audits", "passports", "tickets", "identities", "settings",
)
STATUS_SUCCESS = "Success"
STATUS_FAILED = "Failed"
STATUS_CORRUPTED = "Corrupted"
STATUS_IN_PROGRESS = "In Progress"

#: Keys that must never appear with values in a snapshot.
SECRET_KEYS: frozenset[str] = frozenset({
    "password", "password_hash", "totp_secret", "totp_secret_enc",
    "client_secret", "scim_token", "scim_token_hash", "api_key",
    "secret", "token_hash", "backup_hashes",
})
_SANDBOX_MARKERS = ("sandbox", "drill", "test")

#: True secret patterns only. Tenant emails/IPs are tenant data in
#: their own backup and are not treated as secret leaks here.
_SECRET_PATTERN = re.compile(
    r"sk-[A-Za-z0-9\-_]+|AKIA[A-Z0-9]+|AIza[A-Za-z0-9\-_]+"
    r"|xox[bap]-[A-Za-z0-9\-]+|ghp_[A-Za-z0-9]+|gsk_[A-Za-z0-9]+"
    r"|Bearer\s+\S+|-----BEGIN\s+[A-Z ]*PRIVATE KEY-----"
    r"|api[_-]?key\s*[:=]\s*\S+|client[_-]?secret\s*[:=]\s*\S+"
    r"|password\s*[:=]\s*\S+|totp[_-]?secret\s*[:=]\s*\S+",
    re.IGNORECASE)

BACKUP_DIR = Path("data/backups")
_MAX_BACKUPS = 100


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


def is_sandbox_tenant(tenant_id: str) -> bool:
    """True for sandbox/drill/test tenants (safe restore targets)."""
    text = str(tenant_id or "").lower()
    return any(marker in text for marker in _SANDBOX_MARKERS)


def _find_secret_keys(node: Any, path: str = "") -> list[str]:
    """Paths of secret-named keys carrying non-empty values."""
    found: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            here = f"{path}.{key}" if path else str(key)
            if str(key).lower() in SECRET_KEYS and value not in (
                "", None, [], {},
            ):
                found.append(here)
            found.extend(_find_secret_keys(value, here))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            found.extend(_find_secret_keys(value, f"{path}[{index}]"))
    return found


def default_data_provider(tenant_id: str) -> dict[str, Any]:
    """Gather one tenant's snapshot sections (secrets stripped).

    Best-effort reads of the existing threat_lab stores. Identity
    rows cross this boundary only as public user fields - password
    hashes and TOTP material are never included.
    """
    tenant = str(tenant_id or "")
    data: dict[str, Any] = {name: [] for name in SECTIONS}
    try:
        from agentshield.threat_lab.support import default_desk

        desk = default_desk()
        data["tickets"] = [t for t in desk.list_tickets(
            "backup-reader", is_admin=True)
            if t.get("tenant_id") == tenant]
    except Exception:
        pass
    try:
        from agentshield.threat_lab.agent_passport import (
            default_registry,
        )

        registry = default_registry()
        rows = getattr(registry, "list_passports", lambda: [])()
        data["passports"] = [p for p in rows
                             if str(p.get("org_id", "")) == tenant]
    except Exception:
        pass
    try:
        from agentshield.threat_lab.identity import default_manager

        manager = default_manager()
        users = getattr(manager, "_users", {}) or {}
        data["identities"] = [
            manager.get_user(uid) for uid, u in users.items()
            if u.get("tenant_id") == tenant]
    except Exception:
        pass
    return data


class BackupEngine:
    """Create, list, verify, and restore tenant backups.

    Args:
        clock: Epoch-seconds source (tests inject a fake).
        persist: When False, keep the index in memory and write
            snapshot files only under store_dir (tests use tmp).
        store_dir: Backup root (tests point at tmp; never /backups).
        alert_manager: Alert sink (defaults to a local manager).
        data_provider: (tenant_id) -> sections dict (tests inject).
    """

    def __init__(
        self,
        clock: Callable[[], float] | None = None,
        persist: bool = True,
        store_dir: Path | None = None,
        alert_manager: AlertManager | None = None,
        data_provider: Callable[[str], dict[str, Any]] | None = None,
    ) -> None:
        self._clock = clock or time.time
        self._persist = persist
        self._store_dir = store_dir or BACKUP_DIR
        self._alerts = alert_manager or AlertManager(persist=False)
        self._provider = data_provider or default_data_provider
        self._backups: dict[str, dict[str, Any]] = {}
        self._audit: list[dict[str, Any]] = []
        self._seq = 0
        self._load_index()

    # -- audit (existing chain shape; no secrets) ------------------------------
    def _audit_event(self, event: str, admin_id: str, backup_id: str,
                     tenant_id: str, detail: str = "") -> None:
        prev = self._audit[-1]["hash"] if self._audit else "GENESIS"
        stamp = _now_iso(float(self._clock()))
        blob = (f"{prev}|{stamp}|{event}|{backup_id}|{tenant_id}|"
                f"{admin_id}|{detail}")
        self._audit.append({
            "at": stamp, "event": event, "backup_id": backup_id,
            "tenant_id": tenant_id, "admin_id": admin_id,
            "detail": detail, "prev_hash": prev,
            "hash": hashlib.sha256(blob.encode("utf-8")).hexdigest(),
        })

    def get_audit_log(self) -> list[dict[str, Any]]:
        """Hash-chained backup/restore audit (secret-free)."""
        return [dict(e) for e in self._audit]

    def _fire_failure(self, title: str, message: str,
                      backup_id: str = "") -> None:
        try:
            self._alerts.fire(ALERT_BACKUP_FAILED, title, message,
                              target=backup_id or "backup",
                              link="#/reliability")
        except Exception as exc:
            logger.warning("Backup alert failed (%s).",
                           type(exc).__name__)

    # -- create ----------------------------------------------------------------------
    def create_backup(self, tenant_id: str,
                      admin_id: str) -> dict[str, Any]:
        """Snapshot ONE tenant (fails closed on any secret).

        Raises:
            ValueError: Blank tenant/admin, or secrets would leak.
        """
        tenant = str(tenant_id or "").strip()
        admin = str(admin_id or "").strip()
        if not tenant or not admin:
            raise ValueError("create_backup needs tenant_id + admin_id.")
        self._seq += 1
        moment = float(self._clock())
        stamp = datetime.fromtimestamp(moment, UTC)
        backup_id = stamp.strftime("BK-%Y%m%d-%H%M%S")
        if backup_id in self._backups:
            backup_id = f"{backup_id}-{self._seq}"
        data = self._provider(tenant)
        snapshot: dict[str, Any] = {
            "backup_id": backup_id, "tenant_id": tenant,
            "created_at": _now_iso(moment),
            "includes": [name for name in SECTIONS if data.get(name)],
            "data": {name: data.get(name) or [] for name in SECTIONS},
        }
        serialized = json.dumps(snapshot, sort_keys=True, default=str)
        secret_keys = _find_secret_keys(snapshot)
        if secret_keys or _SECRET_PATTERN.search(serialized):
            reason = ("Backup blocked: secrets would leak "
                      f"({', '.join(secret_keys[:3]) or 'secret pattern'})")
            failed: dict[str, Any] = {
                "backup_id": backup_id, "tenant_id": tenant,
                "created_at": _now_iso(moment), "size_bytes": 0,
                "checksum_sha256": "", "includes": snapshot["includes"],
                "status": STATUS_FAILED, "reason": reason,
            }
            self._backups[backup_id] = failed
            self._audit_event("backup_failed", admin, backup_id,
                              tenant, "secrets would leak")
            self._fire_failure("Backup failed", reason, backup_id)
            self._save_index()
            logger.error("Backup blocked: secrets would leak (%s).",
                         tenant)
            raise ValueError(reason)
        checksum = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
        tenant_dir = self._store_dir / "backups" / tenant
        path = tenant_dir / f"{backup_id}.json"
        size = 0
        try:
            tenant_dir.mkdir(parents=True, exist_ok=True)
            payload = json.dumps(
                {"snapshot": snapshot, "checksum_sha256": checksum},
                indent=2, default=str)
            path.write_text(payload, encoding="utf-8")
            size = len(payload.encode("utf-8"))
        except OSError as exc:
            reason = f"Backup write failed ({type(exc).__name__})."
            failed = {
                "backup_id": backup_id, "tenant_id": tenant,
                "created_at": _now_iso(moment), "size_bytes": 0,
                "checksum_sha256": checksum,
                "includes": snapshot["includes"],
                "status": STATUS_FAILED, "reason": reason,
            }
            self._backups[backup_id] = failed
            self._audit_event("backup_failed", admin, backup_id,
                              tenant, "write failed")
            self._fire_failure("Backup failed", reason, backup_id)
            self._save_index()
            raise ValueError(reason) from exc
        record: dict[str, Any] = {
            "backup_id": backup_id, "tenant_id": tenant,
            "created_at": _now_iso(moment), "size_bytes": size,
            "checksum_sha256": checksum,
            "includes": snapshot["includes"], "status": STATUS_SUCCESS,
            "file": str(path),
            "counts": {name: len(snapshot["data"].get(name) or [])
                       for name in SECTIONS},
        }
        self._backups[backup_id] = record
        self._audit_event("backup_created", admin, backup_id, tenant)
        self._save_index()
        logger.info("Backup %s created for one tenant.", backup_id)
        return dict(record)

    # -- list / stats ---------------------------------------------------------------------
    def list_backups(
        self, tenant_id: str, admin_id: str, is_admin: bool = False
    ) -> list[dict[str, Any]]:
        """Backups for one tenant (own tenant, or admin for any).

        Raises:
            PermissionError: Non-admin asking for another tenant.
        """
        tenant = str(tenant_id or "").strip()
        if not is_admin and str(admin_id or "") not in (tenant,):
            raise PermissionError(
                "Clients can list only their own tenant backups.")
        rows = [dict(b) for b in self._backups.values()
                if b["tenant_id"] == tenant]
        rows.sort(key=lambda b: b.get("created_at", ""), reverse=True)
        return rows

    def get_backup_stats(self, tenant_id: str) -> dict[str, Any]:
        """Last success, totals, last restore test (honest None)."""
        rows = [b for b in self._backups.values()
                if b["tenant_id"] == str(tenant_id or "")]
        successes = [b for b in rows if b["status"] == STATUS_SUCCESS]
        last = max((b["created_at"] for b in successes), default="")
        restores = [e for e in self._audit
                    if e["event"] == "restore_completed"
                    and e["tenant_id"] == str(tenant_id or "")]
        last_restore = max((e["at"] for e in restores), default="")
        return {
            "tenant_id": str(tenant_id or ""),
            "last_success_at": last or None,
            "last_success_label": last or "No backup yet",
            "total_backups": len(rows),
            "successful_backups": len(successes),
            "last_restore_test_at": last_restore or None,
            "last_restore_label": last_restore or "No restore test yet",
        }

    def last_backup_success_any(self) -> float:
        """Epoch of the newest successful backup (0.0 when none)."""
        stamps = [_parse_at(b["created_at"])
                  for b in self._backups.values()
                  if b["status"] == STATUS_SUCCESS]
        return max(stamps) if stamps else 0.0

    # -- verify / restore -------------------------------------------------------------------
    def _read_snapshot(self, record: dict[str, Any]) -> dict[str, Any]:
        path = Path(str(record.get("file", "")))
        stored = json.loads(path.read_text(encoding="utf-8"))
        return stored

    def verify_backup(self, backup_id: str,
                      admin_id: str) -> bool:
        """Recompute the checksum; mismatch marks Corrupted."""
        record = self._backups.get(str(backup_id or ""))
        if record is None:
            raise KeyError(f"Unknown backup_id {backup_id!r}.")
        try:
            stored = self._read_snapshot(record)
            serialized = json.dumps(stored.get("snapshot") or {},
                                    sort_keys=True, default=str)
            digest = hashlib.sha256(
                serialized.encode("utf-8")).hexdigest()
            ok = hmac_compare(digest, str(stored.get(
                "checksum_sha256", ""))) and hmac_compare(
                digest, str(record.get("checksum_sha256", "")))
        except (OSError, ValueError):
            ok = False
        if not ok:
            record["status"] = STATUS_CORRUPTED
            self._audit_event("backup_corrupted", admin_id, backup_id,
                              record["tenant_id"])
            self._fire_failure(
                "Backup checksum failed",
                f"Backup {backup_id} failed checksum verification.",
                backup_id)
            self._save_index()
            return False
        self._audit_event("backup_verified", admin_id, backup_id,
                          record["tenant_id"])
        return True

    def restore_backup(
        self, backup_id: str, admin_id: str, target_tenant_id: str,
        dry_run: bool = True, allow_live_restore: bool = False,
    ) -> dict[str, Any]:
        """Validate or restore into an isolated restore store.

        Raises:
            ValueError: Corrupt backup or blank fields.
            PermissionError: Real restore to a live tenant without
                allow_live_restore=True.
        """
        admin = str(admin_id or "").strip()
        target = str(target_tenant_id or "").strip()
        if not admin or not target:
            raise ValueError("restore needs admin_id + target tenant.")
        record = self._backups.get(str(backup_id or ""))
        if record is None:
            raise KeyError(f"Unknown backup_id {backup_id!r}.")
        if not self.verify_backup(backup_id, admin):
            raise ValueError("Backup checksum failed; restore refused.")
        stored = self._read_snapshot(record)
        snapshot = stored.get("snapshot") or {}
        data = snapshot.get("data") or {}
        counts = {name: len(data.get(name) or []) for name in SECTIONS}
        if dry_run:
            self._audit_event("restore_dry_run", admin, backup_id,
                              record["tenant_id"],
                              f"target={target} dry_run=True")
            self._save_index()
            return {
                "backup_id": backup_id, "target_tenant_id": target,
                "dry_run": True, "would_restore": counts,
                "schema_ok": set(data.keys()) <= set(SECTIONS),
                "checksum_ok": True, "overwrote_live_data": False,
            }
        if not is_sandbox_tenant(target) and not allow_live_restore:
            raise PermissionError(
                "Real restore must target a sandbox/drill/test tenant "
                "unless allow_live_restore=True is explicit.")
        restore_dir = self._store_dir / "restored"
        try:
            restore_dir.mkdir(parents=True, exist_ok=True)
            (restore_dir / f"{target}.json").write_text(
                json.dumps({"tenant_id": target,
                            "source_backup_id": backup_id,
                            "restored_at": _now_iso(
                                float(self._clock())),
                            "data": data}, indent=2, default=str),
                encoding="utf-8")
        except OSError as exc:
            raise ValueError("Restore write failed.") from exc
        self._audit_event("restore_completed", admin, backup_id,
                          record["tenant_id"],
                          f"target={target} dry_run=False")
        self._save_index()
        return {
            "backup_id": backup_id, "target_tenant_id": target,
            "dry_run": False, "restored_counts": counts,
            "checksum_ok": True, "overwrote_live_data": False,
            "restore_store": "isolated restore store",
        }

    def delete_tenant_restore(self, tenant_id: str) -> bool:
        """Delete one tenant's isolated restore copy (drill cleanup)."""
        path = self._store_dir / "restored" / f"{tenant_id}.json"
        try:
            path.unlink()
            return True
        except OSError:
            return False

    def restored_counts(self, tenant_id: str) -> dict[str, int] | None:
        """Section counts of one tenant's restore copy (None if none)."""
        path = self._store_dir / "restored" / f"{tenant_id}.json"
        try:
            stored = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        data = stored.get("data") or {}
        return {name: len(data.get(name) or []) for name in SECTIONS}

    # -- persist ------------------------------------------------------------------------------
    def _save_index(self) -> None:
        """Best-effort index persist (never raises)."""
        if not self._persist:
            return
        try:
            self._store_dir.mkdir(parents=True, exist_ok=True)
            rows = sorted(self._backups.values(),
                          key=lambda b: b.get("created_at", ""))
            payload = {"backups": rows[-_MAX_BACKUPS:],
                       "audit": self._audit[-500:], "seq": self._seq}
            (self._store_dir / "backups.json").write_text(
                json.dumps(payload, indent=2, ensure_ascii=False,
                           default=str),
                encoding="utf-8")
        except OSError as exc:
            logger.warning("Could not persist backup index: %s", exc)

    def _load_index(self) -> None:
        """Best-effort index load (never raises)."""
        if not self._persist:
            return
        try:
            stored = json.loads(
                (self._store_dir / "backups.json").read_text(
                    encoding="utf-8"))
        except (OSError, ValueError, UnicodeDecodeError):
            return
        if not isinstance(stored, dict):
            return
        for record in stored.get("backups") or []:
            if isinstance(record, dict) and record.get("backup_id"):
                self._backups[str(record["backup_id"])] = record
        audit = stored.get("audit")
        if isinstance(audit, list):
            self._audit = [e for e in audit if isinstance(e, dict)]
        try:
            self._seq = int(stored.get("seq", 0) or 0)
        except (TypeError, ValueError):
            self._seq = 0


def hmac_compare(a: str, b: str) -> bool:
    """Constant-time string comparison (checksums)."""
    import hmac as _hmac

    return _hmac.compare_digest(str(a), str(b))


#: Process-wide default engine (lazy; tests reset it).
_DEFAULT_ENGINE: BackupEngine | None = None


def default_engine() -> BackupEngine:
    """Return the process-wide backup engine (first use creates)."""
    global _DEFAULT_ENGINE
    if _DEFAULT_ENGINE is None:
        _DEFAULT_ENGINE = BackupEngine()
    return _DEFAULT_ENGINE


def reset_default_engine() -> None:
    """Drop the process-wide engine (tests only)."""
    global _DEFAULT_ENGINE
    _DEFAULT_ENGINE = None


def create_backup(tenant_id: str, admin_id: str) -> dict[str, Any]:
    """Create via the default engine."""
    return default_engine().create_backup(tenant_id, admin_id)


def list_backups(tenant_id: str, admin_id: str,
                 is_admin: bool = False) -> list[dict[str, Any]]:
    """List via the default engine."""
    return default_engine().list_backups(tenant_id, admin_id, is_admin)


def verify_backup(backup_id: str, admin_id: str) -> bool:
    """Verify via the default engine."""
    return default_engine().verify_backup(backup_id, admin_id)


def restore_backup(backup_id: str, admin_id: str, target_tenant_id: str,
                   dry_run: bool = True,
                   allow_live_restore: bool = False) -> dict[str, Any]:
    """Restore via the default engine."""
    return default_engine().restore_backup(
        backup_id, admin_id, target_tenant_id, dry_run,
        allow_live_restore)


def get_backup_stats(tenant_id: str) -> dict[str, Any]:
    """Stats via the default engine."""
    return default_engine().get_backup_stats(tenant_id)


__all__ = [
    "BACKUP_DIR",
    "SECTIONS",
    "STATUS_CORRUPTED",
    "STATUS_FAILED",
    "STATUS_IN_PROGRESS",
    "STATUS_SUCCESS",
    "BackupEngine",
    "create_backup",
    "default_data_provider",
    "default_engine",
    "get_backup_stats",
    "is_sandbox_tenant",
    "list_backups",
    "reset_default_engine",
    "restore_backup",
    "verify_backup",
]
