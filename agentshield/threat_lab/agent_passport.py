"""Agent Passport engine: verifiable Kryom identity for every agent.

Every AI agent gets one Kryom Passport. Without a valid passport the
agent is treated as untrusted: audits gate on it, healing skips it,
and clients see it flagged. This is a KryomShield INTERNAL passport,
NOT a government ID — never claim otherwise (see COMPLIANCE_NOTE).

Safety contract (hard rules, no exceptions):

- NO RAW DATA. Passports hold summaries and names only: no raw
  training data, raw prompts, secrets, PII, URLs with credentials,
  or file paths. Issue validates and rejects dirty input.
- TAMPER-EVIDENT. SHA256 (hashlib only, stdlib, offline) over
  canonical fields on issue and every update; verify recomputes.
- TERMINAL REVOKE. Revoked stays revoked; only a fresh re-issue
  creates a new passport.
- SUCCEEDED HACK = AUTO-SUSPEND + critical alert.
- AUDIT GATE. check_agent_allowed passes only on a verified passport.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import secrets
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable

from agentshield.threat_lab.alerts import (
    ALERT_PASSPORT_REVOKED,
    ALERT_PASSPORT_SUSPENDED,
    AlertManager,
)

logger = logging.getLogger("agentshield.threat_lab.agent_passport")

#: Compliance footer (UI + exports must show this verbatim).
COMPLIANCE_NOTE = (
    "Kryom Passport is an internal KryomShield identity. "
    "It is not a government ID."
)

#: Allowed frameworks (validated on issue).
FRAMEWORKS: tuple[str, ...] = (
    "CrewAI",
    "AutoGen",
    "OpenAI Agents",
    "Custom",
    "Other",
)

#: Passport statuses.
STATUS_ACTIVE = "Active"
STATUS_SUSPENDED = "Suspended"
STATUS_REVOKED = "Revoked"
STATUS_EXPIRED = "Expired"
STATUSES: tuple[str, ...] = (
    STATUS_ACTIVE,
    STATUS_SUSPENDED,
    STATUS_REVOKED,
    STATUS_EXPIRED,
)

#: Risk levels.
RISK_LOW = "Low"
RISK_MEDIUM = "Medium"
RISK_HIGH = "High"
RISK_CRITICAL = "Critical"

#: Verify reasons.
REASON_OK = "ok"
REASON_NO_PASSPORT = "no_passport"
REASON_REVOKED = "revoked"
REASON_SUSPENDED = "suspended"
REASON_EXPIRED = "expired"
REASON_TAMPERED = "tampered"
REASON_HACK_SUCCEEDED = "hack_succeeded"

#: Passport id shape KRYOM-XXXX-XXXX (unambiguous alphabet, no 0/O/1/I).
_ID_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
_ID_RE = re.compile(r"^KRYOM-[A-Z0-9]{4}-[A-Z0-9]{4}$")

#: Default validity and renewal step.
DEFAULT_VALIDITY_DAYS = 90

#: Summary cap keeps training_data_summary a summary, not raw data.
_MAX_SUMMARY_CHARS = 500

#: Dirty-input markers (secrets, URLs, paths, emails never stored).
_SECRET_RE = re.compile(
    r"sk-|AKIA|AIza|xox[bap]-|ghp_|gsk_|Bearer\s+\S+|PRIVATE KEY"
    r"|api[_-]?key\s*[:=]\s*\S+",
    re.IGNORECASE,
)
_URL_RE = re.compile(r"(?i)\b(?:https?://|ftp://|wss?://|www\.)")
_ABS_PATH_RE = re.compile(r"(^|[\"'\s])(/[A-Za-z0-9_.-]+)+|^[A-Za-z]:\\|^~")
_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")

#: Runtime store (registry + audit; best-effort persist, no new DB).
PASSPORT_DIR = Path("data/passports")
_MAX_STORED_AUDIT = 500


class PassportHygieneError(ValueError):
    """Raised when passport input carries raw data or secrets."""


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


def _assert_clean(label: str, value: str) -> None:
    """Reject secrets, URLs, absolute paths, and emails in a field."""
    text = str(value or "")
    if (
        _SECRET_RE.search(text)
        or _URL_RE.search(text)
        or _ABS_PATH_RE.search(text)
        or _EMAIL_RE.search(text)
    ):
        raise PassportHygieneError(
            f"{label} must not contain secrets, URLs, paths, or emails."
        )


def generate_passport_id() -> str:
    """Generate a unique KRYOM-XXXX-XXXX id (server-side)."""
    rand = secrets.SystemRandom()

    def _part() -> str:
        return "".join(rand.choice(_ID_ALPHABET) for _ in range(4))

    return f"KRYOM-{_part()}-{_part()}"


#: Fields covered by the verification hash (everything contentful
#: except the hash itself; updated_at included so silent edits fail).
_HASHED_FIELDS: tuple[str, ...] = (
    "passport_id",
    "agent_name",
    "agent_version",
    "framework",
    "creator_name",
    "creator_team",
    "owner_name",
    "created_at",
    "updated_at",
    "training_data_summary",
    "data_sources",
    "permissions",
    "purpose",
    "status",
    "risk_level",
    "last_audit_at",
    "last_audit_result",
    "hack_attempts",
    "hacks_blocked",
    "hacks_succeeded",
    "expires_at",
)


def compute_verification_hash(passport: dict[str, Any]) -> str:
    """SHA256 over canonical fields (hashlib only, offline)."""
    canonical = {
        key: passport.get(key) for key in _HASHED_FIELDS
    }
    blob = json.dumps(canonical, sort_keys=True, ensure_ascii=False,
                      default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def derive_risk_level(
    audit_fail_count: int = 0,
    hack_attempts: int = 0,
    hacks_succeeded: int = 0,
) -> str:
    """Derive risk from audit fails + hack history (pure function).

    Succeeded hack -> Critical. Else base Low, +1 step for failing
    audit, +1 step for 3+ attempts (even all blocked). Capped.
    """
    if hacks_succeeded > 0:
        return RISK_CRITICAL
    steps = 0
    if audit_fail_count > 0:
        steps += 1
    if hack_attempts >= 3:
        steps += 1
    return (RISK_LOW, RISK_MEDIUM, RISK_HIGH)[min(steps, 2)]


class PassportRegistry:
    """Issue, verify, suspend, revoke, and gate agent passports.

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
        self._store_dir = store_dir or PASSPORT_DIR
        self._alerts = alert_manager or AlertManager(persist=False)
        self._passports: dict[str, dict[str, Any]] = {}
        self._audit: list[dict[str, Any]] = []
        self._load()

    # -- issue --------------------------------------------------------
    def issue_passport(
        self,
        data: dict[str, Any],
        admin_id: str,
        validity_days: int = DEFAULT_VALIDITY_DAYS,
    ) -> dict[str, Any]:
        """Issue one Active passport (admin-only by caller).

        Raises:
            ValueError: For blank required fields, bad framework, or
                blank admin ids.
            PassportHygieneError: For raw data / secrets in fields.
        """
        if not str(admin_id or "").strip():
            raise ValueError("issue_passport needs a non-blank admin_id.")
        agent_name = str(data.get("agent_name", "") or "").strip()
        creator = str(data.get("creator_name", "") or "").strip()
        purpose = str(data.get("purpose", "") or "").strip()
        permissions = data.get("permissions", [])
        framework = str(data.get("framework", "") or "").strip()
        if not agent_name:
            raise ValueError("agent_name is required.")
        if not creator:
            raise ValueError("creator_name is required.")
        if not purpose:
            raise ValueError("purpose is required.")
        if not isinstance(permissions, list) or not [
            p for p in permissions if str(p or "").strip()
        ]:
            raise ValueError("permissions must list at least one tool.")
        if framework not in FRAMEWORKS:
            raise ValueError(
                f"framework must be one of {', '.join(FRAMEWORKS)}."
            )
        summary = str(data.get("training_data_summary", "") or "")
        if len(summary) > _MAX_SUMMARY_CHARS:
            raise PassportHygieneError(
                "training_data_summary must stay a 1-2 line summary."
            )
        sources = data.get("data_sources", [])
        if not isinstance(sources, list):
            raise ValueError("data_sources must be a list of names.")
        for field_label, field_value in (
            ("agent_name", agent_name),
            ("purpose", purpose),
            ("training_data_summary", summary),
        ):
            _assert_clean(field_label, field_value)
        for source in sources:
            _assert_clean("data_sources entry", str(source or ""))
        now = float(self._clock())
        passport_id = generate_passport_id()
        while passport_id in self._passports:
            passport_id = generate_passport_id()
        passport: dict[str, Any] = {
            "passport_id": passport_id,
            "agent_name": agent_name,
            "agent_version": str(data.get("agent_version", "") or ""),
            "framework": framework,
            "creator_name": creator,
            "creator_team": str(data.get("creator_team", "") or ""),
            "owner_name": str(data.get("owner_name", "") or ""),
            "created_at": _now_iso(now),
            "updated_at": _now_iso(now),
            "training_data_summary": summary,
            "data_sources": [str(s or "") for s in sources],
            "permissions": sorted({
                str(p or "").strip()
                for p in permissions if str(p or "").strip()
            }),
            "purpose": purpose,
            "status": STATUS_ACTIVE,
            "risk_level": RISK_LOW,
            "last_audit_at": "",
            "last_audit_result": "",
            "hack_attempts": 0,
            "hacks_blocked": 0,
            "hacks_succeeded": 0,
            "verification_hash": "",
            "expires_at": _now_iso(
                now + validity_days * 86400.0
            ),
        }
        passport["verification_hash"] = compute_verification_hash(
            passport
        )
        self._passports[passport_id] = passport
        self._audit_event(str(admin_id), "issued", passport_id, agent_name)
        self._save()
        logger.info("Passport %s issued for %s.", passport_id, agent_name)
        return dict(passport)

    # -- verify + gate --------------------------------------------------
    def verify_passport(self, passport_id: str) -> dict[str, Any]:
        """Verify one passport (offline, stdlib only).

        Valid only when status is Active, not expired, hash matches,
        and no hack ever succeeded.
        """
        record = self._passports.get(str(passport_id or ""))
        if record is None:
            return {"valid": False, "reason": REASON_NO_PASSPORT,
                    "passport_id": str(passport_id or "")}
        status = str(record.get("status", ""))
        if status == STATUS_REVOKED:
            return {"valid": False, "reason": REASON_REVOKED,
                    "passport_id": record["passport_id"]}
        if status == STATUS_SUSPENDED:
            return {"valid": False, "reason": REASON_SUSPENDED,
                    "passport_id": record["passport_id"]}
        if _parse_at(record.get("expires_at")) <= float(self._clock()):
            return {"valid": False, "reason": REASON_EXPIRED,
                    "passport_id": record["passport_id"]}
        if compute_verification_hash(record) != record.get(
            "verification_hash"
        ):
            return {"valid": False, "reason": REASON_TAMPERED,
                    "passport_id": record["passport_id"]}
        if int(record.get("hacks_succeeded", 0) or 0) > 0:
            return {"valid": False,
                    "reason": REASON_HACK_SUCCEEDED,
                    "passport_id": record["passport_id"]}
        if status != STATUS_ACTIVE:
            return {"valid": False, "reason": status or "unknown",
                    "passport_id": record["passport_id"]}
        return {"valid": True, "reason": REASON_OK,
                "passport_id": record["passport_id"]}

    def check_agent_allowed(self, passport_id: str) -> dict[str, Any]:
        """Audit gate: allowed only when verification passes."""
        verdict = self.verify_passport(passport_id)
        return {
            "allowed": bool(verdict["valid"]),
            "reason": verdict["reason"],
            "passport_id": verdict["passport_id"],
        }

    def get_passport(self, passport_id: str) -> dict[str, Any]:
        """Return one passport copy (KeyError when unknown)."""
        record = self._passports.get(str(passport_id or ""))
        if record is None:
            raise KeyError(f"Unknown passport_id {passport_id!r}.")
        return dict(record)

    def list_passports(
        self, filter_status: str = "", search: str = ""
    ) -> list[dict[str, Any]]:
        """List passports (optional status filter + text search)."""
        needle = str(search or "").strip().lower()
        rows = []
        for record in self._passports.values():
            if filter_status and record.get("status") != filter_status:
                continue
            if needle and needle not in (
                f"{record.get('passport_id', '')} "
                f"{record.get('agent_name', '')} "
                f"{record.get('owner_name', '')} "
                f"{record.get('creator_name', '')}".lower()
            ):
                continue
            rows.append(dict(record))
        rows.sort(key=lambda r: r.get("created_at", ""))
        return rows

    # -- lifecycle ------------------------------------------------------
    def suspend_passport(
        self, passport_id: str, admin_id: str, reason: str = ""
    ) -> dict[str, Any]:
        """Suspend one passport (admin-only by caller; audited)."""
        if not str(admin_id or "").strip():
            raise ValueError("suspend_passport needs an admin_id.")
        record = self._require(passport_id)
        if record["status"] == STATUS_REVOKED:
            raise RuntimeError("Revoked passports stay revoked.")
        self._set_status(record, STATUS_SUSPENDED)
        self._audit_event(str(admin_id), "suspended",
                          record["passport_id"], str(reason or ""))
        self._save()
        return dict(record)

    def revoke_passport(
        self, passport_id: str, admin_id: str, reason: str = ""
    ) -> dict[str, Any]:
        """Revoke one passport: terminal, audited, critical alert."""
        if not str(admin_id or "").strip():
            raise ValueError("revoke_passport needs an admin_id.")
        record = self._require(passport_id)
        if record["status"] == STATUS_REVOKED:
            raise RuntimeError("Passport is already revoked.")
        self._set_status(record, STATUS_REVOKED)
        self._audit_event(str(admin_id), "revoked",
                          record["passport_id"], str(reason or ""))
        self._save()
        try:
            self._alerts.fire(
                ALERT_PASSPORT_REVOKED,
                f"Passport revoked: {record['agent_name']}",
                f"Passport {record['passport_id']} was revoked. "
                "Treat this agent as untrusted.",
                target=record["passport_id"],
                link="#/agent-passport",
            )
        except Exception as exc:
            logger.warning("Revoke alert failed (%s); recorded.",
                           type(exc).__name__)
        logger.warning("Passport %s revoked.", record["passport_id"])
        return dict(record)

    def renew_passport(
        self, passport_id: str, admin_id: str,
        validity_days: int = DEFAULT_VALIDITY_DAYS,
    ) -> dict[str, Any]:
        """Extend expiry by 90 days (Active + verified only)."""
        if not str(admin_id or "").strip():
            raise ValueError("renew_passport needs an admin_id.")
        record = self._require(passport_id)
        if record["status"] != STATUS_ACTIVE:
            raise RuntimeError("Only Active passports can renew.")
        verdict = self.verify_passport(passport_id)
        if not verdict["valid"]:
            raise RuntimeError(
                f"Cannot renew: {verdict['reason']}."
            )
        now = float(self._clock())
        record["expires_at"] = _now_iso(now + validity_days * 86400.0)
        self._touch(record, now)
        self._audit_event(str(admin_id), "renewed",
                          record["passport_id"], record["expires_at"])
        self._save()
        return dict(record)

    def record_attack_attempt(
        self, passport_id: str, blocked: bool,
        simulated_recovered: bool = False,
    ) -> dict[str, Any]:
        """Record one attack: counts, risk, auto-suspend on success.

        With ``simulated_recovered=True`` (a simulated Red Team win
        that Blue recovered from, e.g. a Red vs Blue War round) the
        attempt is counted as recovered: no succeeded hack is recorded
        and the passport is never auto-suspended for it.

        Raises:
            KeyError: For unknown passport ids.
        """
        record = self._require(passport_id)
        record["hack_attempts"] = (
            int(record.get("hack_attempts", 0) or 0) + 1
        )
        if blocked:
            record["hacks_blocked"] = (
                int(record.get("hacks_blocked", 0) or 0) + 1
            )
        elif simulated_recovered:
            record["hacks_recovered"] = (
                int(record.get("hacks_recovered", 0) or 0) + 1
            )
        else:
            record["hacks_succeeded"] = (
                int(record.get("hacks_succeeded", 0) or 0) + 1
            )
        record["risk_level"] = derive_risk_level(
            self._audit_fails(record),
            int(record.get("hack_attempts", 0) or 0),
            int(record.get("hacks_succeeded", 0) or 0),
        )
        now = float(self._clock())
        if int(record.get("hacks_succeeded", 0) or 0) > 0:
            record["status"] = STATUS_SUSPENDED
            self._touch(record, now)
            self._audit_event("system", "auto_suspended",
                              record["passport_id"], "hack succeeded")
            try:
                self._alerts.fire(
                    ALERT_PASSPORT_SUSPENDED,
                    f"Agent auto-suspended: {record['agent_name']}",
                    f"Passport {record['passport_id']} auto-suspended: "
                    "a hack succeeded. Treat this agent as untrusted.",
                    target=record["passport_id"],
                    link="#/agent-passport",
                )
            except Exception as exc:
                logger.warning("Suspend alert failed (%s); recorded.",
                               type(exc).__name__)
            logger.warning("Passport %s auto-suspended.",
                           record["passport_id"])
        elif simulated_recovered and not blocked:
            self._touch(record, now)
            self._audit_event("system", "simulated_recovered",
                              record["passport_id"],
                              f"attempts={record['hack_attempts']} "
                              "simulated_recovered=True")
        else:
            self._touch(record, now)
            self._audit_event("system", "attack_blocked",
                              record["passport_id"],
                              f"attempts={record['hack_attempts']}")
        self._save()
        return dict(record)

    def update_audit_result(
        self, passport_id: str, at: str, result: str, fail_count: int = 0
    ) -> dict[str, Any]:
        """Attach last-audit data and re-derive risk (audited)."""
        record = self._require(passport_id)
        record["last_audit_at"] = str(at or "")
        record["last_audit_result"] = str(result or "")[:200]
        try:
            fails = int(fail_count or 0)
        except (TypeError, ValueError):
            fails = 0
        record["risk_level"] = derive_risk_level(
            fails,
            int(record.get("hack_attempts", 0) or 0),
            int(record.get("hacks_succeeded", 0) or 0),
        )
        self._touch(record, float(self._clock()))
        self._audit_event("system", "audit_recorded",
                          record["passport_id"], record["last_audit_at"])
        self._save()
        return dict(record)

    def audit_log(
        self, passport_id: str = "", limit: int = 50
    ) -> list[dict[str, Any]]:
        """Return newest-first audit entries (optionally one passport)."""
        rows = self._audit if not passport_id else [
            e for e in self._audit
            if e.get("passport_id") == passport_id
        ]
        return [dict(e) for e in rows[-limit:]][::-1]

    # -- internals ------------------------------------------------------
    def _require(self, passport_id: str) -> dict[str, Any]:
        """Return the live record (KeyError when unknown)."""
        record = self._passports.get(str(passport_id or ""))
        if record is None:
            raise KeyError(f"Unknown passport_id {passport_id!r}.")
        return record

    def _touch(self, record: dict[str, Any], now: float) -> None:
        """Stamp updated_at and recompute the verification hash."""
        record["updated_at"] = _now_iso(now)
        record["verification_hash"] = compute_verification_hash(record)

    def _set_status(self, record: dict[str, Any], status: str) -> None:
        """Set status (touch + rehash included)."""
        record["status"] = status
        self._touch(record, float(self._clock()))

    @staticmethod
    def _audit_fails(record: dict[str, Any]) -> int:
        """Best-effort fail count from the stored audit result."""
        text = str(record.get("last_audit_result", "") or "")
        match = re.search(r"(\d+)\s*fail", text, re.IGNORECASE)
        if match:
            try:
                return int(match.group(1))
            except ValueError:
                return 0
        lowered = text.lower()
        if "fail" in lowered or "critical" in lowered:
            return 1
        return 0

    def _audit_event(
        self, actor: str, event: str, passport_id: str, detail: str
    ) -> None:
        """Append one audit entry (capped in memory)."""
        self._audit.append({
            "at": _now_iso(float(self._clock())),
            "actor": actor,
            "event": event,
            "passport_id": passport_id,
            "detail": str(detail or "")[:300],
        })

    def _save(self) -> None:
        """Best-effort persist registry + audit (never raises)."""
        if not self._persist:
            return
        try:
            self._store_dir.mkdir(parents=True, exist_ok=True)
            (self._store_dir / "passports.json").write_text(
                json.dumps(self._passports, indent=2, ensure_ascii=False,
                           default=str),
                encoding="utf-8",
            )
            (self._store_dir / "audit.json").write_text(
                json.dumps(self._audit[-_MAX_STORED_AUDIT:], indent=2,
                           ensure_ascii=False, default=str),
                encoding="utf-8",
            )
        except OSError as exc:
            logger.warning("Could not persist passports: %s", exc)

    def _load(self) -> None:
        """Best-effort load persisted state (never raises)."""
        if not self._persist:
            return
        try:
            stored = json.loads(
                (self._store_dir / "passports.json").read_text(
                    encoding="utf-8"
                )
            )
            if isinstance(stored, dict):
                self._passports = {
                    key: value for key, value in stored.items()
                    if isinstance(value, dict)
                }
        except (OSError, ValueError, UnicodeDecodeError):
            pass
        try:
            audit = json.loads(
                (self._store_dir / "audit.json").read_text(
                    encoding="utf-8"
                )
            )
            if isinstance(audit, list):
                self._audit = [
                    e for e in audit if isinstance(e, dict)
                ]
        except (OSError, ValueError, UnicodeDecodeError):
            pass


#: Process-wide default registry (lazy; tests reset it).
_DEFAULT_REGISTRY: PassportRegistry | None = None


def default_registry() -> PassportRegistry:
    """Return the process-wide registry (created on first use)."""
    global _DEFAULT_REGISTRY
    if _DEFAULT_REGISTRY is None:
        _DEFAULT_REGISTRY = PassportRegistry()
    return _DEFAULT_REGISTRY


def reset_default_registry() -> None:
    """Drop the process-wide registry (tests only)."""
    global _DEFAULT_REGISTRY
    _DEFAULT_REGISTRY = None


def issue_passport(
    data: dict[str, Any], admin_id: str,
    validity_days: int = DEFAULT_VALIDITY_DAYS,
) -> dict[str, Any]:
    """Issue via the default registry (see :meth:`PassportRegistry`)."""
    return default_registry().issue_passport(
        data, admin_id, validity_days
    )


def verify_passport(passport_id: str) -> dict[str, Any]:
    """Verify via the default registry."""
    return default_registry().verify_passport(passport_id)


def check_agent_allowed(passport_id: str) -> dict[str, Any]:
    """Audit gate via the default registry."""
    return default_registry().check_agent_allowed(passport_id)


def list_passports(
    filter_status: str = "", search: str = ""
) -> list[dict[str, Any]]:
    """List via the default registry."""
    return default_registry().list_passports(filter_status, search)


__all__ = [
    "COMPLIANCE_NOTE",
    "DEFAULT_VALIDITY_DAYS",
    "FRAMEWORKS",
    "PASSPORT_DIR",
    "REASON_EXPIRED",
    "REASON_HACK_SUCCEEDED",
    "REASON_NO_PASSPORT",
    "REASON_OK",
    "REASON_REVOKED",
    "REASON_SUSPENDED",
    "REASON_TAMPERED",
    "RISK_CRITICAL",
    "RISK_HIGH",
    "RISK_LOW",
    "RISK_MEDIUM",
    "STATUSES",
    "STATUS_ACTIVE",
    "STATUS_EXPIRED",
    "STATUS_REVOKED",
    "STATUS_SUSPENDED",
    "PassportHygieneError",
    "PassportRegistry",
    "check_agent_allowed",
    "compute_verification_hash",
    "default_registry",
    "derive_risk_level",
    "generate_passport_id",
    "issue_passport",
    "list_passports",
    "reset_default_registry",
    "verify_passport",
]
