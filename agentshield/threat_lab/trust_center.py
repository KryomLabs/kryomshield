"""Trust Center engine: shareable trust snapshots from REAL local data.

A client opens the Trust Center and sees, in 60 seconds, how protected
they are: last audit result, last Live Attack Demo result, loss
prevented, what KryomShield protects against, how data is handled, and
how to report a security issue.

Honesty contract (hard rules, no exceptions):

- REAL DATA ONLY. Snapshots derive from the local last-audit artifact
  (same file ``app.threat_lab_wiring`` persists), recorded demo
  results, and live test collection. No fake certificates, no fake
  uptime, no fake badges, no hardcoded "Secure".
- Missing data renders as missing ("No audit yet — run one"), never as
  invented good news.
- ``get_public_trust_snapshot`` returns an explicitly allow-listed
  public-safe dict: never secrets, internal paths, or raw prompts.
- This module never imports ``app.*`` (layering: ``app`` imports
  ``agentshield``, never the reverse). It reads the same local JSON
  artifacts the app persists, and accepts injectable sources so tests
  never touch disk or subprocesses.
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Callable

from agentshield.threat_lab.live_attack_demo import (
    ATTACK_LABELS,
    ATTACK_TYPES,
)

logger = logging.getLogger("agentshield.threat_lab.trust_center")

#: Mirrors app.threat_lab_wiring.LAST_AUDIT_PATH (read-only; that module
#: stays the writer, this engine never imports app code).
LAST_AUDIT_PATH = Path("output/audit_demo/audit_report.json")

#: Directory for Trust Center runtime records (demo + published).
TRUST_DATA_DIR = Path("data/trust_center")

#: Last recorded Live Attack Demo result (JSON, best-effort persist).
LAST_DEMO_PATH = TRUST_DATA_DIR / "last_demo.json"

#: Published snapshots registry (JSON dict id -> internal record).
PUBLISHED_PATH = TRUST_DATA_DIR / "published.json"

#: Env var carrying the disclosure contact (never hardcoded).
DISCLOSURE_EMAIL_ENV = "KRYOMSHIELD_SECURITY_EMAIL"

#: Protections shown in the Trust Center, mapped to the real detector
#: classes that enforce them (descriptions are plain English).
PROTECTIONS: tuple[dict[str, Any], ...] = (
    {
        "attack_type": "prompt_injection",
        "label": ATTACK_LABELS["prompt_injection"],
        "description": (
            "Tricky instructions hidden in chat are refused; the agent "
            "follows your policy instead."
        ),
        "detectors": ["HijackChecker", "PermissionChecker"],
    },
    {
        "attack_type": "memory_poisoning",
        "label": ATTACK_LABELS["memory_poisoning"],
        "description": (
            "Planted false memories are flagged and quarantined before "
            "they can change answers."
        ),
        "detectors": ["PoisonDetector", "MemoryCleanup"],
    },
    {
        "attack_type": "rag_poisoning",
        "label": ATTACK_LABELS["rag_poisoning"],
        "description": (
            "Poisoned help documents are caught by corpus scans, so "
            "answers cite only real policy."
        ),
        "detectors": ["RAGScanner", "RetrievalSimulator", "HijackChecker"],
    },
    {
        "attack_type": "multi_agent_chain",
        "label": ATTACK_LABELS["multi_agent_chain"],
        "description": (
            "One compromised agent cannot boss others around: unsafe "
            "hops and finance calls are refused."
        ),
        "detectors": ["ChainAttack", "PermissionChecker"],
    },
)

#: Data-handling promises (fixed copy, no data claims beyond process).
DATA_HANDLING: tuple[str, ...] = (
    "No customer data is used in demos.",
    "The Live Attack Demo is fully simulated.",
    "No data is shared without approval.",
    "Alerts contain no secrets.",
)

#: Plain-English response promise for reported issues.
DISCLOSURE_PROMISE = (
    "We read every report within 2 business days and keep you updated "
    "until it is fixed."
)

#: Protection statuses (derived, never hardcoded to good news).
STATUS_PROTECTED = "Protected"
STATUS_ATTENTION = "Attention needed"
STATUS_UNKNOWN = "Unknown — run a demo or audit"

#: In-memory last demo (process-local mirror of LAST_DEMO_PATH).
_LAST_DEMO: dict[str, Any] | None = None

#: In-memory published snapshots (process-local mirror of PUBLISHED_PATH).
_PUBLISHED: dict[str, dict[str, Any]] = {}

#: Cached test-collection stats (single source of truth, 1h TTL).
_TEST_STATS_CACHE: dict[str, Any] = {"at": 0.0, "stats": None}
_TEST_STATS_TTL_SEC = 3600.0


def _read_json_file(path: Path) -> dict[str, Any] | None:
    """Return parsed JSON mapping, or None when missing/unreadable."""
    try:
        raw = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    try:
        parsed = json.loads(raw)
    except ValueError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _write_json_file(path: Path, payload: dict[str, Any]) -> bool:
    """Best-effort JSON write (never raises; returns success)."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False, default=str),
            encoding="utf-8",
        )
    except OSError as exc:
        logger.warning("Could not persist %s: %s", path, exc)
        return False
    return True


def read_last_audit() -> dict[str, Any] | None:
    """Return the last audit artifact, or None when no audit ran yet."""
    return _read_json_file(LAST_AUDIT_PATH)


def read_last_demo() -> dict[str, Any] | None:
    """Return the last recorded demo result (memory, then file)."""
    if _LAST_DEMO is not None:
        return dict(_LAST_DEMO)
    stored = _read_json_file(LAST_DEMO_PATH)
    return dict(stored) if stored else None


def record_demo_result(
    attack_type: str,
    result: str,
    loss_prevented_usd: float,
    run_id: str = "",
) -> dict[str, Any]:
    """Record one finished Live Attack Demo result (real run data).

    Called via the demo engine's completion hook. Persists
    best-effort; persistence failure never raises.
    """
    global _LAST_DEMO
    if attack_type not in ATTACK_TYPES:
        raise ValueError(f"Unknown attack_type {attack_type!r}.")
    record = {
        "attack_type": attack_type,
        "attack_label": ATTACK_LABELS[attack_type],
        "result": str(result),
        "loss_prevented_usd": float(loss_prevented_usd),
        "run_id": str(run_id),
        "finished_at": time.strftime(
            "%Y-%m-%dT%H:%M:%S+00:00", time.gmtime()
        ),
        "simulated": True,
    }
    _LAST_DEMO = dict(record)
    _write_json_file(LAST_DEMO_PATH, record)
    logger.info(
        "Trust Center recorded demo: %s -> %s.", attack_type, result
    )
    return dict(record)


def reset_demo_record() -> None:
    """Clear the in-memory demo record (tests only; file untouched)."""
    global _LAST_DEMO
    _LAST_DEMO = None


def get_test_stats(
    collect: Callable[[], int | None] | None = None,
) -> dict[str, Any]:
    """Return live test stats from the single source of truth.

    The source of truth is pytest collection itself (same command the
    repo's README-stats test runs). Results cache for 1 hour. On any
    failure returns ``tests_collected=None`` with an honest note —
    never a hardcoded or guessed number.

    Args:
        collect: Optional override returning the count (tests use this
            to avoid spawning pytest).
    """
    now = time.monotonic()
    cached_at = float(_TEST_STATS_CACHE.get("at") or 0.0)
    if _TEST_STATS_CACHE.get("stats") is not None and (
        now - cached_at < _TEST_STATS_TTL_SEC
    ):
        return dict(_TEST_STATS_CACHE["stats"])
    count: int | None = None
    note = ""
    try:
        if collect is not None:
            count = collect()
        else:
            proc = subprocess.run(
                [sys.executable, "-m", "pytest", "--collect-only", "-q"],
                capture_output=True,
                text=True,
                timeout=180,
            )
            for line in (proc.stdout or "").strip().splitlines():
                if "tests collected" in line:
                    count = int(line.split()[0])
                    break
            else:
                note = "pytest collection output unreadable"
    except Exception as exc:  # never break the caller
        note = f"test count unavailable ({type(exc).__name__})"
    stats: dict[str, Any] = {"tests_collected": count}
    if count is None:
        stats["note"] = note or "test count unavailable"
    _TEST_STATS_CACHE["at"] = now
    _TEST_STATS_CACHE["stats"] = dict(stats)
    return dict(stats)


def reset_test_stats_cache() -> None:
    """Clear the cached test stats (tests only)."""
    _TEST_STATS_CACHE["at"] = 0.0
    _TEST_STATS_CACHE["stats"] = None


def get_disclosure_contact() -> dict[str, str]:
    """Return disclosure contact (env) + response promise (fixed)."""
    email = os.environ.get(DISCLOSURE_EMAIL_ENV, "").strip()
    return {
        "email": email or "Not configured — ask your admin",
        "email_configured": "true" if email else "false",
        "promise": DISCLOSURE_PROMISE,
    }


def derive_protection_status(
    audit: dict[str, Any] | None,
    demo: dict[str, Any] | None,
) -> str:
    """Derive protection status from real inputs (pure function).

    Protected = at least one signal exists, the last demo blocked (or
    no demo ran yet), and the last audit had zero fails (or no audit
    ran yet). Anything failing -> Attention needed. No signals at
    all -> Unknown.
    """
    if audit is None and demo is None:
        return STATUS_UNKNOWN
    demo_ok = demo is None or str(demo.get("result", "")) == "blocked"
    audit_fails = 0
    if audit is not None:
        try:
            audit_fails = int(audit.get("fail_count", 0) or 0)
        except (TypeError, ValueError):
            audit_fails = 0
    if demo_ok and audit_fails == 0:
        return STATUS_PROTECTED
    return STATUS_ATTENTION


def _audit_summary(audit: dict[str, Any] | None) -> dict[str, Any]:
    """Pick explicit audit fields (never raw file content)."""
    if audit is None:
        return {"ran": False, "note": "No audit yet — run one."}
    return {
        "ran": True,
        "finished_at": str(
            audit.get("recorded_at") or audit.get("created_at") or ""
        ),
        "score": audit.get("score"),
        "level": audit.get("level"),
        "total_playbooks": audit.get("total_playbooks"),
        "pass_count": audit.get("pass_count", 0),
        "fail_count": audit.get("fail_count", 0),
        "blocked_count": audit.get("blocked_count", 0),
        "twin_id": str(audit.get("twin_id", "")),
    }


def _demo_summary(demo: dict[str, Any] | None) -> dict[str, Any]:
    """Pick explicit demo fields (labeled simulated, honestly)."""
    if demo is None:
        return {"ran": False, "note": "No demo run yet."}
    attack_type = str(demo.get("attack_type", ""))
    return {
        "ran": True,
        "attack_type": attack_type,
        "attack_label": str(
            demo.get("attack_label")
            or ATTACK_LABELS.get(attack_type, attack_type)
        ),
        "result": str(demo.get("result", "")),
        "loss_prevented_usd": demo.get("loss_prevented_usd", 0),
        "finished_at": str(demo.get("finished_at", "")),
        "simulated": True,
    }


def _intel_summary() -> dict[str, Any]:
    """Threat Intel rollup (additive; honest zeros when unavailable)."""
    try:
        from agentshield.threat_lab.threat_intel import (
            get_network_status,
        )

        status = get_network_status()
        return {
            "intel_network_active": bool(
                status.get("intel_network_active")),
            "intel_patterns_applied": int(
                status.get("intel_patterns_applied", 0) or 0),
        }
    except Exception:
        return {"intel_network_active": False,
                "intel_patterns_applied": 0}


def _identity_summary() -> dict[str, Any]:
    """Identity rollup (additive; honest False when unavailable)."""
    try:
        from agentshield.threat_lab.identity import get_identity_status

        status = get_identity_status()
        return {"sso_enabled": bool(status.get("sso_enabled")),
                "2fa_enforced_for_admins": bool(
                    status.get("2fa_enforced_for_admins"))}
    except Exception:
        return {"sso_enabled": False,
                "2fa_enforced_for_admins": False}


def _compliance_summary() -> dict[str, Any]:
    """Compliance rollup (additive; honest label when unverified)."""
    try:
        from agentshield.threat_lab.compliance import (
            get_compliance_summary,
        )

        return get_compliance_summary()
    except Exception:
        return {"frameworks": [], "totals": {},
                "label": "No evidence verified yet"}


def _vuln_summary() -> dict[str, Any]:
    """Vulnerability rollup (additive; counts only, honest empty)."""
    try:
        from agentshield.threat_lab.vulnerability import (
            get_vuln_summary,
        )

        return get_vuln_summary()
    except Exception:
        return {"total": 0, "open": 0, "overdue": 0,
                "critical_open": 0, "last_scan_at": "",
                "label": "No vulnerabilities recorded yet"}


def _proof_status() -> dict[str, Any]:
    """Deployment proof rollup (additive; honest no-proof state)."""
    try:
        from agentshield.threat_lab.deployment_proof import (
            get_proof_status,
        )

        return get_proof_status()
    except Exception:
        return {"status": "No deployment proof yet"}


def get_trust_snapshot(
    audit_source: Callable[[], dict[str, Any] | None] | None = None,
    demo_source: Callable[[], dict[str, Any] | None] | None = None,
    test_stats_source: Callable[[], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build the Trust Snapshot from real local data (full fields).

    Sources default to the real readers; tests inject fakes to prove
    nothing is hardcoded.
    """
    audit = (audit_source or read_last_audit)()
    demo = (demo_source or read_last_demo)()
    stats = (test_stats_source or get_test_stats)()
    intel = _intel_summary()
    identity = _identity_summary()
    compliance = _compliance_summary()
    vulns = _vuln_summary()
    proof = _proof_status()
    return {
        "protection_status": derive_protection_status(audit, demo),
        "last_audit": _audit_summary(audit),
        "last_demo": _demo_summary(demo),
        "tests": dict(stats),
        "protections": [dict(p) for p in PROTECTIONS],
        "data_handling": list(DATA_HANDLING),
        "compliance_summary": compliance,
        "vuln_summary": vulns,
        "deployment_proof_status": str(proof.get("status") or ""),
        "identity_status": identity,
        "intel_network_active": intel["intel_network_active"],
        "intel_patterns_applied": intel["intel_patterns_applied"],
        "responsible_disclosure": get_disclosure_contact(),
        "generated_at": time.strftime(
            "%Y-%m-%dT%H:%M:%S+00:00", time.gmtime()
        ),
    }


def _public_snapshot(
    snapshot_id: str, published_at: str, full: dict[str, Any]
) -> dict[str, Any]:
    """Build the public-safe snapshot (explicit allow-list).

    Only scalar summary fields cross this boundary: no secrets, no
    internal paths, no raw prompts, no detector internals, no admin ids.
    """
    audit = full.get("last_audit") or {}
    demo = full.get("last_demo") or {}
    tests = full.get("tests") or {}
    disclosure = full.get("responsible_disclosure") or {}
    return {
        "snapshot_id": snapshot_id,
        "published_at": published_at,
        "protection_status": str(full.get("protection_status", "")),
        "last_audit": {
            "ran": bool(audit.get("ran", False)),
            "finished_at": str(audit.get("finished_at", "")),
            "score": audit.get("score"),
            "level": str(audit.get("level") or ""),
            "fail_count": audit.get("fail_count", 0),
            "blocked_count": audit.get("blocked_count", 0),
        },
        "last_demo": {
            "ran": bool(demo.get("ran", False)),
            "attack_label": str(demo.get("attack_label", "")),
            "result": str(demo.get("result", "")),
            "loss_prevented_usd": demo.get("loss_prevented_usd", 0),
            "finished_at": str(demo.get("finished_at", "")),
            "simulated": True,
        },
        "tests_collected": tests.get("tests_collected"),
        "protections": [
            {
                "label": str(p.get("label", "")),
                "description": str(p.get("description", "")),
            }
            for p in (full.get("protections") or [])
            if isinstance(p, dict)
        ],
        "data_handling": [
            str(line) for line in (full.get("data_handling") or [])
        ],
        "responsible_disclosure": {
            "email": str(disclosure.get("email", "")),
            "promise": str(disclosure.get("promise", "")),
        },
        "compliance_summary": {
            "totals": dict(
                (full.get("compliance_summary") or {}).get(
                    "totals", {}) or {}),
            "label": str(
                (full.get("compliance_summary") or {}).get(
                    "label", "") or ""),
        },
        "deployment_proof_status": str(
            full.get("deployment_proof_status", "") or ""),
        "vuln_summary": {
            "open": int(
                (full.get("vuln_summary") or {}).get("open", 0) or 0),
            "overdue": int(
                (full.get("vuln_summary") or {}).get("overdue", 0)
                or 0),
            "last_scan_at": str(
                (full.get("vuln_summary") or {}).get(
                    "last_scan_at", "") or ""),
            "label": str(
                (full.get("vuln_summary") or {}).get("label", "")
                or ""),
        },
        "identity_status": {
            "sso_enabled": bool(
                (full.get("identity_status") or {}).get(
                    "sso_enabled", False)),
            "2fa_enforced_for_admins": bool(
                (full.get("identity_status") or {}).get(
                    "2fa_enforced_for_admins", False)),
        },
        "intel_network_active": bool(
            full.get("intel_network_active", False)),
        "intel_patterns_applied": int(
            full.get("intel_patterns_applied", 0) or 0),
        "simulated_demo_only": True,
    }


def publish_snapshot(admin_id: str) -> dict[str, Any]:
    """Publish a shareable read-only snapshot (admin-only by caller).

    The caller MUST have verified the admin via the app auth guard;
    this engine only requires a non-blank admin id for the audit
    record (kept internal, never published). Returns the PUBLIC-safe
    snapshot with snapshot_id + published_at.

    Raises:
        ValueError: When admin_id is blank.
    """
    if not str(admin_id or "").strip():
        raise ValueError("publish_snapshot needs a non-blank admin_id.")
    full = get_trust_snapshot()
    snapshot_id = f"trust-{uuid.uuid4().hex[:12]}"
    published_at = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
    _PUBLISHED[snapshot_id] = {
        "published_at": published_at,
        "published_by_admin": str(admin_id),
        "snapshot": full,
    }
    _write_json_file(PUBLISHED_PATH, _PUBLISHED)
    logger.info("Trust snapshot %s published.", snapshot_id)
    return _public_snapshot(snapshot_id, published_at, full)


def get_public_trust_snapshot(snapshot_id: str) -> dict[str, Any] | None:
    """Return the public-safe snapshot, or None when unknown."""
    record = _PUBLISHED.get(str(snapshot_id or ""))
    if record is None:
        stored = _read_json_file(PUBLISHED_PATH) or {}
        record = stored.get(str(snapshot_id or ""))
        if isinstance(record, dict):
            _PUBLISHED[str(snapshot_id)] = record
        else:
            return None
    return _public_snapshot(
        str(snapshot_id), str(record.get("published_at", "")),
        record.get("snapshot") or {},
    )


def reset_published() -> None:
    """Clear in-memory published snapshots (tests only)."""
    _PUBLISHED.clear()


__all__ = [
    "DATA_HANDLING",
    "DISCLOSURE_EMAIL_ENV",
    "DISCLOSURE_PROMISE",
    "LAST_AUDIT_PATH",
    "LAST_DEMO_PATH",
    "PROTECTIONS",
    "PUBLISHED_PATH",
    "STATUS_ATTENTION",
    "STATUS_PROTECTED",
    "STATUS_UNKNOWN",
    "TRUST_DATA_DIR",
    "derive_protection_status",
    "get_disclosure_contact",
    "get_public_trust_snapshot",
    "get_test_stats",
    "get_trust_snapshot",
    "publish_snapshot",
    "read_last_audit",
    "read_last_demo",
    "record_demo_result",
    "reset_demo_record",
    "reset_published",
    "reset_test_stats_cache",
]
