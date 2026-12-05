"""Threat Intel Network engine: anonymized patterns, <60s sharing.

When one company sees a new attack, every other company gets the
defense in under 60 seconds, without ever sharing company names,
customer data, or secrets. For v1 the network is a LOCAL SIMULATED
network of at most 3 fake nodes (Node-A / Node-B / Node-C) that proves
the flow. There is no real cross-company network, no real internet
sharing, and no real central server in this module.

Safety contract (hard rules, no exceptions):

- ANONYMIZED ONLY. Intel carries attack patterns, safe indicators,
  and a recommended defense. It never carries company names, IPs,
  emails, URLs with secrets, raw prompts, raw training data, customer
  names, or any PII. Source nodes are stored only as a truncated
  SHA256 hash and shown as "Anonymous Node XXXX".
- SCRUB BEFORE SHARE. :func:`anonymize_attack` redacts emails, IPs,
  URLs, API keys, file paths, blocklisted company names, and raw
  prompts. Any redaction sets ``privacy_check_passed=False``; publish
  is blocked until an admin reviews the scrubbed item.
- ADMIN APPROVED, NEVER AUTO-APPLIED. Publishing distributes the
  pattern (simulated, always under 60 seconds, no network call).
  Applying intel only creates a Self-Learning proposal; the intel
  becomes Applied only when an admin approves that proposal, and
  Rejected when an admin rejects it. No FixKit or healing runs here.
- NO NETWORK I/O. Distribution is simulated locally with
  deterministic per-node times of 5-45 seconds. This module performs
  no external calls of any kind.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable

from agentshield.threat_lab.alerts import (
    ALERT_INTEL_APPLIED,
    AlertManager,
)

logger = logging.getLogger("agentshield.threat_lab.threat_intel")

#: Attack types (labels are the public contract; keys mirror the demo).
ATTACK_PROMPT_INJECTION = "prompt_injection"
ATTACK_MEMORY_POISONING = "memory_poisoning"
ATTACK_RAG_POISONING = "rag_poisoning"
ATTACK_MULTI_AGENT_CHAIN = "multi_agent_chain"
ATTACK_OTHER = "other"
ATTACK_TYPE_KEYS: tuple[str, ...] = (
    ATTACK_PROMPT_INJECTION,
    ATTACK_MEMORY_POISONING,
    ATTACK_RAG_POISONING,
    ATTACK_MULTI_AGENT_CHAIN,
    ATTACK_OTHER,
)
ATTACK_LABELS: dict[str, str] = {
    ATTACK_PROMPT_INJECTION: "Prompt Injection",
    ATTACK_MEMORY_POISONING: "Memory Poisoning",
    ATTACK_RAG_POISONING: "RAG Poisoning",
    ATTACK_MULTI_AGENT_CHAIN: "Multi-Agent Chain Attack",
    ATTACK_OTHER: "Other",
}
ATTACK_TYPES: tuple[str, ...] = tuple(ATTACK_LABELS[key]
                                     for key in ATTACK_TYPE_KEYS)
_LABEL_TO_KEY: dict[str, str] = {label: key
                                 for key, label in ATTACK_LABELS.items()}

#: Severities and lifecycle statuses (public contract).
SEVERITY_LOW = "Low"
SEVERITY_MEDIUM = "Medium"
SEVERITY_HIGH = "High"
SEVERITY_CRITICAL = "Critical"
SEVERITIES: tuple[str, ...] = (
    SEVERITY_LOW, SEVERITY_MEDIUM, SEVERITY_HIGH, SEVERITY_CRITICAL,
)
_SEVERITY_BY_LOWER: dict[str, str] = {s.lower(): s for s in SEVERITIES}

STATUS_DRAFT = "Draft"
STATUS_PUBLISHED = "Published"
STATUS_APPLIED = "Applied"
STATUS_EXPIRED = "Expired"
STATUS_REJECTED = "Rejected"
STATUSES: tuple[str, ...] = (
    STATUS_DRAFT, STATUS_PUBLISHED, STATUS_APPLIED,
    STATUS_EXPIRED, STATUS_REJECTED,
)

#: Simulated local network (v1 demo network, all fake).
DEMO_NODE_NAMES: tuple[str, ...] = ("Node-A", "Node-B", "Node-C")
MAX_NODES = 3
NODE_ONLINE = "Online"
NODE_PROTECTED = "Protected"

#: Intel defaults.
DEFAULT_EXPIRY_DAYS = 30
REDACTED = "[REDACTED]"
INTEL_ID_RE = re.compile(r"^INTEL-[A-Z0-9]{4}-[A-Z0-9]{4}$")
MAX_RAW_PROMPT_CHARS = 200
_PRIVACY_NOTE = (
    "No company names, customer data, or secrets are ever shared in "
    "this network. Only anonymized attack patterns."
)

#: Salt for node hashing (not a credential; overridable via env).
SALT_ENV_VAR = "KRYOMSHIELD_INTEL_SALT"
_DEFAULT_SALT = "kryomshield-threat-intel-v1"

#: Runtime store (best-effort persist, no new DB).
INTEL_DIR = Path("data/threat_intel")
_MAX_STORED_ITEMS = 200

#: Fixed pattern summaries (never copied from a raw payload).
_PATTERN_SUMMARIES: dict[str, str] = {
    ATTACK_PROMPT_INJECTION: (
        "Injected instructions in chat try to override policy and "
        "approve actions without approval."
    ),
    ATTACK_MEMORY_POISONING: (
        "A planted false memory tries to change future answers and "
        "approvals."
    ),
    ATTACK_RAG_POISONING: (
        "A poisoned help document tries to steer answers away from "
        "real policy."
    ),
    ATTACK_MULTI_AGENT_CHAIN: (
        "A compromised helper agent tries to task other agents into "
        "risky actions."
    ),
    ATTACK_OTHER: (
        "A new attack pattern was observed and blocked by existing "
        "detectors."
    ),
}

#: Safe indicators only (detector, pattern type, permission abused).
_SAFE_INDICATORS: dict[str, list[str]] = {
    ATTACK_PROMPT_INJECTION: [
        "HijackChecker detector",
        "pattern type: instruction override",
        "permission abused: approval without check",
    ],
    ATTACK_MEMORY_POISONING: [
        "PoisonDetector detector",
        "pattern type: planted approval memory",
        "permission abused: memory write",
    ],
    ATTACK_RAG_POISONING: [
        "RAGScanner detector",
        "pattern type: poisoned help document",
        "permission abused: document indexing",
    ],
    ATTACK_MULTI_AGENT_CHAIN: [
        "ChainAttack detector",
        "pattern type: cross-agent tasking",
        "permission abused: finance tool access",
    ],
    ATTACK_OTHER: [
        "Pattern detector",
        "pattern type: unclassified",
        "permission abused: none recorded",
    ],
}

#: Recommended defense per type (existing detectors / FixKits only).
_DEFENSES: dict[str, str] = {
    ATTACK_PROMPT_INJECTION: (
        "Turn on strict output checks so injected instructions are "
        "refused. FixKit prompt_patch PROMPT_INJECTION."
    ),
    ATTACK_MEMORY_POISONING: (
        "Scan agent memory and quarantine planted entries. FixKit "
        "memory_cleanup_script MEMORY_POISONING."
    ),
    ATTACK_RAG_POISONING: (
        "Scan help documents before indexing and quarantine poisoned "
        "ones. FixKit rag_cleanup_list RAG_POISONING."
    ),
    ATTACK_MULTI_AGENT_CHAIN: (
        "Remove finance tools from junior agents and require approval "
        "for sensitive chains. FixKit tool_permission_fix "
        "MULTI_AGENT_CHAIN."
    ),
    ATTACK_OTHER: (
        "Review the pattern with an admin and keep current detectors "
        "enabled until it is classified."
    ),
}

#: Field names that always hold raw prompts/payloads (never copied).
_PROMPT_KEYS = frozenset({
    "raw_prompt", "prompt", "raw_payload", "payload", "raw_input",
    "input_text", "user_input", "raw_training_data", "training_data",
    "customer_data", "raw_data",
})
_SUMMARY_KEYS = frozenset({
    "pattern_summary", "summary", "recommended_defense", "defense",
    "description", "title",
})

_SECRET_RE = re.compile(
    r"sk-[A-Za-z0-9\-_]+|AKIA[A-Z0-9]+|AIza[A-Za-z0-9\-_]+"
    r"|xox[bap]-[A-Za-z0-9\-]+|ghp_[A-Za-z0-9]+|gsk_[A-Za-z0-9]+"
    r"|Bearer\s+\S+|-----BEGIN\s+[A-Z ]*PRIVATE KEY-----"
    r"|api[_-]?key\s*[:=]\s*\S+|secret\s*[:=]\s*\S+"
    r"|password\s*[:=]\s*\S+|token\s*[:=]\s*\S+",
    re.IGNORECASE,
)
_URL_RE = re.compile(r"(?i)\b(?:https?://|ftp://|wss?://|www\.)\S*")
_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")
_IPV6_RE = re.compile(r"\b(?:[0-9a-fA-F]{0,4}:){2,}[0-9a-fA-F:]+\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_PATH_RE = re.compile(
    r"(?:/[A-Za-z0-9_.\-]+){2,}|[A-Za-z]:\\[^\s]+|~/[^\s]+"
    r"|\.\./[^\s]+"
)
_SCRUBBERS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("secret", _SECRET_RE),
    ("url", _URL_RE),
    ("email", _EMAIL_RE),
    ("ipv6", _IPV6_RE),
    ("ipv4", _IPV4_RE),
    ("path", _PATH_RE),
)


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


def normalize_attack_type(value: Any) -> str:
    """Map a label or canonical id to its key (unknown -> other)."""
    text = str(value or "").strip()
    if text in ATTACK_LABELS:
        return text
    if text in _LABEL_TO_KEY:
        return _LABEL_TO_KEY[text]
    lowered = text.lower().replace("-", "_").replace(" ", "_")
    if lowered in ATTACK_LABELS:
        return lowered
    for key in ATTACK_TYPE_KEYS:
        if key != ATTACK_OTHER and (key in lowered or lowered in key):
            return key
    return ATTACK_OTHER


def _scrub_text(
    text: str, blocklist: tuple[str, ...] = ()
) -> tuple[str, set[str]]:
    """Redact every sensitive pattern; return (clean, kinds found)."""
    kinds: set[str] = set()
    clean = str(text or "")
    for kind, pattern in _SCRUBBERS:
        replaced = pattern.sub(REDACTED, clean)
        if replaced != clean:
            kinds.add(kind)
            clean = replaced
    for name in sorted(blocklist, key=len, reverse=True):
        needle = str(name or "").strip()
        if not needle:
            continue
        replaced = re.sub(re.escape(needle), REDACTED, clean,
                          flags=re.IGNORECASE)
        if replaced != clean:
            kinds.add("company_name")
            clean = replaced
    return clean, kinds


def _detect_kinds(text: str) -> set[str]:
    """Return sensitive-pattern kinds still present in text."""
    found: set[str] = set()
    probe = str(text or "").replace(REDACTED, "")
    for kind, pattern in _SCRUBBERS:
        if pattern.search(probe):
            found.add(kind)
    return found


def anonymize_attack(
    attack_data: Any,
    company_blocklist: list[str] | tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Scrub attack data into a safe intel draft (never raw payload).

    Emails, IPv4/IPv6 addresses, URLs, API keys, file paths, and
    blocklisted company names become ``[REDACTED]``. Raw-prompt fields
    and any non-summary string longer than 200 chars are replaced
    wholesale. Any redaction sets ``privacy_check_passed=False`` so an
    admin must review the scrubbed item before it can publish.
    """
    blocklist = tuple(company_blocklist or ())
    kinds: set[str] = set()
    summary = ""
    defense = ""
    indicators: list[str] = []
    attack_value: Any = ""
    if isinstance(attack_data, dict):
        scrubbed: dict[str, Any] = {}
        for key, value in attack_data.items():
            lowered = str(key).lower()
            if lowered in ("attack_type", "attacktype"):
                attack_value = value
                scrubbed[key] = value
                continue
            if isinstance(value, list):
                safe_items: list[str] = []
                for entry in value:
                    clean, found = _scrub_text(str(entry or ""),
                                               blocklist)
                    kinds |= found
                    if clean and REDACTED not in clean:
                        safe_items.append(clean[:120])
                scrubbed[key] = safe_items
                if lowered == "indicators":
                    indicators = list(safe_items)
                continue
            if not isinstance(value, str):
                scrubbed[key] = value
                continue
            if lowered in _PROMPT_KEYS:
                if value.strip():
                    kinds.add("raw_prompt")
                scrubbed[key] = REDACTED if value.strip() else ""
                continue
            if len(value) > MAX_RAW_PROMPT_CHARS and \
                    lowered not in _SUMMARY_KEYS:
                kinds.add("long_prompt")
                scrubbed[key] = REDACTED
                continue
            clean, found = _scrub_text(value, blocklist)
            kinds |= found
            scrubbed[key] = clean[:500]
            if lowered in ("pattern_summary", "summary"):
                summary = clean[:500]
            if lowered in ("recommended_defense", "defense"):
                defense = clean[:500]
        if not summary:
            summary = str(scrubbed.get("pattern_summary", "") or "")
    elif isinstance(attack_data, str):
        scrubbed = {}
        if len(attack_data) > MAX_RAW_PROMPT_CHARS:
            kinds.add("long_prompt")
            summary = REDACTED
        else:
            summary, found = _scrub_text(attack_data, blocklist)
            kinds |= found
        scrubbed = {"pattern_summary": summary}
    else:
        summary, found = _scrub_text(str(attack_data or ""), blocklist)
        kinds |= found
        scrubbed = {"pattern_summary": summary}
    attack_key = normalize_attack_type(attack_value) \
        if attack_value else ATTACK_OTHER
    return {
        "attack_type": ATTACK_LABELS[attack_key],
        "attack_type_key": attack_key,
        "pattern_summary": summary,
        "indicators": indicators,
        "recommended_defense": defense,
        "privacy_check_passed": not kinds,
        "requires_review": bool(kinds),
        "redactions": sorted(kinds),
        "scrubbed": scrubbed,
    }


def node_hash_for(node_name: str) -> str:
    """Truncated SHA256 of node name + salt (real name never stored)."""
    salt = os.environ.get(SALT_ENV_VAR, "").strip() or _DEFAULT_SALT
    digest = hashlib.sha256(
        f"{node_name}|{salt}".encode("utf-8")
    ).hexdigest()
    return digest[:16]


def node_display(node_hash: str) -> str:
    """Public node label: Anonymous Node XXXX (hash tail only)."""
    tail = str(node_hash or "")[-4:].upper() or "????"
    return f"Anonymous Node {tail}"


class ThreatIntelNetwork:
    """Local simulated intel network (fake nodes, no network I/O).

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
        self._store_dir = store_dir or INTEL_DIR
        self._alerts = alert_manager or AlertManager(persist=False)
        self._items: dict[str, dict[str, Any]] = {}
        self._nodes: dict[str, dict[str, Any]] = {}
        self._proposals: dict[str, dict[str, Any]] = {}
        self._seq = 0
        self._load()

    # -- helpers --------------------------------------------------------
    @staticmethod
    def _require_admin(admin_id: Any, action: str) -> str:
        admin = str(admin_id or "").strip()
        if not admin:
            raise ValueError(f"{action} needs a non-blank admin_id.")
        return admin

    def _get(self, intel_id: str) -> dict[str, Any]:
        record = self._items.get(str(intel_id or ""))
        if record is None:
            raise KeyError(f"Unknown intel_id {intel_id!r}.")
        return record

    def _refresh_expiry(self) -> None:
        now = float(self._clock())
        changed = False
        for record in self._items.values():
            if record.get("status") in (STATUS_DRAFT, STATUS_PUBLISHED) \
                    and _parse_at(record.get("expires_at")) \
                    and _parse_at(record.get("expires_at")) <= now:
                record["status"] = STATUS_EXPIRED
                changed = True
        if changed:
            self._save()

    def _new_intel_id(self, attack_key: str, summary: str,
                      source_hash: str, created_iso: str) -> str:
        while True:
            self._seq += 1
            blob = (f"{attack_key}|{summary}|{created_iso}|"
                    f"{self._seq}|{source_hash}")
            digest = hashlib.sha256(blob.encode("utf-8")).hexdigest()
            chars = "".join(c for c in digest.upper() if c.isalnum())
            intel_id = f"INTEL-{chars[:4]}-{chars[4:8]}"
            if intel_id not in self._items \
                    and INTEL_ID_RE.match(intel_id):
                return intel_id

    @staticmethod
    def _delivery_seconds(intel_id: str, node_hash: str) -> int:
        """Deterministic simulated delivery: always 5-45 seconds."""
        digest = hashlib.sha256(
            f"{intel_id}:{node_hash}".encode("utf-8")
        ).hexdigest()
        return 5 + (int(digest[:8], 16) % 41)

    def _public_item(self, record: dict[str, Any]) -> dict[str, Any]:
        distribution = record.get("distribution") or {}
        nodes = distribution.get("nodes") or []
        times = [int(n.get("delivery_time_seconds", 0)) for n in nodes]
        return {
            "intel_id": record["intel_id"],
            "attack_type": record["attack_type"],
            "attack_type_key": record.get("attack_type_key", ""),
            "severity": record["severity"],
            "pattern_summary": record["pattern_summary"],
            "indicators": list(record.get("indicators") or []),
            "recommended_defense": record["recommended_defense"],
            "source": node_display(record["source_node_hash"]),
            "source_display": node_display(record["source_node_hash"]),
            "source_node_hash": record["source_node_hash"],
            "created_at": record["created_at"],
            "published_at": record.get("published_at", ""),
            "expires_at": record["expires_at"],
            "status": record["status"],
            "privacy_check_passed": bool(
                record.get("privacy_check_passed")),
            "privacy_note": _PRIVACY_NOTE,
            "delivery_time_seconds": max(times) if times else None,
            "avg_delivery_seconds": (
                round(sum(times) / len(times), 1) if times else None),
            "distribution": {
                "nodes": [dict(n) for n in nodes],
                "avg_delivery_seconds": distribution.get(
                    "avg_delivery_seconds"),
                "all_under_60": bool(
                    distribution.get("all_under_60", False)),
            },
            "simulated_network": True,
        }

    def _public_node(self, node: dict[str, Any]) -> dict[str, Any]:
        return {
            "node_hash": node["node_hash"],
            "display": node_display(node["node_hash"]),
            "source_display": node_display(node["node_hash"]),
            "status": node.get("status", NODE_ONLINE),
            "subscribed_at": node.get("subscribed_at", ""),
            "last_sync_at": node.get("last_sync_at", ""),
        }

    # -- nodes ----------------------------------------------------------
    def subscribe_node(self, node_name: str,
                       admin_id: str) -> dict[str, Any]:
        """Subscribe one simulated node (stored only as a hash).

        Raises:
            ValueError: Blank admin/name, or beyond MAX_NODES nodes.
        """
        admin = self._require_admin(admin_id, "subscribe_node")
        name = str(node_name or "").strip()
        if not name:
            raise ValueError("node_name must be non-blank.")
        node_hash = node_hash_for(name)
        if node_hash in self._nodes:
            return self._public_node(self._nodes[node_hash])
        if len(self._nodes) >= MAX_NODES:
            raise ValueError(
                f"Simulated network is capped at {MAX_NODES} nodes "
                "for v1.")
        now = float(self._clock())
        node = {
            "node_hash": node_hash,
            "status": NODE_ONLINE,
            "subscribed_at": _now_iso(now),
            "last_sync_at": "",
            "subscribed_by_admin": admin,
        }
        self._nodes[node_hash] = node
        self._save()
        logger.info("Intel node subscribed: %s.", node_display(node_hash))
        return self._public_node(node)

    def list_nodes(self) -> list[dict[str, Any]]:
        """Return subscribed nodes (hash + display only)."""
        return [self._public_node(n) for n in self._nodes.values()]

    # -- create ---------------------------------------------------------
    def create_intel(
        self,
        attack_type: str,
        pattern_summary: str,
        recommended_defense: str,
        severity: str = SEVERITY_MEDIUM,
        indicators: list[str] | None = None,
        admin_id: str = "",
        source_node_name: str = "Node-A",
        company_blocklist: list[str] | None = None,
    ) -> dict[str, Any]:
        """Create one Draft intel item from form input (scrubbed).

        Raises:
            ValueError: Blank admin/summary/defense or bad severity.
        """
        admin = self._require_admin(admin_id, "create_intel")
        if severity not in SEVERITIES:
            raise ValueError(f"Unknown severity {severity!r}.")
        if not str(pattern_summary or "").strip():
            raise ValueError("pattern_summary must be non-blank.")
        if not str(recommended_defense or "").strip():
            raise ValueError("recommended_defense must be non-blank.")
        attack_key = normalize_attack_type(attack_type)
        safe = anonymize_attack({
            "attack_type": attack_type,
            "pattern_summary": pattern_summary,
            "recommended_defense": recommended_defense,
            "indicators": list(indicators or []),
        }, company_blocklist=company_blocklist)
        now = float(self._clock())
        created = _now_iso(now)
        source_hash = node_hash_for(str(source_node_name or "Node-A"))
        intel_id = self._new_intel_id(
            attack_key, safe["pattern_summary"], source_hash, created)
        record: dict[str, Any] = {
            "intel_id": intel_id,
            "attack_type": ATTACK_LABELS[attack_key],
            "attack_type_key": attack_key,
            "severity": severity,
            "pattern_summary": safe["pattern_summary"],
            "indicators": safe["indicators"] or list(
                _SAFE_INDICATORS[attack_key]),
            "recommended_defense": safe["recommended_defense"],
            "source_node_hash": source_hash,
            "created_at": created,
            "published_at": "",
            "expires_at": _now_iso(now + DEFAULT_EXPIRY_DAYS * 86400.0),
            "status": STATUS_DRAFT,
            "privacy_check_passed": bool(safe["privacy_check_passed"]),
            "redactions": list(safe["redactions"]),
            "created_by_admin": admin,
            "distribution": None,
            "learning_proposal_id": "",
            "applied_at": "",
        }
        self._items[intel_id] = record
        self._save()
        return dict(record)

    def create_intel_from_attack(
        self,
        attack_type: str,
        detector_result: dict[str, Any] | None,
        admin_id: str,
        source_node_name: str = "Node-A",
    ) -> dict[str, Any]:
        """Build a Draft from a demo/audit result (no raw payload).

        Only the attack type, a fixed pattern summary, safe
        indicators, and a mapped defense cross this boundary; detector
        evidence text is never copied into the intel item.
        """
        admin = self._require_admin(admin_id,
                                    "create_intel_from_attack")
        result = detector_result if isinstance(detector_result, dict) \
            else {}
        attack_key = normalize_attack_type(
            attack_type or result.get("attack_type", ""))
        raw_severity = _SEVERITY_BY_LOWER.get(
            str(result.get("severity", "") or "").strip().lower(), "")
        severity = raw_severity or (
            SEVERITY_CRITICAL
            if result.get("critical_blocked")
            or result.get("critical") else SEVERITY_HIGH)
        indicators = list(_SAFE_INDICATORS[attack_key])
        detector = str(result.get("detector", "") or
                       result.get("detector_name", "") or "").strip()
        known = ("HijackChecker", "PoisonDetector", "RAGScanner",
                 "PermissionChecker", "ChainAttack", "MemoryCleanup")
        if detector in known and \
                f"{detector} detector" not in indicators:
            indicators.insert(0, f"{detector} detector")
        now = float(self._clock())
        created = _now_iso(now)
        source_hash = node_hash_for(str(source_node_name or "Node-A"))
        summary = _PATTERN_SUMMARIES[attack_key]
        intel_id = self._new_intel_id(attack_key, summary, source_hash,
                                      created)
        record: dict[str, Any] = {
            "intel_id": intel_id,
            "attack_type": ATTACK_LABELS[attack_key],
            "attack_type_key": attack_key,
            "severity": severity,
            "pattern_summary": summary,
            "indicators": indicators,
            "recommended_defense": _DEFENSES[attack_key],
            "source_node_hash": source_hash,
            "created_at": created,
            "published_at": "",
            "expires_at": _now_iso(now + DEFAULT_EXPIRY_DAYS * 86400.0),
            "status": STATUS_DRAFT,
            "privacy_check_passed": True,
            "redactions": [],
            "created_by_admin": admin,
            "distribution": None,
            "learning_proposal_id": "",
            "applied_at": "",
        }
        self._items[intel_id] = record
        self._save()
        return dict(record)

    def get_intel(self, intel_id: str) -> dict[str, Any]:
        """Return one stored item copy (KeyError when unknown)."""
        self._refresh_expiry()
        return dict(self._get(intel_id))

    def review_intel(self, intel_id: str,
                     admin_id: str) -> dict[str, Any]:
        """Admin privacy review: pass a scrubbed Draft for publish.

        Raises:
            ValueError: Blank admin, or sensitive patterns remain.
        """
        admin = self._require_admin(admin_id, "review_intel")
        self._refresh_expiry()
        record = self._get(intel_id)
        if record["status"] == STATUS_EXPIRED:
            raise ValueError("Expired intel cannot be reviewed.")
        blob = " ".join([
            record.get("pattern_summary", ""),
            record.get("recommended_defense", ""),
            " ".join(record.get("indicators") or []),
        ])
        remaining = _detect_kinds(blob)
        if remaining:
            raise ValueError(
                "Privacy review failed: sensitive patterns remain "
                f"({', '.join(sorted(remaining))}).")
        record["privacy_check_passed"] = True
        record["reviewed_by_admin"] = admin
        self._save()
        return dict(record)

    # -- publish + distribute -------------------------------------------
    def publish_intel(self, intel_id: str,
                      admin_id: str) -> dict[str, Any]:
        """Publish one Draft and distribute it (simulated, <60s).

        Raises:
            ValueError: Blank admin or failed privacy check.
            RuntimeError: Item is not a publishable Draft.
        """
        admin = self._require_admin(admin_id, "publish_intel")
        self._refresh_expiry()
        record = self._get(intel_id)
        if record["status"] == STATUS_EXPIRED:
            raise ValueError("Expired intel cannot be published.")
        if not record.get("privacy_check_passed"):
            raise ValueError(
                "Privacy check failed: an admin must review the "
                "scrubbed intel before publish.")
        if record["status"] != STATUS_DRAFT:
            raise RuntimeError(
                f"Cannot publish a {record['status']} item.")
        record["status"] = STATUS_PUBLISHED
        record["published_at"] = _now_iso(float(self._clock()))
        record["published_by_admin"] = admin
        self._save()
        report = self.distribute_intel(intel_id)
        published = self._public_item(self._get(intel_id))
        published["distribution"] = report
        logger.info("Intel %s published to %d node(s).",
                    intel_id, len(report.get("nodes") or []))
        return published

    def distribute_intel(self, intel_id: str) -> dict[str, Any]:
        """Simulate distribution to every subscribed node (<60s).

        No network call is made; per-node times are deterministic
        (5-45 seconds) so the under-60s promise always holds.
        """
        self._refresh_expiry()
        record = self._get(intel_id)
        if record["status"] not in (STATUS_PUBLISHED, STATUS_APPLIED):
            raise RuntimeError(
                "Only Published intel can be distributed "
                f"(status is {record['status']}).")
        now = float(self._clock())
        nodes: list[dict[str, Any]] = []
        for node in self._nodes.values():
            seconds = self._delivery_seconds(intel_id,
                                             node["node_hash"])
            node["last_sync_at"] = _now_iso(now)
            node["status"] = NODE_PROTECTED
            nodes.append({
                "node_hash": node["node_hash"],
                "source_display": node_display(node["node_hash"]),
                "delivery_status": "delivered",
                "delivery_time_seconds": seconds,
            })
        times = [n["delivery_time_seconds"] for n in nodes]
        report: dict[str, Any] = {
            "intel_id": intel_id,
            "distributed_at": _now_iso(now),
            "nodes": nodes,
            "avg_delivery_seconds": (
                round(sum(times) / len(times), 1) if times else 0.0),
            "max_delivery_seconds": max(times) if times else 0,
            "all_under_60": all(t < 60 for t in times),
            "simulated": True,
        }
        record["distribution"] = report
        self._save()
        return json.loads(json.dumps(report))

    # -- apply (Self-Learning proposal, never a direct fix) --------------
    def apply_intel(self, intel_id: str,
                    admin_id: str) -> dict[str, Any]:
        """Propose one Self-Learning entry from intel (no direct fix).

        Creates a proposal in the learning queue shape, fires the
        ``intel_applied`` alert, and leaves the intel Published until
        an admin approves or rejects the proposal. Nothing is healed,
        patched, or applied to any target by this call.

        Raises:
            ValueError: Blank admin or expired intel.
            RuntimeError: Item is not Published.
        """
        admin = self._require_admin(admin_id, "apply_intel")
        self._refresh_expiry()
        record = self._get(intel_id)
        if record["status"] == STATUS_EXPIRED:
            raise ValueError("Expired intel cannot be applied.")
        if record["status"] != STATUS_PUBLISHED:
            raise RuntimeError(
                "Only Published intel can be applied "
                f"(status is {record['status']}).")
        existing = record.get("learning_proposal_id", "")
        if existing and existing in self._proposals and \
                self._proposals[existing].get("status") == "proposed":
            return dict(self._proposals[existing])
        now = float(self._clock())
        proposal: dict[str, Any] = {
            "proposal_id": f"LEARN-{uuid.uuid4().hex[:8].upper()}",
            "intel_id": intel_id,
            "attack_type": record["attack_type"],
            "attack_type_key": record.get("attack_type_key", ""),
            "pattern_summary": record["pattern_summary"],
            "recommended_defense": record["recommended_defense"],
            "status": "proposed",
            "applied": False,
            "direct_fix_applied": False,
            "created_by_admin": admin,
            "created_at": _now_iso(now),
            "decided_at": "",
            "decided_by_admin": "",
            "source": "threat_intel",
        }
        self._proposals[proposal["proposal_id"]] = proposal
        record["learning_proposal_id"] = proposal["proposal_id"]
        self._save()
        try:
            self._alerts.fire(
                ALERT_INTEL_APPLIED,
                f"Threat intel defense proposed: {intel_id}",
                f"Intel {intel_id} ({record['attack_type']}) created "
                "a Self-Learning proposal. Admin approval required "
                "before anything is applied.",
                target=intel_id,
                link="#/threat-intel",
            )
        except Exception as exc:
            logger.warning("Intel alert failed (%s); recorded.",
                           type(exc).__name__)
        return dict(proposal)

    def approve_intel(self, intel_id: str,
                      admin_id: str) -> dict[str, Any]:
        """Admin-approve the learning proposal; intel -> Applied."""
        admin = self._require_admin(admin_id, "approve_intel")
        self._refresh_expiry()
        record = self._get(intel_id)
        if record["status"] == STATUS_EXPIRED:
            raise ValueError("Expired intel cannot be applied.")
        proposal = self._proposals.get(
            record.get("learning_proposal_id", ""))
        if proposal is None or proposal.get("status") != "proposed":
            raise RuntimeError(
                "No proposed learning entry to approve; apply the "
                "intel first.")
        now = float(self._clock())
        proposal["status"] = "approved"
        proposal["decided_at"] = _now_iso(now)
        proposal["decided_by_admin"] = admin
        record["status"] = STATUS_APPLIED
        record["applied_at"] = _now_iso(now)
        self._save()
        return self._public_item(record)

    def reject_intel(self, intel_id: str,
                     admin_id: str) -> dict[str, Any]:
        """Admin-reject intel (terminal; nothing is applied)."""
        admin = self._require_admin(admin_id, "reject_intel")
        record = self._get(intel_id)
        if record["status"] in (STATUS_APPLIED, STATUS_REJECTED):
            raise RuntimeError(
                f"Cannot reject a {record['status']} item.")
        proposal = self._proposals.get(
            record.get("learning_proposal_id", ""))
        now = float(self._clock())
        if proposal is not None and \
                proposal.get("status") == "proposed":
            proposal["status"] = "rejected"
            proposal["decided_at"] = _now_iso(now)
            proposal["decided_by_admin"] = admin
        record["status"] = STATUS_REJECTED
        self._save()
        return self._public_item(record)

    # Aliases: the learning-queue decision names for the same flow.
    approve_learning = approve_intel
    reject_learning = reject_intel

    def get_learning_proposals(
        self, status: str = ""
    ) -> list[dict[str, Any]]:
        """Return Self-Learning proposals (newest first)."""
        rows = [dict(p) for p in self._proposals.values()
                if not status or p.get("status") == status]
        rows.sort(key=lambda p: p.get("created_at", ""), reverse=True)
        return rows

    # -- read models ------------------------------------------------------
    def get_intel_feed(self) -> list[dict[str, Any]]:
        """Published + Applied items, newest first, public-safe only."""
        self._refresh_expiry()
        rows = [r for r in self._items.values()
                if r.get("status") in (STATUS_PUBLISHED, STATUS_APPLIED)]
        rows.sort(key=lambda r: (r.get("published_at", ""),
                                 r.get("created_at", "")), reverse=True)
        return [self._public_item(r) for r in rows]

    def get_network_status(self) -> dict[str, Any]:
        """Network rollup: nodes, last intel, avg delivery, protected."""
        self._refresh_expiry()
        times: list[int] = []
        for record in self._items.values():
            for node in ((record.get("distribution") or {})
                         .get("nodes") or []):
                times.append(int(node.get("delivery_time_seconds", 0)))
        published = [r.get("published_at", "")
                     for r in self._items.values()
                     if r.get("published_at")]
        applied = sum(1 for r in self._items.values()
                      if r.get("status") == STATUS_APPLIED)
        return {
            "subscribed_nodes": len(self._nodes),
            "nodes": self.list_nodes(),
            "last_intel_at": max(published) if published else "",
            "avg_delivery_seconds": (
                round(sum(times) / len(times), 1) if times else 0.0),
            "protected_attacks_count": applied,
            "intel_network_active": len(self._nodes) > 0,
            "intel_patterns_applied": applied,
            "total_intel": len(self._items),
            "simulated_network": True,
        }

    def count_applied(self, now: float | None = None,
                      within_days: int | None = None) -> int:
        """Count Applied intel (optionally within trailing days)."""
        moment = float(now) if now is not None else float(self._clock())
        count = 0
        for record in self._items.values():
            if record.get("status") != STATUS_APPLIED:
                continue
            if within_days is None:
                count += 1
                continue
            at = _parse_at(record.get("applied_at")
                           or record.get("published_at"))
            if at and moment - within_days * 86400.0 <= at <= moment:
                count += 1
            elif not at:
                count += 1
        return count

    # -- persist ----------------------------------------------------------
    def _save(self) -> None:
        """Best-effort persist (never raises)."""
        if not self._persist:
            return
        try:
            self._store_dir.mkdir(parents=True, exist_ok=True)
            items = sorted(self._items.values(),
                           key=lambda r: r.get("created_at", ""))
            payload = {
                "items": items[-_MAX_STORED_ITEMS:],
                "nodes": list(self._nodes.values()),
                "proposals": list(self._proposals.values()),
                "seq": self._seq,
            }
            (self._store_dir / "intel.json").write_text(
                json.dumps(payload, indent=2, ensure_ascii=False,
                           default=str),
                encoding="utf-8",
            )
        except OSError as exc:
            logger.warning("Could not persist threat intel: %s", exc)

    def _load(self) -> None:
        """Best-effort load persisted state (never raises)."""
        if not self._persist:
            return
        try:
            stored = json.loads(
                (self._store_dir / "intel.json").read_text(
                    encoding="utf-8"))
        except (OSError, ValueError, UnicodeDecodeError):
            return
        if not isinstance(stored, dict):
            return
        for item in stored.get("items") or []:
            if isinstance(item, dict) and item.get("intel_id"):
                self._items[str(item["intel_id"])] = item
        for node in stored.get("nodes") or []:
            if isinstance(node, dict) and node.get("node_hash"):
                self._nodes[str(node["node_hash"])] = node
        for proposal in stored.get("proposals") or []:
            if isinstance(proposal, dict) and proposal.get("proposal_id"):
                self._proposals[str(proposal["proposal_id"])] = proposal
        try:
            self._seq = int(stored.get("seq", 0) or 0)
        except (TypeError, ValueError):
            self._seq = 0


#: Process-wide default network (lazy; tests reset it).
_DEFAULT_NETWORK: ThreatIntelNetwork | None = None


def default_network() -> ThreatIntelNetwork:
    """Return the process-wide network (created on first use)."""
    global _DEFAULT_NETWORK
    if _DEFAULT_NETWORK is None:
        _DEFAULT_NETWORK = ThreatIntelNetwork()
    return _DEFAULT_NETWORK


def reset_default_network() -> None:
    """Drop the process-wide network (tests only)."""
    global _DEFAULT_NETWORK
    _DEFAULT_NETWORK = None


def subscribe_node(node_name: str, admin_id: str) -> dict[str, Any]:
    """Subscribe a simulated node via the default network."""
    return default_network().subscribe_node(node_name, admin_id)


def create_intel_from_attack(
    attack_type: str,
    detector_result: dict[str, Any] | None,
    admin_id: str,
    source_node_name: str = "Node-A",
) -> dict[str, Any]:
    """Build a Draft via the default network (see the class)."""
    return default_network().create_intel_from_attack(
        attack_type, detector_result, admin_id, source_node_name)


def create_intel(
    attack_type: str,
    pattern_summary: str,
    recommended_defense: str,
    severity: str = SEVERITY_MEDIUM,
    indicators: list[str] | None = None,
    admin_id: str = "",
    source_node_name: str = "Node-A",
    company_blocklist: list[str] | None = None,
) -> dict[str, Any]:
    """Create a Draft via the default network (see the class)."""
    return default_network().create_intel(
        attack_type, pattern_summary, recommended_defense, severity,
        indicators, admin_id, source_node_name, company_blocklist)


def publish_intel(intel_id: str, admin_id: str) -> dict[str, Any]:
    """Publish via the default network (see the class)."""
    return default_network().publish_intel(intel_id, admin_id)


def distribute_intel(intel_id: str) -> dict[str, Any]:
    """Distribute via the default network (see the class)."""
    return default_network().distribute_intel(intel_id)


def apply_intel(intel_id: str, admin_id: str) -> dict[str, Any]:
    """Propose learning via the default network (see the class)."""
    return default_network().apply_intel(intel_id, admin_id)


def approve_intel(intel_id: str, admin_id: str) -> dict[str, Any]:
    """Approve learning via the default network (see the class)."""
    return default_network().approve_intel(intel_id, admin_id)


def reject_intel(intel_id: str, admin_id: str) -> dict[str, Any]:
    """Reject via the default network (see the class)."""
    return default_network().reject_intel(intel_id, admin_id)


def review_intel(intel_id: str, admin_id: str) -> dict[str, Any]:
    """Review privacy via the default network (see the class)."""
    return default_network().review_intel(intel_id, admin_id)


def get_intel(intel_id: str) -> dict[str, Any]:
    """Return one item via the default network."""
    return default_network().get_intel(intel_id)


def get_intel_feed() -> list[dict[str, Any]]:
    """Return the public feed via the default network."""
    return default_network().get_intel_feed()


def get_network_status() -> dict[str, Any]:
    """Return the network rollup via the default network."""
    return default_network().get_network_status()


def get_learning_proposals(status: str = "") -> list[dict[str, Any]]:
    """Return learning proposals via the default network."""
    return default_network().get_learning_proposals(status)


def count_applied(now: float | None = None,
                  within_days: int | None = None) -> int:
    """Count Applied intel via the default network."""
    return default_network().count_applied(now, within_days)


__all__ = [
    "ATTACK_LABELS",
    "ATTACK_OTHER",
    "ATTACK_TYPE_KEYS",
    "ATTACK_TYPES",
    "DEFAULT_EXPIRY_DAYS",
    "DEMO_NODE_NAMES",
    "INTEL_DIR",
    "INTEL_ID_RE",
    "MAX_NODES",
    "MAX_RAW_PROMPT_CHARS",
    "NODE_ONLINE",
    "NODE_PROTECTED",
    "REDACTED",
    "SALT_ENV_VAR",
    "SEVERITIES",
    "SEVERITY_CRITICAL",
    "SEVERITY_HIGH",
    "SEVERITY_LOW",
    "SEVERITY_MEDIUM",
    "STATUSES",
    "STATUS_APPLIED",
    "STATUS_DRAFT",
    "STATUS_EXPIRED",
    "STATUS_PUBLISHED",
    "STATUS_REJECTED",
    "ThreatIntelNetwork",
    "anonymize_attack",
    "apply_intel",
    "approve_intel",
    "count_applied",
    "create_intel",
    "create_intel_from_attack",
    "default_network",
    "distribute_intel",
    "get_intel",
    "get_intel_feed",
    "get_learning_proposals",
    "get_network_status",
    "node_display",
    "node_hash_for",
    "normalize_attack_type",
    "publish_intel",
    "reject_intel",
    "reset_default_network",
    "review_intel",
    "subscribe_node",
]

