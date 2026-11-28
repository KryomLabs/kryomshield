"""Append-only audit log for Threat Lab scans, fixes, and re-tests (P0 fix).

Every audit writes ``audit_log.jsonl`` into its output directory: one JSON
object per line with who/when/what plus a sha256 hash chain
(``prev_hash`` -> ``event_hash``), so deletion or reordering is
detectable via :func:`verify_chain`. The log is append-only by
convention: this module only ever appends; it never edits or deletes.

Baseline ``/scans`` already persist to SQLite (``scans`` + ``audit_log``
tables); this file covers the Threat Lab path, which previously left no
tamper-evident trail of who ran what.
"""

from __future__ import annotations

import hashlib
import json
import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

logger = logging.getLogger("agentshield.threat_lab.audit_log")

#: Log filename written inside every audit output directory.
AUDIT_LOG_FILENAME: str = "audit_log.jsonl"

#: Genesis hash chaining the first event of a fresh log.
GENESIS_HASH: str = "0" * 64


def _event_hash(
    seq: int, ts: str, actor: str, action: str, details: Any, prev_hash: str
) -> str:
    """Return the sha256 chain hash for one event."""
    canonical = json.dumps(
        {
            "seq": seq,
            "ts": ts,
            "actor": str(actor),
            "action": str(action),
            "details": details,
            "prev_hash": str(prev_hash),
        },
        sort_keys=True,
        ensure_ascii=False,
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _log_path(output_dir: str | Path) -> Path:
    path = Path(str(output_dir))
    path.mkdir(parents=True, exist_ok=True)
    return path / AUDIT_LOG_FILENAME


def read_events(output_dir: str | Path) -> list[dict[str, Any]]:
    """Return all logged events (empty list when no log exists)."""
    path = _log_path(output_dir)
    if not path.is_file():
        return []
    events = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            events.append(json.loads(line))
    return events


def append_event(
    output_dir: str | Path,
    *,
    actor: str,
    action: str,
    details: Any = None,
) -> dict[str, Any]:
    """Append one who/when/what event; return the stored record.

    Args:
        output_dir: Audit output directory receiving ``audit_log.jsonl``.
        actor: Who ran it (twin id, operator label, or job id).
        action: What happened (``audit.started``, ``fix.generated``,
            ``retest.completed``, ``audit.finished``, ...).
        details: JSON-able what (counts, ids, scores — never secrets).

    Raises:
        ValueError: For a blank actor or action.
    """
    if not str(actor or "").strip():
        raise ValueError("actor must be non-blank.")
    if not str(action or "").strip():
        raise ValueError("action must be non-blank.")
    path = _log_path(output_dir)
    existing = read_events(output_dir)
    seq = len(existing) + 1
    prev_hash = existing[-1]["event_hash"] if existing else GENESIS_HASH
    ts = datetime.now(UTC).isoformat()
    event = {
        "seq": seq,
        "ts": ts,
        "actor": str(actor),
        "action": str(action),
        "details": details,
        "prev_hash": prev_hash,
    }
    event["event_hash"] = _event_hash(
        seq, ts, event["actor"], event["action"], details, prev_hash
    )
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(event, ensure_ascii=False, default=str) + "\n")
    logger.debug("Audit log %s: #%d %s by %s.", path, seq, action, actor)
    return event


def verify_chain(output_dir: str | Path) -> bool:
    """Return True when the log chain is intact (hashes + linkage)."""
    events = read_events(output_dir)
    prev_hash = GENESIS_HASH
    for position, event in enumerate(events, start=1):
        if event.get("seq") != position:
            return False
        if event.get("prev_hash") != prev_hash:
            return False
        recomputed = _event_hash(
            event.get("seq", 0),
            str(event.get("ts", "")),
            str(event.get("actor", "")),
            str(event.get("action", "")),
            event.get("details"),
            str(event.get("prev_hash", "")),
        )
        if event.get("event_hash") != recomputed:
            return False
        prev_hash = str(event.get("event_hash", ""))
    return True
