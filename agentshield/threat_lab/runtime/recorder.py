"""Append-only flight recorder for runtime events.

Same tamper-evident hash-chain pattern as the existing
``audit_log.jsonl`` (see :mod:`agentshield.threat_lab.audit_log`):
every record carries its sequence number, timestamp, ``prev_hash``
link, and sha256 ``event_hash`` (aliased as ``hash``), so deletion,
reordering, or editing is detectable via :meth:`FlightRecorder.verify_chain`.

The recorder is append-only by convention: it only ever appends and
never edits or deletes. Only event hashes are persisted alongside the
event envelope — raw tool arguments are never stored (events carry
``args_hash`` only).
"""

from __future__ import annotations

import hashlib
import json
import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agentshield.threat_lab.audit_log import GENESIS_HASH
from agentshield.threat_lab.runtime.event import RuntimeEvent

logger = logging.getLogger("agentshield.threat_lab.runtime.recorder")

#: Default filename when the recorder is pointed at a directory.
FLIGHT_LOG_FILENAME: str = "flight_recorder.jsonl"


def _record_hash(
    seq: int, ts: str, event: dict[str, Any], prev_hash: str
) -> str:
    """Return the sha256 chain hash for one flight record."""
    canonical = json.dumps(
        {
            "seq": seq,
            "ts": ts,
            "event": event,
            "prev_hash": str(prev_hash),
        },
        sort_keys=True,
        ensure_ascii=False,
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class FlightRecorder:
    """Append-only JSONL flight recorder with a sha256 hash chain.

    Args:
        log_file: Path of the JSONL file to append to. Parent
            directories are created. When a directory is given, the
            log is written to ``<dir>/flight_recorder.jsonl``.
    """

    def __init__(self, log_file: str | Path) -> None:
        path = Path(str(log_file))
        if path.suffix == "" and (path.is_dir() or not path.name.endswith(".jsonl")):
            path = path / FLIGHT_LOG_FILENAME
        path.parent.mkdir(parents=True, exist_ok=True)
        self._path = path

    @property
    def path(self) -> Path:
        """Return the backing JSONL file path."""
        return self._path

    def record(self, event: RuntimeEvent) -> dict[str, Any]:
        """Append ``event`` to the chain; return the stored record.

        The record includes ``seq``, ``ts``/``timestamp``, the event
        envelope, ``prev_hash``, and the sha256 ``event_hash``
        (aliased as ``hash``).

        Raises:
            TypeError: When ``event`` is not a :class:`RuntimeEvent`.
            PermissionError: When ``event.twin_id`` is blank
                (twin-only enforcement).
        """
        if not isinstance(event, RuntimeEvent):
            raise TypeError(
                "record() needs a RuntimeEvent, got "
                f"{type(event).__name__}."
            )
        if not str(getattr(event, "twin_id", "") or "").strip():
            raise PermissionError(
                "FlightRecorder is twin-only: event.twin_id is missing. "
                "Nothing was recorded."
            )
        existing = self.get_all()
        seq = len(existing) + 1
        prev_hash = existing[-1]["event_hash"] if existing else GENESIS_HASH
        ts = datetime.now(UTC).isoformat()
        payload = event.to_dict()
        record: dict[str, Any] = {
            "seq": seq,
            "ts": ts,
            "timestamp": ts,
            "twin_id": event.twin_id,
            "event_id": event.event_id,
            "event": payload,
            "prev_hash": prev_hash,
        }
        digest = _record_hash(seq, ts, payload, prev_hash)
        record["event_hash"] = digest
        record["hash"] = digest
        with self._path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
        logger.debug(
            "Flight recorder %s: #%d event %s (twin %s).",
            self._path,
            seq,
            event.event_id,
            event.twin_id,
        )
        return record

    def get_all(self) -> list[dict[str, Any]]:
        """Return all recorded records (``[]`` when no log exists)."""
        if not self._path.is_file():
            return []
        records = []
        for line in self._path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line:
                records.append(json.loads(line))
        return records

    def verify_chain(self) -> bool:
        """Return True when the chain is intact (hashes + linkage).

        Any corrupt line, resequence, broken link, or edited payload
        fails verification (False) instead of raising.
        """
        try:
            records = self.get_all()
        except (OSError, ValueError):
            return False
        prev_hash = GENESIS_HASH
        for position, record in enumerate(records, start=1):
            try:
                if not isinstance(record, dict):
                    return False
                if record.get("seq") != position:
                    return False
                if record.get("prev_hash") != prev_hash:
                    return False
                payload = record.get("event")
                if not isinstance(payload, dict):
                    return False
                recomputed = _record_hash(
                    int(record.get("seq", 0)),
                    str(record.get("ts", "")),
                    payload,
                    str(record.get("prev_hash", "")),
                )
                if record.get("event_hash") != recomputed:
                    return False
                if record.get("hash", recomputed) != recomputed:
                    return False
                prev_hash = str(record.get("event_hash", ""))
            except (TypeError, ValueError):
                return False
        return True
