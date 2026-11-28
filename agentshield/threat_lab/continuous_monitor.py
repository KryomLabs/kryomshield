"""Continuous monitoring: schedules, scan history, and alerts.

Schedules repeat scans per twin (weekly / monthly / quarterly),
keeps the last 10 scans per twin with a score trend, and raises
alerts when a new FAIL appears or the score drops below 700.
Every recorded scan is appended to the shared hash-chained audit log
(:mod:`agentshield.threat_lab.audit_log`) — never duplicated here.
"""

from __future__ import annotations

import json
import logging
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

from agentshield.threat_lab.audit_log import append_event

logger = logging.getLogger("agentshield.threat_lab.monitor")

#: Supported frequencies mapped to day intervals.
FREQUENCIES: dict[str, int] = {
    "weekly": 7,
    "monthly": 30,
    "quarterly": 91,
}

#: Score floor: anything below raises a critical alert.
SCORE_ALERT_THRESHOLD: int = 700

#: Maximum scans retained per twin.
MAX_HISTORY: int = 10


def _as_date(value: date | datetime | str | None) -> date:
    """Normalize None/now, date, datetime, or ISO string to a date."""
    if value is None:
        return datetime.now(UTC).date()
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    return date.fromisoformat(str(value))


def schedule_scan(
    twin_id: str,
    frequency: str,
    from_date: date | datetime | str | None = None,
) -> dict[str, str]:
    """Return the next scan date for a twin and frequency.

    Args:
        twin_id: Twin to schedule (non-blank).
        frequency: One of ``weekly`` / ``monthly`` / ``quarterly``.
        from_date: Anchor day (defaults to today, UTC).

    Raises:
        ValueError: For a blank twin id or unknown frequency.
    """
    if not str(twin_id or "").strip():
        raise ValueError("twin_id must be non-blank.")
    key = str(frequency or "").strip().lower()
    if key not in FREQUENCIES:
        raise ValueError(
            f"frequency must be one of {sorted(FREQUENCIES)}."
        )
    anchor = _as_date(from_date)
    return {
        "twin_id": str(twin_id),
        "frequency": key,
        "last_scan": anchor.isoformat(),
        "next_scan_date": (
            anchor + timedelta(days=FREQUENCIES[key])
        ).isoformat(),
    }


class ScanHistory:
    """Last-10 scan store per twin, with score trend and audit trail.

    Args:
        store_dir: Optional directory for JSON persistence
            (``history_<twin_id>.json`` per twin). In-memory only
            when None.
    """

    def __init__(self, store_dir: str | Path | None = None) -> None:
        self._store_dir = Path(str(store_dir)) if store_dir else None
        if self._store_dir is not None:
            self._store_dir.mkdir(parents=True, exist_ok=True)
        self._entries: dict[str, list[dict[str, Any]]] = {}

    def _history_path(self, twin_id: str) -> Path | None:
        if self._store_dir is None:
            return None
        safe = "".join(
            ch if ch.isalnum() or ch in ("-", "_") else "_"
            for ch in str(twin_id)
        )
        return self._store_dir / f"history_{safe}.json"

    def _load(self, twin_id: str) -> list[dict[str, Any]]:
        if twin_id in self._entries:
            return self._entries[twin_id]
        path = self._history_path(twin_id)
        entries: list[dict[str, Any]] = []
        if path is not None and path.is_file():
            try:
                loaded = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(loaded, list):
                    entries = [item for item in loaded if isinstance(item, dict)]
            except (ValueError, OSError):
                entries = []
        self._entries[twin_id] = entries[-MAX_HISTORY:]
        return self._entries[twin_id]

    def _save(self, twin_id: str) -> None:
        path = self._history_path(twin_id)
        if path is None:
            return
        path.write_text(
            json.dumps(self._entries.get(twin_id, []), ensure_ascii=False),
            encoding="utf-8",
        )

    def record(
        self,
        twin_id: str,
        score: float,
        fail_count: int,
        scan_id: str | None = None,
        output_dir: str | Path | None = None,
    ) -> dict[str, Any]:
        """Record one scan; trim to 10; optionally audit-log it.

        Raises:
            ValueError: For a blank twin id.
        """
        if not str(twin_id or "").strip():
            raise ValueError("twin_id must be non-blank.")
        entries = self._load(str(twin_id))
        entry = {
            "twin_id": str(twin_id),
            "scan_id": scan_id or f"scan-{len(entries) + 1}",
            "score": float(score),
            "fail_count": int(fail_count),
            "recorded_at": datetime.now(UTC).isoformat(),
        }
        entries.append(entry)
        del entries[:-MAX_HISTORY]
        self._save(str(twin_id))
        if output_dir is not None:
            append_event(
                output_dir,
                actor=str(twin_id),
                action="monitor.scan_recorded",
                details={
                    "score": entry["score"],
                    "fail_count": entry["fail_count"],
                    "scan_id": entry["scan_id"],
                },
            )
        logger.debug(
            "Recorded scan for twin %r: score %s, fails %s.",
            twin_id,
            score,
            fail_count,
        )
        return entry

    def last(
        self, twin_id: str, n: int = MAX_HISTORY
    ) -> list[dict[str, Any]]:
        """Return up to ``n`` newest-first entries for a twin."""
        entries = self._load(str(twin_id))
        count = max(1, min(int(n), MAX_HISTORY))
        return list(reversed(entries[-count:]))

    def trend(self, twin_id: str) -> list[float]:
        """Return oldest-to-newest scores for a twin (max 10)."""
        return [float(item["score"]) for item in self._load(str(twin_id))]


class AlertEngine:
    """Raise alerts for new FAILs and sub-700 scores."""

    def check(
        self,
        twin_id: str,
        score: float,
        fails: list[dict[str, Any]] | None = None,
        prev_score: float | None = None,
    ) -> list[dict[str, Any]]:
        """Return alert dicts for this scan (empty when healthy).

        Args:
            twin_id: Twin the scan belongs to.
            score: Fresh 0-1000 score.
            fails: Fresh FAIL entries (``playbook_id`` + optional
                ``loss_max`` / ``title``).
            prev_score: Previous score, when known (drop warnings).

        Raises:
            ValueError: For a blank twin id.
        """
        if not str(twin_id or "").strip():
            raise ValueError("twin_id must be non-blank.")
        alerts: list[dict[str, Any]] = []
        now = datetime.now(UTC).isoformat()
        for fail in fails or []:
            if not isinstance(fail, dict):
                continue
            alerts.append(
                {
                    "twin_id": str(twin_id),
                    "severity": "high",
                    "kind": "new_fail",
                    "playbook": str(fail.get("playbook_id", "")),
                    "title": str(
                        fail.get("title", fail.get("playbook_id", ""))
                    ),
                    "loss_estimate": fail.get("loss_max"),
                    "message": (
                        f"New FAIL {fail.get('playbook_id', '')}: "
                        "attack got through on the twin."
                    ),
                    "ts": now,
                }
            )
        if float(score) < SCORE_ALERT_THRESHOLD:
            alerts.append(
                {
                    "twin_id": str(twin_id),
                    "severity": "critical",
                    "kind": "score_below_700",
                    "playbook": "overall-score",
                    "title": "Score below 700",
                    "loss_estimate": None,
                    "message": (
                        f"Score {score} is below 700: twin needs "
                        "fixes before release."
                    ),
                    "ts": now,
                }
            )
        elif prev_score is not None and float(score) < float(prev_score):
            alerts.append(
                {
                    "twin_id": str(twin_id),
                    "severity": "medium",
                    "kind": "score_drop",
                    "playbook": "overall-score",
                    "title": "Score dropped",
                    "loss_estimate": None,
                    "message": (
                        f"Score fell from {prev_score} to {score}: "
                        "check what changed."
                    ),
                    "ts": now,
                }
            )
        return alerts
