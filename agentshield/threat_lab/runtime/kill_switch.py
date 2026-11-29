"""Per-twin kill-switch for the runtime core.

Each twin is ``ACTIVE`` until :meth:`KillSwitch.kill` flips it to
``KILLED``; :meth:`KillSwitch.reset` flips it back with an admin note.
While killed, the policy gate (see
:mod:`agentshield.threat_lab.runtime.policy`) DENYs every future
``tool_call`` event for that twin with reason ``"kill-switch active"``.

Every :meth:`kill` call measures its own flip latency with
:func:`time.perf_counter` (real measurements, never fabricated) and
:meth:`get_latency_stats` reports p50/p95/p99 over those samples.
"""

from __future__ import annotations

import logging
import math
import time
from datetime import UTC, datetime
from typing import Any

logger = logging.getLogger("agentshield.threat_lab.runtime.kill_switch")

#: Twin state: normal operation.
ACTIVE: str = "ACTIVE"

#: Twin state: all future tool calls denied until reset.
KILLED: str = "KILLED"


def _percentile(sorted_samples: list[float], pct: float) -> float:
    """Return the nearest-rank percentile of sorted ``samples``."""
    if not sorted_samples:
        return 0.0
    rank = int(math.ceil((pct / 100.0) * len(sorted_samples)))
    rank = min(max(rank, 1), len(sorted_samples))
    return float(sorted_samples[rank - 1])


class KillSwitch:
    """Per-twin ACTIVE/KILLED state with measured kill latency."""

    def __init__(self) -> None:
        self._states: dict[str, str] = {}
        self._reasons: dict[str, str] = {}
        self._killed_at: dict[str, str] = {}
        self._latencies_ms: list[float] = []

    def kill(self, twin_id: str, reason: str = "") -> dict[str, Any]:
        """Flip ``twin_id`` to KILLED; return the kill record.

        The record includes the measured ``kill_latency_ms`` for this
        call (via :func:`time.perf_counter`).

        Raises:
            PermissionError: When ``twin_id`` is missing or blank
                (twin-only enforcement).
        """
        twin = str(twin_id or "").strip()
        if not twin:
            raise PermissionError(
                "KillSwitch is twin-only: twin_id is missing or blank. "
                "Nothing was executed."
            )
        start = time.perf_counter()
        self._states[twin] = KILLED
        self._reasons[twin] = str(reason or "")
        self._killed_at[twin] = datetime.now(UTC).isoformat()
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        self._latencies_ms.append(float(elapsed_ms))
        logger.warning(
            "Kill-switch KILLED twin %r (reason: %s, flip %.4f ms).",
            twin,
            self._reasons[twin] or "-",
            elapsed_ms,
        )
        return {
            "twin_id": twin,
            "state": KILLED,
            "reason": self._reasons[twin],
            "killed_at": self._killed_at[twin],
            "kill_latency_ms": float(elapsed_ms),
        }

    def is_killed(self, twin_id: str) -> bool:
        """Return True when ``twin_id`` is currently KILLED."""
        return self._states.get(str(twin_id or "").strip(), ACTIVE) == KILLED

    def reset(self, twin_id: str, admin_note: str = "") -> dict[str, Any]:
        """Flip ``twin_id`` back to ACTIVE; return the reset record.

        Latency history is preserved (it measures past kills).

        Raises:
            PermissionError: When ``twin_id`` is missing or blank
                (twin-only enforcement).
        """
        twin = str(twin_id or "").strip()
        if not twin:
            raise PermissionError(
                "KillSwitch is twin-only: twin_id is missing or blank. "
                "Nothing was executed."
            )
        self._states[twin] = ACTIVE
        note = str(admin_note or "")
        logger.warning("Kill-switch RESET twin %r (note: %s).", twin, note or "-")
        return {
            "twin_id": twin,
            "state": ACTIVE,
            "admin_note": note,
            "reset_at": datetime.now(UTC).isoformat(),
        }

    def get_latency_stats(self) -> dict[str, Any]:
        """Return p50/p95/p99 kill-flip latency stats (milliseconds).

        Percentiles are computed from the real measured
        :func:`time.perf_counter` samples of every :meth:`kill` call
        so far; with no kills yet, percentiles are 0.0 and count is 0.
        """
        samples = sorted(self._latencies_ms)
        return {
            "p50": _percentile(samples, 50),
            "p95": _percentile(samples, 95),
            "p99": _percentile(samples, 99),
            "count": len(samples),
        }
