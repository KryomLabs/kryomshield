"""Continuous Monitor: scheduled light scans for registered agents.

Default OFF. When ON, a background thread runs one baseline (light)
scan per registered agent every 15 minutes — never a Threat Lab
audit — and stores per-agent last check time, status, risk delta,
and failing-check count. State persists to a small JSON file.
Agents without scan history report ``not_audited``; nothing here
invents values for agents it has not measured.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException

from app import database

logger = logging.getLogger("kryomshield.monitor")

#: Default seconds between monitor cycles (15 minutes).
DEFAULT_INTERVAL_SECONDS: int = 900

#: Env override for the cycle interval (tests use a large value so no
#: background cycle fires while they drive cycles directly).
INTERVAL_ENV_VAR: str = "KRYOMSHIELD_MONITOR_INTERVAL_SECONDS"

#: Env override for the JSON state file location (tests point at tmp).
STATE_ENV_VAR: str = "KRYOMSHIELD_MONITOR_STATE"

#: Default state file (output/ is gitignored).
DEFAULT_STATE_PATH: str = "output/monitor_state.json"

router = APIRouter(prefix="/api/monitor", tags=["monitor"])

_LOCK = threading.Lock()
_STATE: dict[str, Any] = {
    "enabled": False,
    "last_check": None,
    "interval_seconds": DEFAULT_INTERVAL_SECONDS,
    "agents": {},
}
_THREAD: threading.Thread | None = None
_STOP = threading.Event()


def monitor_interval_seconds() -> int:
    """Return the cycle interval (env override, else 15 minutes)."""
    raw = (os.environ.get(INTERVAL_ENV_VAR, "") or "").strip()
    if raw:
        try:
            value = int(raw)
        except ValueError:
            return DEFAULT_INTERVAL_SECONDS
        return value if value > 0 else DEFAULT_INTERVAL_SECONDS
    return DEFAULT_INTERVAL_SECONDS


def state_path() -> Path:
    """Return the JSON state file path (env override supported)."""
    raw = (os.environ.get(STATE_ENV_VAR, "") or "").strip()
    return Path(raw) if raw else Path(DEFAULT_STATE_PATH)


def _utcnow_iso() -> str:
    """Return the current UTC time as an ISO string."""
    return datetime.now(UTC).isoformat(timespec="seconds")


def _fresh_state() -> dict[str, Any]:
    """Return a blank in-memory monitor state (always OFF)."""
    return {
        "enabled": False,
        "last_check": None,
        "interval_seconds": monitor_interval_seconds(),
        "agents": {},
    }


def _load_state() -> None:
    """Load persisted state when the file exists (tolerant)."""
    path = state_path()
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError:
        return
    try:
        data = json.loads(raw)
    except ValueError:
        logger.warning("Ignoring corrupt monitor state file: %s", path)
        return
    if not isinstance(data, dict):
        return
    with _LOCK:
        _STATE["enabled"] = False
        _STATE["last_check"] = data.get("last_check")
        agents = data.get("agents")
        _STATE["agents"] = agents if isinstance(agents, dict) else {}
        _STATE["interval_seconds"] = monitor_interval_seconds()


def _save_state() -> None:
    """Persist state to JSON (best effort, never raises)."""
    path = state_path()
    try:
        parent = path.parent
        if str(parent) not in ("", "."):
            parent.mkdir(parents=True, exist_ok=True)
        with _LOCK:
            snapshot = {
                "enabled": bool(_STATE.get("enabled")),
                "last_check": _STATE.get("last_check"),
                "agents": _STATE.get("agents", {}),
            }
        path.write_text(json.dumps(snapshot, indent=2), encoding="utf-8")
    except OSError as exc:
        logger.warning("Could not persist monitor state: %s", exc)


def reset_monitor_state() -> None:
    """Stop the scheduler and clear state (used by tests)."""
    stop_monitor()
    with _LOCK:
        fresh = _fresh_state()
        _STATE["enabled"] = fresh["enabled"]
        _STATE["last_check"] = fresh["last_check"]
        _STATE["interval_seconds"] = fresh["interval_seconds"]
        _STATE["agents"] = fresh["agents"]
    try:
        state_path().unlink(missing_ok=True)
    except OSError:
        pass


def is_monitor_enabled() -> bool:
    """Return True while the scheduler is ON."""
    with _LOCK:
        return bool(_STATE.get("enabled"))


def _compute_status() -> dict[str, Any]:
    """Build the status payload from current state (lock held)."""
    agents = _STATE.get("agents", {})
    new_issues = 0
    for entry in agents.values():
        if not isinstance(entry, dict):
            continue
        if entry.get("status") == "error":
            new_issues += 1
            continue
        failing = entry.get("failing_count")
        prev = entry.get("prev_failing_count")
        if isinstance(failing, int) and isinstance(prev, int):
            new_issues += max(0, failing - prev)
    last_check = _STATE.get("last_check")
    interval = _STATE.get("interval_seconds") or DEFAULT_INTERVAL_SECONDS
    next_check = None
    if _STATE.get("enabled") and last_check:
        try:
            done_at = datetime.fromisoformat(str(last_check))
            if done_at.tzinfo is None:
                done_at = done_at.replace(tzinfo=UTC)
            next_check = int(done_at.timestamp()) + int(interval)
        except ValueError:
            next_check = None
    return {
        "enabled": bool(_STATE.get("enabled")),
        "interval_seconds": int(interval),
        "last_check": last_check,
        "next_check": next_check,
        "agents_watched": len(agents),
        "new_issues": new_issues,
        "agents": [
            {"agent_id": agent_id, **entry}
            for agent_id, entry in sorted(agents.items(), key=lambda kv: str(kv[0]))
            if isinstance(entry, dict)
        ],
    }


def get_monitor_status() -> dict[str, Any]:
    """Return the public monitor status payload."""
    with _LOCK:
        return _compute_status()


def _check_agent(agent: Any) -> dict[str, Any]:
    """Run one light (baseline) scan for an agent; never an audit."""
    # Lazy import: app.main registers this router, so importing it at
    # module top would be circular.
    from app.agents_api import _run_agent_scan

    agent_id = getattr(agent, "agent_id", None)
    name = getattr(agent, "name", "") or ""
    with _LOCK:
        previous = dict(_STATE.get("agents", {}).get(str(agent_id), {}))
    if agent_id is None:
        return {
            "name": name,
            "last_check": _utcnow_iso(),
            "status": "error",
            "risk": None,
            "risk_delta": None,
            "failing_count": None,
            "prev_failing_count": previous.get("failing_count"),
            "error": "agent has no id",
        }
    had_history = getattr(agent, "risk_score", None) is not None or bool(
        getattr(agent, "last_scan_at", None)
    )
    prev_risk = previous.get("risk")
    if prev_risk is None:
        prev_risk = getattr(agent, "risk_score", None)
    try:
        receipt = _run_agent_scan(int(agent_id), adaptive=False)
    except HTTPException as exc:
        detail = exc.detail if isinstance(exc.detail, str) else "scan failed"
        return {
            "name": name,
            "last_check": _utcnow_iso(),
            "status": "error" if had_history else "not_audited",
            "risk": previous.get("risk"),
            "risk_delta": None,
            "failing_count": previous.get("failing_count"),
            "prev_failing_count": previous.get("failing_count"),
            "error": str(detail)[:200],
        }
    except Exception as exc:  # one bad agent must not stop the cycle
        logger.warning("Monitor scan failed for agent %s: %s", agent_id, exc)
        return {
            "name": name,
            "last_check": _utcnow_iso(),
            "status": "error" if had_history else "not_audited",
            "risk": previous.get("risk"),
            "risk_delta": None,
            "failing_count": previous.get("failing_count"),
            "prev_failing_count": previous.get("failing_count"),
            "error": f"{type(exc).__name__}: {exc}"[:200],
        }
    stored = database.get_scan_by_id(receipt.scan_id)
    metrics = getattr(stored, "metrics", None) if stored is not None else None
    if metrics is None:
        return {
            "name": name,
            "last_check": _utcnow_iso(),
            "status": "error" if had_history else "not_audited",
            "risk": previous.get("risk"),
            "risk_delta": None,
            "failing_count": previous.get("failing_count"),
            "prev_failing_count": previous.get("failing_count"),
            "error": "scan record missing",
        }
    risk = float(metrics.overall_risk)
    total = int(metrics.total_results or 0)
    failing = int(round(float(metrics.attack_success_rate or 0.0) * total))
    delta = None if prev_risk is None else round(risk - float(prev_risk), 1)
    return {
        "name": name,
        "last_check": _utcnow_iso(),
        "status": "ok",
        "risk": round(risk, 1),
        "risk_delta": delta,
        "failing_count": failing,
        "prev_failing_count": previous.get("failing_count"),
        "error": None,
    }


def run_monitor_cycle() -> dict[str, Any]:
    """Run one synchronous monitor cycle over all registered agents."""
    agents = database.list_agents()
    now = _utcnow_iso()
    with _LOCK:
        _STATE["last_check"] = now
        _STATE["interval_seconds"] = monitor_interval_seconds()
        store = _STATE.setdefault("agents", {})
    for agent in agents:
        try:
            entry = _check_agent(agent)
        except Exception as exc:  # never let one agent break the cycle
            logger.warning("Monitor cycle skipped an agent: %s", exc)
            continue
        agent_id = getattr(agent, "agent_id", None)
        with _LOCK:
            store[str(agent_id)] = entry
    with _LOCK:
        _STATE["last_check"] = _utcnow_iso()
    _save_state()
    return get_monitor_status()


def _monitor_loop() -> None:
    """Background loop: check now, then every interval until stopped."""
    try:
        run_monitor_cycle()
    except Exception as exc:  # first cycle must not kill the thread
        logger.warning("Initial monitor cycle failed: %s", exc)
    while not _STOP.wait(monitor_interval_seconds()):
        try:
            run_monitor_cycle()
        except Exception as exc:
            logger.warning("Monitor cycle failed: %s", exc)


def start_monitor() -> dict[str, Any]:
    """Turn the scheduler ON (idempotent) and return status."""
    global _THREAD
    _load_state()
    with _LOCK:
        _STATE["enabled"] = True
        _STATE["interval_seconds"] = monitor_interval_seconds()
        running = _THREAD is not None and _THREAD.is_alive()
        if not running:
            _STOP.clear()
            _THREAD = threading.Thread(
                target=_monitor_loop, name="kryomshield-monitor", daemon=True
            )
            _THREAD.start()
    _save_state()
    return get_monitor_status()


def stop_monitor() -> dict[str, Any]:
    """Turn the scheduler OFF (idempotent) and return status."""
    global _THREAD
    _STOP.set()
    thread, _THREAD = _THREAD, None
    if thread is not None and thread is not threading.current_thread():
        thread.join(timeout=10)
    with _LOCK:
        _STATE["enabled"] = False
    _save_state()
    return get_monitor_status()


@router.post("/start")
def api_start_monitor() -> dict[str, Any]:
    """Turn the Continuous Monitor scheduler ON."""
    return start_monitor()


@router.post("/stop")
def api_stop_monitor() -> dict[str, Any]:
    """Turn the Continuous Monitor scheduler OFF."""
    return stop_monitor()


@router.get("/status")
def api_monitor_status() -> dict[str, Any]:
    """Return monitor state, schedule, and per-agent results."""
    return get_monitor_status()
