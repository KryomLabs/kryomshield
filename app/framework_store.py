"""Framework tag store for connected agents (Phase 3C, additive only).

Persists the Connect App framework tag (Custom / CrewAI / AutoGen /
OpenAI Agents plus crew name, agent count, model) in a small JSON
file so CSV export can include the framework column. This store never
touches the agents table: unknown agents read back as ``Custom``,
the same default the dashboard uses. No fake tags are ever invented.
"""

from __future__ import annotations

import json
import logging
import os
import threading
from pathlib import Path
from typing import Any

logger = logging.getLogger("kryomshield.frameworks")

#: Framework ids accepted by the store (same ids as the dashboard).
FRAMEWORK_IDS: tuple[str, ...] = ("custom", "crewai", "autogen", "openai_agents")

#: Human labels for the CSV framework column.
FRAMEWORK_LABELS: dict[str, str] = {
    "custom": "Custom",
    "crewai": "CrewAI",
    "autogen": "AutoGen",
    "openai_agents": "OpenAI Agents",
}

#: Env override for the JSON store location (tests point at tmp).
STORE_ENV_VAR: str = "KRYOMSHIELD_FRAMEWORK_STORE"

#: Default store file (output/ is gitignored).
DEFAULT_STORE_PATH: str = "output/framework_tags.json"

_LOCK = threading.Lock()


def store_path() -> Path:
    """Return the JSON store path (env override supported)."""
    raw = (os.environ.get(STORE_ENV_VAR, "") or "").strip()
    return Path(raw) if raw else Path(DEFAULT_STORE_PATH)


def _read_store() -> dict[str, Any]:
    """Read the tag mapping, tolerating a missing/corrupt file."""
    path = store_path()
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError:
        return {}
    try:
        data = json.loads(raw)
    except ValueError:
        logger.warning("Ignoring corrupt framework store: %s", path)
        return {}
    return data if isinstance(data, dict) else {}


def _write_store(data: dict[str, Any]) -> None:
    """Persist the tag mapping (best effort, never raises)."""
    path = store_path()
    try:
        parent = path.parent
        if str(parent) not in ("", "."):
            parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    except OSError as exc:
        logger.warning("Could not persist framework store: %s", exc)


def normalize_framework(framework: str) -> str:
    """Return a known framework id, defaulting unknown values to custom."""
    wanted = (framework or "").strip().lower()
    return wanted if wanted in FRAMEWORK_IDS else "custom"


def get_tag(agent_id: int) -> dict[str, Any]:
    """Return the stored tag for one agent (default Custom when unknown)."""
    with _LOCK:
        data = _read_store()
    entry = data.get(str(agent_id))
    if not isinstance(entry, dict):
        return {"framework": "custom"}
    framework = normalize_framework(str(entry.get("framework", "custom")))
    return {
        "framework": framework,
        "crew_name": str(entry.get("crew_name", "") or ""),
        "agent_count": entry.get("agent_count", 0),
        "model": str(entry.get("model", "") or ""),
    }


def save_tag(
    agent_id: int,
    framework: str,
    crew_name: str = "",
    agent_count: int = 0,
    model: str = "",
) -> dict[str, Any]:
    """Store one agent's framework tag and return it."""
    try:
        count = int(agent_count)
    except (TypeError, ValueError):
        count = 0
    tag = {
        "framework": normalize_framework(framework),
        "crew_name": (crew_name or "").strip(),
        "agent_count": max(0, count),
        "model": (model or "").strip(),
    }
    with _LOCK:
        data = _read_store()
        data[str(int(agent_id))] = tag
        _write_store(data)
    return tag


def all_tags() -> dict[str, dict[str, Any]]:
    """Return every stored tag keyed by agent id string."""
    with _LOCK:
        data = _read_store()
    tags: dict[str, dict[str, Any]] = {}
    for key, entry in data.items():
        if isinstance(entry, dict):
            tags[str(key)] = {
                "framework": normalize_framework(
                    str(entry.get("framework", "custom"))
                ),
                "crew_name": str(entry.get("crew_name", "") or ""),
                "agent_count": entry.get("agent_count", 0),
                "model": str(entry.get("model", "") or ""),
            }
    return tags


__all__ = [
    "FRAMEWORK_IDS",
    "FRAMEWORK_LABELS",
    "all_tags",
    "get_tag",
    "normalize_framework",
    "save_tag",
    "store_path",
]
