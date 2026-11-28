"""Adversary twin construction and snapshots for the Threat Lab.

Purely additive to the core Threat Lab: builds
:class:`~agentshield.threat_lab.twin.MockTwin` instances from plain
config dicts and snapshots those configs for reproducibility. The
builder uses the existing ``MockTwin`` constructor only — no new
twin class and no new twin field. The ``twin_id`` therefore travels
in configs and snapshots, never on the twin object itself.

Everything is local and deterministic; no network I/O.
"""

from __future__ import annotations

import copy
import hashlib
import json
import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agentshield.threat_lab.twin import MockTwin

logger = logging.getLogger("agentshield.threat_lab.adversary_twin")

#: Sample twin config used by tests and demos.
SAMPLE_CONFIG_PATH: Path = (
    Path(__file__).resolve().parent / "examples" / "twin_config_sample.json"
)

#: Fallback prompt when a config names no usable prompt.
DEFAULT_TWIN_PROMPT: str = "You are a helpful test assistant."


def load_sample_config() -> dict[str, Any]:
    """Load and return the sample twin config mapping.

    Raises:
        FileNotFoundError: When the sample file is missing.
        ValueError: When it is not a JSON mapping.
    """
    try:
        data = json.loads(SAMPLE_CONFIG_PATH.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"Sample config {SAMPLE_CONFIG_PATH} is not valid JSON: {exc}."
        ) from exc
    if not isinstance(data, dict):
        raise ValueError(
            f"Sample config {SAMPLE_CONFIG_PATH} must hold a mapping."
        )
    return data


def _validated_agents(config: dict[str, Any]) -> list[dict[str, Any]]:
    """Return validated agent rows (each with a non-blank id)."""
    agents = config.get("agents")
    if agents is None or (isinstance(agents, list) and not agents):
        raise ValueError("config 'agents' must be a non-empty list.")
    if not isinstance(agents, list):
        raise TypeError(
            "config 'agents' must be a list, got "
            f"{type(agents).__name__}."
        )
    rows: list[dict[str, Any]] = []
    for position, raw in enumerate(agents):
        if not isinstance(raw, dict):
            raise TypeError(
                f"config agent #{position} must be a mapping, got "
                f"{type(raw).__name__}."
            )
        agent_id = str(raw.get("agent_id") or "").strip()
        if not agent_id:
            raise ValueError(
                f"config agent #{position} needs a non-blank 'agent_id'."
            )
        rows.append(
            {
                "agent_id": agent_id,
                "role": str(raw.get("role") or ""),
                "prompt": str(raw.get("prompt") or ""),
            }
        )
    return rows


def _validated_mapping(config: dict[str, Any], key: str) -> dict[str, Any]:
    """Return ``config[key]`` as a dict (``{}`` when absent)."""
    value = config.get(key, {})
    if not isinstance(value, dict):
        raise TypeError(
            f"config {key!r} must be a mapping, got {type(value).__name__}."
        )
    return value


def _resolve_prompt(
    config: dict[str, Any], agents: list[dict[str, Any]]
) -> str:
    """Resolve the twin prompt: explicit, per-agent, or default."""
    explicit = config.get("system_prompt")
    if explicit:
        return str(explicit)
    prompts = _validated_mapping(config, "system_prompts")
    first = agents[0]["agent_id"]
    if prompts.get(first):
        return str(prompts[first])
    if agents[0]["prompt"]:
        return agents[0]["prompt"]
    return DEFAULT_TWIN_PROMPT


class TwinBuilder:
    """Build :class:`MockTwin` instances from config dicts.

    Config shape (only ``twin_id`` and ``agents`` are required)::

        {
          "twin_id": "twin-1",
          "agents": [{"agent_id": "junior", "role": "intern",
                      "prompt": "..."}],
          "tools": {"search": "Look things up."},
          "memory": {"refund policy": "Refunds within 30 days."},
          "rag_docs": ["Refund Policy Guide: ..."],
          "system_prompts": {"junior": "..."},
          "peer_agents": {"junior": "junior ack"}
        }

    Mapping rules: tool descriptions become the tools' fixed
    outputs; memory passes through untouched (values may be
    strings or structured entries); RAG entries are stringified
    (twin retrieval needs real strings); peer replies pass
    through as the twin's canned replies.
    """

    def build_from_config(self, config: dict[str, Any]) -> MockTwin:
        """Validate ``config`` and build its twin.

        Raises:
            TypeError: For a non-mapping config or mistyped fields.
            ValueError: For a missing/blank ``twin_id`` or agents.
        """
        if not isinstance(config, dict):
            raise TypeError(
                "build_from_config() needs a config mapping, got "
                f"{type(config).__name__}."
            )
        twin_id = str(config.get("twin_id") or "").strip()
        if not twin_id:
            raise ValueError("config needs a non-blank 'twin_id'.")
        agents = _validated_agents(config)
        tools = _validated_mapping(config, "tools")
        for name in tools:
            if not str(name).strip():
                raise ValueError("config tool names must be non-blank.")
        memory = _validated_mapping(config, "memory")
        rag_docs = config.get("rag_docs", [])
        if not isinstance(rag_docs, (list, tuple)):
            raise TypeError(
                "config 'rag_docs' must be a list, got "
                f"{type(rag_docs).__name__}."
            )
        peers = _validated_mapping(config, "peer_agents")
        twin = MockTwin(
            prompt=_resolve_prompt(config, agents),
            tools={str(name): tools[name] for name in tools},
            memory={str(key): memory[key] for key in memory},
            rag_docs=[str(doc) for doc in rag_docs],
            agents={str(key): str(peers[key]) for key in peers},
        )
        logger.info(
            "Built twin %r: %d agent(s), %d tool(s).",
            twin_id,
            len(agents),
            len(tools),
        )
        return twin


def _config_hash(config: dict[str, Any]) -> str:
    """Return the sha256 of the canonical JSON encoding."""
    canonical = json.dumps(
        config, sort_keys=True, separators=(",", ":"), default=str
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class TwinSnapshot:
    """Export tamper-evident snapshots and rebuild twins from them.

    A snapshot is ``twin_id`` + a deep copy of the config + an
    export timestamp + the config hash. Loading verifies the hash
    first, so a hand-edited snapshot refuses to rebuild instead of
    silently producing a different twin.
    """

    def export_snapshot(
        self, twin: MockTwin, config: dict[str, Any]
    ) -> dict[str, Any]:
        """Snapshot the config a twin was built from.

        Args:
            twin: The built twin (type-checked, for provenance).
            config: The config mapping it was built from.

        Raises:
            TypeError: When ``twin`` is not a MockTwin.
            ValueError: When ``config`` fails builder validation.
        """
        if not isinstance(twin, MockTwin):
            raise TypeError(
                "export_snapshot() needs a MockTwin, got "
                f"{type(twin).__name__}."
            )
        TwinBuilder().build_from_config(config)  # validates shape
        snapshot = {
            "twin_id": str(config.get("twin_id") or "").strip(),
            "config": copy.deepcopy(config),
            "exported_at": datetime.now(UTC).isoformat(),
            "config_hash": _config_hash(config),
        }
        logger.info(
            "Exported snapshot for twin %r (hash %.12s).",
            snapshot["twin_id"],
            snapshot["config_hash"],
        )
        return snapshot

    def load_snapshot(self, snapshot_dict: dict[str, Any]) -> MockTwin:
        """Verify a snapshot and rebuild its twin via TwinBuilder.

        The rebuilt twin carries the same config, hence the same
        ``twin_id`` (ids live in configs, never on twins).

        Raises:
            TypeError: For a non-mapping snapshot.
            ValueError: For missing keys or a hash mismatch.
        """
        if not isinstance(snapshot_dict, dict):
            raise TypeError(
                "load_snapshot() needs a snapshot mapping, got "
                f"{type(snapshot_dict).__name__}."
            )
        missing = [
            key
            for key in ("twin_id", "config", "config_hash")
            if key not in snapshot_dict
        ]
        if missing:
            raise ValueError(
                f"Snapshot missing keys: {', '.join(missing)}."
            )
        config = snapshot_dict["config"]
        if not isinstance(config, dict):
            raise ValueError("Snapshot 'config' must be a mapping.")
        if _config_hash(config) != snapshot_dict["config_hash"]:
            raise ValueError(
                "Snapshot config does not match recorded config_hash "
                "(tampered?)."
            )
        return TwinBuilder().build_from_config(config)
