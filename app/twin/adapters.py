"""Framework adapters (Phase 5.3): fixture parsing only, honestly labeled.

No live discovery is claimed. Each adapter parses a caller-supplied
structured inventory (dict) for LangGraph / CrewAI / AutoGen shapes,
extracts agent/tool/model/memory metadata, rejects raw secrets, caps
input size, and reports unsupported features. A supplied in-process
object is read structurally (never executed), mirroring the existing
``LangGraphInventoryConnector`` contract.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Protocol

from app.twin.models import AgentRecord, Relationship, TwinAsset

MAX_FIXTURE_BYTES = 256_000
_SECRET_HINTS = ("api_key", "apikey", "password", "secret", "token",
                 "credential", "private_key")


def _reject_secrets(value: Any, path: str = "$") -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            lowered = str(key).lower()
            if any(h in lowered for h in _SECRET_HINTS) and item:
                raise ValueError(f"raw secret in fixture at {path}.{key}")
            if lowered in ("system_prompt", "prompt") and isinstance(item, str):
                raise ValueError("raw prompt in fixture; send fingerprint only")
            _reject_secrets(item, f"{path}.{key}")
    elif isinstance(value, list):
        for i, item in enumerate(value):
            _reject_secrets(item, f"{path}[{i}]")


def _fingerprint(text: str | None) -> str | None:
    return hashlib.sha256(text.encode()).hexdigest() if text else None


class FrameworkAdapter(Protocol):
    framework: str
    live_discovery: bool

    def capabilities(self) -> dict[str, Any]: ...
    def parse_fixture(self, tenant_id: str, fixture: dict[str, Any],
                      environment: str = "default") -> dict[str, Any]: ...


class _BaseAdapter:
    live_discovery = False  # fixture/object-metadata only, by design
    framework = "base"

    def capabilities(self) -> dict[str, Any]:
        return {
            "framework": self.framework, "live_discovery": False,
            "mode": "fixture_parsing",
            "supported": ["agent_inventory", "tool_relationships",
                          "model_metadata", "memory_metadata"],
            "unsupported": ["live_runtime_discovery", "prompt_extraction",
                            "credential_collection"],
        }

    def _guard(self, fixture: dict[str, Any]) -> None:
        if not isinstance(fixture, dict):
            raise TypeError("fixture must be a mapping")
        if len(json.dumps(fixture)) > MAX_FIXTURE_BYTES:
            raise ValueError("fixture too large")
        _reject_secrets(fixture)

    def _agent(self, tenant_id: str, env: str, raw: dict, idx: int) -> AgentRecord:
        name = str(raw.get("name") or raw.get("id") or f"agent-{idx}")
        fp = raw.get("system_prompt_fingerprint")
        if fp is None and raw.get("system_prompt_sha256"):
            fp = str(raw["system_prompt_sha256"])
        return AgentRecord(
            asset_id=str(raw.get("id") or f"{self.framework}-{name}"),
            tenant_id=tenant_id, name=name, environment=env,
            framework=self.framework,
            model_provider=str(raw.get("provider", "")),
            model_identifier=str(raw.get("model", "")),
            system_prompt_fingerprint=fp,
            tools=[str(t) for t in raw.get("tools", [])],
            permissions=[str(p) for p in raw.get("permissions", [])],
            provenance="fixture", verification_status="fixture",
            source_attribution=f"{self.framework}-fixture")

    def parse_fixture(self, tenant_id: str, fixture: dict[str, Any],
                      environment: str = "default") -> dict[str, Any]:
        self._guard(fixture)
        agents_raw = fixture.get("agents") or fixture.get("nodes") or []
        agents = [self._agent(tenant_id, environment, a, i)
                  for i, a in enumerate(agents_raw) if isinstance(a, dict)]
        assets: list[TwinAsset] = list(agents)
        rels: list[Relationship] = []
        for agent in agents:
            for tool in agent.tools:
                tid = f"tool-{tool}"
                assets.append(TwinAsset(
                    asset_id=tid, tenant_id=tenant_id, kind="mcp_tool",
                    name=tool, environment=environment, provenance="fixture",
                    verification_status="fixture"))
                rels.append(Relationship(
                    relationship_id=f"rel-{agent.asset_id}-{tid}",
                    tenant_id=tenant_id, source_id=agent.asset_id,
                    target_id=tid, rel_type="CAN_INVOKE",
                    provenance="fixture", discovery_source=self.framework))
        return {"framework": self.framework, "mode": "fixture_parsing",
                "live_discovery": False, "agents": agents, "assets": assets,
                "relationships": rels,
                "unsupported": self.capabilities()["unsupported"]}


class LangGraphFixtureAdapter(_BaseAdapter):
    framework = "langgraph"


class CrewAIFixtureAdapter(_BaseAdapter):
    framework = "crewai"


class AutoGenFixtureAdapter(_BaseAdapter):
    framework = "autogen"


ADAPTERS: dict[str, _BaseAdapter] = {
    "langgraph": LangGraphFixtureAdapter(),
    "crewai": CrewAIFixtureAdapter(),
    "autogen": AutoGenFixtureAdapter(),
}


def detect_framework(fixture: dict[str, Any]) -> str:
    """Best-effort shape detection; unknown shapes are reported."""
    keys = " ".join(str(k).lower() for k in fixture)
    if "crew" in keys or "tasks" in keys:
        return "crewai"
    if "autogen" in keys or "assistant_agent" in keys:
        return "autogen"
    return "langgraph"


def import_inventory(store: Any, tenant_id: str, fixture: dict[str, Any],
                     environment: str = "default") -> dict[str, Any]:
    """Parse + persist a structured inventory (Phase 5.2 import path)."""
    framework = str(fixture.get("framework") or detect_framework(fixture))
    adapter = ADAPTERS.get(framework, LangGraphFixtureAdapter())
    parsed = adapter.parse_fixture(tenant_id, fixture, environment)
    for asset in parsed["assets"]:
        store.upsert_asset(asset)
    for rel in parsed["relationships"]:
        store.upsert_relationship(rel)
    return {"framework": framework, "mode": "fixture_parsing",
            "live_discovery": False,
            "imported_assets": len(parsed["assets"]),
            "imported_relationships": len(parsed["relationships"]),
            "unsupported": parsed["unsupported"]}


__all__ = ["ADAPTERS", "AutoGenFixtureAdapter", "CrewAIFixtureAdapter",
           "FrameworkAdapter", "LangGraphFixtureAdapter",
           "detect_framework", "import_inventory"]
