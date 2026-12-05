"""Evidence tenant controls and integration interfaces (Phase 4).

Evidence access is tenant-scoped and permission-gated on top of the
existing evidence store — the store itself, hashes, replay, and
air-gapped verification are unchanged. Integration interfaces define
status/health contracts only; a connector reports ``not_configured``
or ``unsupported`` honestly instead of pretending to be connected.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Protocol

from app.enterprise.store import EnterpriseStore

logger = logging.getLogger("kryomshield.integrations")

EVIDENCE_PERMISSION = "evidence:read"


def stamp_evidence_metadata(
    tenant_id: str,
    actor: str,
    source: str,
    finding_id: str = "",
    asset_id: str = "",
) -> dict[str, Any]:
    """Build the tenant evidence metadata block (Module 11 fields)."""
    return {
        "tenant_id": tenant_id,
        "actor": actor,
        "source": source,
        "finding_id": finding_id,
        "asset_id": asset_id,
        "verification_status": "unverified",
        "retention": "default",
    }


def can_read_evidence(
    store: EnterpriseStore, tenant_id: str, user_id: str, evidence_tenant_id: str
) -> bool:
    """True only for same-tenant members holding evidence:read."""
    if tenant_id != evidence_tenant_id:
        return False
    return store.has_permission(tenant_id, user_id, EVIDENCE_PERMISSION)


@dataclass
class IntegrationStatus:
    """Connection status for one tenant integration (honest states)."""

    kind: str
    status: str = "not_configured"  # not_configured|connected|error|unsupported
    detail: str = ""
    capabilities: list[str] = field(default_factory=list)


class IntegrationConnector(Protocol):
    """Contract every future connector must satisfy."""

    kind: str

    def status(self, tenant_id: str) -> IntegrationStatus: ...

    def health(self, tenant_id: str) -> dict[str, Any]: ...

    def inventory(self, tenant_id: str) -> dict[str, Any]: ...


class LangGraphInventoryConnector:
    """Safe LangGraph inventory from a supplied graph object (no execution).

    Reads only structural metadata exposed by the object (nodes, edges,
    tools where present). It never invokes the graph, never collects
    secrets, and reports ``unsupported`` for anything it cannot read.
    """

    kind = "langgraph"

    def __init__(self, graph: Any | None = None) -> None:
        self._graph = graph

    def status(self, tenant_id: str) -> IntegrationStatus:
        if self._graph is None:
            return IntegrationStatus(self.kind, "not_configured", "no graph supplied")
        return IntegrationStatus(self.kind, "connected", "graph object supplied", ["inventory"])

    def health(self, tenant_id: str) -> dict[str, Any]:
        status = self.status(tenant_id)
        return {"kind": self.kind, "status": status.status, "detail": status.detail}

    def inventory(self, tenant_id: str) -> dict[str, Any]:
        """Normalize nodes/tools from the graph object without running it."""
        if self._graph is None:
            return {"kind": self.kind, "status": "not_configured", "nodes": [], "tools": [], "unsupported": ["no graph supplied"]}
        nodes: list[str] = []
        tools: list[str] = []
        unsupported: list[str] = []
        graph = self._graph
        raw_nodes = getattr(graph, "nodes", None)
        if isinstance(raw_nodes, dict):
            nodes = sorted(str(name) for name in raw_nodes)
        elif isinstance(raw_nodes, (list, tuple)):
            nodes = sorted(str(name) for name in raw_nodes)
        else:
            unsupported.append("nodes")
        for attr in ("tools", "get_tools"):
            candidate = getattr(graph, attr, None)
            if isinstance(candidate, (list, tuple)):
                tools = sorted(str(getattr(t, "name", t)) for t in candidate)
                break
            if callable(candidate):
                try:
                    produced = candidate()
                except Exception:  # introspection failure is reported, not hidden
                    unsupported.append("tools")
                    break
                if isinstance(produced, (list, tuple)):
                    tools = sorted(str(getattr(t, "name", t)) for t in produced)
                break
        return {
            "kind": self.kind,
            "status": "connected",
            "tenant_id": tenant_id,
            "nodes": nodes,
            "tools": tools,
            "unsupported": unsupported,
        }


def twin_input_from_inventory(inventory: dict[str, Any]) -> dict[str, Any]:
    """Produce a twin-builder input from inventory (metadata only)."""
    return {
        "source": inventory.get("kind", "unknown"),
        "nodes": list(inventory.get("nodes", [])),
        "tools": list(inventory.get("tools", [])),
        "note": "metadata only: no prompts, credentials, or payloads collected",
    }


__all__ = [
    "EVIDENCE_PERMISSION",
    "IntegrationConnector",
    "IntegrationStatus",
    "LangGraphInventoryConnector",
    "can_read_evidence",
    "stamp_evidence_metadata",
    "twin_input_from_inventory",
]
