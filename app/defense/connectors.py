"""Connectors (Phase 6.2/6.10). One genuinely executable connector:
``LocalTwinConnector`` reads a tenant's Phase 5 twin findings/assets
from the local DB (authorized, read-only) and emits defense events.
All external systems (LangGraph/CrewAI/AutoGen runtimes, MCP, LLM
providers, cloud, IdP, Sentinel, Splunk, XSOAR, Jira, ServiceNow) are
documented fixture adapters reporting ``not_configured`` /
``fixture_only`` — never claimed live without credentials + verification.
"""
from __future__ import annotations

import uuid
from typing import Any, Protocol

from app.defense.models import ConnectorConfig, DefenseEvent, EventKind
from app.twin.store import TwinStore

READ_ONLY_SCOPES = ("read", "inventory", "health")


class Connector(Protocol):
    kind: str
    live: bool

    def status(self, config: ConnectorConfig) -> dict[str, Any]: ...
    def health(self, config: ConnectorConfig) -> dict[str, Any]: ...
    def capabilities(self) -> dict[str, Any]: ...
    def collect(self, config: ConnectorConfig) -> list[DefenseEvent]: ...


class LocalTwinConnector:
    """REAL executable connector over the tenant's local twin store."""
    kind = "local_twin"
    live = True

    def __init__(self, twin_store: TwinStore | None = None) -> None:
        self._twin = twin_store or TwinStore()

    def status(self, config: ConnectorConfig) -> dict[str, Any]:
        if not config.enabled or not config.authorized_by:
            return {"kind": self.kind, "status": "not_configured",
                    "detail": "requires enabled config + authorized_by"}
        if any(s not in READ_ONLY_SCOPES for s in config.scopes):
            return {"kind": self.kind, "status": "unsupported",
                    "detail": "local_twin connector is read-only"}
        return {"kind": self.kind, "status": "connected",
                "detail": "reads local twin DB (read-only)"}

    def health(self, config: ConnectorConfig) -> dict[str, Any]:
        st = self.status(config)
        count = 0
        if st["status"] == "connected":
            count = len(self._twin.list_assets(config.tenant_id))
        return {**st, "asset_count": count}

    def capabilities(self) -> dict[str, Any]:
        return {"kind": self.kind, "live": True, "mode": "real_local",
                "supported": ["event_collection", "asset_inventory", "health"],
                "unsupported": ["write_actions", "external_network"]}

    def collect(self, config: ConnectorConfig) -> list[DefenseEvent]:
        if self.status(config)["status"] != "connected":
            return []
        events: list[DefenseEvent] = []
        for f in self._twin.list_findings(config.tenant_id):
            events.append(DefenseEvent(
                event_id=f"ev-{uuid.uuid4().hex[:12]}",
                tenant_id=config.tenant_id, source=self.kind,
                external_id=f.finding_id, kind=EventKind.POLICY_VIOLATION,
                asset_id=f.asset_refs[0] if f.asset_refs else "",
                severity=f.severity, confidence=f.confidence,
                payload={"title": f.title, "finding_id": f.finding_id}))
        return events


class FixtureConnector:
    """Documented adapter for one external system; never live."""
    live = False

    def __init__(self, kind: str, supported: list[str]) -> None:
        self.kind = kind
        self._supported = supported

    def status(self, config: ConnectorConfig) -> dict[str, Any]:
        return {"kind": self.kind, "status": "not_configured",
                "detail": "fixture_only: no verified live connection"}

    def health(self, config: ConnectorConfig) -> dict[str, Any]:
        return self.status(config)

    def capabilities(self) -> dict[str, Any]:
        return {"kind": self.kind, "live": False, "mode": "fixture_only",
                "supported": self._supported,
                "unsupported": ["live_collection", "live_actions"]}

    def collect(self, config: ConnectorConfig) -> list[DefenseEvent]:
        return []


FIXTURE_KINDS: dict[str, list[str]] = {
    "langgraph": ["inventory"], "crewai": ["inventory"],
    "autogen": ["inventory"], "mcp_server": ["tool_inventory"],
    "llm_provider": ["usage_metadata"], "rag_vector": ["index_metadata"],
    "aws": ["inventory"], "azure": ["inventory"], "gcp": ["inventory"],
    "entra_id": ["identity_events"], "okta": ["identity_events"],
    "sentinel": ["event_export", "incident_create"],
    "splunk": ["event_export", "incident_create"],
    "cortex_xsoar": ["incident_create", "status_sync"],
    "generic_webhook": ["event_export", "incident_create"],
    "jira": ["ticket_create", "status_sync"],
    "servicenow": ["ticket_create", "status_sync"],
    "siem_generic": ["event_export"], "soar_generic": ["incident_create"],
    "endpoint_security": ["alerts"], "cloud_security": ["findings"],
    "incident_management": ["ticket_create"],
}

CONNECTORS: dict[str, Any] = {"local_twin": LocalTwinConnector()}
CONNECTORS.update({k: FixtureConnector(k, v) for k, v in FIXTURE_KINDS.items()})


def connector_status(store: Any, config: ConnectorConfig) -> dict[str, Any]:
    conn = CONNECTORS.get(config.kind)
    if conn is None:
        return {"kind": config.kind, "status": "unsupported",
                "detail": "unknown connector kind"}
    return conn.status(config)


__all__ = ["CONNECTORS", "FixtureConnector", "LocalTwinConnector",
           "connector_status"]
