"""Pluggable threat-intel feed adapters (Gap 5, additive only).

Screen 17 stays honest: local panels read the local adapter (real
stored data); external panels read registered external adapters,
and every unconfigured external adapter returns empty indicators
plus an explicit unavailable state. Nothing here invents
indicators, campaigns, or actor activity.

How a real feed plugs in (no console changes needed):

1. Subclass :class:`FeedAdapter` with ``kind = "external"``.
2. Read credentials/URLs from explicit env vars in ``__init__``
   (never hardcode); set ``self.configured`` only when every
   required value is present AND reachable (cheap probe).
3. Implement ``indicators(limit)`` to return stored-or-fetched
   indicator dicts (``{id, value, type, source, first_seen, ...}``);
   on any fetch failure return ``[]`` and report the failure in
   ``status()`` — never raise into the dashboard path, never cache
   stale data as fresh (include ``as_of``).
4. Register with :func:`register_feed`; the instance appears in
   ``/api/console/intel-status`` ``external.feeds`` automatically.

Example skeleton::

    class OtxFeed(FeedAdapter):
        name = "otx"
        kind = "external"

        def __init__(self) -> None:
            key = os.environ.get("OTX_API_KEY", "")
            self.configured = bool(key)  # + probe reachability here

        def status(self): ...
        def indicators(self, limit=100): ...
"""

from __future__ import annotations

from typing import Any

from app import database
from app import threat_lab_wiring as wiring
from app.gateway.store import list_decisions


class FeedAdapter:
    """Base feed contract. Subclasses provide one intel source."""

    name: str = "base"
    kind: str = "local"  # "local" | "external"

    def __init__(self) -> None:
        self.configured = True

    def status(self) -> dict[str, Any]:
        """Return availability facts (never imply data that is absent)."""
        raise NotImplementedError

    def indicators(self, limit: int = 100) -> list[dict[str, Any]]:
        """Return up to ``limit`` indicator dicts (may be empty)."""
        raise NotImplementedError


class LocalIntelAdapter(FeedAdapter):
    """Real on-box intel: gateway decisions + last audit reference."""

    name = "local"
    kind = "local"

    def status(self) -> dict[str, Any]:
        _rows, total = list_decisions(limit=1)
        decisions, _total = list_decisions(limit=1000)
        blocked_tools = {
            row.get("tool_call", "call")
            for row in decisions
            if row.get("decision") == "block"
        }
        try:
            audit = wiring.get_last_audit()
        except Exception:
            audit = None
        return {
            "gateway_events": total,
            "blocked_tool_calls": len(blocked_tools),
            "last_audit": (audit or {}).get("recorded_at"),
        }

    def indicators(self, limit: int = 100) -> list[dict[str, Any]]:
        decisions, _total = list_decisions(limit=max(limit, 1))
        return [
            {
                "id": row.get("trace_id", ""),
                "value": row.get("tool_call", ""),
                "type": "blocked_tool_call"
                if row.get("decision") == "block"
                else "gateway_decision",
                "source": "local-gateway",
                "first_seen": row.get("created_at", ""),
                "decision": row.get("decision", ""),
                "risk_score": row.get("risk_score", 0.0),
            }
            for row in decisions[: max(limit, 1)]
        ]


class ExternalFeedStub(FeedAdapter):
    """Placeholder for a future external feed (empty until configured)."""

    name = "external-stub"
    kind = "external"

    def __init__(self, name: str = "external-stub") -> None:
        self.name = name
        # No credentials, no endpoint, no data: unavailable by design.
        self.configured = False

    def status(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "configured": False,
            "feeds": [],
            "note": (
                f"Feed '{self.name}' is not configured: no endpoint, "
                "no credentials, no cached data. Campaign, actor, "
                "infrastructure, and regional panels stay empty until a "
                "real feed adapter is registered; nothing there is "
                "estimated."
            ),
        }

    def indicators(self, limit: int = 100) -> list[dict[str, Any]]:
        return []


_REGISTRY: dict[str, FeedAdapter] = {}


def register_feed(adapter: FeedAdapter) -> FeedAdapter:
    """Register one adapter instance by name (idempotent)."""
    _REGISTRY[adapter.name] = adapter
    return adapter


def get_adapter(name: str) -> FeedAdapter | None:
    """Return the registered adapter, or None when unknown."""
    return _REGISTRY.get(name)


def list_adapters(kind: str | None = None) -> list[FeedAdapter]:
    """List registered adapters, optionally filtered by kind."""
    adapters = list(_REGISTRY.values())
    if kind is not None:
        adapters = [adapter for adapter in adapters if adapter.kind == kind]
    return adapters


def reset_registry() -> None:
    """Restore the default registry (local + one external stub)."""
    _REGISTRY.clear()
    _REGISTRY["local"] = LocalIntelAdapter()
    _REGISTRY["external-stub"] = ExternalFeedStub()


reset_registry()


__all__ = [
    "ExternalFeedStub",
    "FeedAdapter",
    "LocalIntelAdapter",
    "get_adapter",
    "list_adapters",
    "register_feed",
    "reset_registry",
]
