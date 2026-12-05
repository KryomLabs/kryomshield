"""OpenAI Agents SDK adapter for Connect App (Phase 3B, additive only).

Bridges an OpenAI Agents SDK setup into the existing agent flow
without editing providers, gateway, audit, scoring, auth, monitor,
or tiers. When no setup is configured, every read reports
``Not connected`` and every list is empty — no fake agents, tools,
or handoffs are ever invented. Real scans use the existing path.
"""

from __future__ import annotations

import logging
from typing import Any

try:
    import agents  # OpenAI Agents SDK package name

    HAS_OPENAI_AGENTS: bool = True
except ImportError:
    HAS_OPENAI_AGENTS = False

from app.agents import connector as agents_connector
from app.agents.registry import AgentValidationError, validate_endpoint_url

logger = logging.getLogger("kryomshield.agents.openai_agents")

#: Framework id used in tags, filters, and health rows.
FRAMEWORK: str = "openai_agents"

#: Human label for the UI.
LABEL: str = "OpenAI Agents"

#: Honest status when no setup endpoint is configured.
NOT_CONNECTED: str = "Not connected"

#: Honest status when the agent exists but was never scanned.
NOT_AUDITED: str = "Not yet audited"


def connect(
    endpoint_url: str,
    model: str = "",
    agent_count: int = 0,
) -> dict[str, Any]:
    """Validate and store an OpenAI Agents setup config (no fake data).

    Args:
        endpoint_url: Setup HTTP(S) endpoint (or ``mock`` fixture).
        model: Model used by the setup (stored as-is, may be blank).
        agent_count: Declared setup size (must be >= 0).

    Raises:
        AgentValidationError: For a bad endpoint or negative count.
    """
    endpoint = validate_endpoint_url(endpoint_url)
    try:
        count = int(agent_count)
    except (TypeError, ValueError) as exc:
        raise AgentValidationError("agent_count must be an integer.") from exc
    if count < 0:
        raise AgentValidationError("agent_count must be >= 0.")
    return {
        "framework": FRAMEWORK,
        "label": LABEL,
        "endpoint": endpoint,
        "model": (model or "").strip(),
        "agent_count": count,
        "connected": False,
    }


def test(
    endpoint_url: str,
    auth_type: str = "none",
    api_key: str = "",
) -> dict[str, Any]:
    """Ping an OpenAI Agents endpoint; unconfigured is Not connected."""
    if not (endpoint_url or "").strip():
        return {"connected": False, "latency_ms": 0.0, "error": NOT_CONNECTED}
    try:
        outcome = agents_connector.test_connection(
            endpoint_url, auth_type, api_key
        )
    except Exception as exc:  # never raise from a probe
        logger.warning("OpenAI Agents test failed: %s", type(exc).__name__)
        return {
            "connected": False,
            "latency_ms": 0.0,
            "error": NOT_CONNECTED,
        }
    if not outcome.get("connected") and not outcome.get("error"):
        outcome["error"] = NOT_CONNECTED
    return outcome


def _agent_state(agent_id: int) -> tuple[dict[str, Any] | None, str | None]:
    """Return (agent dict, error status) without inventing data."""
    from app.agents import registry as agents_registry

    try:
        agent = agents_registry.get_agent(int(agent_id))
    except (TypeError, ValueError):
        return None, NOT_CONNECTED
    if agent is None:
        return None, NOT_CONNECTED
    return agent, None


def scan(agent_id: int) -> dict[str, Any]:
    """Report scan state for an OpenAI Agents agent (never fakes)."""
    agent, error = _agent_state(agent_id)
    if error or agent is None:
        return {
            "agent_id": agent_id,
            "framework": FRAMEWORK,
            "status": NOT_CONNECTED,
            "risk": None,
        }
    if agent.get("risk_score") is None and not agent.get("last_scan_at"):
        return {
            "agent_id": agent_id,
            "framework": FRAMEWORK,
            "status": NOT_AUDITED,
            "risk": None,
        }
    return {
        "agent_id": agent_id,
        "framework": FRAMEWORK,
        "status": "ok",
        "risk": agent.get("risk_score"),
        "last_scan_at": agent.get("last_scan_at"),
    }


def get_risk(agent_id: int) -> float | str:
    """Return stored risk, Not yet audited, or Not connected."""
    agent, error = _agent_state(agent_id)
    if error or agent is None:
        return NOT_CONNECTED
    risk = agent.get("risk_score")
    if risk is None and not agent.get("last_scan_at"):
        return NOT_AUDITED
    if risk is None:
        return NOT_AUDITED
    return float(risk)


def _require_config(
    config: dict[str, Any] | None,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Return (config, error payload) for list calls."""
    if not isinstance(config, dict) or not (config.get("endpoint") or ""):
        return None, {"status": NOT_CONNECTED, "items": []}
    return config, None


def list_agents(config: dict[str, Any] | None) -> dict[str, Any]:
    """List setup agents; empty unless real data was fetched elsewhere."""
    _, error = _require_config(config)
    if error is not None:
        return error
    return {"status": "ok", "items": []}


def list_tools(config: dict[str, Any] | None) -> dict[str, Any]:
    """List tools; empty unless real data was fetched elsewhere."""
    _, error = _require_config(config)
    if error is not None:
        return error
    return {"status": "ok", "items": []}


def list_handoffs(config: dict[str, Any] | None) -> dict[str, Any]:
    """List handoffs; empty unless real data was fetched elsewhere."""
    _, error = _require_config(config)
    if error is not None:
        return error
    return {"status": "ok", "items": []}


__all__ = [
    "FRAMEWORK",
    "LABEL",
    "HAS_OPENAI_AGENTS",
    "NOT_CONNECTED",
    "NOT_AUDITED",
    "connect",
    "test",
    "scan",
    "get_risk",
    "list_agents",
    "list_tools",
    "list_handoffs",
]
