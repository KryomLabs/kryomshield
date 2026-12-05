"""CrewAI crew adapter for Connect App (Phase 3B, additive only).

Bridges a CrewAI crew endpoint into the existing agent flow without
editing providers, gateway, audit, scoring, auth, monitor, or tiers.
When the crew is not configured, every read reports ``Not connected``
and every list is empty — no fake crews, agents, or tasks are ever
invented. Real scans still run through the existing agent scan path.
"""

from __future__ import annotations

import logging
from typing import Any

try:
    import crewai  # noqa: F401

    HAS_CREWAI: bool = True
except ImportError:
    HAS_CREWAI = False

from app.agents import connector as agents_connector
from app.agents.registry import AgentValidationError, validate_endpoint_url

logger = logging.getLogger("kryomshield.agents.crewai")

#: Framework id used in tags, filters, and health rows.
FRAMEWORK: str = "crewai"

#: Human label for the UI.
LABEL: str = "CrewAI"

#: Honest status when no crew endpoint is configured.
NOT_CONNECTED: str = "Not connected"

#: Honest status when the agent exists but was never scanned.
NOT_AUDITED: str = "Not yet audited"


def connect(
    endpoint_url: str,
    crew_name: str = "",
    agent_count: int = 0,
) -> dict[str, Any]:
    """Validate and store a CrewAI crew config (no network, no fake data).

    Args:
        endpoint_url: Crew HTTP(S) endpoint (or ``mock`` fixture).
        crew_name: Crew display name (stored as-is, may be blank).
        agent_count: Declared crew size (must be >= 0).

    Returns:
        Stored config with endpoint, crew name, and agent count.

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
        "crew_name": (crew_name or "").strip(),
        "agent_count": count,
        "connected": False,
    }


def test(
    endpoint_url: str,
    auth_type: str = "none",
    api_key: str = "",
) -> dict[str, Any]:
    """Ping a CrewAI endpoint; unconfigured returns Not connected."""
    if not (endpoint_url or "").strip():
        return {"connected": False, "latency_ms": 0.0, "error": NOT_CONNECTED}
    try:
        outcome = agents_connector.test_connection(
            endpoint_url, auth_type, api_key
        )
    except Exception as exc:  # never raise from a probe
        logger.warning("CrewAI test failed: %s", type(exc).__name__)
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
    """Report the scan state for a CrewAI agent (never fakes a scan).

    Real scans run via the existing agent scan path; this returns the
    stored outcome or ``Not yet audited`` when no scan exists.
    """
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
    """List crew agents; empty unless real data was fetched elsewhere."""
    _, error = _require_config(config)
    if error is not None:
        return error
    return {"status": "ok", "items": []}


def list_tasks(config: dict[str, Any] | None) -> dict[str, Any]:
    """List crew tasks; empty unless real data was fetched elsewhere."""
    _, error = _require_config(config)
    if error is not None:
        return error
    return {"status": "ok", "items": []}


def list_tools(config: dict[str, Any] | None) -> dict[str, Any]:
    """List tools used; empty unless real data was fetched elsewhere."""
    _, error = _require_config(config)
    if error is not None:
        return error
    return {"status": "ok", "items": []}


__all__ = [
    "FRAMEWORK",
    "LABEL",
    "HAS_CREWAI",
    "NOT_CONNECTED",
    "NOT_AUDITED",
    "connect",
    "test",
    "scan",
    "get_risk",
    "list_agents",
    "list_tasks",
    "list_tools",
]
