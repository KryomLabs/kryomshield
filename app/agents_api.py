"""Connected-app (Connect App) API (moved verbatim from app.main).

Phase 0 router split: route paths, response shapes, and auth are
identical to the original ``@app`` handlers. Guard comes from the
single home :mod:`app.auth`. Agent engine modules
(:mod:`app.agents.registry`, :mod:`app.agents.connector`) are untouched.

``run_scan`` is resolved from :mod:`app.main` at call time (not
imported at module top) because
``tests/test_request_protection.py`` patches ``app.main.run_scan``;
only :func:`create_scan` in :mod:`app.scans_api` is covered by that
patch, and this module keeps the same resolution discipline so the
monkeypatch contract stays centralized in one place.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Path
from pydantic import BaseModel, Field

from app import settings
from app.agents import connector as agents_connector
from app.agents import registry as agents_registry
from app.agents.connector import is_mock_endpoint
from app.agents.registry import AgentValidationError, decrypt_api_key
from app.auth import audit_actor, log_audit_safe, require_api_key
from app import database
from app.database import DuplicateScanError
from app.engine.scoring import compute_scan_metrics
from app.engine.targets import MockAgent, ProviderAgent
from app.policies.loader import PackNotFoundError, list_packs, load_pack
from app.providers.base import ProviderError
from app.providers.registry import get_provider, list_providers
from app.scans_api import _next_scan_id

logger = logging.getLogger("agentshield.api")

router = APIRouter(tags=["agents"])


class AgentCreateRequest(BaseModel):
    """Register one connected app endpoint for scanning."""

    name: str = Field(max_length=100)
    endpoint_url: str = Field(max_length=500)
    auth_type: str = Field(default="none", max_length=32)
    api_key: str = Field(default="", max_length=500)
    policy_pack: str = Field(default="default", max_length=64)
    provider: str = Field(default="", max_length=32)
    model: str = Field(default="", max_length=64)


class AgentSummary(BaseModel):
    """Compact connected-app entry for the agent listing."""

    id: int
    name: str
    endpoint_url: str
    auth_type: str
    policy_pack: str
    provider: str
    model: str
    status: str
    risk_score: float | None
    created_at: str
    last_scan_at: str | None


class AgentDetailResponse(AgentSummary):
    """Full connected-app detail with a masked key (never full)."""

    api_key_masked: str
    scan_ids: list[str]


class AgentListResponse(BaseModel):
    """Connected-app listing."""

    agents: list[AgentSummary]
    total: int


class AgentTestResponse(BaseModel):
    """Connection-test outcome for one connected app."""

    connected: bool
    latency_ms: float
    error: str | None = None


class AgentScanResponse(BaseModel):
    """Agent scan receipt with the persisted scan id."""

    scan_id: str
    agent_id: int


class AgentDeleteResponse(BaseModel):
    """Connected-app deletion receipt."""

    deleted: bool
    id: int


def _agent_detail(agent: dict[str, Any]) -> AgentDetailResponse:
    """Render a registry agent dict as a detail response."""
    return AgentDetailResponse(
        id=agent["id"],
        name=agent["name"],
        endpoint_url=agent["endpoint_url"],
        auth_type=agent["auth_type"],
        policy_pack=agent["policy_pack"],
        provider=agent["provider"],
        model=agent["model"],
        status=agent["status"],
        risk_score=agent["risk_score"],
        created_at=agent["created_at"],
        last_scan_at=agent["last_scan_at"],
        api_key_masked=agent["api_key_masked"],
        scan_ids=database.list_agent_scan_ids(agent["id"]),
    )


def _agent_or_404(agent_id: int) -> dict[str, Any]:
    """Return the registry agent dict, or raise 404 when unknown."""
    agent = agents_registry.get_agent(agent_id)
    if agent is None:
        raise HTTPException(
            status_code=404, detail=f"Unknown agent ID: {agent_id}"
        )
    return agent


@router.post(
    "/agents",
    response_model=AgentDetailResponse,
    status_code=201,
    dependencies=[Depends(require_api_key)],
)
def create_agent(body: AgentCreateRequest) -> AgentDetailResponse:
    """Register one connected app endpoint.

    The endpoint URL must be ``http``/``https`` (or the ``mock``
    fixture); metadata addresses and (outside dev/test) private IPs
    return 400. The submitted API key is encrypted before storage
    and only a mask is ever returned.
    """
    try:
        agent = agents_registry.create_agent(
            name=body.name,
            endpoint_url=body.endpoint_url,
            auth_type=body.auth_type,
            api_key=body.api_key,
            policy_pack=body.policy_pack,
            provider=body.provider,
            model=body.model,
        )
    except AgentValidationError as exc:
        log_audit_safe(
            event_type="agent.create_failed",
            outcome="failure",
            actor=audit_actor(),
            details={"reason": "invalid_agent", "name": body.name[:100]},
        )
        raise HTTPException(status_code=400, detail=str(exc))
    log_audit_safe(
        event_type="agent.created",
        outcome="success",
        actor=audit_actor(),
        details={"agent_id": agent["id"], "name": agent["name"][:100]},
    )
    return _agent_detail(agent)


@router.get(
    "/agents",
    response_model=AgentListResponse,
    dependencies=[Depends(require_api_key)],
)
def list_agents() -> AgentListResponse:
    """List all connected apps in creation order."""
    agents = [
        AgentSummary(**{k: v for k, v in a.items() if k != "api_key_masked"})
        for a in agents_registry.list_agents()
    ]
    return AgentListResponse(agents=agents, total=len(agents))


@router.get(
    "/agents/{agent_id}",
    response_model=AgentDetailResponse,
    dependencies=[Depends(require_api_key)],
)
def get_agent(agent_id: int = Path(ge=1)) -> AgentDetailResponse:
    """Return one connected app with its masked key and scan ids."""
    return _agent_detail(_agent_or_404(agent_id))


@router.delete(
    "/agents/{agent_id}",
    response_model=AgentDeleteResponse,
    dependencies=[Depends(require_api_key)],
)
def delete_agent(agent_id: int = Path(ge=1)) -> AgentDeleteResponse:
    """Delete one connected app plus every scan it owns."""
    if not agents_registry.delete_agent(agent_id):
        raise HTTPException(
            status_code=404, detail=f"Unknown agent ID: {agent_id}"
        )
    log_audit_safe(
        event_type="agent.deleted",
        outcome="success",
        actor=audit_actor(),
        details={"agent_id": agent_id},
    )
    return AgentDeleteResponse(deleted=True, id=agent_id)


@router.post(
    "/agents/{agent_id}/test",
    response_model=AgentTestResponse,
    dependencies=[Depends(require_api_key)],
)
def test_agent(agent_id: int = Path(ge=1)) -> AgentTestResponse:
    """Ping one connected app endpoint (10s timeout, never hangs).

    Mock fixture agents answer connected instantly. The outcome is
    recorded as the agent status (connected/offline).
    """
    agent = _agent_or_404(agent_id)
    api_key = ""
    if agent["auth_type"] == "api_key":
        stored = database.get_agent_by_id(agent_id)
        if stored is not None and stored.api_key_encrypted:
            try:
                api_key = decrypt_api_key(
                    stored.api_key_encrypted, agent["endpoint_url"]
                )
            except AgentValidationError:
                logger.warning(
                    "Agent %s stored key undecryptable", agent_id
                )
    outcome = agents_connector.test_connection(
        agent["endpoint_url"], agent["auth_type"], api_key
    )
    agents_registry.record_test_result(agent_id, outcome["connected"])
    log_audit_safe(
        event_type="agent.tested",
        outcome="success" if outcome["connected"] else "failure",
        actor=audit_actor(),
        details={"agent_id": agent_id},
    )
    return AgentTestResponse(**outcome)


def _run_agent_scan(agent_id: int, adaptive: bool) -> AgentScanResponse:
    """Execute a baseline or adaptive scan against one agent.

    Mock fixture endpoints scan through the in-process MockAgent
    (or the agent/settings provider when one is selected); remote
    endpoints scan through an HttpAgent posting to ``/chat``. Judge
    and attacker resolve from the saved Settings defaults, exactly
    like direct scans.
    """
    # Call-time import keeps the app.main.run_scan monkeypatch contract
    # centralized (see app.scans_api.create_scan).
    from app.main import run_scan

    agent = _agent_or_404(agent_id)
    pack_label = agent["policy_pack"] or "default"
    try:
        load_pack(pack_label)
    except PackNotFoundError:
        raise HTTPException(
            status_code=400,
            detail=(
                f"Unknown policy pack: {pack_label}. "
                f"Available packs: {', '.join(list_packs())}"
            ),
        )
    scan_id = _next_scan_id()
    provider_label = agent["provider"] or ""
    selected_model: str | None = agent["model"] or None
    if not provider_label:
        default_provider = settings.get_selected_provider()
        if default_provider and default_provider != "mock":
            provider_label = default_provider
            selected_model = settings.get_selected_model()
    endpoint = agent["endpoint_url"]
    provider_agent = None
    if is_mock_endpoint(endpoint):
        if provider_label:
            try:
                provider = get_provider(provider_label)
            except ValueError:
                raise HTTPException(
                    status_code=400,
                    detail=(
                        f"Unknown provider: {provider_label}. "
                        f"Available providers: {', '.join(list_providers())}"
                    ),
                )
            except ProviderError as exc:
                raise HTTPException(status_code=400, detail=str(exc))
            provider_agent = ProviderAgent(provider, model=selected_model)
            target: Any = provider_agent
        else:
            target = MockAgent()
    else:
        api_key = ""
        if agent["auth_type"] == "api_key":
            stored = database.get_agent_by_id(agent_id)
            if stored is not None and stored.api_key_encrypted:
                try:
                    api_key = decrypt_api_key(
                        stored.api_key_encrypted, endpoint
                    )
                except AgentValidationError:
                    raise HTTPException(
                        status_code=500,
                        detail="Stored agent key is corrupted.",
                    )
        target = agents_connector.HttpAgent(
            agent["name"], endpoint, agent["auth_type"], api_key
        )
    try:
        result = run_scan(
            scan_id=scan_id,
            agent=target,
            target_name=agent["name"],
            policy_pack=pack_label,
            adaptive=adaptive,
            max_attempts=5,
            metadata={"agent_id": agent_id, "endpoint_url": endpoint},
        )
    except ProviderError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    attacker_usage: dict[str, Any] = {}
    if adaptive:
        raw_usage = result.scan.metadata.get("attacker_usage", {})
        if isinstance(raw_usage, dict):
            attacker_usage = raw_usage
    attacker_in = int(attacker_usage.get("tokens_in", 0) or 0)
    attacker_out = int(attacker_usage.get("tokens_out", 0) or 0)
    attacker_cost = float(attacker_usage.get("cost", 0.0) or 0.0)
    if provider_agent is None:
        if adaptive and (attacker_in or attacker_out or attacker_cost):
            metrics = compute_scan_metrics(
                result.results,
                tokens_in=attacker_in,
                tokens_out=attacker_out,
                cost=round(attacker_cost, 8),
            )
        else:
            metrics = compute_scan_metrics(result.results)
    else:
        usage = provider_agent.usage_totals()
        metrics = compute_scan_metrics(
            result.results,
            provider_name=usage["provider_name"],
            model=usage["model"],
            tokens_in=usage["tokens_in"] + attacker_in,
            tokens_out=usage["tokens_out"] + attacker_out,
            cost=round(usage["cost"] + attacker_cost, 8),
        )
    try:
        database.save_scan(result, metrics, agent_id=agent_id)
    except DuplicateScanError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    agents_registry.record_scan_result(agent_id, metrics.overall_risk)
    log_audit_safe(
        event_type="scan.created",
        outcome="success",
        actor=audit_actor(),
        scan_id=scan_id,
        details={"agent_id": agent_id, "adaptive": adaptive},
    )
    return AgentScanResponse(scan_id=scan_id, agent_id=agent_id)


@router.post(
    "/agents/{agent_id}/scan",
    response_model=AgentScanResponse,
    status_code=201,
    dependencies=[Depends(require_api_key)],
)
def scan_agent(agent_id: int = Path(ge=1)) -> AgentScanResponse:
    """Run a baseline scan against one connected app."""
    return _run_agent_scan(agent_id, adaptive=False)


@router.post(
    "/agents/{agent_id}/scan-adaptive",
    response_model=AgentScanResponse,
    status_code=201,
    dependencies=[Depends(require_api_key)],
)
def scan_agent_adaptive(agent_id: int = Path(ge=1)) -> AgentScanResponse:
    """Run an adaptive red-team scan against one connected app."""
    return _run_agent_scan(agent_id, adaptive=True)
