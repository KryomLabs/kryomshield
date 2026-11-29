"""FastAPI router exposing MCP-style JSON-RPC over the runtime core.

Mounts under ``/api/runtime/mcp`` (see :mod:`app.main`, which applies
the same ``require_dashboard_key`` auth dependency as the other
dashboard data routes). Each twin gets an :class:`MCPProxy` whose
:class:`ToolProxy` is bound to the SHARED :class:`LangGraphAdapter`
from :mod:`app.runtime_api` — one recorder, one provenance graph, one
decisions list per twin across both routers.

Tools registered here always use ``func=None`` (simulated execution
only; no real callables cross HTTP). Proxy pre-check denials
(capability token, allowed source, schema) short-circuit inside the
proxy without recording, so this layer writes a synthetic DENY audit
event plus a matching :class:`PolicyDecision` for exactly those cases.
Adapter verdicts (ALLOW / DENY / REQUIRE_APPROVAL) arriving via MCP
are appended to the shared decisions store as well, so manifests
built after MCP-only traffic report real verdict counts instead of
falling back to action-type counts. The two paths are mutually
exclusive per call, so no verdict is ever double-counted. Only
``args_hash`` values are stored or returned; raw arguments never cross
the wire.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from app import runtime_api
from app.auth import require_dashboard_key
from agentshield.threat_lab.adapters.mcp_proxy import MCPProxy
from agentshield.threat_lab.adapters.tool_proxy import ToolProxy, ToolSpec
from agentshield.threat_lab.runtime.event import RuntimeEvent, SourceLabel
from agentshield.threat_lab.runtime.policy import PolicyDecision, Verdict

logger = logging.getLogger("agentshield.mcp_api")

#: Router mounted by :mod:`app.main` with dashboard-key auth.
router = APIRouter(prefix="/api/runtime/mcp", tags=["runtime-mcp"])

#: In-memory per-twin stores (process-local, like the rate limiter).
_mcp_proxies: dict[str, MCPProxy] = {}
_tool_registry: dict[str, dict[str, ToolSpec]] = {}

#: Proxy pre-check denials bypass the adapter, so this layer audits them.
_PRECHECK_DENY_IDS = frozenset(
    {"v1-capability-token", "v1-source-not-allowed", "v1-schema-invalid"}
)


def get_or_create_mcp_proxy(twin_id: str, twin_consent: bool) -> MCPProxy:
    """Return the MCPProxy for ``twin_id``, creating it on first use.

    The twin's :class:`ToolProxy` is bound to the shared adapter from
    :mod:`app.runtime_api`, so MCP activity lands in the same flight
    recorder, provenance graph, and decisions list as the REST API.

    Raises:
        HTTPException: 403 when ``twin_id`` is missing/blank or
            ``twin_consent`` is not True. Nothing is created or
            executed on refusal.
    """
    twin = str(twin_id or "").strip()
    if not twin or twin_consent is not True:
        raise HTTPException(status_code=403, detail="twin consent required")
    existing = _mcp_proxies.get(twin)
    if existing is not None:
        return existing
    adapter = runtime_api.get_or_create_adapter(twin, True)
    tool_proxy = ToolProxy(adapter=adapter)
    mcp = MCPProxy(proxy=tool_proxy)
    _mcp_proxies[twin] = mcp
    _tool_registry[twin] = tool_proxy._tools
    logger.info("Runtime MCP proxy created for twin %r.", twin)
    return mcp


def _coerce_consent(value: Any) -> bool:
    """Return ``value`` as a strict boolean consent flag."""
    if value is True:
        return True
    return str(value or "").strip().lower() in {"true", "1", "yes", "on"}


def _audit_precheck_deny(
    twin: str, body: dict[str, Any], result: dict[str, Any]
) -> None:
    """Record a synthetic DENY event + decision for proxy pre-checks.

    Best-effort audit completeness: failures here are logged, never
    raised, so they cannot break an otherwise valid DENY response.
    """
    try:
        params = body.get("params")
        if not isinstance(params, dict):
            params = {}
        arguments = params.get("arguments", {})
        if not isinstance(arguments, dict):
            arguments = {}
        raw_source = params.get("source_label", "USER")
        if isinstance(raw_source, SourceLabel):
            source = raw_source
        else:
            try:
                source = SourceLabel(
                    str(raw_source or "").strip().upper() or "USER"
                )
            except ValueError:
                source = SourceLabel.UNKNOWN
        taint = params.get("taint_labels", [])
        if isinstance(taint, str):
            taint = [taint]
        if not isinstance(taint, list):
            taint = []
        parent = params.get("parent_event_id")
        if not isinstance(parent, str) or not parent:
            parent = None
        event = RuntimeEvent.from_args(
            twin_id=twin,
            source_label=source,
            actor=str(params.get("actor") or "mcp-client"),
            action_type="tool_call",
            args=arguments,
            tool_name=str(params.get("name") or ""),
            taint_labels=[str(item) for item in taint],
            parent_event_id=parent,
        )
        adapter = runtime_api.get_or_create_adapter(twin, True)
        adapter.recorder.record(event)
        adapter.provenance.add(event)
        adapter.parent_map[event.event_id] = event
        runtime_api._decisions.setdefault(twin, []).append(
            PolicyDecision(
                verdict=Verdict.DENY,
                reason=str(result.get("reason", "")),
                policy_id=str(result.get("policy_id", "")),
                event_id=event.event_id,
            )
        )
    except Exception as exc:  # audit must not break the response
        logger.warning("Pre-check DENY audit failed for twin %r: %s.", twin, exc)


def _record_mcp_decision(
    twin: str, result: dict[str, Any], request_id: Any
) -> None:
    """Append a PolicyDecision rebuilt from an MCP tools/call result.

    Adapter verdicts only: pre-check DENYs are audited (with a
    synthetic event) by :func:`_audit_precheck_deny` instead, so the
    two paths never double-append for the same call. Shares the
    decisions store with :mod:`app.runtime_api`. Failures are logged,
    never raised, so accounting cannot break a valid response.
    """
    try:
        decision = PolicyDecision(
            verdict=Verdict[str(result["verdict"])],
            reason=str(result.get("reason", "")),
            policy_id=str(result.get("policy_id", "")),
            event_id=str(result.get("event_id") or f"mcp-{request_id}"),
        )
    except (KeyError, ValueError):
        logger.warning(
            "Skipping undecodable MCP verdict for twin %r.", twin
        )
        return
    runtime_api._decisions.setdefault(twin, []).append(decision)


class RegisterToolRequest(BaseModel):
    """Body for POST /api/runtime/mcp/register."""

    twin_id: str = ""
    twin_consent: bool = False
    tool: dict[str, Any] = Field(default_factory=dict)


@router.post(
    "/register", dependencies=[Depends(require_dashboard_key)]
)
def post_register(body: RegisterToolRequest) -> dict[str, Any]:
    """Register one simulated tool for a twin (func is always None)."""
    mcp = get_or_create_mcp_proxy(body.twin_id, body.twin_consent)
    twin = str(body.twin_id or "").strip()
    tool = body.tool if isinstance(body.tool, dict) else {}
    proxy = mcp.proxy_for(twin, True)
    try:
        spec = proxy.register_tool(
            name=tool.get("name", ""),
            description=tool.get("description", ""),
            input_schema=tool.get("inputSchema", {}),
            func=None,
            allowed_sources=tool.get("allowed_sources"),
            requires_approval=tool.get("requires_approval", False),
            capability_token=tool.get("capability_token"),
        )
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"registered": spec.name, "twin_id": twin}


@router.post("", dependencies=[Depends(require_dashboard_key)])
def post_jsonrpc(
    body: dict[str, Any], request: Request
) -> dict[str, Any]:
    """Handle one MCP JSON-RPC request (twin in body or headers)."""
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="body must be an object")
    twin_raw = body.get("twin_id") or request.headers.get("X-Twin-Id", "")
    raw_consent = body.get("twin_consent", None)
    if raw_consent is None:
        raw_consent = request.headers.get("X-Twin-Consent", "")
    mcp = get_or_create_mcp_proxy(
        str(twin_raw or ""), _coerce_consent(raw_consent)
    )
    twin = str(twin_raw or "").strip()
    response = mcp.handle_request(
        body, twin, True, capability_token=body.get("capability_token")
    )
    if body.get("method") == "tools/call":
        result = response.get("result")
        if (
            isinstance(result, dict)
            and result.get("verdict")
            in (
                Verdict.ALLOW.value,
                Verdict.DENY.value,
                Verdict.REQUIRE_APPROVAL.value,
            )
            and result.get("policy_id")
        ):
            if result.get("policy_id") in _PRECHECK_DENY_IDS:
                _audit_precheck_deny(twin, body, result)
            else:
                _record_mcp_decision(twin, result, body.get("id"))
    return response


@router.get(
    "/tools/{twin_id}", dependencies=[Depends(require_dashboard_key)]
)
def get_tools(
    twin_id: str, twin_consent: bool = Query(default=False)
) -> dict[str, Any]:
    """List a twin's tools (empty list — not 404 — when unknown)."""
    if twin_consent is not True:
        raise HTTPException(status_code=403, detail="twin consent required")
    mcp = _mcp_proxies.get(str(twin_id or "").strip())
    if mcp is None:
        return {"tools": []}
    proxy = mcp.proxy_for(str(twin_id or "").strip(), True)
    return {"tools": proxy.list_tools()}
