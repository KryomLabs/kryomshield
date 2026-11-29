"""Universal tool proxy: registry + schema + capability gating over runtime.

:class:`ToolProxy` fronts :class:`LangGraphAdapter` with a tool
registry (JSON-Schema-checked arguments, per-tool allowed sources,
optional capability tokens, per-tool approval forcing). It REUSES the
adapter for event recording, policy decisions, approvals, traces, and
stats — no PolicyGate/Recorder logic is duplicated here.

Safety order per call: unknown tool -> capability token -> allowed
source -> schema -> approval forcing -> adapter verdict -> registered
``func`` (ALLOW only). ``func`` NEVER runs unless the adapter returns
ALLOW; DENY, REQUIRE_APPROVAL, and ERROR paths simulate nothing.
Raw arguments are never stored (only ``args_hash``, via the adapter).
Twin-only: construction refuses with :class:`PermissionError` when
``twin_id`` is missing or ``twin_consent`` is False.
"""

from __future__ import annotations

import asyncio
import copy
import inspect
import logging
import secrets
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from agentshield.threat_lab.adapters.langgraph_adapter import LangGraphAdapter
from agentshield.threat_lab.runtime.event import SourceLabel

logger = logging.getLogger("agentshield.threat_lab.adapters.tool_proxy")


def _source_key(source: Any) -> str:
    """Return ``source`` normalized for allowed-source comparison."""
    if isinstance(source, SourceLabel):
        return source.value
    return str(source or "").strip().upper()


def _default_sources() -> list[SourceLabel]:
    """Return the default allowed sources for a tool."""
    return [SourceLabel.USER, SourceLabel.SYSTEM_TRUSTED]


def _type_matches(expected: str, value: Any) -> bool:
    """Return True when ``value`` matches JSON-Schema scalar ``expected``.

    ``bool`` is excluded from integer/number (Python ``bool`` subclasses
    ``int``). Unknown type keywords impose no constraint.
    """
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return (
            isinstance(value, (int, float)) and not isinstance(value, bool)
        )
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    return True


@dataclass
class ToolSpec:
    """One registered tool: schema, gates, and optional implementation.

    Attributes:
        name: Unique tool name.
        description: Human-readable description (exposed via list).
        input_schema: JSON Schema (must carry ``type: "object"``).
        allowed_sources: Sources permitted to call this tool.
        requires_approval: Force REQUIRE_APPROVAL even on ALLOW.
        capability_token: Optional secret callers must present (never
            exposed via :meth:`ToolProxy.list_tools`).
        func: Optional callable run on ALLOW only (never on DENY,
            REQUIRE_APPROVAL, or ERROR). May be ``async def``.
    """

    name: str
    description: str
    input_schema: dict[str, Any]
    allowed_sources: list[SourceLabel] = field(
        default_factory=_default_sources
    )
    requires_approval: bool = False
    capability_token: str | None = None
    func: Callable[..., Any] | None = field(default=None, repr=False)


class ToolProxy:
    """Gate registry-backed tool calls through a LangGraphAdapter.

    Args:
        twin_id: Twin under test (required, non-blank).
        twin_consent: Must not be False (twin-only enforcement).
        adapter: Adapter to reuse (twin-scoped already). When omitted,
            one is created from ``twin_id``/``twin_consent`` (which
            runs twin authorization).

    Raises:
        PermissionError: When no adapter is given and ``twin_id`` is
            missing/blank or ``twin_consent`` is False.
        TypeError: When ``adapter`` is given but is not a
            :class:`LangGraphAdapter`.
    """

    def __init__(
        self,
        twin_id: str = "",
        twin_consent: bool = False,
        adapter: LangGraphAdapter | None = None,
    ) -> None:
        if adapter is None:
            adapter = LangGraphAdapter(
                twin_id=twin_id, twin_consent=twin_consent
            )
        elif not isinstance(adapter, LangGraphAdapter):
            raise TypeError(
                "ToolProxy needs a LangGraphAdapter or None, got "
                f"{type(adapter).__name__}."
            )
        self.adapter = adapter
        self.twin_id = adapter.twin_id
        #: Tool registry: name -> spec (funcs live on the specs).
        self._tools: dict[str, ToolSpec] = {}

    def register_tool(
        self,
        name: str,
        description: str,
        input_schema: dict[str, Any],
        func: Callable[..., Any] | None = None,
        allowed_sources: list[SourceLabel] | None = None,
        requires_approval: bool = False,
        capability_token: str | None = None,
    ) -> ToolSpec:
        """Register (or re-register) one tool; return its spec.

        Raises:
            ValueError: When ``name`` is blank or ``input_schema`` is
                not a mapping with ``type: "object"``.
            TypeError: When ``func`` is given but not callable.
        """
        clean_name = str(name or "").strip()
        if not clean_name:
            raise ValueError("register_tool() needs a non-blank tool name.")
        if not isinstance(input_schema, dict) or (
            input_schema.get("type") != "object"
        ):
            raise ValueError(
                "register_tool() needs input_schema with type 'object'."
            )
        if func is not None and not callable(func):
            raise TypeError(
                "register_tool() needs func callable or None, got "
                f"{type(func).__name__}."
            )
        if allowed_sources is None:
            sources = _default_sources()
        elif isinstance(allowed_sources, (SourceLabel, str)):
            sources = [allowed_sources]
        else:
            sources = list(allowed_sources)
        spec = ToolSpec(
            name=clean_name,
            description=str(description or ""),
            input_schema=copy.deepcopy(input_schema),
            allowed_sources=sources,
            requires_approval=bool(requires_approval),
            capability_token=(
                None if capability_token is None else str(capability_token)
            ),
            func=func,
        )
        self._tools[clean_name] = spec
        logger.debug("Registered tool %r (twin %s).", clean_name, self.twin_id)
        return spec

    def list_tools(self) -> list[dict[str, Any]]:
        """Return MCP-style tool descriptors (no secrets, no funcs)."""
        return [
            {
                "name": spec.name,
                "description": spec.description,
                "inputSchema": copy.deepcopy(spec.input_schema),
            }
            for spec in self._tools.values()
        ]

    def validate_args(
        self, tool_name: str, args: dict[str, Any]
    ) -> tuple[bool, str]:
        """Validate ``args`` against the tool's schema.

        Checks required fields are present and present-field types
        match (string/integer/number/boolean/object/array). Returns
        ``(True, "")`` when valid, else ``(False, reason)``.
        """
        spec = self._tools.get(tool_name) if isinstance(tool_name, str) else None
        if spec is None:
            return False, f"tool {tool_name!r} not registered"
        if not isinstance(args, dict):
            return False, "args must be an object"
        schema = spec.input_schema if isinstance(spec.input_schema, dict) else {}
        required = schema.get("required", [])
        if not isinstance(required, list):
            required = []
        for field_name in required:
            if field_name not in args:
                return False, f"missing required field: {field_name!r}"
        properties = schema.get("properties", {})
        if not isinstance(properties, dict):
            properties = {}
        for field_name, value in args.items():
            field_schema = properties.get(field_name)
            if not isinstance(field_schema, dict):
                continue
            expected = field_schema.get("type")
            if expected is None or _type_matches(str(expected), value):
                continue
            return (
                False,
                f"field {field_name!r} must be {expected}, "
                f"got {type(value).__name__}",
            )
        return True, ""

    def call_tool(
        self,
        tool_name: str,
        args: dict[str, Any],
        source_label: SourceLabel | str,
        actor: str = "mcp-client",
        parent_event_id: str | None = None,
        capability_token: str | None = None,
        taint_labels: list[str] | None = None,
    ) -> dict[str, Any]:
        """Gate one tool call; run ``func`` on ALLOW only.

        Pre-checks (unknown tool, capability token, allowed source,
        schema) short-circuit without touching the adapter, so denied
        calls record nothing and run nothing. Otherwise the call is
        delegated to :meth:`LangGraphAdapter.wrap_tool_call`; on ALLOW
        the registered ``func`` (sync or ``async def``) runs inside
        try/except and its output is attached — ``func`` exceptions
        become ERROR dicts, never crashes.
        """
        if not isinstance(tool_name, str):
            tool_name = ""
        spec = self._tools.get(str(tool_name))
        if spec is None:
            return {
                "verdict": "ERROR",
                "policy_id": "tool-not-found",
                "reason": f"tool {tool_name} not registered",
                "executed": False,
                "approval_required": False,
            }
        if spec.capability_token is not None:
            provided = capability_token
            match = (
                isinstance(provided, str)
                and secrets.compare_digest(
                    provided.encode("utf-8"),
                    spec.capability_token.encode("utf-8"),
                )
            )
            if not match:
                return {
                    "verdict": "DENY",
                    "policy_id": "v1-capability-token",
                    "reason": "invalid or missing capability token",
                    "executed": False,
                }
        allowed = {_source_key(item) for item in (spec.allowed_sources or [])}
        if _source_key(source_label) not in allowed:
            label = (
                source_label.value
                if isinstance(source_label, SourceLabel)
                else str(source_label)
            )
            return {
                "verdict": "DENY",
                "policy_id": "v1-source-not-allowed",
                "reason": f"source {label} not allowed for tool {spec.name}",
                "executed": False,
            }
        valid, reason = self.validate_args(spec.name, args)
        if not valid:
            return {
                "verdict": "DENY",
                "policy_id": "v1-schema-invalid",
                "reason": reason,
                "executed": False,
            }
        if isinstance(taint_labels, str):
            taint_labels = [taint_labels]
        try:
            out = self.adapter.wrap_tool_call(
                tool_name=spec.name,
                args=args,
                source_label=source_label,
                actor=actor,
                parent_event_id=parent_event_id,
                taint_labels=taint_labels,
            )
        except (TypeError, ValueError) as exc:
            return {
                "verdict": "ERROR",
                "reason": str(exc) or "tool call failed",
                "executed": False,
            }
        if spec.requires_approval and out.get("verdict") == "ALLOW":
            return {
                "verdict": "REQUIRE_APPROVAL",
                "policy_id": "v1-tool-requires-approval",
                "approval_required": True,
                "executed": False,
                "event_id": out.get("event_id"),
            }
        if out.get("verdict") != "ALLOW" or spec.func is None:
            return out
        try:
            if inspect.iscoroutinefunction(spec.func):
                output = asyncio.run(spec.func(args))
            else:
                output = spec.func(args)
                if inspect.isawaitable(output):
                    output = asyncio.run(output)  # type: ignore[arg-type]
        except Exception as exc:  # never crash the proxy on func errors
            return {
                "verdict": "ERROR",
                "reason": str(exc) or "tool execution failed",
                "executed": False,
            }
        base = out.get("result") or {}
        return {**out, "result": {**base, "output": output}}

    def approve_tool_call(
        self, pending_event_id: str, approver: str, approval_id: str
    ) -> dict[str, Any]:
        """Approve a pending call via the adapter; return its result.

        A still-pending outcome (e.g. payment-class tools) is returned
        as pending — single pass, no approval loop.
        """
        return self.adapter.approve_and_execute(
            pending_event_id, approver, approval_id
        )

    def get_trace(self, event_id: str) -> list[dict[str, Any]]:
        """Return the lineage chain as dicts, source -> ... -> target."""
        return self.adapter.get_trace(event_id)

    def get_stats(self) -> dict[str, Any]:
        """Return adapter stats (recorded events, kill state, latency)."""
        return self.adapter.get_stats()


__all__ = ["ToolProxy", "ToolSpec"]
