"""MCP-style JSON-RPC wrapper over :class:`ToolProxy`.

Plain dict/JSON protocol (``{"jsonrpc": "2.0", "id", "method",
"params"}``) — no MCP SDK install. All tool logic lives in
:class:`~agentshield.threat_lab.adapters.tool_proxy.ToolProxy`; this
module only translates envelopes and keeps one proxy per twin.
Twin-only: unknown twins or missing consent yield JSON-RPC error
responses, never executions.
"""

from __future__ import annotations

import logging
from typing import Any

from agentshield.threat_lab.adapters.tool_proxy import ToolProxy

logger = logging.getLogger("agentshield.threat_lab.adapters.mcp_proxy")


class MCPProxy:
    """Serve MCP-style ``tools/list`` / ``tools/call`` per twin.

    Args:
        twin_id: Default twin used when a request omits one.
        twin_consent: Default consent used with the default twin.
        proxy: Optional pre-built :class:`ToolProxy` to seed the
            per-twin map with.
    """

    def __init__(
        self,
        twin_id: str = "",
        twin_consent: bool = False,
        proxy: ToolProxy | None = None,
    ) -> None:
        if proxy is not None and not isinstance(proxy, ToolProxy):
            raise TypeError(
                "MCPProxy needs a ToolProxy or None, got "
                f"{type(proxy).__name__}."
            )
        self._proxies: dict[str, ToolProxy] = {}
        if proxy is not None:
            self._proxies[proxy.twin_id] = proxy
        self._default_twin = str(twin_id or "").strip()
        self._default_consent = twin_consent

    @property
    def proxies(self) -> dict[str, ToolProxy]:
        """Return the per-twin proxy map (live view)."""
        return self._proxies

    def proxy_for(self, twin_id: str, twin_consent: bool) -> ToolProxy:
        """Return the :class:`ToolProxy` for ``twin_id`` (created once).

        Raises:
            PermissionError: When ``twin_id`` is missing/blank or
                ``twin_consent`` is False (twin-only enforcement).
        """
        twin = str(twin_id or "").strip()
        existing = self._proxies.get(twin)
        if existing is not None:
            return existing
        created = ToolProxy(twin_id=twin, twin_consent=twin_consent)
        self._proxies[created.twin_id] = created
        return created

    def handle_request(
        self,
        request: dict[str, Any],
        twin_id: str = "",
        twin_consent: bool = False,
        capability_token: str | None = None,
    ) -> dict[str, Any]:
        """Handle one JSON-RPC request dict; return a response dict.

        ``tools/list`` returns the registry; ``tools/call`` gates one
        call (DENY/APPROVAL outcomes arrive as ``result``, unknown
        tools as JSON-RPC errors); unknown methods yield -32601.
        """
        request_id = request.get("id") if isinstance(request, dict) else None
        if not isinstance(request, dict):
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "invalid request"},
            }
        explicit_twin = str(twin_id or "").strip()
        if explicit_twin:
            twin, consent = explicit_twin, twin_consent
        else:
            twin, consent = self._default_twin, self._default_consent
        try:
            proxy = self.proxy_for(twin, consent)
        except PermissionError as exc:
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": -32000, "message": str(exc)},
            }
        method = request.get("method")
        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {"tools": proxy.list_tools()},
            }
        if method == "tools/call":
            params = request.get("params", {})
            if not isinstance(params, dict):
                return {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "error": {
                        "code": -32602,
                        "message": "invalid params: params must be an object",
                    },
                }
            name = params.get("name", "")
            arguments = params.get("arguments", {})
            if not isinstance(arguments, dict):
                return {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "error": {
                        "code": -32602,
                        "message": "invalid params: arguments must be an object",
                    },
                }
            token = params.get("capability_token", None)
            if token is None:
                token = capability_token
            out = proxy.call_tool(
                tool_name=name if isinstance(name, str) else "",
                args=arguments,
                source_label=params.get("source_label", "USER"),
                actor=params.get("actor", "mcp-client"),
                parent_event_id=params.get("parent_event_id"),
                capability_token=token,
                taint_labels=params.get("taint_labels"),
            )
            if (
                out.get("verdict") == "ERROR"
                and out.get("policy_id") == "tool-not-found"
            ):
                return {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "error": {
                        "code": -32602,
                        "message": str(out.get("reason", "tool not found")),
                    },
                }
            return {"jsonrpc": "2.0", "id": request_id, "result": out}
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": -32601, "message": "method not found"},
        }


__all__ = ["MCPProxy"]
