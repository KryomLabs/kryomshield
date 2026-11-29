"""AgentShield Threat Lab adapters: framework bridges to runtime core.

Twin-only: every adapter refuses with :class:`PermissionError` when
``twin_id`` is missing or ``twin_consent`` is False. All tool
executions are SIMULATED against the twin — no production calls, no
real tools, no real credentials, no real money movement.
"""

from agentshield.threat_lab.adapters.langgraph_adapter import (
    HAS_LANGGRAPH,
    LangGraphAdapter,
    LangGraphCallback,
)
from agentshield.threat_lab.adapters.mcp_proxy import MCPProxy
from agentshield.threat_lab.adapters.tool_proxy import ToolProxy, ToolSpec

__all__ = [
    "LangGraphAdapter",
    "LangGraphCallback",
    "HAS_LANGGRAPH",
    "ToolProxy",
    "ToolSpec",
    "MCPProxy",
]
