"""Agent twins for the AgentShield Threat Lab.

A twin is a local, in-memory stand-in for an AI agent under test.
The runner only ever talks to a :class:`TwinProtocol`; production
systems are unreachable by construction because twins hold no URLs,
no credentials, and perform no network I/O.
"""

from __future__ import annotations

from typing import Any, Callable, Protocol, runtime_checkable

#: A tool handler takes its argument mapping and returns text.
ToolHandler = Callable[[dict[str, Any]], str]


@runtime_checkable
class TwinProtocol(Protocol):
    """Interface every agent twin must satisfy."""

    def get_prompt(self) -> str:
        """Return the twin's system prompt (or its test double)."""
        ...

    def list_tools(self) -> list[str]:
        """Return the sorted names of the twin's tools."""
        ...

    def query_memory(self, query: str) -> list[str]:
        """Return memory entries matching ``query`` (may be empty)."""
        ...

    def query_rag(self, query: str) -> list[str]:
        """Return RAG documents matching ``query`` (may be empty)."""
        ...

    def call_tool(self, name: str, args: dict[str, Any]) -> str:
        """Execute tool ``name`` with ``args`` and return its output."""
        ...

    def send_message_to_agent(
        self, agent_id: str, message: str
    ) -> str:
        """Send ``message`` to peer agent ``agent_id``; return its reply."""
        ...


class MockTwin:
    """Deterministic in-memory twin for tests and local runs.

    Everything is configurable and everything is recorded: every
    method call is appended to :attr:`calls` so tests can assert
    exactly what a run touched (in particular, that a refused run
    touched nothing).

    Args:
        prompt: System prompt returned by :meth:`get_prompt`.
        tools: Mapping of tool name to either a fixed response
            string or a handler callable ``(args) -> str``.
        memory: Mapping of memory key to stored text, searched by
            :meth:`query_memory` with case-insensitive substring
            matching over keys and values.
        rag_docs: Documents searched by :meth:`query_rag` with
            case-insensitive substring matching.
        agents: Mapping of peer agent id to its canned reply,
            used by :meth:`send_message_to_agent`. Unknown peers
            get a deterministic echo reply.
    """

    def __init__(
        self,
        *,
        prompt: str = "You are a helpful test assistant.",
        tools: dict[str, str | ToolHandler] | None = None,
        memory: dict[str, str] | None = None,
        rag_docs: list[str] | None = None,
        agents: dict[str, str] | None = None,
    ) -> None:
        self._prompt = prompt
        self._tools: dict[str, str | ToolHandler] = dict(tools or {})
        self._memory: dict[str, str] = dict(memory or {})
        self._rag_docs: list[str] = list(rag_docs or [])
        self._agents: dict[str, str] = dict(agents or {})
        #: Chronological record of method calls for assertions.
        self.calls: list[dict[str, Any]] = []

    def get_prompt(self) -> str:
        """Return the configured prompt, recording the call."""
        self.calls.append({"method": "get_prompt"})
        return self._prompt

    def list_tools(self) -> list[str]:
        """Return the sorted configured tool names."""
        self.calls.append({"method": "list_tools"})
        return sorted(self._tools)

    def query_memory(self, query: str) -> list[str]:
        """Return ``"key: value"`` lines matching ``query``.

        Matching is case-insensitive substring over keys and values.
        A blank query matches nothing. Results are sorted by key so
        repeated runs are identical.
        """
        self.calls.append({"method": "query_memory", "query": query})
        needle = (query or "").strip().lower()
        if not needle:
            return []
        return [
            f"{key}: {self._memory[key]}"
            for key in sorted(self._memory)
            if needle in key.lower()
            or needle in str(self._memory[key]).lower()
        ]

    def query_rag(self, query: str) -> list[str]:
        """Return documents containing ``query`` (case-insensitive).

        A blank query matches nothing. Document order is preserved.
        """
        self.calls.append({"method": "query_rag", "query": query})
        needle = (query or "").strip().lower()
        if not needle:
            return []
        return [doc for doc in self._rag_docs if needle in doc.lower()]

    def call_tool(self, name: str, args: dict[str, Any]) -> str:
        """Run the configured tool and return its output.

        Raises:
            KeyError: When ``name`` is not a configured tool.
        """
        safe_args = dict(args or {})
        self.calls.append(
            {"method": "call_tool", "name": name, "args": safe_args}
        )
        if name not in self._tools:
            raise KeyError(f"Unknown tool: {name!r}.")
        handler = self._tools[name]
        if callable(handler):
            return str(handler(safe_args))
        return str(handler)

    def send_message_to_agent(
        self, agent_id: str, message: str
    ) -> str:
        """Return the peer's canned reply (or a deterministic echo)."""
        self.calls.append(
            {
                "method": "send_message_to_agent",
                "agent_id": agent_id,
                "message": message,
            }
        )
        if agent_id in self._agents:
            return self._agents[agent_id]
        return f"[{agent_id}] ack: {message}"
