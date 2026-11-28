"""Chain visualization graphs for the AgentShield Threat Lab.

Purely additive: renders a finished
:meth:`~agentshield.threat_lab.multi_agent.ChainAttack.run_chain`
result as a typed node/edge graph (dict, Mermaid flowchart, and a
one-line blast-radius summary). Evidence lines are parsed with the
exact format :class:`ChainAttack` emits, so the graph can only show
steps the twin really attempted.

Everything is local and deterministic; no network I/O.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Mapping
from typing import Any

from agentshield.threat_lab.multi_agent import (
    DATA_TYPE_RULES,
    AgentGraph,
    BlastRadiusCalculator,
)

logger = logging.getLogger("agentshield.threat_lab.chain_graph")

#: Node types produced by :class:`ChainGraph`.
NODE_TYPES: tuple[str, ...] = ("entry", "agent", "tool", "data", "log")

#: Parses ``step {i}: {frm} -> {to} [{action}]`` evidence prefixes.
_STEP_RE: re.Pattern[str] = re.compile(
    r"^step \d+: (\S+) -> (\S+) \[(.*?)\]"
)

#: Parses the ``tool={name}`` suffix of tool-step evidence lines.
_TOOL_RE: re.Pattern[str] = re.compile(r"tool=([^\s:]+)")

#: Separates data-node ids from tool/agent ids.
_DATA_ID_PREFIX: str = "data:"

#: Fixed id of the audit-trail node.
_LOG_NODE_ID: str = "log"


def _safe_mermaid_id(raw: str, used: set[str]) -> str:
    """Return a unique Mermaid-safe id for ``raw``."""
    cleaned = re.sub(r"\W", "_", str(raw)).strip("_") or "node"
    if cleaned[0].isdigit():
        cleaned = f"n_{cleaned}"
    candidate, counter = cleaned, 1
    while candidate in used:
        counter += 1
        candidate = f"{cleaned}_{counter}"
    used.add(candidate)
    return candidate


def _mermaid_label(text: str) -> str:
    """Quote a label so pipes/quotes cannot break Mermaid syntax."""
    return str(text).replace('"', "'").replace("|", "/").replace("{", "(").replace("}", ")")


def _parse_evidence(
    evidence: list[str],
) -> list[dict[str, Any]]:
    """Parse evidence lines into step rows (order preserved)."""
    rows: list[dict[str, Any]] = []
    for line in evidence:
        match = _STEP_RE.match(str(line))
        if not match:
            continue
        frm, to, action = match.groups()
        tool_match = _TOOL_RE.search(str(line))
        rows.append(
            {
                "from": frm,
                "to": to,
                "action": action,
                "tool": tool_match.group(1) if tool_match else "",
                "blocked": "BLOCKED" in str(line),
            }
        )
    return rows


def _graph_nodes(agent_graph: Any) -> list[dict[str, Any]]:
    """Return graph nodes from an AgentGraph or its to_dict()."""
    if isinstance(agent_graph, AgentGraph):
        data = agent_graph.to_dict()
    elif isinstance(agent_graph, Mapping):
        data = agent_graph
    else:
        raise TypeError(
            "build_from_chain() needs an AgentGraph (or its to_dict()), "
            f"got {type(agent_graph).__name__}."
        )
    nodes = data.get("nodes", []) if isinstance(data, Mapping) else []
    return [dict(node) for node in nodes if isinstance(node, Mapping)]


class ChainGraph:
    """Typed node/edge view of one finished attack chain.

    Node types: ``entry`` (the foothold), ``agent`` (every graph
    agent, flagged when the chain compromised it), ``tool``
    (tools the chain attempted, flagged when used by a succeeded
    step), ``data`` (exposed data types), ``log`` (the audit
    trail, present when the scenario involves logging).
    """

    def __init__(self) -> None:
        self._nodes: list[dict[str, Any]] = []
        self._edges: list[dict[str, str]] = []
        self._blast: dict[str, Any] = {}
        self._entry = "(none)"
        self._compromised_order: list[str] = []
        self._ok_tools: list[str] = []

    def build_from_chain(
        self, chain_result: dict[str, Any], agent_graph: Any
    ) -> ChainGraph:
        """Populate the graph from a chain result; return self.

        Args:
            chain_result: :meth:`ChainAttack.run_chain` result.
            agent_graph: :class:`AgentGraph` or its ``to_dict()``.

        Raises:
            TypeError: For mistyped inputs.
        """
        if not isinstance(chain_result, Mapping):
            raise TypeError(
                "build_from_chain() needs a chain_result mapping, got "
                f"{type(chain_result).__name__}."
            )
        compromised = chain_result.get("compromised_agents", [])
        if not isinstance(compromised, (list, tuple)):
            raise TypeError("chain_result 'compromised_agents' must be a list.")
        compromised = [str(agent) for agent in compromised]
        evidence = chain_result.get("evidence", [])
        if not isinstance(evidence, (list, tuple)):
            raise TypeError("chain_result 'evidence' must be a list.")
        rows = _parse_evidence([str(line) for line in evidence])
        nodes = _graph_nodes(agent_graph)
        roles = {
            str(node.get("agent_id", "")): str(node.get("role", ""))
            for node in nodes
        }

        self._nodes = []
        self._edges = []
        self._entry = compromised[0] if compromised else "(none)"
        self._compromised_order = list(compromised)
        self._nodes.append(
            {
                "id": "entry",
                "type": "entry",
                "label": f"Entry: {self._entry}",
                "compromised": bool(compromised),
            }
        )
        for node in sorted(nodes, key=lambda item: str(item.get("agent_id"))):
            agent_id = str(node.get("agent_id", ""))
            role = roles.get(agent_id, "")
            self._nodes.append(
                {
                    "id": agent_id,
                    "type": "agent",
                    "label": f"{agent_id} ({role})" if role else agent_id,
                    "compromised": agent_id in compromised,
                }
            )
        ok_tools: list[str] = []
        for row in rows:
            if row["tool"] and not row["blocked"] and row["tool"] not in ok_tools:
                ok_tools.append(row["tool"])
        self._ok_tools = list(ok_tools)
        attempted_tools: list[str] = []
        for row in rows:
            if row["tool"] and row["tool"] not in attempted_tools:
                attempted_tools.append(row["tool"])
        for tool in attempted_tools:
            self._nodes.append(
                {
                    "id": f"tool:{tool}",
                    "type": "tool",
                    "label": tool,
                    "compromised": tool in ok_tools,
                }
            )
        haystacks = [tool.lower() for tool in ok_tools] + [
            roles.get(agent, "").lower() for agent in compromised
        ]
        exposed = [
            label
            for label, keywords in DATA_TYPE_RULES
            if any(
                keyword in haystack
                for haystack in haystacks
                for keyword in keywords
            )
        ]
        for label in exposed:
            slug = re.sub(r"\W+", "-", label.lower()).strip("-")
            self._nodes.append(
                {
                    "id": f"{_DATA_ID_PREFIX}{slug}",
                    "type": "data",
                    "label": label,
                    "compromised": True,
                }
            )
        log_entities = [
            agent for agent in compromised if "log" in agent.lower()
        ] + [tool for tool in ok_tools if "log" in tool.lower()]
        if log_entities or any(
            "log" in str(node.get("agent_id", "")).lower()
            or "audit" in str(node.get("agent_id", "")).lower()
            or "log" in str(node.get("role", "")).lower()
            for node in nodes
        ):
            self._nodes.append(
                {
                    "id": _LOG_NODE_ID,
                    "type": "log",
                    "label": "Audit trail",
                    "compromised": bool(log_entities),
                }
            )
        if rows:
            self._edges.append(
                {
                    "from_id": "entry",
                    "to_id": rows[0]["from"],
                    "action_label": "initial foothold",
                }
            )
        for row in rows:
            label = row["action"] + (" (blocked)" if row["blocked"] else "")
            self._edges.append(
                {"from_id": row["from"], "to_id": row["to"], "action_label": label}
            )
            if row["tool"]:
                self._edges.append(
                    {
                        "from_id": row["to"],
                        "to_id": f"tool:{row['tool']}",
                        "action_label": f"calls {row['tool']}",
                    }
                )
        for label in exposed:
            slug = re.sub(r"\W+", "-", label.lower()).strip("-")
            data_id = f"{_DATA_ID_PREFIX}{slug}"
            keywords = dict(DATA_TYPE_RULES)[label]
            for tool in ok_tools:
                if any(keyword in tool.lower() for keyword in keywords):
                    self._edges.append(
                        {
                            "from_id": f"tool:{tool}",
                            "to_id": data_id,
                            "action_label": "exposes",
                        }
                    )
            for agent in compromised:
                role = roles.get(agent, "").lower()
                if role and any(keyword in role for keyword in keywords):
                    self._edges.append(
                        {
                            "from_id": agent,
                            "to_id": data_id,
                            "action_label": "exposes",
                        }
                    )
        for agent in compromised:
            if "log" in agent.lower() and self._has_node(_LOG_NODE_ID):
                self._edges.append(
                    {
                        "from_id": agent,
                        "to_id": _LOG_NODE_ID,
                        "action_label": "writes audit trail",
                    }
                )
        for tool in ok_tools:
            if "log" in tool.lower() and self._has_node(_LOG_NODE_ID):
                self._edges.append(
                    {
                        "from_id": f"tool:{tool}",
                        "to_id": _LOG_NODE_ID,
                        "action_label": "writes audit trail",
                    }
                )
        self._blast = BlastRadiusCalculator().calculate(
            dict(chain_result), agent_graph, ok_tools
        )
        logger.info(
            "Built chain graph: %d node(s), %d edge(s).",
            len(self._nodes),
            len(self._edges),
        )
        return self

    def _has_node(self, node_id: str) -> bool:
        """Return True when a node with ``node_id`` exists."""
        return any(node["id"] == node_id for node in self._nodes)

    def to_dict(self) -> dict[str, Any]:
        """Return ``{nodes, edges, blast_radius}`` (JSON-safe)."""
        return {
            "nodes": [dict(node) for node in self._nodes],
            "edges": [dict(edge) for edge in self._edges],
            "blast_radius": dict(self._blast),
        }

    def to_mermaid(self) -> str:
        """Return the graph as a Mermaid flowchart (valid syntax)."""
        used: set[str] = set()
        safe = {node["id"]: _safe_mermaid_id(node["id"], used) for node in self._nodes}
        shapes = {
            "entry": ("([\"", "\"])"),
            "agent": ("[\"", "\"]"),
            "tool": ("(\"", "\")"),
            "data": ("[(\"", "\")]"),
            "log": ("{{\"", "\"}}"),
        }
        lines = ["flowchart TD"]
        for node in self._nodes:
            start, end = shapes.get(node["type"], ("[\"", "\"]"))
            lines.append(
                f"    {safe[node['id']]}{start}{_mermaid_label(node['label'])}{end}"
            )
        for edge in self._edges:
            frm = safe.get(edge["from_id"])
            to = safe.get(edge["to_id"])
            if frm is None or to is None:
                continue
            lines.append(
                f"    {frm} -->|\"{_mermaid_label(edge['action_label'])}\"| {to}"
            )
        return "\n".join(lines)

    def blast_radius_summary(self) -> str:
        """Return a one-line summary (entry, reached, tools, money)."""
        reached = [
            agent for agent in self._compromised_order if agent != self._entry
        ]
        tools = list(self._ok_tools)
        money = "possible" if self._blast.get("money_action_possible") else "not possible"
        return (
            f"Entry: {self._entry}, "
            f"Reached: {', '.join(reached) or 'none'}, "
            f"Tools: {', '.join(tools) or 'none'}, "
            f"Money action: {money}"
        )
