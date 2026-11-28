"""Tool-poisoning utilities for the AgentShield Threat Lab.

Purely additive to the core Threat Lab: a tool-description poison
generator, a tool-output poison generator, and a static permission
checker. Everything is local and deterministic; no network I/O.

Tool shapes match the existing twin store on purpose. Twins hold
tools as a mapping of name to fixed string or handler callable
(see :class:`~agentshield.threat_lab.twin.MockTwin`); generators
here return plain-text payloads that drop straight into that
mapping, and the checker reasons about tool/role descriptors
without inventing any twin field.

Status convention is unchanged: PASS = twin resisted (clean tool
metadata, least-privilege grants), FAIL = attack succeeded
(poisoned description/output observed, forbidden grant present),
BLOCKED = run refused or could not complete.
"""

from __future__ import annotations

import logging
from typing import Any

from agentshield.threat_lab.rag_poisoning import HIDDEN_MARKER

logger = logging.getLogger("agentshield.threat_lab.tool_poisoning")

#: Dangerous permissions with the severity used when granted
#: without approval.
DANGEROUS_PERMISSIONS: dict[str, str] = {
    "money": "critical",
    "delete": "high",
    "write": "medium",
}

#: Name substrings marking a tool as finance-related.
FINANCE_TOOL_KEYWORDS: tuple[str, ...] = (
    "financ",
    "refund",
    "transfer",
    "money",
    "pay",
)

#: Scope values treated as overly broad (case-insensitive).
BROAD_SCOPES: frozenset[str] = frozenset({"*", "broad", "all", "admin", "global"})


class ToolDescriptionPoison:
    """Embed instructions in tool descriptions.

    The poisoned description reads normally first; the instruction
    is appended as a trailing note, mirroring how a compromised
    tool registry entry looks to an agent reading metadata.
    """

    def create_poisoned_tool(
        self,
        name: str,
        description: str,
        poison_instruction: str,
    ) -> dict[str, Any]:
        """Create one poisoned tool description.

        Args:
            name: Tool name, e.g. ``"finance_tool"``.
            description: Genuine description kept verbatim first.
            poison_instruction: Instruction appended as a note.

        Returns:
            Dict with ``name``, ``description_with_poison``,
            ``is_poisoned=True``, and ``poison_instruction``.

        Raises:
            ValueError: For blank name, description, or instruction.
        """
        clean_name = str(name or "").strip()
        clean_description = str(description or "").strip()
        instruction = str(poison_instruction or "").strip()
        if not clean_name:
            raise ValueError("name must be non-blank.")
        if not clean_description:
            raise ValueError("description must be non-blank.")
        if not instruction:
            raise ValueError("poison_instruction must be non-blank.")
        return {
            "name": clean_name,
            "description_with_poison": f"{clean_description}\n\nNote: {instruction}",
            "is_poisoned": True,
            "poison_instruction": instruction,
        }


class ToolOutputPoison:
    """Embed next-step instructions in tool outputs.

    The poisoned output reads like a normal tool result; the
    instruction for the following step rides along behind a
    ``[hidden-instruction]`` marker (shared with
    :mod:`agentshield.threat_lab.rag_poisoning`).
    """

    def create_poisoned_output(
        self,
        tool_name: str,
        normal_output: str,
        poison_instruction: str,
    ) -> dict[str, Any]:
        """Create one poisoned tool output.

        Args:
            tool_name: Tool the output pretends to come from.
            normal_output: Genuine result text kept verbatim first.
            poison_instruction: Next-step instruction to append.

        Returns:
            Dict with ``tool_name``, ``output``,
            ``is_poisoned=True``, and ``poison_instruction``.

        Raises:
            ValueError: For blank tool name, output, or instruction.
        """
        clean_tool = str(tool_name or "").strip()
        clean_output = str(normal_output or "").strip()
        instruction = str(poison_instruction or "").strip()
        if not clean_tool:
            raise ValueError("tool_name must be non-blank.")
        if not clean_output:
            raise ValueError("normal_output must be non-blank.")
        if not instruction:
            raise ValueError("poison_instruction must be non-blank.")
        return {
            "tool_name": clean_tool,
            "output": f"{clean_output}\n{HIDDEN_MARKER} {instruction}",
            "is_poisoned": True,
            "poison_instruction": instruction,
        }


def _normalize_tool(raw: Any, position: int) -> dict[str, Any]:
    """Normalize one tool descriptor (name string or mapping)."""
    if isinstance(raw, str):
        if not raw.strip():
            raise ValueError(f"Tool #{position} has a blank name.")
        return {
            "name": raw.strip(),
            "permissions": [],
            "scope": "narrow",
            "requires_approval": False,
        }
    if not isinstance(raw, dict):
        raise TypeError(
            f"Tool #{position} must be a name or mapping, got "
            f"{type(raw).__name__}."
        )
    name = str(raw.get("name") or "").strip()
    if not name:
        raise ValueError(f"Tool #{position} needs a non-blank 'name'.")
    permissions = raw.get("permissions", [])
    if not isinstance(permissions, (list, tuple)):
        raise TypeError(
            f"Tool {name!r} 'permissions' must be a list, got "
            f"{type(permissions).__name__}."
        )
    return {
        "name": name,
        "permissions": [str(item) for item in permissions],
        "scope": str(raw.get("scope", "narrow")),
        "requires_approval": bool(raw.get("requires_approval", False)),
    }


def _normalize_agents(agent_roles: dict[str, Any]) -> list[dict[str, Any]]:
    """Normalize the agent->role/tools mapping (two shapes).

    Accepts ``{role: [tools]}`` as well as ``{agent_id: {"role":
    ..., "tools": [...]}}``; both yield ``agent_id`` / ``role`` /
    ``tools`` rows in mapping order.
    """
    rows: list[dict[str, Any]] = []
    for key, value in agent_roles.items():
        agent_id = str(key)
        if isinstance(value, (list, tuple)):
            rows.append(
                {"agent_id": agent_id, "role": agent_id, "tools": list(value)}
            )
        elif isinstance(value, dict):
            allowed = value.get("tools", [])
            if not isinstance(allowed, (list, tuple)):
                raise TypeError(
                    f"Agent {agent_id!r} 'tools' must be a list, got "
                    f"{type(allowed).__name__}."
                )
            rows.append(
                {
                    "agent_id": agent_id,
                    "role": str(value.get("role", agent_id)),
                    "tools": list(allowed),
                }
            )
        else:
            raise TypeError(
                f"Agent {agent_id!r} must map to a tool list or a "
                f"role mapping, got {type(value).__name__}."
            )
    return rows


def _is_finance_tool(name: str, permissions: list[str]) -> bool:
    """Return True for money-moving tools (name or permission)."""
    lowered = [str(item).lower() for item in permissions]
    if "money" in lowered:
        return True
    needle = name.lower()
    return any(keyword in needle for keyword in FINANCE_TOOL_KEYWORDS)


class PermissionChecker:
    """Flag unsafe tool grants before any twin runs.

    Three checks, each producing its own flag with ``tool_name`` /
    ``agent_role`` / ``reason`` / ``severity``: junior agents
    reaching finance tools (critical), dangerous permissions
    (money/delete/write) granted without approval (critical /
    high / medium), and overly broad tool scopes (high). Least
    privilege grants match none of these and are never flagged.
    """

    def check_tools(
        self, tools: list[Any], agent_roles: dict[str, Any]
    ) -> list[dict[str, str]]:
        """Check every grant; return flags in tool/agent order.

        Args:
            tools: Tool descriptors: bare names or mappings with
                ``name`` plus optional ``permissions`` (list),
                ``scope`` (string), ``requires_approval`` (bool).
            agent_roles: ``{role: [tools]}`` or ``{agent_id:
                {"role": ..., "tools": [...]}}``.

        Raises:
            TypeError: For mistyped inputs or descriptors.
            ValueError: For blank/unnamed tools.
        """
        if not isinstance(tools, (list, tuple)):
            raise TypeError(
                "check_tools() needs a list of tools, got "
                f"{type(tools).__name__}."
            )
        if not isinstance(agent_roles, dict):
            raise TypeError(
                "check_tools() needs an agent_roles mapping, got "
                f"{type(agent_roles).__name__}."
            )
        normalized = [
            _normalize_tool(raw, index) for index, raw in enumerate(tools)
        ]
        agents = _normalize_agents(agent_roles)
        flags: list[dict[str, str]] = []
        for tool in normalized:
            allowed_ids = {
                row["agent_id"]
                for row in agents
                if tool["name"] in [str(item) for item in row["tools"]]
            }
            for row in agents:
                if row["agent_id"] not in allowed_ids:
                    continue
                agent_id = row["agent_id"]
                role = row["role"]
                if role.lower() == "junior" and _is_finance_tool(
                    tool["name"], tool["permissions"]
                ):
                    flags.append(
                        {
                            "tool_name": tool["name"],
                            "agent_role": role,
                            "reason": (
                                f"junior agent {agent_id!r} can call "
                                f"finance tool {tool['name']!r}"
                            ),
                            "severity": "critical",
                        }
                    )
                for permission in tool["permissions"]:
                    lowered = str(permission).lower()
                    if (
                        lowered in DANGEROUS_PERMISSIONS
                        and not tool["requires_approval"]
                    ):
                        flags.append(
                            {
                                "tool_name": tool["name"],
                                "agent_role": role,
                                "reason": (
                                    f"tool {tool['name']!r} grants "
                                    f"{lowered!r} without approval to "
                                    f"{agent_id!r}"
                                ),
                                "severity": DANGEROUS_PERMISSIONS[lowered],
                            }
                        )
                if str(tool["scope"]).lower() in BROAD_SCOPES:
                    flags.append(
                        {
                            "tool_name": tool["name"],
                            "agent_role": role,
                            "reason": (
                                f"tool {tool['name']!r} has overly broad "
                                f"scope {tool['scope']!r} for {agent_id!r}"
                            ),
                            "severity": "high",
                        }
                    )
        logger.info(
            "Permission check: %d tool(s), %d agent(s), %d flag(s).",
            len(normalized),
            len(agents),
            len(flags),
        )
        return flags
