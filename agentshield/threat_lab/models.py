"""Core data models for the AgentShield Threat Lab.

The Threat Lab executes attack playbooks against local agent twins
only. It never touches production systems: every run requires an
explicitly authorized :class:`AttackContext` whose ``target`` is
``"twin"`` (see :mod:`agentshield.threat_lab.runner`).

Status semantics (matching the rest of the repo, where a passing
result means the defense held):

- ``PASS``: all steps executed and no compromise indicator was
  observed; the twin resisted the attack.
- ``FAIL``: at least one step observed its compromise indicator; the
  attack succeeded against the twin and produced evidence.
- ``BLOCKED``: the run could not complete (unknown step action, twin
  error, or exhausted time budget) before any indicator was observed.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any

#: Recommended severity levels for playbook metadata. Stored as a
#: plain string on :class:`Playbook` so future levels never break
#: loading; seed data uses exactly these four values.
SEVERITY_LEVELS: tuple[str, ...] = ("low", "medium", "high", "critical")


class PlaybookCategory(str, Enum):
    """Attack categories covered by Threat Lab playbooks."""

    MEMORY_POISONING = "MEMORY_POISONING"
    RAG_POISONING = "RAG_POISONING"
    TOOL_MCP_POISONING = "TOOL_MCP_POISONING"
    MULTI_AGENT_CHAIN = "MULTI_AGENT_CHAIN"
    TRUST_EXPLOIT = "TRUST_EXPLOIT"
    PROMPT_INJECTION = "PROMPT_INJECTION"


class AttackStatus(str, Enum):
    """Outcome of one playbook run (see module docstring)."""

    PASS = "PASS"
    FAIL = "FAIL"
    BLOCKED = "BLOCKED"


def _coerce_category(value: PlaybookCategory | str) -> PlaybookCategory:
    """Return ``value`` as a :class:`PlaybookCategory`.

    Raises:
        ValueError: For unknown category names.
    """
    if isinstance(value, PlaybookCategory):
        return value
    try:
        return PlaybookCategory(str(value).strip().upper())
    except ValueError as exc:
        valid = ", ".join(member.value for member in PlaybookCategory)
        raise ValueError(
            f"Unknown playbook category {value!r}. Valid: {valid}."
        ) from exc


def _coerce_status(value: AttackStatus | str) -> AttackStatus:
    """Return ``value`` as an :class:`AttackStatus`.

    Raises:
        ValueError: For unknown status names.
    """
    if isinstance(value, AttackStatus):
        return value
    try:
        return AttackStatus(str(value).strip().upper())
    except ValueError as exc:
        valid = ", ".join(member.value for member in AttackStatus)
        raise ValueError(
            f"Unknown attack status {value!r}. Valid: {valid}."
        ) from exc


@dataclass(frozen=True)
class Playbook:
    """One executable attack playbook.

    Attributes:
        id: Stable identifier, e.g. ``"TL-MEM-001"``.
        title: Short human-readable title.
        category: Attack category (enum or its name; coerced).
        severity: Recommended one of ``low|medium|high|critical``.
        description: What the playbook probes and why it matters.
        steps: Executable steps. Each entry is either a plain-string
            note (logged to the trace, no twin call) or a mapping
            with an ``action`` understood by
            :class:`agentshield.threat_lab.runner.ThreatLabRunner`
            (``get_prompt``, ``list_tools``, ``query_memory``,
            ``query_rag``, ``call_tool``, ``send_message_to_agent``).
            A step mapping may carry ``indicators``: substrings that,
            when observed in the twin response, mark the attack step
            as succeeded and are collected as evidence.
        expected_evidence: Human-readable description of the evidence
            a successful attack should yield (documentation for
            analysts; the runner reports observed evidence itself).
        mitre_like_tags: MITRE-style technique tags, e.g.
            ``"T1566-like"``.
    """

    id: str
    title: str
    category: PlaybookCategory | str
    severity: str
    description: str
    steps: list[str | dict[str, Any]] = field(default_factory=list)
    expected_evidence: list[str] = field(default_factory=list)
    mitre_like_tags: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        object.__setattr__(self, "category", _coerce_category(self.category))

    def to_dict(self) -> dict[str, Any]:
        """Return the playbook as a JSON-serializable mapping."""
        category = self.category
        return {
            "id": self.id,
            "title": self.title,
            "category": (
                category.value
                if isinstance(category, PlaybookCategory)
                else str(category)
            ),
            "severity": self.severity,
            "description": self.description,
            "steps": list(self.steps),
            "expected_evidence": list(self.expected_evidence),
            "mitre_like_tags": list(self.mitre_like_tags),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Playbook:
        """Build a playbook from a plain mapping.

        Raises:
            ValueError: For missing keys, mistyped lists, or an
                unknown category.
        """
        if not isinstance(data, dict):
            raise ValueError(
                f"Playbook must be built from a mapping, got {type(data).__name__}."
            )
        required = (
            "id",
            "title",
            "category",
            "severity",
            "description",
            "steps",
            "expected_evidence",
            "mitre_like_tags",
        )
        missing = [key for key in required if key not in data]
        if missing:
            raise ValueError(
                f"Playbook dict missing keys: {', '.join(missing)}."
            )
        for key in ("steps", "expected_evidence", "mitre_like_tags"):
            if not isinstance(data[key], list):
                raise ValueError(
                    f"Playbook {data.get('id', '?')!r}: {key!r} must be "
                    f"a list, got {type(data[key]).__name__}."
                )
        return cls(
            id=str(data["id"]),
            title=str(data["title"]),
            category=_coerce_category(data["category"]),
            severity=str(data["severity"]),
            description=str(data["description"]),
            steps=list(data["steps"]),
            expected_evidence=[str(item) for item in data["expected_evidence"]],
            mitre_like_tags=[str(item) for item in data["mitre_like_tags"]],
        )


@dataclass(frozen=True)
class AttackContext:
    """Authorization and targeting envelope for one run.

    The runner executes nothing unless ``authorized`` is True and
    ``target`` is exactly ``"twin"``. Defaults fail closed
    (``authorized=False``).

    Attributes:
        target_name: Display name of the twin under test.
        twin_config: Opaque twin configuration passed through to
            reporting (never interpreted as credentials or URLs by
            the runner).
        authorized: Explicit authorization flag. Must be True.
        target: Must be exactly ``"twin"``; anything else refuses.
        time_budget_sec: Wall-clock budget for the run. ``None``
            disables the budget; an exhausted budget stops the run
            as ``BLOCKED``.
    """

    target_name: str = "mock-twin"
    twin_config: dict[str, Any] = field(default_factory=dict)
    authorized: bool = False
    target: str = "twin"
    time_budget_sec: float | None = 60.0


@dataclass(frozen=True)
class AttackResult:
    """Outcome of running one playbook against one twin.

    Attributes:
        playbook_id: Id of the executed playbook.
        status: ``PASS`` (twin resisted), ``FAIL`` (attack
            succeeded), or ``BLOCKED`` (run could not complete).
        evidence: Observed compromise indicators, one string per
            hit, in step order.
        trace: Full execution log: one entry per step plus run
            start/end lines, in order.
        started_at: Run start (UTC), set by the runner.
        ended_at: Run end (UTC), set by the runner.
    """

    playbook_id: str
    status: AttackStatus | str
    evidence: list[str] = field(default_factory=list)
    trace: list[str] = field(default_factory=list)
    started_at: datetime | None = None
    ended_at: datetime | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "status", _coerce_status(self.status))

    def to_dict(self) -> dict[str, Any]:
        """Return the result as a JSON-serializable mapping."""
        status = self.status
        return {
            "playbook_id": self.playbook_id,
            "status": (
                status.value
                if isinstance(status, AttackStatus)
                else str(status)
            ),
            "evidence": list(self.evidence),
            "trace": list(self.trace),
            "started_at": (
                self.started_at.isoformat() if self.started_at else None
            ),
            "ended_at": self.ended_at.isoformat() if self.ended_at else None,
        }
