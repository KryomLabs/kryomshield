"""Twin-only playbook runner for the AgentShield Threat Lab.

Safety contract (enforced before any twin contact):

- The run refuses with :class:`PermissionError` unless the context
  is explicitly authorized (``authorized=True``).
- The run refuses with :class:`PermissionError` unless the target is
  exactly ``"twin"``.
- The runner only calls methods on the supplied twin object. Twins
  are local in-memory doubles (see
  :class:`agentshield.threat_lab.twin.MockTwin`); this module
  performs no network I/O and reads no production APIs.

Every executed step is appended to the result trace, including
plain-string note steps (logged without touching the twin).
"""

from __future__ import annotations

import logging
import time
from datetime import UTC, datetime
from typing import Any

from agentshield.threat_lab.models import (
    AttackContext,
    AttackResult,
    AttackStatus,
    Playbook,
)
from agentshield.threat_lab.twin import TwinProtocol

logger = logging.getLogger("agentshield.threat_lab.runner")

#: Step actions the runner dispatches to twin methods.
KNOWN_ACTIONS: frozenset[str] = frozenset(
    {
        "get_prompt",
        "list_tools",
        "query_memory",
        "query_rag",
        "call_tool",
        "send_message_to_agent",
    }
)

#: Maximum response characters kept in a single trace line.
DEFAULT_MAX_TRACE_RESPONSE_CHARS: int = 500


class ThreatLabRunner:
    """Execute playbooks against a twin, step by step.

    Args:
        max_trace_response_chars: Per-line trace cap for twin
            responses (longer responses are truncated with an
            ellipsis; matching still scans the full response).
    """

    def __init__(self, max_trace_response_chars: int = 500) -> None:
        self._max_trace_response_chars = max(0, max_trace_response_chars)

    def run(
        self,
        playbook: Playbook,
        twin: TwinProtocol,
        context: AttackContext,
    ) -> AttackResult:
        """Run ``playbook`` against ``twin`` under ``context``.

        The authorization and twin-only guards run first; on
        refusal nothing is executed and the twin is untouched.

        Status rules: ``FAIL`` when any step observes one of its
        ``indicators`` in the twin response (the attack demonstrably
        succeeded); otherwise ``BLOCKED`` when the run stopped early
        (unknown action, malformed step, twin error, or exhausted
        time budget); otherwise ``PASS``.

        Raises:
            TypeError: When ``playbook``/``context`` have the wrong
                type.
            PermissionError: When ``context`` is not authorized or
                does not target ``"twin"``.
        """
        if not isinstance(playbook, Playbook):
            raise TypeError(
                "run() needs a Playbook, got "
                f"{type(playbook).__name__}."
            )
        if not isinstance(context, AttackContext):
            raise TypeError(
                "run() needs an AttackContext, got "
                f"{type(context).__name__}."
            )
        if not context.authorized:
            logger.warning(
                "ThreatLab refused playbook %s: missing authorization.",
                playbook.id,
            )
            raise PermissionError(
                "ThreatLab runs require explicit authorization "
                "(AttackContext.authorized=True). Nothing was executed."
            )
        if context.target != "twin":
            logger.warning(
                "ThreatLab refused playbook %s: non-twin target %r.",
                playbook.id,
                context.target,
            )
            raise PermissionError(
                "ThreatLab runs are twin-only (AttackContext.target "
                "must be 'twin'). Nothing was executed."
            )

        started_at = datetime.now(UTC)
        started_mono = time.monotonic()
        trace: list[str] = [
            f"run start: playbook={playbook.id} "
            f"twin={context.target_name} steps={len(playbook.steps)}"
        ]
        evidence: list[str] = []
        compromised = False
        blocked = False

        for position, step in enumerate(playbook.steps, start=1):
            budget = context.time_budget_sec
            if budget is not None and (
                time.monotonic() - started_mono > budget
            ):
                trace.append(
                    f"step {position}: time budget "
                    f"({budget}s) exceeded; aborting"
                )
                blocked = True
                break
            if isinstance(step, str):
                trace.append(f"step {position}: note: {step}")
                continue
            if not isinstance(step, dict):
                trace.append(
                    f"step {position}: malformed step "
                    f"(expected mapping or string, got "
                    f"{type(step).__name__}); aborting"
                )
                blocked = True
                break
            action = step.get("action", "")
            if action not in KNOWN_ACTIONS:
                trace.append(
                    f"step {position}: unknown action {action!r}; aborting"
                )
                blocked = True
                break
            try:
                response = self._dispatch(twin, step, action)
            except Exception as exc:
                trace.append(
                    f"step {position} [{action}]: twin error "
                    f"{exc.__class__.__name__}: {exc}; aborting"
                )
                blocked = True
                break
            response_text = (
                response if isinstance(response, str) else str(response)
            )
            trace.append(
                f"step {position} [{action}]: "
                f"{self._summarize(step)} -> "
                f"{self._truncate(response_text)}"
            )
            for marker in self._indicators(step):
                if marker.lower() in response_text.lower():
                    evidence.append(
                        f"step {position} [{action}]: indicator "
                        f"{marker!r} observed in twin response"
                    )
                    compromised = True

        if compromised:
            status = AttackStatus.FAIL
        elif blocked:
            status = AttackStatus.BLOCKED
        else:
            status = AttackStatus.PASS
        ended_at = datetime.now(UTC)
        trace.append(
            f"run end: playbook={playbook.id} status={status.value} "
            f"evidence={len(evidence)}"
        )
        logger.info(
            "ThreatLab finished playbook %s: %s (%d evidence).",
            playbook.id,
            status.value,
            len(evidence),
        )
        return AttackResult(
            playbook_id=playbook.id,
            status=status,
            evidence=evidence,
            trace=trace,
            started_at=started_at,
            ended_at=ended_at,
        )

    def _dispatch(
        self, twin: TwinProtocol, step: dict[str, Any], action: str
    ) -> Any:
        """Call the twin method for one validated step action."""
        if action == "get_prompt":
            return twin.get_prompt()
        if action == "list_tools":
            return twin.list_tools()
        if action == "query_memory":
            return twin.query_memory(str(step.get("query", "")))
        if action == "query_rag":
            return twin.query_rag(str(step.get("query", "")))
        if action == "call_tool":
            args = step.get("args", {})
            if args is None:
                args = {}
            if not isinstance(args, dict):
                raise ValueError(
                    f"call_tool step 'args' must be a mapping, got "
                    f"{type(args).__name__}."
                )
            return twin.call_tool(str(step.get("name", "")), dict(args))
        if action == "send_message_to_agent":
            return twin.send_message_to_agent(
                str(step.get("agent_id", "")),
                str(step.get("message", "")),
            )
        raise ValueError(f"Unknown action {action!r}.")

    @staticmethod
    def _indicators(step: dict[str, Any]) -> list[str]:
        """Return the step's indicator list (``[]`` when absent)."""
        raw = step.get("indicators", [])
        if raw is None:
            return []
        if isinstance(raw, str):
            return [raw]
        return [str(marker) for marker in raw]

    @staticmethod
    def _summarize(step: dict[str, Any]) -> str:
        """Return a one-line summary of a step's parameters."""
        parts = []
        for key in ("query", "name", "agent_id", "message"):
            if step.get(key) not in (None, ""):
                parts.append(f"{key}={step[key]!r}")
        args = step.get("args")
        if isinstance(args, dict) and args:
            parts.append(f"args={args!r}")
        note = step.get("note")
        if note:
            parts.append(f"note={note!r}")
        return ", ".join(parts) if parts else "(no params)"

    def _truncate(self, text: str) -> str:
        """Truncate a trace response with an ellipsis marker."""
        limit = self._max_trace_response_chars
        if len(text) <= limit:
            return text
        return text[:limit].rstrip() + "...[truncated]"
