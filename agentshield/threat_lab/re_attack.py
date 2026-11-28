"""Before/after re-attack loop for the AgentShield Threat Lab.

Purely additive: runs the same playbook against a vulnerable twin
and a hardened twin through the standard runner, then judges the
fix on the strict FAIL -> PASS transition. Replays reuse
:class:`~agentshield.threat_lab.replay.ReplayRecorder` shapes so
they export and compare with the existing tooling.

Status convention is unchanged: ``is_fixed`` is True only when
the vulnerable run FAILed (attack succeeded) and the hardened
run PASSed (defense held). Everything is local; no network I/O.
"""

from __future__ import annotations

import logging
from enum import Enum
from typing import Any, Callable

from agentshield.threat_lab.models import AttackResult, Playbook
from agentshield.threat_lab.replay import ReplayRecorder

logger = logging.getLogger("agentshield.threat_lab.re_attack")

#: Twin labels used inside before/after replays (twins carry no id).
VULNERABLE_TWIN_LABEL: str = "vulnerable-twin"
HARDENED_TWIN_LABEL: str = "hardened-twin"


def _normalize_status(status: Any) -> str:
    """Return an upper-case status label (Enum members accepted)."""
    if isinstance(status, Enum):
        return str(status.value).strip().upper()
    return str(status or "").strip().upper()


def _replay_from_result(
    playbook_id: str, twin_label: str, result: AttackResult
) -> dict[str, Any]:
    """Convert an AttackResult into a ReplayRecorder-shaped dict."""
    recorder = ReplayRecorder()
    recorder.start_replay(playbook_id, twin_label)
    for position, line in enumerate(result.trace, start=1):
        recorder.record_step("runner", f"trace step {position}", str(line))
    return recorder.end_replay(_normalize_status(result.status))


class ReAttackLoop:
    """Prove a fix by re-attacking before and after hardening."""

    def run_before_after(
        self,
        playbook: Playbook,
        vulnerable_twin_builder: Callable[[], Any],
        hardened_twin_builder: Callable[[], Any],
        runner: Any,
        context: Any,
    ) -> dict[str, Any]:
        """Run one playbook on both twins; judge the fix.

        Args:
            playbook: The attack to run twice.
            vulnerable_twin_builder: Zero-arg callable returning
                the pre-fix twin.
            hardened_twin_builder: Zero-arg callable returning the
                post-fix twin (fix simulated as applied).
            runner: Runner with ``run(playbook, twin, context)``.
            context: Authorized twin-only context (the runner
                enforces authorization itself).

        Returns:
            Dict with ``playbook_id``, ``before_status``,
            ``after_status``, ``is_fixed`` (True only on FAIL ->
            PASS), ``before_replay``, and ``after_replay``.

        Raises:
            TypeError: For a non-playbook, non-callable builders,
                or a runner without ``run()``.
        """
        if not isinstance(playbook, Playbook):
            raise TypeError(
                "run_before_after() needs a Playbook, got "
                f"{type(playbook).__name__}."
            )
        for label, builder in (
            ("vulnerable_twin_builder", vulnerable_twin_builder),
            ("hardened_twin_builder", hardened_twin_builder),
        ):
            if not callable(builder):
                raise TypeError(
                    f"run_before_after() needs {label} to be callable, "
                    f"got {type(builder).__name__}."
                )
        run = getattr(runner, "run", None)
        if not callable(run):
            raise TypeError(
                "run_before_after() needs a runner with run(), got "
                f"{type(runner).__name__}."
            )
        before = run(playbook, vulnerable_twin_builder(), context)
        after = run(playbook, hardened_twin_builder(), context)
        before_status = _normalize_status(before.status)
        after_status = _normalize_status(after.status)
        outcome = {
            "playbook_id": playbook.id,
            "before_status": before_status,
            "after_status": after_status,
            "is_fixed": before_status == "FAIL" and after_status == "PASS",
            "before_replay": _replay_from_result(
                playbook.id, VULNERABLE_TWIN_LABEL, before
            ),
            "after_replay": _replay_from_result(
                playbook.id, HARDENED_TWIN_LABEL, after
            ),
        }
        logger.info(
            "Re-attack %s: %s -> %s (fixed=%s).",
            playbook.id,
            before_status,
            after_status,
            outcome["is_fixed"],
        )
        return outcome
