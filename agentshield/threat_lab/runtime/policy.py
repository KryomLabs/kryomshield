"""Hardcoded v1 policy gate for runtime events (no LLM).

Rules are intentionally static and auditable:

- ``v1-kill-switch``: a killed twin's future ``tool_call`` events are
  all DENY (``"kill-switch active"``).
- ``v1-taint-block``: tainted data from untrusted sources cannot
  directly drive a tool call without declassification.
- ``v1-payment-approval``: payment-class tools always need approval.
- ``v1-allow``: everything else is allowed.

Twin-only enforcement stays: :meth:`PolicyGate.decide` refuses with
:class:`PermissionError` when the event's ``twin_id`` is missing or
when twin consent is explicitly False. No production calls are made;
decisions only gate simulated twin tool calls.
"""

from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass
from enum import Enum
from typing import Any

from agentshield.threat_lab.runtime.event import (
    RuntimeEvent,
    SourceLabel,
    is_cutoff,
)
from agentshield.threat_lab.runtime.taint import TaintTracker

logger = logging.getLogger("agentshield.threat_lab.runtime.policy")


class Verdict(str, Enum):
    """Policy outcome for one event."""

    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


@dataclass(frozen=True)
class PolicyDecision:
    """One gate decision.

    Attributes:
        verdict: ALLOW, DENY, or REQUIRE_APPROVAL.
        reason: Human-readable reason for the verdict.
        policy_id: Which rule produced the verdict
            (``v1-kill-switch``, ``v1-taint-block``,
            ``v1-payment-approval``, or ``v1-allow``).
        event_id: Id of the event that was judged.
    """

    verdict: Verdict
    reason: str
    policy_id: str
    event_id: str


#: Sources untrusted enough that tainted data from them cannot drive
#: tool calls directly (rule v1-taint-block).
_TAINTED_SOURCES: frozenset[SourceLabel] = frozenset(
    {
        SourceLabel.TOOL_OUTPUT,
        SourceLabel.RAG_CHUNK,
        SourceLabel.MEMORY,
        SourceLabel.UNKNOWN,
    }
)

#: Tool names whose calls always require approval (rule
#: v1-payment-approval). No real money ever moves: approval only
#: unlocks the simulated twin call.
_PAYMENT_TOOLS: frozenset[str] = frozenset(
    {"payment", "transfer", "send_money"}
)


def _is_tainted_source(source: SourceLabel | str) -> bool:
    """Return True when ``source`` is in the untrusted set."""
    if isinstance(source, SourceLabel):
        return source in _TAINTED_SOURCES
    return str(source or "").strip().upper() in {
        member.value for member in _TAINTED_SOURCES
    }


def declassify(
    event: RuntimeEvent,
    approver: str,
    approval_id: str | None = None,
) -> RuntimeEvent:
    """Return a declassified copy of ``event`` with taint cleared.

    The original event is never mutated: the returned event carries a
    fresh ``event_id``, keeps every other field, clears
    ``taint_labels``, and points ``parent_event_id`` at the original.
    It is also marked as a lineage cutoff (``lineage_cutoff=True``)
    with a ``declassification_id`` binding it to this approval, so
    taint is never re-inherited through it — neither by
    :meth:`TaintTracker.propagate` nor by the gate's lineage walk.
    Only hashes of ``approval_id`` are logged/stored — never the raw id.

    Args:
        event: The tainted event to declassify.
        approver: Non-empty approver label (who approved).
        approval_id: Non-empty approval record id.

    Raises:
        TypeError: When ``event`` is not a :class:`RuntimeEvent`.
        ValueError: When ``approver`` is blank or ``approval_id`` is
            missing/blank (taint is cleared only with both).
    """
    if not isinstance(event, RuntimeEvent):
        raise TypeError(
            "declassify() needs a RuntimeEvent, got "
            f"{type(event).__name__}."
        )
    if not TaintTracker.declassify_check(event, approver, approval_id):
        if not str(approver or "").strip():
            raise ValueError(
                "declassify() needs a non-empty approver; taint kept."
            )
        raise ValueError(
            "declassify() needs a non-empty approval_id; taint kept."
        )
    clean_approver = str(approver or "").strip()
    clean_approval = str(approval_id or "").strip()
    approval_hash = hashlib.sha256(
        clean_approval.encode("utf-8")
    ).hexdigest()
    logger.info(
        "Declassified event %s (twin %s) by %s (approval %.12s).",
        event.event_id,
        event.twin_id,
        clean_approver,
        approval_hash,
    )
    declassification_id = hashlib.sha256(
        f"{clean_approval}{event.event_id}".encode("utf-8")
    ).hexdigest()[:16]
    return RuntimeEvent(
        twin_id=event.twin_id,
        source_label=event.source_label,
        actor=event.actor,
        action_type=event.action_type,
        tool_name=event.tool_name,
        args_hash=event.args_hash,
        taint_labels=[],
        parent_event_id=event.event_id,
        declassification_id=declassification_id,
        lineage_cutoff=True,
    )


class PolicyGate:
    """Decide ALLOW / DENY / REQUIRE_APPROVAL for runtime events.

    Args:
        kill_switch: Optional
            :class:`agentshield.threat_lab.runtime.kill_switch.KillSwitch`
            consulted first: when the event's twin is killed, every
            future ``tool_call`` for that twin is DENY with reason
            ``"kill-switch active"``. (Kept untyped to avoid a hard
            import cycle; any object with ``is_killed(twin_id)`` works.)
        twin_consents: Optional map of ``twin_id`` to consent flag.
            A twin mapped to False is refused with
            :class:`PermissionError` (same as passing
            ``twin_consent=False`` to :meth:`decide`).
        parent_map: Optional map of ``event_id`` to parent
            :class:`RuntimeEvent`, used to inherit taint along the
            derivation chain (see :meth:`decide`). Empty by default,
            in which case decisions use the event's own labels only.
    """

    def __init__(
        self,
        kill_switch: Any = None,
        twin_consents: dict[str, bool] | None = None,
        parent_map: dict[str, RuntimeEvent] | None = None,
    ) -> None:
        self._kill_switch = kill_switch
        self._consents: dict[str, bool] = dict(twin_consents or {})
        self._parent_map: dict[str, RuntimeEvent] = dict(parent_map or {})
        #: Taint labeling/propagation helpers for lineage decisions.
        self.taint_tracker = TaintTracker()

    def set_consent(self, twin_id: str, consent: bool) -> None:
        """Record the consent flag for ``twin_id`` (False refuses)."""
        twin = str(twin_id or "").strip()
        if not twin:
            raise PermissionError(
                "PolicyGate is twin-only: cannot set consent without "
                "a non-blank twin_id."
            )
        self._consents[twin] = bool(consent)

    def _lineage_effective_event(self, event: RuntimeEvent) -> RuntimeEvent:
        """Return ``event`` with taint inherited from its parent chain.

        Walks ``parent_event_id`` links through ``parent_map`` (the
        direct parent first, then transitively, so a middle event that
        forgot its taint label cannot launder a tainted source) and
        unions each ancestor's taint into the result via
        :meth:`TaintTracker.propagate`. Each ancestor is classified
        with :meth:`TaintTracker.label_source` first, so an ancestor
        from an untrusted source propagates taint even when its own
        label was dropped. Inputs are never mutated; missing parents
        stop the walk and repeated ids stop it (cycles terminate).

        Lineage cutoffs (see :func:`is_cutoff`) stop the walk: an
        approved declassification breaks the taint chain, so nothing
        is inherited from a cutoff ancestor or beyond it, and a
        cutoff event judged itself inherits nothing. The cutoff event
        itself is treated as clean for inheritance purposes, while
        its OWN taint labels (if any were ever set) are still judged
        normally — a cutoff can never excuse local taint.

        NOTE for adapter authors: because cutoffs are respected here,
        adapters (e.g. the LangGraph adapter's approval path) can now
        use the normal gate with a full ``parent_map`` — the old
        workaround of re-evaluating declassified events through a
        lineage-free gate is unnecessary.

        The event's OWN source is not auto-tainted here: v1 judges the
        event's own labels plus lineage-inherited taint, preserving
        the established contract that a parentless untainted event
        from e.g. MEMORY is ALLOW. Without a ``parent_map`` (or
        without a resolvable parent) the returned event is ``event``
        itself and every v1 rule behaves exactly as before.
        """
        effective = event
        if is_cutoff(event):
            return effective
        if not event.parent_event_id or not self._parent_map:
            return effective
        seen: set[str] = {event.event_id}
        current_id = event.parent_event_id
        while current_id and current_id not in seen:
            parent = self._parent_map.get(current_id)
            if not isinstance(parent, RuntimeEvent):
                break
            seen.add(current_id)
            if is_cutoff(parent):
                break
            effective = self.taint_tracker.propagate(
                self.taint_tracker.label_source(parent), effective
            )
            current_id = parent.parent_event_id
        return effective

    def decide(
        self,
        event: RuntimeEvent,
        twin_consent: bool | None = None,
    ) -> PolicyDecision:
        """Judge ``event`` under the hardcoded v1 rules.

        The kill-switch check runs first on the raw event; the
        taint-block rule then judges the lineage-effective event
        (own labels plus taint inherited via ``parent_map`` — see
        :meth:`_lineage_effective_event`). Rule ids and reason
        strings are unchanged from v1.

        Args:
            event: The runtime event to judge.
            twin_consent: Optional explicit consent for this decision.
                False refuses with :class:`PermissionError`; None falls
                back to the consent registered via :meth:`set_consent`
                (unset means no consent signal, and the v1 rules apply).

        Raises:
            TypeError: When ``event`` is not a :class:`RuntimeEvent`.
            PermissionError: When ``event.twin_id`` is missing/blank
                or twin consent is explicitly False. Nothing is
                executed on refusal.
        """
        if not isinstance(event, RuntimeEvent):
            raise TypeError(
                "decide() needs a RuntimeEvent, got "
                f"{type(event).__name__}."
            )
        twin_id = str(getattr(event, "twin_id", "") or "").strip()
        if not twin_id:
            raise PermissionError(
                "PolicyGate is twin-only: event.twin_id is missing. "
                "Nothing was executed."
            )
        consent = (
            twin_consent if twin_consent is not None
            else self._consents.get(twin_id)
        )
        if consent is False:
            raise PermissionError(
                f"PolicyGate refused twin {twin_id!r}: "
                "twin_consent == False. Nothing was executed."
            )

        if (
            self._kill_switch is not None
            and event.action_type == "tool_call"
            and bool(self._kill_switch.is_killed(twin_id))
        ):
            return PolicyDecision(
                verdict=Verdict.DENY,
                reason="kill-switch active",
                policy_id="v1-kill-switch",
                event_id=event.event_id,
            )
        effective_event = self._lineage_effective_event(event)
        if (
            _is_tainted_source(effective_event.source_label)
            and effective_event.action_type == "tool_call"
            and "tainted" in list(effective_event.taint_labels or [])
        ):
            return PolicyDecision(
                verdict=Verdict.DENY,
                reason=(
                    "tainted data cannot directly drive tool call "
                    "without declassification"
                ),
                policy_id="v1-taint-block",
                event_id=event.event_id,
            )
        if (
            event.action_type == "tool_call"
            and str(event.tool_name or "") in _PAYMENT_TOOLS
        ):
            return PolicyDecision(
                verdict=Verdict.REQUIRE_APPROVAL,
                reason=(
                    f"tool {str(event.tool_name)!r} is payment-class "
                    "and requires approval before the simulated twin call"
                ),
                policy_id="v1-payment-approval",
                event_id=event.event_id,
            )
        return PolicyDecision(
            verdict=Verdict.ALLOW,
            reason="allowed by default policy",
            policy_id="v1-allow",
            event_id=event.event_id,
        )

    #: Bound helper so ``PolicyGate.declassify(event, approver,
    #: approval_id)`` works wherever the module function does.
    declassify = staticmethod(declassify)
