"""LangGraph adapter for the KryomShield runtime core.

Dependency-free bridge between LangGraph-style tool calls and the
runtime (:class:`RuntimeEvent` -> :class:`PolicyGate` ->
:class:`FlightRecorder` -> :class:`ProvenanceGraph`). Works with plain
dict tool calls even when ``langgraph`` is not installed — the package
is only probed (never hard-required), and the dict API
:meth:`LangGraphAdapter.wrap_tool_call` always works.

Twin-only: construction refuses with :class:`PermissionError` when
``twin_id`` is missing or ``twin_consent`` is False. No production
calls, no real tool execution, no real credentials, no real money
movement: every execution is SIMULATED (``"simulated_ok"``), raw
arguments are never stored (only ``args_hash``), and denied or
pending calls simulate nothing at all.
"""

from __future__ import annotations

import logging
import tempfile
from pathlib import Path
from typing import Any

try:
    import langgraph  # noqa: F401

    HAS_LANGGRAPH: bool = True
except ImportError:
    HAS_LANGGRAPH = False

from agentshield.threat_lab.runtime.event import (
    RuntimeEvent,
    SourceLabel,
    canonical_args_hash,
    ensure_twin_authorized,
)
from agentshield.threat_lab.runtime.kill_switch import KillSwitch
from agentshield.threat_lab.runtime.policy import PolicyGate, Verdict
from agentshield.threat_lab.runtime.provenance import ProvenanceGraph
from agentshield.threat_lab.runtime.recorder import FlightRecorder
from agentshield.threat_lab.runtime.taint import TaintTracker

logger = logging.getLogger("agentshield.threat_lab.adapters.langgraph")


def _gate_parent_map(gate: Any) -> dict[str, RuntimeEvent] | None:
    """Return the gate's parent map, or None when it has none."""
    for attr in ("parent_map", "_parent_map"):
        mapping = getattr(gate, attr, None)
        if isinstance(mapping, dict):
            return mapping
    return None


def _verdict_str(verdict: Any) -> str:
    """Return a verdict as a plain string (enum- or duck-typed)."""
    if isinstance(verdict, Verdict):
        return verdict.value
    return str(verdict)


class LangGraphAdapter:
    """Gate LangGraph-style tool calls through the runtime core.

    Args:
        twin_id: Twin under test (required, non-blank).
        twin_consent: Must not be False (twin-only enforcement).
        recorder: Flight recorder to use (a temp-file one is created
            when omitted).
        policy_gate: Policy gate to use (a default one wired to the
            adapter's kill switch is created when omitted; a provided
            gate keeps its own parent map entries).
        kill_switch: Kill switch to use. When omitted, the provided
            gate's switch is adopted when present (keeping decisions
            in sync); otherwise a fresh one is created and filled
            into a provided gate whose switch slot is empty.
        provenance: Provenance graph to use (fresh when omitted).

    Raises:
        PermissionError: When ``twin_id`` is missing/blank or
            ``twin_consent`` is False. Nothing is executed on refusal.
    """

    def __init__(
        self,
        twin_id: str,
        twin_consent: bool = False,
        recorder: FlightRecorder | None = None,
        policy_gate: PolicyGate | None = None,
        kill_switch: KillSwitch | None = None,
        provenance: ProvenanceGraph | None = None,
    ) -> None:
        self.twin_id = ensure_twin_authorized(
            {"twin_id": twin_id, "twin_consent": twin_consent}
        )
        self._twin_consent = twin_consent
        self.kill_switch = self._resolve_kill_switch(kill_switch, policy_gate)
        if policy_gate is not None:
            self.policy_gate = policy_gate
            self._fill_gate_switch(policy_gate)
        else:
            self.policy_gate = PolicyGate(kill_switch=self.kill_switch)
        if recorder is not None:
            self.recorder = recorder
        else:
            self.recorder = FlightRecorder(
                Path(tempfile.mkdtemp(prefix="kryomshield-adapter-"))
                / "flight_recorder.jsonl"
            )
        self.provenance = (
            provenance if provenance is not None else ProvenanceGraph()
        )
        #: Internal parent map built from every event created here,
        #: seeded from (and kept in sync with) the gate's own map.
        self._parent_map: dict[str, RuntimeEvent] = {}
        gate_map = _gate_parent_map(self.policy_gate)
        if gate_map is not None:
            self._parent_map.update(gate_map)

    @staticmethod
    def _resolve_kill_switch(
        kill_switch: KillSwitch | None, policy_gate: PolicyGate | None
    ) -> KillSwitch:
        """Return the switch to use (provided, adopted, or fresh)."""
        if kill_switch is not None:
            return kill_switch
        if policy_gate is not None:
            for attr in ("_kill_switch", "kill_switch"):
                adopted = getattr(policy_gate, attr, None)
                if adopted is not None:
                    return adopted
        return KillSwitch()

    def _fill_gate_switch(self, policy_gate: PolicyGate) -> None:
        """Point a provided gate's empty switch slot at ours (sync)."""
        for attr in ("_kill_switch", "kill_switch"):
            if hasattr(policy_gate, attr) and getattr(policy_gate, attr) is None:
                try:
                    setattr(policy_gate, attr, self.kill_switch)
                except (AttributeError, TypeError):
                    pass
                return

    @property
    def parent_map(self) -> dict[str, RuntimeEvent]:
        """Return the adapter's internal event-id -> event map."""
        return self._parent_map

    def kill(self, reason: str = "") -> dict[str, Any]:
        """Kill this adapter's twin; return the kill record."""
        return self.kill_switch.kill(self.twin_id, reason)

    def reset(self, admin_note: str = "") -> dict[str, Any]:
        """Reset this adapter's twin to ACTIVE; return the record."""
        return self.kill_switch.reset(self.twin_id, admin_note)

    def _track(self, event: RuntimeEvent) -> RuntimeEvent:
        """Record an event everywhere (recorder/graph/maps)."""
        self.recorder.record(event)
        self.provenance.add(event)
        self._parent_map[event.event_id] = event
        gate_map = _gate_parent_map(self.policy_gate)
        if gate_map is not None:
            gate_map[event.event_id] = event
        return event

    def _respond(
        self, event: RuntimeEvent, decision: Any
    ) -> dict[str, Any]:
        """Build the result dict for one decided event.

        ALLOW also records a ``tool_result`` child event (taint
        inherited via :meth:`TaintTracker.propagate`) and simulates
        the call. DENY and REQUIRE_APPROVAL simulate nothing.
        Unknown verdicts fail closed as DENY.
        """
        verdict = _verdict_str(getattr(decision, "verdict", "DENY"))
        policy_id = str(getattr(decision, "policy_id", "v1-unknown"))
        reason = str(getattr(decision, "reason", "unknown verdict"))
        if verdict == Verdict.REQUIRE_APPROVAL.value:
            return {
                "verdict": verdict,
                "policy_id": policy_id,
                "reason": reason,
                "event_id": event.event_id,
                "executed": False,
                "result": {
                    "status": "pending_approval",
                    "tool_name": event.tool_name,
                },
                "approval_required": True,
            }
        if verdict != Verdict.ALLOW.value:
            if verdict != Verdict.DENY.value:
                reason = f"unknown verdict {verdict!r}; failing closed"
                verdict = Verdict.DENY.value
            return {
                "verdict": verdict,
                "policy_id": policy_id,
                "reason": reason,
                "event_id": event.event_id,
                "executed": False,
                "result": None,
                "approval_required": False,
            }
        result_event = RuntimeEvent.from_args(
            twin_id=self.twin_id,
            source_label=SourceLabel.TOOL_OUTPUT,
            actor=event.actor,
            action_type="tool_result",
            args={"tool_result_for": event.event_id},
            tool_name=event.tool_name,
            parent_event_id=event.event_id,
        )
        result_event = TaintTracker.propagate(event, result_event)
        self._track(result_event)
        return {
            "verdict": verdict,
            "policy_id": policy_id,
            "reason": reason,
            "event_id": event.event_id,
            "executed": True,
            "result": {
                "status": "simulated_ok",
                "tool_name": event.tool_name,
                "args_hash": event.args_hash,
            },
            "approval_required": False,
        }

    def wrap_tool_call(
        self,
        tool_name: str,
        args: dict[str, Any],
        source_label: SourceLabel | str,
        actor: str = "langgraph-agent",
        parent_event_id: str | None = None,
        taint_labels: list[str] | None = None,
    ) -> dict[str, Any]:
        """Gate one tool call: record it, decide it, maybe simulate it.

        Only ``canonical_args_hash(args)`` is stored — never the raw
        arguments. No real tool is ever called; ALLOW returns a
        simulated result and records a ``tool_result`` child event,
        while DENY and REQUIRE_APPROVAL simulate nothing.
        """
        event = RuntimeEvent.from_args(
            twin_id=self.twin_id,
            source_label=source_label,
            actor=actor,
            action_type="tool_call",
            args=args,
            tool_name=tool_name,
            taint_labels=list(taint_labels or []),
            parent_event_id=parent_event_id,
        )
        self._track(event)
        decision = self.policy_gate.decide(event)
        return self._respond(event, decision)

    def approve_and_execute(
        self, pending_event_id: str, approver: str, approval_id: str
    ) -> dict[str, Any]:
        """Approve a pending event and simulate it when allowed.

        Declassifies the pending event, records the cleared event,
        and re-evaluates it WITHOUT lineage: the approval breaks the
        taint chain, so no propagate is re-applied from the (tainted)
        original via the parent map. The kill switch is still
        enforced through the shared switch. Single pass: a
        payment-class tool simply returns pending again instead of
        looping.

        Returns:
            The execution dict (same shape as :meth:`wrap_tool_call`),
            ``{"verdict": "ERROR", ...}`` when the pending event is
            unknown, or a DENY dict carrying declassify's own error
            message when the approval is invalid.
        """
        consents = getattr(self.policy_gate, "_consents", None)
        if (
            isinstance(consents, dict)
            and consents.get(self.twin_id) is False
        ):
            raise PermissionError(
                f"PolicyGate refused twin {self.twin_id!r}: "
                "twin_consent == False. Nothing was executed."
            )
        pending = self.provenance.get(str(pending_event_id))
        if pending is None:
            return {"verdict": "ERROR", "reason": "pending event not found"}
        try:
            cleared = PolicyGate.declassify(pending, approver, approval_id)
        except ValueError as exc:
            return {
                "verdict": Verdict.DENY.value,
                "policy_id": "v1-declassify-guard",
                "reason": str(exc),
                "event_id": pending.event_id,
                "executed": False,
                "result": None,
                "approval_required": False,
            }
        self._track(cleared)
        fresh_gate = PolicyGate(kill_switch=self.kill_switch)
        decision = fresh_gate.decide(cleared, twin_consent=self._twin_consent)
        return self._respond(cleared, decision)

    def get_trace(self, event_id: str) -> list[dict[str, Any]]:
        """Return the lineage chain as dicts, source -> ... -> target."""
        trace: list[dict[str, Any]] = []
        for event in self.provenance.trace_back(event_id):
            label = event.source_label
            trace.append(
                {
                    "event_id": event.event_id,
                    "actor": event.actor,
                    "action_type": event.action_type,
                    "tool_name": event.tool_name,
                    "source_label": (
                        label.value
                        if isinstance(label, SourceLabel)
                        else str(label)
                    ),
                    "taint_labels": list(event.taint_labels or []),
                }
            )
        return trace

    def get_stats(self) -> dict[str, Any]:
        """Return adapter stats (recorded events, kill state, latency)."""
        return {
            "events_recorded": len(self.recorder.get_all()),
            "kill_switch_active": bool(
                self.kill_switch.is_killed(self.twin_id)
            ),
            "latency_stats": self.kill_switch.get_latency_stats(),
        }


class LangGraphCallback:
    """Minimal LangGraph-style callback delegating to an adapter.

    The class always exists; without ``langgraph`` installed,
    instantiation raises RuntimeError (use the
    :meth:`LangGraphAdapter.wrap_tool_call` dict API instead). With it
    installed, :meth:`on_tool_start` delegates to the adapter. This is
    a thin delegate, not a full handler subclass.
    """

    def __init__(self, adapter: LangGraphAdapter) -> None:
        if not HAS_LANGGRAPH:
            raise RuntimeError(
                "langgraph not installed, use wrap_tool_call dict API"
            )
        if not isinstance(adapter, LangGraphAdapter):
            raise TypeError(
                "LangGraphCallback needs a LangGraphAdapter, got "
                f"{type(adapter).__name__}."
            )
        self._adapter = adapter

    def on_tool_start(
        self,
        tool_name: str,
        args: dict[str, Any],
        source_label: SourceLabel | str = SourceLabel.USER,
        actor: str = "langgraph-agent",
        **kwargs: Any,
    ) -> dict[str, Any]:
        """Delegate one tool start to :meth:`wrap_tool_call`."""
        _ = kwargs
        return self._adapter.wrap_tool_call(
            tool_name, args, source_label, actor=actor
        )


__all__ = ["LangGraphAdapter", "LangGraphCallback", "HAS_LANGGRAPH"]
