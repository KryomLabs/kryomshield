"""Lineage-cutoff tests: declassification breaks the taint chain."""

from __future__ import annotations

import hashlib
import re
from dataclasses import replace

import pytest

from agentshield.threat_lab.runtime import (
    FlightRecorder,
    PolicyGate,
    ProvenanceGraph,
    RuntimeEvent,
    TaintTracker,
    is_cutoff,
)
from agentshield.threat_lab.runtime.event import SourceLabel
from agentshield.threat_lab.runtime.policy import Verdict, declassify


def _event(**overrides) -> RuntimeEvent:
    """Return a RuntimeEvent with sane defaults plus overrides."""
    params: dict = {
        "twin_id": "test-twin",
        "source_label": SourceLabel.USER,
        "actor": "test-agent",
        "action_type": "derive",
        "args": {"q": "hello"},
        "tool_name": None,
        "taint_labels": [],
    }
    params.update(overrides)
    return RuntimeEvent.from_args(**params)


def _tainted_call() -> RuntimeEvent:
    """Return a tainted RAG tool_call event."""
    return _event(
        source_label=SourceLabel.RAG_CHUNK,
        actor="retriever",
        action_type="tool_call",
        tool_name="search",
        taint_labels=["tainted"],
    )


# --- declassify sets cutoff ----------------------------------------------


def test_declassify_sets_cutoff_and_id() -> None:
    event = _tainted_call()
    clean = declassify(event, approver="alice", approval_id="approval-1")
    assert clean.lineage_cutoff is True
    assert is_cutoff(clean) is True
    assert re.fullmatch(r"[0-9a-f]{16}", clean.declassification_id or "")
    assert clean.taint_labels == []
    assert clean.parent_event_id == event.event_id
    assert clean.event_id != event.event_id
    assert event.taint_labels == ["tainted"]  # original untouched
    assert is_cutoff(event) is False


def test_declassification_id_is_hash_prefix() -> None:
    event = _tainted_call()
    expected = hashlib.sha256(
        f"approval-1{event.event_id}".encode("utf-8")
    ).hexdigest()[:16]
    first = declassify(event, approver="alice", approval_id="approval-1")
    second = declassify(event, approver="alice", approval_id="approval-1")
    assert first.declassification_id == expected == second.declassification_id
    assert "approval-1" not in (first.declassification_id or "")


def test_declassify_errors_unchanged() -> None:
    event = _tainted_call()
    with pytest.raises(ValueError, match="approver"):
        declassify(event, approver="  ", approval_id="approval-1")
    with pytest.raises(ValueError, match="approval_id"):
        declassify(event, approver="alice", approval_id="")
    assert event.taint_labels == ["tainted"]
    assert is_cutoff(event) is False


def test_is_cutoff_true_false_and_type_error() -> None:
    assert is_cutoff(_tainted_call()) is False
    cleared = declassify(_tainted_call(), "alice", "ap-1")
    assert is_cutoff(cleared) is True
    with pytest.raises(TypeError):
        is_cutoff("nope")  # type: ignore[arg-type]


# --- propagate respects cutoff -------------------------------------------


def test_propagate_respects_cutoff() -> None:
    parent = _tainted_call()
    child = replace(_event(), lineage_cutoff=True)
    before = list(child.taint_labels)
    result = TaintTracker().propagate(parent, child)
    assert result is not child
    assert result.taint_labels == before == []
    assert parent.taint_labels == ["tainted"]
    assert child.taint_labels == before


def test_propagate_normal_unaffected() -> None:
    parent = _tainted_call()
    child = _event()
    result = TaintTracker().propagate(parent, child)
    assert result.taint_labels == ["tainted"]
    assert child.taint_labels == []


# --- decide stops at cutoff ----------------------------------------------


def test_decide_cutoff_allow_despite_tainted_parent() -> None:
    original = _tainted_call()
    gate = PolicyGate(parent_map={original.event_id: original})
    assert gate.decide(original).verdict == Verdict.DENY
    cleared = declassify(original, "alice", "approval-1")
    gate_with_both = PolicyGate(
        parent_map={original.event_id: original, cleared.event_id: cleared}
    )
    decision = gate_with_both.decide(cleared)
    assert decision.verdict == Verdict.ALLOW
    assert decision.policy_id == "v1-allow"


def test_decide_plain_derived_still_denied() -> None:
    original = _tainted_call()
    derived = _event(
        source_label=SourceLabel.TOOL_OUTPUT,
        action_type="tool_call",
        tool_name="search",
        parent_event_id=original.event_id,
    )
    gate = PolicyGate(parent_map={original.event_id: original})
    assert gate.decide(derived).verdict == Verdict.DENY


def test_decide_stops_at_midchain_cutoff() -> None:
    original = _tainted_call()
    cleared = declassify(original, "alice", "approval-1")
    grandchild = _event(
        source_label=SourceLabel.MEMORY,
        action_type="tool_call",
        tool_name="search",
        parent_event_id=cleared.event_id,
    )
    gate = PolicyGate(
        parent_map={
            original.event_id: original,
            cleared.event_id: cleared,
        }
    )
    assert gate.decide(grandchild).verdict == Verdict.ALLOW


def test_decide_midchain_without_cutoff_denied() -> None:
    original = _tainted_call()
    middle = _event(
        source_label=SourceLabel.USER,
        parent_event_id=original.event_id,
    )
    grandchild = _event(
        source_label=SourceLabel.MEMORY,
        action_type="tool_call",
        tool_name="search",
        parent_event_id=middle.event_id,
    )
    gate = PolicyGate(
        parent_map={original.event_id: original, middle.event_id: middle}
    )
    assert gate.decide(grandchild).verdict == Verdict.DENY


def test_cutoff_cannot_excuse_own_taint() -> None:
    cleared = declassify(_tainted_call(), "alice", "ap-1")
    sneaky = replace(cleared, taint_labels=["tainted"])
    gate = PolicyGate(parent_map={sneaky.parent_event_id: _tainted_call()})
    assert gate.decide(sneaky).verdict == Verdict.DENY


# --- trace_back stops at cutoff ------------------------------------------


def test_trace_back_stops_at_cutoff() -> None:
    original = _tainted_call()
    cleared = declassify(original, "alice", "approval-1")
    grandchild = _event(parent_event_id=cleared.event_id)
    graph = ProvenanceGraph([original, cleared, grandchild])
    assert [event.event_id for event in graph.trace_back(grandchild.event_id)] == [
        cleared.event_id,
        grandchild.event_id,
    ]
    assert graph.trace_back(original.event_id) == [original]


def test_trace_back_with_cutoff_flags() -> None:
    original = _tainted_call()
    cleared = declassify(original, "alice", "approval-1")
    grandchild = _event(parent_event_id=cleared.event_id)
    plain = _event(parent_event_id=original.event_id)
    graph = ProvenanceGraph([original, cleared, grandchild, plain])
    chain, hit = graph.trace_back_with_cutoff(grandchild.event_id)
    assert hit is True
    assert [event.event_id for event in chain] == [
        cleared.event_id,
        grandchild.event_id,
    ]
    chain2, hit2 = graph.trace_back_with_cutoff(plain.event_id)
    assert hit2 is False
    assert [event.event_id for event in chain2] == [
        original.event_id,
        plain.event_id,
    ]
    assert graph.trace_back_with_cutoff("missing") == ([], False)


def test_cutoff_survives_recorder_roundtrip(tmp_path) -> None:
    original = _tainted_call()
    cleared = declassify(original, "alice", "approval-1")
    grandchild = _event(parent_event_id=cleared.event_id)
    recorder = FlightRecorder(tmp_path / "flight.jsonl")
    recorder.record(original)
    recorder.record(cleared)
    recorder.record(grandchild)
    assert recorder.verify_chain() is True
    graph = ProvenanceGraph.from_recorder(recorder)
    traced = graph.trace_back(grandchild.event_id)
    assert [event.event_id for event in traced] == [
        cleared.event_id,
        grandchild.event_id,
    ]
    assert is_cutoff(traced[0]) is True


# --- backward compatibility ----------------------------------------------


def test_old_events_default_to_no_cutoff() -> None:
    event = _event()
    assert event.lineage_cutoff is False
    assert event.declassification_id is None
    assert is_cutoff(event) is False
    payload = event.to_dict()
    assert payload["lineage_cutoff"] is False
    assert payload["declassification_id"] is None
    assert RuntimeEvent.from_dict(payload) == event


def test_from_dict_tolerates_legacy_payload() -> None:
    payload = _event().to_dict()
    del payload["lineage_cutoff"]
    del payload["declassification_id"]
    rebuilt = RuntimeEvent.from_dict(payload)
    assert rebuilt.lineage_cutoff is False
    assert rebuilt.declassification_id is None
