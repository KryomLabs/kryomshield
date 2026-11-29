"""Taint propagation + provenance graph tests (runtime core add-on)."""

from __future__ import annotations

import re
from dataclasses import replace
from pathlib import Path

import pytest

import agentshield.threat_lab as threat_lab
from agentshield.threat_lab.runtime import (
    FlightRecorder,
    PolicyGate,
    ProvenanceGraph,
    RuntimeEvent,
    TaintTracker,
)
from agentshield.threat_lab.runtime.event import SourceLabel
from agentshield.threat_lab.runtime.policy import Verdict, declassify

RUNTIME_DIR = (
    Path(__file__).resolve().parents[2]
    / "agentshield"
    / "threat_lab"
    / "runtime"
)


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


def _chain() -> tuple[RuntimeEvent, RuntimeEvent, RuntimeEvent]:
    """Return a 3-hop chain: RAG tainted -> USER derived -> tool_call.

    The middle event "forgot" its taint label (no labels at all).
    """
    first = _event(
        source_label=SourceLabel.RAG_CHUNK,
        actor="retriever",
        taint_labels=["tainted"],
    )
    second = _event(
        source_label=SourceLabel.USER,
        actor="summarizer",
        parent_event_id=first.event_id,
    )
    third = _event(
        source_label=SourceLabel.TOOL_OUTPUT,
        actor="tool-agent",
        action_type="tool_call",
        tool_name="search",
        parent_event_id=second.event_id,
    )
    return first, second, third


# --- TaintTracker.label_source -------------------------------------------


@pytest.mark.parametrize(
    "source",
    [
        SourceLabel.TOOL_OUTPUT,
        SourceLabel.RAG_CHUNK,
        SourceLabel.MEMORY,
        SourceLabel.UNKNOWN,
    ],
)
def test_label_source_adds_tainted(source: SourceLabel) -> None:
    event = _event(source_label=source, taint_labels=[])
    labeled = TaintTracker().label_source(event)
    assert labeled is not event
    assert labeled.taint_labels == ["tainted"]
    assert event.taint_labels == []  # input untouched


@pytest.mark.parametrize(
    "source", [SourceLabel.SYSTEM_TRUSTED, SourceLabel.USER]
)
def test_label_source_clean_sources_unchanged(source: SourceLabel) -> None:
    event = _event(source_label=source, taint_labels=[])
    assert TaintTracker().label_source(event) is event


def test_label_source_keeps_existing_taint_without_duplicate() -> None:
    event = _event(
        source_label=SourceLabel.RAG_CHUNK, taint_labels=["tainted"]
    )
    labeled = TaintTracker().label_source(event)
    assert labeled is event
    assert labeled.taint_labels == ["tainted"]


def test_label_source_rejects_non_event() -> None:
    with pytest.raises(TypeError):
        TaintTracker().label_source("nope")  # type: ignore[arg-type]


# --- TaintTracker.is_tainted ---------------------------------------------


@pytest.mark.parametrize(
    ("labels", "expected"),
    [(["tainted"], True), ([], False), (["other"], False)],
)
def test_is_tainted(labels: list[str], expected: bool) -> None:
    assert TaintTracker().is_tainted(_event(taint_labels=labels)) is expected


# --- TaintTracker.propagate ----------------------------------------------


def test_propagate_inherits_taint_without_mutation() -> None:
    parent = _event(
        source_label=SourceLabel.RAG_CHUNK, taint_labels=["tainted"]
    )
    child = _event(source_label=SourceLabel.USER, taint_labels=[])
    parent_before = list(parent.taint_labels)
    child_before = list(child.taint_labels)
    result = TaintTracker().propagate(parent, child)
    assert result is not child
    assert result.taint_labels == ["tainted"]
    assert result.parent_event_id == child.parent_event_id
    assert parent.taint_labels == parent_before
    assert child.taint_labels == child_before


@pytest.mark.parametrize(
    "source", [SourceLabel.SYSTEM_TRUSTED, SourceLabel.USER]
)
def test_propagate_clean_parent_adds_nothing(source: SourceLabel) -> None:
    parent = _event(source_label=source, taint_labels=[])
    child = _event(taint_labels=[])
    result = TaintTracker().propagate(parent, child)
    assert result.taint_labels == []
    assert parent.taint_labels == []
    assert child.taint_labels == []


def test_propagate_does_not_duplicate_labels() -> None:
    parent = _event(taint_labels=["tainted", "pii"])
    child = _event(taint_labels=["tainted"])
    result = TaintTracker().propagate(parent, child)
    assert sorted(result.taint_labels) == ["pii", "tainted"]
    assert child.taint_labels == ["tainted"]


# --- TaintTracker.declassify_check + declassify ---------------------------


@pytest.mark.parametrize(
    ("approver", "approval_id", "expected"),
    [
        ("alice", "approval-1", True),
        ("", "approval-1", False),
        ("   ", "approval-1", False),
        ("alice", "", False),
        ("alice", None, False),
        ("", "", False),
    ],
)
def test_declassify_check(
    approver: str, approval_id: str | None, expected: bool
) -> None:
    event = _event(taint_labels=["tainted"])
    assert (
        TaintTracker().declassify_check(event, approver, approval_id)
        is expected
    )


def test_declassify_clears_taint_with_both() -> None:
    event = _event(
        source_label=SourceLabel.RAG_CHUNK, taint_labels=["tainted"]
    )
    clean = declassify(event, approver="alice", approval_id="approval-1")
    assert clean.taint_labels == []
    assert clean.parent_event_id == event.event_id
    assert event.taint_labels == ["tainted"]


def test_declassify_keeps_taint_without_both() -> None:
    event = _event(taint_labels=["tainted"])
    with pytest.raises(ValueError, match="approver"):
        declassify(event, approver="", approval_id="approval-1")
    with pytest.raises(ValueError, match="approval_id"):
        declassify(event, approver="alice", approval_id="")
    assert event.taint_labels == ["tainted"]


# --- PolicyGate lineage integration --------------------------------------


def test_three_hop_chain_denied_via_parent_map() -> None:
    first, second, third = _chain()
    assert "tainted" not in second.taint_labels  # middle forgot label
    assert "tainted" not in third.taint_labels
    gate = PolicyGate(
        parent_map={first.event_id: first, second.event_id: second}
    )
    decision = gate.decide(third)
    assert decision.verdict == Verdict.DENY
    assert decision.reason == (
        "tainted data cannot directly drive tool call "
        "without declassification"
    )
    assert decision.policy_id == "v1-taint-block"
    assert decision.event_id == third.event_id
    # Without lineage the same event is ALLOW: propagation drove DENY.
    assert PolicyGate().decide(third).verdict == Verdict.ALLOW
    # Inputs never mutated by decide().
    assert third.taint_labels == []
    assert second.taint_labels == []


def test_middle_untrusted_source_propagates_without_label() -> None:
    clean = _event(source_label=SourceLabel.USER, actor="writer")
    middle = _event(
        source_label=SourceLabel.TOOL_OUTPUT,  # untrusted, label forgotten
        actor="tool-agent",
        parent_event_id=clean.event_id,
    )
    call = _event(
        source_label=SourceLabel.MEMORY,
        action_type="tool_call",
        tool_name="search",
        parent_event_id=middle.event_id,
    )
    gate = PolicyGate(
        parent_map={clean.event_id: clean, middle.event_id: middle}
    )
    assert gate.decide(call).verdict == Verdict.DENY


def test_clean_lineage_stays_allowed() -> None:
    first = _event(source_label=SourceLabel.USER, actor="writer")
    call = _event(
        source_label=SourceLabel.USER,
        action_type="tool_call",
        tool_name="search",
        parent_event_id=first.event_id,
    )
    gate = PolicyGate(parent_map={first.event_id: first})
    assert gate.decide(call).verdict == Verdict.ALLOW


def test_gate_lineage_walk_terminates_on_cycle() -> None:
    left = _event(
        source_label=SourceLabel.MEMORY,
        action_type="tool_call",
        tool_name="search",
    )
    right = _event(source_label=SourceLabel.USER, actor="other")
    left = replace(left, parent_event_id="right-id")
    right = replace(right, parent_event_id="left-id")
    object.__setattr__(left, "event_id", "left-id")
    object.__setattr__(right, "event_id", "right-id")
    gate = PolicyGate(parent_map={"left-id": left, "right-id": right})
    assert gate.decide(left).verdict == Verdict.ALLOW  # terminates


def test_policy_gate_exposes_taint_tracker() -> None:
    gate = PolicyGate()
    assert isinstance(gate.taint_tracker, TaintTracker)
    assert gate.taint_tracker.is_tainted(_event(taint_labels=["tainted"]))


# --- ProvenanceGraph -----------------------------------------------------


def test_trace_back_returns_source_to_target_order() -> None:
    first, second, third = _chain()
    graph = ProvenanceGraph([first, second, third])
    assert [event.event_id for event in graph.trace_back(third.event_id)] == [
        first.event_id,
        second.event_id,
        third.event_id,
    ]


def test_trace_back_missing_event_returns_empty() -> None:
    graph = ProvenanceGraph([_event()])
    assert graph.trace_back("no-such-id") == []


def test_trace_back_missing_parent_stops() -> None:
    second = _event(actor="middle", parent_event_id="ghost-parent")
    third = _event(actor="leaf", parent_event_id=second.event_id)
    graph = ProvenanceGraph([second, third])
    assert [event.event_id for event in graph.trace_back(third.event_id)] == [
        second.event_id,
        third.event_id,
    ]
    assert graph.trace_back(second.event_id) == [second]


def test_trace_back_cycle_terminates() -> None:
    left = _event(actor="left")
    right = _event(actor="right", parent_event_id=left.event_id)
    left = replace(left, parent_event_id=right.event_id)
    graph = ProvenanceGraph([left, right])
    traced = graph.trace_back(left.event_id)
    assert {event.event_id for event in traced} == {
        left.event_id,
        right.event_id,
    }
    assert len(traced) == 2  # no repeats, no hang


def test_children_returns_direct_only() -> None:
    root = _event(actor="root")
    child_a = _event(actor="a", parent_event_id=root.event_id)
    child_b = _event(actor="b", parent_event_id=root.event_id)
    grandchild = _event(actor="g", parent_event_id=child_a.event_id)
    graph = ProvenanceGraph([root, child_a, child_b, grandchild])
    assert {event.event_id for event in graph.children(root.event_id)} == {
        child_a.event_id,
        child_b.event_id,
    }
    assert graph.children(child_a.event_id) == [grandchild]
    assert graph.children(grandchild.event_id) == []


def test_get_source_labels_along_chain() -> None:
    first, second, third = _chain()
    graph = ProvenanceGraph([first, second, third])
    assert graph.get_source_labels(third.event_id) == [
        "RAG_CHUNK",
        "USER",
        "TOOL_OUTPUT",
    ]
    assert graph.get_source_labels("missing") == []


def test_from_recorder_builds_graph(tmp_path: Path) -> None:
    first, second, third = _chain()
    recorder = FlightRecorder(tmp_path / "flight.jsonl")
    recorder.record(first)
    recorder.record(second)
    recorder.record(third)
    assert recorder.verify_chain() is True
    graph = ProvenanceGraph.from_recorder(recorder)
    assert len(graph) == 3
    assert [event.event_id for event in graph.trace_back(third.event_id)] == [
        first.event_id,
        second.event_id,
        third.event_id,
    ]
    assert graph.get_source_labels(third.event_id)[0] == "RAG_CHUNK"


def test_from_recorder_rejects_non_recorder() -> None:
    with pytest.raises(TypeError):
        ProvenanceGraph.from_recorder("nope")  # type: ignore[arg-type]


def test_provenance_add_many_len_contains_get() -> None:
    first, second, _ = _chain()
    graph = ProvenanceGraph()
    assert len(graph) == 0
    graph.add(first)
    graph.add_many([second])
    assert len(graph) == 2
    assert first.event_id in graph
    assert "missing" not in graph
    assert graph.get(first.event_id) == first
    assert graph.get("missing") is None
    with pytest.raises(TypeError):
        graph.add("nope")  # type: ignore[arg-type]


# --- Exports + hygiene ---------------------------------------------------


def test_taint_provenance_exports_available() -> None:
    import agentshield.threat_lab.runtime as runtime

    for name in ("TaintTracker", "ProvenanceGraph"):
        assert name in runtime.__all__
        assert name in threat_lab.__all__
        assert getattr(threat_lab, name) is not None


def test_new_files_have_no_networking_imports() -> None:
    forbidden = re.compile(
        r"^\s*(?:import|from)\s+"
        r"(socket|ssl|urllib|http\.client|http\.server|requests|httpx|urllib3|aiohttp)\b",
        re.MULTILINE,
    )
    for filename in ("taint.py", "provenance.py"):
        source = (RUNTIME_DIR / filename).read_text(encoding="utf-8")
        assert forbidden.search(source) is None, filename
