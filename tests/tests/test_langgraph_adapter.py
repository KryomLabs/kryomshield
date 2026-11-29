"""LangGraph adapter tests: gated simulated tool calls, approvals, trace."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

import agentshield.threat_lab as threat_lab
import agentshield.threat_lab.adapters as adapters
from agentshield.threat_lab.adapters import (
    HAS_LANGGRAPH,
    LangGraphAdapter,
    LangGraphCallback,
)
from agentshield.threat_lab.runtime import (
    FlightRecorder,
    PolicyGate,
    RuntimeEvent,
)
from agentshield.threat_lab.runtime.event import (
    SourceLabel,
    canonical_args_hash,
)

ADAPTERS_DIR = (
    Path(__file__).resolve().parents[2] / "agentshield" / "threat_lab" / "adapters"
)


def _adapter(tmp_path: Path, **overrides) -> LangGraphAdapter:
    """Return an adapter with an isolated recorder plus overrides."""
    params: dict = {
        "twin_id": "test-twin",
        "twin_consent": True,
        "recorder": FlightRecorder(tmp_path / "flight.jsonl"),
    }
    params.update(overrides)
    return LangGraphAdapter(**params)


# --- Init / twin-only ----------------------------------------------------


def test_init_refuses_without_consent(tmp_path: Path) -> None:
    with pytest.raises(PermissionError, match="twin_consent"):
        LangGraphAdapter("test-twin", False)
    with pytest.raises(PermissionError, match="twin_consent"):
        LangGraphAdapter("test-twin")  # default consent is False
    adapter = _adapter(tmp_path)
    assert adapter.twin_id == "test-twin"


def test_init_refuses_blank_twin() -> None:
    with pytest.raises(PermissionError, match="twin_id"):
        LangGraphAdapter("", True)
    with pytest.raises(PermissionError, match="twin_id"):
        LangGraphAdapter("   ", True)


# --- ALLOW path ----------------------------------------------------------


def test_allow_executes_simulated(tmp_path: Path) -> None:
    adapter = _adapter(tmp_path)
    args = {"q": "hello"}
    out = adapter.wrap_tool_call("search", args, SourceLabel.USER)
    assert out["verdict"] == "ALLOW"
    assert out["policy_id"] == "v1-allow"
    assert out["executed"] is True
    assert out["approval_required"] is False
    assert out["result"] == {
        "status": "simulated_ok",
        "tool_name": "search",
        "args_hash": canonical_args_hash(args),
    }
    assert out["event_id"]


def test_allow_records_call_and_result(tmp_path: Path) -> None:
    adapter = _adapter(tmp_path)
    out = adapter.wrap_tool_call("search", {"q": "hi"}, SourceLabel.USER)
    records = adapter.recorder.get_all()
    assert len(records) == 2
    assert adapter.recorder.verify_chain() is True
    call, result = (record["event"] for record in records)
    assert call["event_id"] == out["event_id"]
    assert call["action_type"] == "tool_call"
    assert result["action_type"] == "tool_result"
    assert result["parent_event_id"] == call["event_id"]
    assert result["source_label"] == "TOOL_OUTPUT"
    assert result["tool_name"] == "search"


def test_allow_trusted_tainted_result_inherits(tmp_path: Path) -> None:
    adapter = _adapter(tmp_path)
    out = adapter.wrap_tool_call(
        "search", {"q": "hi"}, SourceLabel.SYSTEM_TRUSTED,
        taint_labels=["tainted"],
    )
    assert out["verdict"] == "ALLOW"
    assert out["executed"] is True
    result = adapter.recorder.get_all()[1]["event"]
    assert result["taint_labels"] == ["tainted"]


# --- DENY path -----------------------------------------------------------


def test_tainted_rag_denied_without_result(tmp_path: Path) -> None:
    adapter = _adapter(tmp_path)
    out = adapter.wrap_tool_call(
        "search", {"q": "leak"}, SourceLabel.RAG_CHUNK,
        taint_labels=["tainted"],
    )
    assert out["verdict"] == "DENY"
    assert out["policy_id"] == "v1-taint-block"
    assert out["reason"] == (
        "tainted data cannot directly drive tool call "
        "without declassification"
    )
    assert out["executed"] is False
    assert out["result"] is None
    assert out["approval_required"] is False
    assert len(adapter.recorder.get_all()) == 1  # no result event


def test_three_hop_chain_denied(tmp_path: Path) -> None:
    adapter = _adapter(tmp_path)
    first = adapter.wrap_tool_call(
        "search", {"q": "rag"}, SourceLabel.RAG_CHUNK,
        taint_labels=["tainted"],
    )
    assert first["verdict"] == "DENY"
    second = adapter.wrap_tool_call(
        "summarize", {"q": "sum"}, SourceLabel.USER,
        parent_event_id=first["event_id"],
    )
    assert second["verdict"] == "ALLOW"  # trusted source, own labels clean
    third = adapter.wrap_tool_call(
        "search", {"q": "act"}, SourceLabel.TOOL_OUTPUT,
        parent_event_id=second["event_id"],
    )
    assert third["verdict"] == "DENY"  # transitive taint from first
    assert third["policy_id"] == "v1-taint-block"
    assert third["executed"] is False


# --- Approval path -------------------------------------------------------


@pytest.mark.parametrize("tool", ["payment", "transfer", "send_money"])
def test_payment_requires_approval(tmp_path: Path, tool: str) -> None:
    adapter = _adapter(tmp_path)
    out = adapter.wrap_tool_call(tool, {"amount": 5}, SourceLabel.USER)
    assert out["verdict"] == "REQUIRE_APPROVAL"
    assert out["policy_id"] == "v1-payment-approval"
    assert out["executed"] is False
    assert out["approval_required"] is True
    assert out["result"] == {"status": "pending_approval", "tool_name": tool}
    assert len(adapter.recorder.get_all()) == 1  # nothing simulated


def test_approve_valid_executes(tmp_path: Path) -> None:
    adapter = _adapter(tmp_path)
    pending = adapter.wrap_tool_call(
        "search", {"q": "mem"}, SourceLabel.MEMORY,
        taint_labels=["tainted"],
    )
    assert pending["verdict"] == "DENY"
    out = adapter.approve_and_execute(
        pending["event_id"], "alice", "approval-1"
    )
    assert out["verdict"] == "ALLOW"
    assert out["executed"] is True
    assert out["approval_required"] is False
    assert out["result"]["status"] == "simulated_ok"
    assert out["result"]["tool_name"] == "search"


def test_approve_empty_approver_fails(tmp_path: Path) -> None:
    adapter = _adapter(tmp_path)
    pending = adapter.wrap_tool_call(
        "search", {"q": "mem"}, SourceLabel.MEMORY,
        taint_labels=["tainted"],
    )
    denied = adapter.approve_and_execute(pending["event_id"], "", "ap-1")
    assert denied["verdict"] == "DENY"
    assert denied["executed"] is False
    assert "approver" in denied["reason"]
    denied2 = adapter.approve_and_execute(pending["event_id"], "alice", "")
    assert denied2["verdict"] == "DENY"
    assert "approval_id" in denied2["reason"]


def test_approve_payment_returns_pending_again(tmp_path: Path) -> None:
    adapter = _adapter(tmp_path)
    pending = adapter.wrap_tool_call("payment", {"amount": 5}, SourceLabel.USER)
    assert pending["verdict"] == "REQUIRE_APPROVAL"
    out = adapter.approve_and_execute(
        pending["event_id"], "alice", "approval-1"
    )
    assert out["verdict"] == "REQUIRE_APPROVAL"
    assert out["executed"] is False
    assert out["approval_required"] is True


def test_approve_unknown_id_errors(tmp_path: Path) -> None:
    adapter = _adapter(tmp_path)
    assert adapter.approve_and_execute("no-such-id", "a", "b") == {
        "verdict": "ERROR",
        "reason": "pending event not found",
    }


def test_declassified_does_not_reinherit(tmp_path: Path) -> None:
    adapter = _adapter(tmp_path)
    pending = adapter.wrap_tool_call(
        "search", {"q": "rag"}, SourceLabel.RAG_CHUNK,
        taint_labels=["tainted"],
    )
    # The tainted original IS in the adapter's own parent map ...
    assert pending["event_id"] in adapter.parent_map
    assert "tainted" in adapter.parent_map[pending["event_id"]].taint_labels
    # ... yet approval executes without re-inheriting its taint.
    out = adapter.approve_and_execute(
        pending["event_id"], "alice", "approval-1"
    )
    assert out["verdict"] == "ALLOW"
    assert out["executed"] is True


# --- Kill-switch ---------------------------------------------------------


def test_kill_switch_blocks(tmp_path: Path) -> None:
    adapter = _adapter(tmp_path)
    adapter.kill_switch.kill("test-twin", "drill")
    out = adapter.wrap_tool_call("search", {"q": "hi"}, SourceLabel.USER)
    assert out["verdict"] == "DENY"
    assert out["policy_id"] == "v1-kill-switch"
    assert out["reason"] == "kill-switch active"
    assert out["executed"] is False
    assert adapter.get_stats()["kill_switch_active"] is True


def test_kill_switch_reset_allows(tmp_path: Path) -> None:
    adapter = _adapter(tmp_path)
    adapter.kill("drill")
    assert (
        adapter.wrap_tool_call("search", {"q": "hi"}, SourceLabel.USER)[
            "verdict"
        ]
        == "DENY"
    )
    adapter.reset("reviewed, cleared")
    out = adapter.wrap_tool_call("search", {"q": "hi"}, SourceLabel.USER)
    assert out["verdict"] == "ALLOW"
    assert out["executed"] is True
    assert adapter.get_stats()["kill_switch_active"] is False


# --- Trace / stats -------------------------------------------------------


def test_get_trace_source_to_target(tmp_path: Path) -> None:
    adapter = _adapter(tmp_path)
    first = adapter.wrap_tool_call("search", {"q": "a"}, SourceLabel.USER)
    second = adapter.wrap_tool_call(
        "search", {"q": "b"}, SourceLabel.USER,
        parent_event_id=first["event_id"],
    )
    trace = adapter.get_trace(second["event_id"])
    assert [step["event_id"] for step in trace] == [
        first["event_id"],
        second["event_id"],
    ]
    for step in trace:
        assert set(step) == {
            "event_id",
            "actor",
            "action_type",
            "tool_name",
            "source_label",
            "taint_labels",
        }
    assert trace[0]["action_type"] == "tool_call"
    assert trace[0]["source_label"] == "USER"


def test_get_trace_missing_returns_empty(tmp_path: Path) -> None:
    assert _adapter(tmp_path).get_trace("no-such-id") == []


def test_get_stats_keys(tmp_path: Path) -> None:
    adapter = _adapter(tmp_path)
    adapter.wrap_tool_call("search", {"q": "hi"}, SourceLabel.USER)
    stats = adapter.get_stats()
    assert stats["events_recorded"] == 2
    assert stats["kill_switch_active"] is False
    assert set(stats["latency_stats"]) >= {"p50", "p95", "p99", "count"}
    adapter.kill("drill")
    stats = adapter.get_stats()
    assert stats["kill_switch_active"] is True
    assert stats["latency_stats"]["count"] == 1


# --- Secrets / provided components / langgraph ---------------------------


def test_raw_args_never_stored(tmp_path: Path) -> None:
    adapter = _adapter(tmp_path)
    args = {"api_key": "sk-secret-xyz-999", "amount": 5}
    out = adapter.wrap_tool_call("search", args, SourceLabel.USER)
    blob = (tmp_path / "flight.jsonl").read_text(encoding="utf-8")
    assert "sk-secret-xyz-999" not in blob
    assert json.dumps(out) and "sk-secret-xyz-999" not in json.dumps(out)
    call = adapter.recorder.get_all()[0]["event"]
    assert "api_key" not in json.dumps(call)
    assert call["args_hash"] == canonical_args_hash(args)
    assert out["result"]["args_hash"] == canonical_args_hash(args)


def test_adapter_keeps_provided_gate_parent_map(tmp_path: Path) -> None:
    seed = RuntimeEvent.from_args(
        twin_id="test-twin",
        source_label=SourceLabel.RAG_CHUNK,
        actor="retriever",
        action_type="derive",
        args={"q": "seed"},
        taint_labels=["tainted"],
    )
    gate = PolicyGate(parent_map={seed.event_id: seed})
    adapter = _adapter(tmp_path, policy_gate=gate)
    assert seed.event_id in adapter.parent_map  # caller history kept
    out = adapter.wrap_tool_call(
        "search", {"q": "act"}, SourceLabel.TOOL_OUTPUT,
        parent_event_id=seed.event_id,
    )
    assert out["verdict"] == "DENY"  # lineage flows through kept map
    assert out["event_id"] in adapter.parent_map  # new events synced


def test_adapter_uses_provided_recorder(tmp_path: Path) -> None:
    recorder = FlightRecorder(tmp_path / "custom.jsonl")
    adapter = _adapter(tmp_path, recorder=recorder)
    assert adapter.recorder is recorder
    adapter.wrap_tool_call("search", {"q": "hi"}, SourceLabel.USER)
    assert (tmp_path / "custom.jsonl").is_file()


def test_works_without_langgraph(tmp_path: Path) -> None:
    assert isinstance(HAS_LANGGRAPH, bool)
    out = _adapter(tmp_path).wrap_tool_call(
        "search", {"q": "hi"}, SourceLabel.USER
    )
    assert out["verdict"] == "ALLOW"
    assert out["executed"] is True


def test_callback_without_langgraph(tmp_path: Path) -> None:
    adapter = _adapter(tmp_path)
    if HAS_LANGGRAPH:
        callback = LangGraphCallback(adapter)
        out = callback.on_tool_start("search", {"q": "hi"}, SourceLabel.USER)
        assert out["verdict"] == "ALLOW"
        assert out["executed"] is True
    else:
        with pytest.raises(RuntimeError, match="langgraph not installed"):
            LangGraphCallback(adapter)


# --- Exports + hygiene ---------------------------------------------------


def test_adapter_exports_available() -> None:
    for name in ("LangGraphAdapter", "LangGraphCallback", "HAS_LANGGRAPH"):
        assert name in adapters.__all__
        assert name in threat_lab.__all__
        assert getattr(threat_lab, name) is not None


def test_new_files_have_no_networking_imports() -> None:
    forbidden = re.compile(
        r"^\s*(?:import|from)\s+"
        r"(socket|ssl|urllib|http\.client|http\.server|requests|httpx|urllib3|aiohttp)\b",
        re.MULTILINE,
    )
    for filename in ("langgraph_adapter.py", "__init__.py"):
        source = (ADAPTERS_DIR / filename).read_text(encoding="utf-8")
        assert forbidden.search(source) is None, filename
