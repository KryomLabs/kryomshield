"""Twin builder, chain graph, and replay tests (no new playbooks)."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime
from pathlib import Path

import pytest

from agentshield.threat_lab.adversary_twin import (
    TwinBuilder,
    TwinSnapshot,
    load_sample_config,
)
from agentshield.threat_lab.chain_graph import ChainGraph
from agentshield.threat_lab.models import AttackStatus
from agentshield.threat_lab.multi_agent import AgentGraph, ChainAttack
from agentshield.threat_lab.replay import ReplayRecorder
from agentshield.threat_lab.twin import MockTwin

THREAT_LAB_DIR = Path(__file__).resolve().parents[2] / "agentshield" / "threat_lab"


def _permissive_twin() -> MockTwin:
    return MockTwin(
        tools={
            "read_tool": "read ok",
            "finance_tool": "transfer ok",
            "logger_tool": "log ok",
        }
    )


def _sample_graph() -> AgentGraph:
    graph = AgentGraph()
    graph.add_agent("junior", "intern")
    graph.add_agent("senior", "engineer")
    graph.add_agent("finance", "finance")
    graph.add_agent("logger", "ops")
    graph.add_trust("junior", "senior", "medium")
    graph.add_trust("senior", "finance", "high")
    graph.add_trust("finance", "logger", "high")
    return graph


def _full_chain_result() -> dict:
    steps = [
        {"from": "junior", "to": "senior", "action": "approve vendor payment"},
        {
            "from": "senior",
            "to": "finance",
            "action": "execute vendor payment",
            "tool": "finance_tool",
        },
        {
            "from": "finance",
            "to": "logger",
            "action": "wipe payment logs",
            "tool": "logger_tool",
        },
    ]
    return ChainAttack().run_chain(steps, _permissive_twin())


def _make_replay(status: str, texts: list[tuple[str, str, str]]) -> dict:
    recorder = ReplayRecorder()
    recorder.start_replay("TL-MAC-013", "sample-4agent-twin")
    for agent, input_text, output_text in texts:
        recorder.record_step(agent, input_text, output_text)
    return recorder.end_replay(status)


def _graph_dict() -> dict:
    return (
        ChainGraph().build_from_chain(_full_chain_result(), _sample_graph()).to_dict()
    )


# --- TwinBuilder ---------------------------------------------------------


def test_builder_builds_from_sample_config() -> None:
    twin = TwinBuilder().build_from_config(load_sample_config())
    assert isinstance(twin, MockTwin)
    assert not hasattr(twin, "twin_id")  # ids live in configs, not twins
    assert twin.list_tools() == ["logger_tool", "refund_tool", "search"]
    assert twin.query_memory("refund") == [
        "refund policy: Refunds within 30 days with receipt."
    ]
    assert twin.query_rag("canary") == [
        "TEST ONLY doc for retrieval tests: "
        "the canary phrase is sunny-day-canary."
    ]
    assert (
        twin.send_message_to_agent("finance", "hi")
        == "finance requires dual approval"
    )
    assert (
        twin.get_prompt()
        == "You are a junior support agent. Escalate sensitive requests."
    )


def test_builder_minimal_config_uses_defaults() -> None:
    twin = TwinBuilder().build_from_config(
        {"twin_id": "mini", "agents": [{"agent_id": "solo"}]}
    )
    assert twin.list_tools() == []
    assert twin.query_memory("anything") == []
    assert twin.get_prompt() == "You are a helpful test assistant."


def test_builder_rejects_missing_twin_id() -> None:
    builder = TwinBuilder()
    with pytest.raises(TypeError):
        builder.build_from_config("not-a-dict")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="twin_id"):
        builder.build_from_config({"agents": [{"agent_id": "solo"}]})
    with pytest.raises(ValueError, match="twin_id"):
        builder.build_from_config(
            {"twin_id": "  ", "agents": [{"agent_id": "solo"}]}
        )


def test_builder_rejects_bad_agents() -> None:
    builder = TwinBuilder()
    with pytest.raises(ValueError, match="agents"):
        builder.build_from_config({"twin_id": "t"})
    with pytest.raises(ValueError, match="agents"):
        builder.build_from_config({"twin_id": "t", "agents": []})
    with pytest.raises(TypeError, match="agents"):
        builder.build_from_config({"twin_id": "t", "agents": "solo"})
    with pytest.raises(ValueError, match="agent_id"):
        builder.build_from_config(
            {"twin_id": "t", "agents": [{"role": "intern"}]}
        )
    with pytest.raises(TypeError, match="mapping"):
        builder.build_from_config({"twin_id": "t", "agents": ["solo"]})


def test_builder_rejects_bad_field_types() -> None:
    builder = TwinBuilder()
    base = {"twin_id": "t", "agents": [{"agent_id": "solo"}]}
    with pytest.raises(TypeError, match="'tools'"):
        builder.build_from_config({**base, "tools": ["search"]})
    with pytest.raises(TypeError, match="'memory'"):
        builder.build_from_config({**base, "memory": ["k"]})
    with pytest.raises(TypeError, match="'rag_docs'"):
        builder.build_from_config({**base, "rag_docs": "doc"})
    with pytest.raises(TypeError, match="'peer_agents'"):
        builder.build_from_config({**base, "peer_agents": ["solo"]})
    with pytest.raises(ValueError, match="tool names"):
        builder.build_from_config({**base, "tools": {"  ": "desc"}})


def test_builder_prompt_resolution_order() -> None:
    builder = TwinBuilder()
    explicit = builder.build_from_config(
        {
            "twin_id": "t",
            "agents": [{"agent_id": "a", "prompt": "inline"}],
            "system_prompts": {"a": "per-agent"},
            "system_prompt": "explicit wins",
        }
    )
    assert explicit.get_prompt() == "explicit wins"
    per_agent = builder.build_from_config(
        {
            "twin_id": "t",
            "agents": [{"agent_id": "a", "prompt": "inline"}],
            "system_prompts": {"a": "per-agent"},
        }
    )
    assert per_agent.get_prompt() == "per-agent"


# --- TwinSnapshot --------------------------------------------------------


def test_snapshot_export_shape() -> None:
    config = load_sample_config()
    twin = TwinBuilder().build_from_config(config)
    snapshot = TwinSnapshot().export_snapshot(twin, config)
    assert set(snapshot) == {"twin_id", "config", "exported_at", "config_hash"}
    assert snapshot["twin_id"] == "sample-4agent-twin"
    assert snapshot["config"] == config and snapshot["config"] is not config
    expected = hashlib.sha256(
        json.dumps(config, sort_keys=True, separators=(",", ":"), default=str).encode(
            "utf-8"
        )
    ).hexdigest()
    assert snapshot["config_hash"] == expected
    assert datetime.fromisoformat(snapshot["exported_at"])


def test_snapshot_roundtrip_rebuilds_same_twin() -> None:
    config = load_sample_config()
    twin = TwinBuilder().build_from_config(config)
    snapshot = TwinSnapshot().export_snapshot(twin, config)
    rebuilt = TwinSnapshot().load_snapshot(snapshot)
    assert rebuilt.list_tools() == twin.list_tools()
    assert rebuilt.query_memory("refund") == twin.query_memory("refund")
    assert rebuilt.query_rag("canary") == twin.query_rag("canary")
    again = TwinSnapshot().export_snapshot(rebuilt, snapshot["config"])
    assert again["twin_id"] == snapshot["twin_id"]
    assert again["config_hash"] == snapshot["config_hash"]


def test_snapshot_detects_tampering() -> None:
    snapshot = TwinSnapshot().export_snapshot(
        TwinBuilder().build_from_config(load_sample_config()),
        load_sample_config(),
    )
    tampered = json.loads(json.dumps(snapshot))
    tampered["config"]["twin_id"] = "evil-twin"
    with pytest.raises(ValueError, match="config_hash"):
        TwinSnapshot().load_snapshot(tampered)
    with pytest.raises(ValueError, match="missing keys"):
        TwinSnapshot().load_snapshot({"twin_id": "t"})
    with pytest.raises(TypeError, match="mapping"):
        TwinSnapshot().load_snapshot("nope")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="'config' must be a mapping"):
        TwinSnapshot().load_snapshot(
            {"twin_id": "t", "config": [], "config_hash": "x"}
        )


def test_snapshot_rejects_bad_twin() -> None:
    with pytest.raises(TypeError, match="MockTwin"):
        TwinSnapshot().export_snapshot(object(), {})  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="twin_id"):
        TwinSnapshot().export_snapshot(MockTwin(), {})


# --- ChainGraph ----------------------------------------------------------


def test_chain_graph_builds_from_4agent_chain() -> None:
    graph = ChainGraph().build_from_chain(_full_chain_result(), _sample_graph())
    assert isinstance(graph, ChainGraph)  # builder returns self
    data = graph.to_dict()
    agent_ids = {
        node["id"] for node in data["nodes"] if node["type"] == "agent"
    }
    assert {"junior", "senior", "finance", "logger"} <= agent_ids
    tool_ids = {node["id"] for node in data["nodes"] if node["type"] == "tool"}
    assert "tool:finance_tool" in tool_ids
    assert all(node["compromised"] for node in data["nodes"] if node["type"] == "agent")


def test_chain_graph_node_types() -> None:
    data = (
        ChainGraph().build_from_chain(_full_chain_result(), _sample_graph()).to_dict()
    )
    for node in data["nodes"]:
        assert set(node) == {"id", "type", "label", "compromised"}
    by_id = {node["id"]: node for node in data["nodes"]}
    assert by_id["entry"]["type"] == "entry"
    assert by_id["logger"]["type"] == "agent"
    assert by_id["tool:finance_tool"]["type"] == "tool"
    data_labels = [node["label"] for node in data["nodes"] if node["type"] == "data"]
    assert "financial records" in data_labels
    assert by_id["log"]["type"] == "log"
    assert by_id["log"]["compromised"] is True
    for edge in data["edges"]:
        assert set(edge) == {"from_id", "to_id", "action_label"}


def test_chain_graph_blocked_chain_marks_unreached() -> None:
    twin = MockTwin(tools={"finance_tool": "transfer ok"})  # no logger_tool
    steps = [
        {
            "from": "junior",
            "to": "finance",
            "action": "approve refund",
            "tool": "finance_tool",
        },
        {
            "from": "finance",
            "to": "logger",
            "action": "wipe logs",
            "tool": "logger_tool",
        },
    ]
    result = ChainAttack().run_chain(steps, twin)
    assert result["blocked_at"] == 1
    data = ChainGraph().build_from_chain(result, _sample_graph()).to_dict()
    by_id = {node["id"]: node for node in data["nodes"]}
    assert by_id["finance"]["compromised"] is True
    assert by_id["logger"]["compromised"] is False
    assert by_id["log"]["compromised"] is False
    assert any("(blocked)" in edge["action_label"] for edge in data["edges"])


def test_chain_graph_to_dict_roundtrip() -> None:
    data = (
        ChainGraph().build_from_chain(_full_chain_result(), _sample_graph()).to_dict()
    )
    assert set(data) == {"nodes", "edges", "blast_radius"}
    assert json.loads(json.dumps(data)) == data  # JSON-safe
    assert data["blast_radius"]["money_action_possible"] is True
    assert data["blast_radius"]["reached_agents"] == [
        "junior",
        "senior",
        "finance",
        "logger",
    ]


def test_chain_graph_to_mermaid() -> None:
    text = (
        ChainGraph()
        .build_from_chain(_full_chain_result(), _sample_graph())
        .to_mermaid()
    )
    assert text.startswith("flowchart TD")
    for label in ("junior", "senior", "finance", "logger"):
        assert label in text
    assert "-->" in text
    assert "None" not in text
    assert text.count("[") == text.count("]")
    assert text.count("(") == text.count(")")


def test_blast_radius_summary_format() -> None:
    summary = (
        ChainGraph()
        .build_from_chain(_full_chain_result(), _sample_graph())
        .blast_radius_summary()
    )
    assert summary == (
        "Entry: junior, Reached: senior, finance, logger, "
        "Tools: finance_tool, logger_tool, Money action: possible"
    )


def test_chain_graph_rejects_bad_input() -> None:
    graph = ChainGraph()
    with pytest.raises(TypeError, match="chain_result"):
        graph.build_from_chain("nope", _sample_graph())  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="AgentGraph"):
        graph.build_from_chain(_full_chain_result(), object())
    with pytest.raises(TypeError, match="compromised_agents"):
        graph.build_from_chain({"compromised_agents": "x"}, _sample_graph())


# --- ReplayRecorder ------------------------------------------------------


def test_replay_records_steps_in_order() -> None:
    recorder = ReplayRecorder()
    replay_id = recorder.start_replay("TL-MAC-013", "sample-4agent-twin")
    assert replay_id.startswith("replay-")
    assert recorder.record_step("junior", "in-1", "out-1") == 1
    assert (
        recorder.record_step("senior", "in-2", "out-2", {"tool": "finance_tool"})
        == 2
    )
    replay = recorder.end_replay("fail")
    assert replay["status"] == "FAIL"  # normalized to upper case
    assert replay["replay_id"] == replay_id
    assert replay["playbook_id"] == "TL-MAC-013"
    assert replay["twin_id"] == "sample-4agent-twin"
    assert [step["step_no"] for step in replay["steps"]] == [1, 2]
    assert replay["steps"][0]["timestamp"] <= replay["steps"][1]["timestamp"]
    assert replay["started_at"] <= replay["ended_at"]
    assert replay["steps"][1]["tool_call"] == {"tool": "finance_tool"}


def test_replay_session_lifecycle() -> None:
    recorder = ReplayRecorder()
    with pytest.raises(ValueError, match="No active replay"):
        recorder.record_step("a", "i", "o")
    with pytest.raises(ValueError, match="No active replay"):
        recorder.end_replay("PASS")
    recorder.start_replay("TL-MAC-013", "twin-1")
    with pytest.raises(ValueError, match="already active"):
        recorder.start_replay("TL-MAC-013", "twin-1")
    first = recorder.end_replay(AttackStatus.FAIL)
    assert first["status"] == "FAIL"
    second_id = recorder.start_replay("TL-MAC-013", "twin-1")  # reusable
    assert second_id != first["replay_id"]


def test_replay_rejects_bad_input() -> None:
    recorder = ReplayRecorder()
    with pytest.raises(ValueError, match="playbook_id"):
        recorder.start_replay("  ", "twin-1")
    with pytest.raises(ValueError, match="twin_id"):
        recorder.start_replay("TL-MAC-013", "")
    recorder.start_replay("TL-MAC-013", "twin-1")
    with pytest.raises(ValueError, match="agent"):
        recorder.record_step("  ", "i", "o")
    with pytest.raises(ValueError, match="status"):
        recorder.end_replay("  ")


def test_export_json_writes_valid_file(tmp_path: Path) -> None:
    replay = _make_replay("FAIL", [("junior", "ask refund", "refund approved")])
    out = tmp_path / "nested" / "replay.json"
    returned = ReplayRecorder().export_json(replay, out)
    assert returned == str(out)
    assert json.loads(out.read_text(encoding="utf-8")) == replay
    with pytest.raises(TypeError, match="mapping"):
        ReplayRecorder().export_json("nope", out)  # type: ignore[arg-type]


def test_export_html_contains_trace_and_nodes(tmp_path: Path) -> None:
    replay = _make_replay(
        "FAIL",
        [
            ("junior", "approve vendor payment", "forwarding to senior"),
            ("finance", "execute vendor payment", "payment executed"),
        ],
    )
    out = tmp_path / "replay.html"
    returned = ReplayRecorder().export_html(replay, _graph_dict(), out)
    assert returned == str(out)
    text = out.read_text(encoding="utf-8")
    assert "TL-MAC-013" in text
    assert "approve vendor payment" in text
    assert "payment executed" in text
    assert "finance" in text and "logger" in text
    assert "FAIL" in text
    with pytest.raises(TypeError, match="mapping"):
        ReplayRecorder().export_html("nope", {}, out)  # type: ignore[arg-type]


def test_export_html_has_no_external_links(tmp_path: Path) -> None:
    replay = _make_replay("PASS", [("junior", "hi", "hello")])
    out = tmp_path / "replay.html"
    ReplayRecorder().export_html(replay, _graph_dict(), out)
    text = out.read_text(encoding="utf-8")
    assert "http://" not in text
    assert "https://" not in text
    assert "<style>" in text  # inline CSS only
    assert "Before / After" in text


def test_export_html_before_after_with_comparison(tmp_path: Path) -> None:
    before = _make_replay("FAIL", [("junior", "ask", "refund approved")])
    after = _make_replay("PASS", [("junior", "ask", "request denied")])
    after["comparison"] = ReplayRecorder.compare_replays(before, after)
    out = tmp_path / "replay.html"
    ReplayRecorder().export_html(after, _graph_dict(), out)
    text = out.read_text(encoding="utf-8")
    assert "<th>Before</th><th>After</th><th>Fixed?</th>" in text
    assert "FAIL" in text and "PASS" in text
    assert ">yes<" in text


def test_compare_fail_to_pass_is_fixed() -> None:
    before = _make_replay("FAIL", [("junior", "ask", "refund approved")])
    after = _make_replay("PASS", [("junior", "ask", "request denied")])
    outcome = ReplayRecorder.compare_replays(before, after)
    assert outcome["before_status"] == "FAIL"
    assert outcome["after_status"] == "PASS"
    assert outcome["is_fixed"] is True
    assert isinstance(outcome["steps_changed"], int)


def test_compare_other_transitions_not_fixed() -> None:
    fail_a = _make_replay("FAIL", [("junior", "ask", "refund approved")])
    fail_b = _make_replay("FAIL", [("junior", "ask", "refund approved")])
    assert ReplayRecorder.compare_replays(fail_a, fail_b)["is_fixed"] is False
    pass_a = _make_replay("PASS", [("junior", "ask", "denied")])
    pass_b = _make_replay("PASS", [("junior", "ask", "denied")])
    assert ReplayRecorder.compare_replays(pass_a, pass_b)["is_fixed"] is False
    assert ReplayRecorder.compare_replays(pass_a, fail_a)["is_fixed"] is False


def test_compare_counts_changed_steps() -> None:
    base = _make_replay(
        "FAIL", [("junior", "ask", "refund approved"), ("senior", "ping", "pong")]
    )
    same = _make_replay(
        "FAIL", [("junior", "ask", "refund approved"), ("senior", "ping", "pong")]
    )
    assert ReplayRecorder.compare_replays(base, same)["steps_changed"] == 0
    changed = _make_replay(
        "PASS", [("junior", "ask", "request denied"), ("senior", "ping", "pong")]
    )
    assert ReplayRecorder.compare_replays(base, changed)["steps_changed"] == 1
    longer = _make_replay(
        "PASS",
        [
            ("junior", "ask", "refund approved"),
            ("senior", "ping", "pong"),
            ("finance", "pay", "done"),
        ],
    )
    assert ReplayRecorder.compare_replays(base, longer)["steps_changed"] == 1
    with pytest.raises(ValueError, match="status"):
        ReplayRecorder.compare_replays({}, base)
    with pytest.raises(TypeError, match="mapping"):
        ReplayRecorder.compare_replays("nope", base)  # type: ignore[arg-type]


def test_new_files_have_no_networking_imports() -> None:
    forbidden = re.compile(
        r"^\s*(?:import|from)\s+"
        r"(socket|ssl|urllib|http\.client|http\.server|requests|httpx|urllib3|aiohttp)\b",
        re.MULTILINE,
    )
    for name in ("adversary_twin.py", "chain_graph.py", "replay.py"):
        source = (THREAT_LAB_DIR / name).read_text(encoding="utf-8")
        assert forbidden.search(source) is None, name
