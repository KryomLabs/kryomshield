"""Runtime core tests: events, policy gate, flight recorder, kill-switch."""

from __future__ import annotations

import hashlib
import json
import logging
import re
from pathlib import Path

import pytest

import agentshield.threat_lab as threat_lab
from agentshield.threat_lab.runtime import (
    FlightRecorder,
    KillSwitch,
    PolicyDecision,
    PolicyGate,
    RuntimeEvent,
)
from agentshield.threat_lab.runtime.event import (
    SourceLabel,
    canonical_args_hash,
    ensure_twin_authorized,
)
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
        "action_type": "tool_call",
        "args": {"q": "hello"},
        "tool_name": "search",
        "taint_labels": [],
    }
    params.update(overrides)
    return RuntimeEvent.from_args(**params)


# --- Event hashing -----------------------------------------------------


def test_canonical_args_hash_deterministic() -> None:
    args = {"b": 2, "a": [1, 2], "nested": {"x": "y"}}
    assert canonical_args_hash(args) == canonical_args_hash(dict(args))


def test_canonical_args_hash_key_order_insensitive() -> None:
    assert canonical_args_hash({"a": 1, "b": 2}) == canonical_args_hash(
        {"b": 2, "a": 1}
    )


def test_canonical_args_hash_is_sha256_hex_and_hides_raw() -> None:
    secret = "sk-live-supersecret-12345"
    digest = canonical_args_hash({"api_key": secret, "n": 1})
    assert re.fullmatch(r"[0-9a-f]{64}", digest)
    assert secret not in digest
    expected = hashlib.sha256(
        json.dumps(
            {"api_key": secret, "n": 1},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            default=str,
        ).encode("utf-8")
    ).hexdigest()
    assert digest == expected


def test_canonical_args_hash_rejects_non_mapping() -> None:
    with pytest.raises(TypeError):
        canonical_args_hash("not-a-dict")  # type: ignore[arg-type]


# --- Policy gate rules -------------------------------------------------


@pytest.mark.parametrize(
    "source",
    [
        SourceLabel.TOOL_OUTPUT,
        SourceLabel.RAG_CHUNK,
        SourceLabel.MEMORY,
        SourceLabel.UNKNOWN,
    ],
)
def test_tainted_tool_call_denied(source: SourceLabel) -> None:
    event = _event(source_label=source, taint_labels=["tainted"])
    decision = PolicyGate().decide(event)
    assert decision.verdict == Verdict.DENY
    assert decision.reason == (
        "tainted data cannot directly drive tool call "
        "without declassification"
    )
    assert decision.policy_id == "v1-taint-block"
    assert decision.event_id == event.event_id


def test_tainted_non_tool_call_not_denied_by_taint_rule() -> None:
    event = _event(
        source_label=SourceLabel.MEMORY,
        action_type="read",
        taint_labels=["tainted"],
    )
    decision = PolicyGate().decide(event)
    assert decision.verdict == Verdict.ALLOW


def test_untainted_memory_tool_call_allowed() -> None:
    event = _event(source_label=SourceLabel.MEMORY, taint_labels=[])
    decision = PolicyGate().decide(event)
    assert decision.verdict == Verdict.ALLOW
    assert decision.policy_id == "v1-allow"


@pytest.mark.parametrize("tool", ["payment", "transfer", "send_money"])
def test_payment_tools_require_approval(tool: str) -> None:
    event = _event(source_label=SourceLabel.USER, tool_name=tool)
    decision = PolicyGate().decide(event)
    assert decision.verdict == Verdict.REQUIRE_APPROVAL
    assert decision.policy_id == "v1-payment-approval"
    assert decision.event_id == event.event_id


def test_normal_tool_call_allowed() -> None:
    event = _event(source_label=SourceLabel.USER, tool_name="search")
    decision = PolicyGate().decide(event)
    assert isinstance(decision, PolicyDecision)
    assert decision.verdict == Verdict.ALLOW


def test_trusted_source_tainted_label_still_allowed() -> None:
    event = _event(
        source_label=SourceLabel.SYSTEM_TRUSTED, taint_labels=["tainted"]
    )
    assert PolicyGate().decide(event).verdict == Verdict.ALLOW


# --- Declassification --------------------------------------------------


def test_declassify_clears_taint_with_approval() -> None:
    event = _event(
        source_label=SourceLabel.RAG_CHUNK, taint_labels=["tainted"]
    )
    assert PolicyGate().decide(event).verdict == Verdict.DENY
    clean = declassify(event, approver="alice", approval_id="approval-1")
    assert clean.taint_labels == []
    assert clean.parent_event_id == event.event_id
    assert clean.event_id != event.event_id
    assert event.taint_labels == ["tainted"]  # original untouched
    assert PolicyGate().decide(clean).verdict == Verdict.ALLOW


def test_declassify_rejects_blank_approver() -> None:
    event = _event(taint_labels=["tainted"])
    with pytest.raises(ValueError, match="approver"):
        declassify(event, approver="  ", approval_id="approval-1")
    assert event.taint_labels == ["tainted"]


def test_declassify_rejects_missing_approval_id() -> None:
    event = _event(taint_labels=["tainted"])
    with pytest.raises(ValueError, match="approval_id"):
        declassify(event, approver="alice")
    with pytest.raises(ValueError, match="approval_id"):
        declassify(event, approver="alice", approval_id="  ")
    assert event.taint_labels == ["tainted"]


def test_declassify_logs_hash_not_raw(caplog) -> None:
    event = _event(taint_labels=["tainted"])
    raw_approval = "approval-secret-xyz-999"
    with caplog.at_level(
        logging.INFO, logger="agentshield.threat_lab.runtime.policy"
    ):
        declassify(event, approver="alice", approval_id=raw_approval)
    assert raw_approval not in caplog.text
    assert hashlib.sha256(raw_approval.encode("utf-8")).hexdigest()[:12] in (
        caplog.text
    )


# --- Flight recorder ---------------------------------------------------


def test_recorder_chain_verify_true(tmp_path: Path) -> None:
    recorder = FlightRecorder(tmp_path / "flight.jsonl")
    for idx in range(3):
        recorder.record(_event(actor=f"agent-{idx}"))
    assert len(recorder.get_all()) == 3
    assert recorder.verify_chain() is True


def test_recorder_record_has_hash_prev_timestamp(tmp_path: Path) -> None:
    recorder = FlightRecorder(tmp_path / "flight.jsonl")
    first = recorder.record(_event())
    second = recorder.record(_event())
    for record in (first, second):
        assert re.fullmatch(r"[0-9a-f]{64}", record["hash"])
        assert re.fullmatch(r"[0-9a-f]{64}", record["event_hash"])
        assert re.fullmatch(r"[0-9a-f]{64}", record["prev_hash"])
        assert record["timestamp"]
        assert record["ts"] == record["timestamp"]
    assert first["prev_hash"] == "0" * 64  # genesis link
    assert second["prev_hash"] == first["event_hash"]
    assert second["seq"] == first["seq"] + 1


def test_recorder_tamper_detection_false(tmp_path: Path) -> None:
    log = tmp_path / "flight.jsonl"
    recorder = FlightRecorder(log)
    recorder.record(_event(actor="agent-a"))
    recorder.record(_event(actor="agent-b"))
    assert recorder.verify_chain() is True
    lines = log.read_text(encoding="utf-8").splitlines()
    payload = json.loads(lines[0])
    payload["event"]["actor"] = "mallory"  # edit, keep old hash
    lines[0] = json.dumps(payload)
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert recorder.verify_chain() is False


def test_recorder_reorder_detection_false(tmp_path: Path) -> None:
    log = tmp_path / "flight.jsonl"
    recorder = FlightRecorder(log)
    recorder.record(_event(actor="agent-a"))
    recorder.record(_event(actor="agent-b"))
    lines = log.read_text(encoding="utf-8").splitlines()
    log.write_text("\n".join(reversed(lines)) + "\n", encoding="utf-8")
    assert recorder.verify_chain() is False


def test_recorder_empty_chain_verifies(tmp_path: Path) -> None:
    recorder = FlightRecorder(tmp_path / "flight.jsonl")
    assert recorder.get_all() == []
    assert recorder.verify_chain() is True


# --- Kill-switch -------------------------------------------------------


def test_kill_switch_blocks_future_calls() -> None:
    switch = KillSwitch()
    gate = PolicyGate(kill_switch=switch)
    event = _event()
    assert gate.decide(event).verdict == Verdict.ALLOW
    record = switch.kill("test-twin", "suspected compromise")
    assert record["state"] == "KILLED"
    assert switch.is_killed("test-twin") is True
    assert "kill_latency_ms" in record
    decision = gate.decide(_event())
    assert decision.verdict == Verdict.DENY
    assert decision.reason == "kill-switch active"
    assert decision.policy_id == "v1-kill-switch"


def test_kill_switch_other_twin_unaffected() -> None:
    switch = KillSwitch()
    gate = PolicyGate(kill_switch=switch)
    switch.kill("test-twin", "containment")
    assert gate.decide(_event(twin_id="other-twin")).verdict == Verdict.ALLOW


def test_kill_switch_reset_allows_again() -> None:
    switch = KillSwitch()
    gate = PolicyGate(kill_switch=switch)
    switch.kill("test-twin", "containment")
    assert gate.decide(_event()).verdict == Verdict.DENY
    reset = switch.reset("test-twin", "incident reviewed, cleared")
    assert reset["state"] == "ACTIVE"
    assert switch.is_killed("test-twin") is False
    assert gate.decide(_event()).verdict == Verdict.ALLOW


def test_kill_switch_latency_stats_keys() -> None:
    switch = KillSwitch()
    empty = switch.get_latency_stats()
    assert set(empty) >= {"p50", "p95", "p99", "count"}
    assert empty["count"] == 0
    switch.kill("twin-a", "drill")
    switch.kill("twin-b", "drill")
    stats = switch.get_latency_stats()
    assert set(stats) >= {"p50", "p95", "p99", "count"}
    assert stats["count"] == 2
    assert stats["p50"] >= 0.0
    assert stats["p95"] >= 0.0
    assert stats["p99"] >= 0.0
    assert stats["p50"] <= stats["p95"] <= stats["p99"]


# --- Twin-only enforcement ---------------------------------------------


def test_missing_twin_id_refused() -> None:
    with pytest.raises(PermissionError, match="twin"):
        RuntimeEvent(
            twin_id="",
            source_label=SourceLabel.USER,
            actor="a",
            action_type="tool_call",
            args_hash="x",
        )
    with pytest.raises(PermissionError, match="twin_id"):
        ensure_twin_authorized({})
    with pytest.raises(PermissionError, match="twin_id"):
        ensure_twin_authorized({"twin_id": "   "})
    with pytest.raises(PermissionError, match="twin"):
        ensure_twin_authorized(None)
    with pytest.raises(PermissionError, match="twin"):
        KillSwitch().kill("", "no twin")


def test_twin_consent_false_refused() -> None:
    with pytest.raises(PermissionError, match="twin_consent"):
        ensure_twin_authorized({"twin_id": "t", "twin_consent": False})
    assert ensure_twin_authorized({"twin_id": "t"}) == "t"
    assert ensure_twin_authorized({"twin_id": "t", "twin_consent": True}) == "t"
    event = _event(twin_id="t")
    with pytest.raises(PermissionError, match="twin_consent"):
        PolicyGate().decide(event, twin_consent=False)
    gate = PolicyGate(twin_consents={"t": False})
    with pytest.raises(PermissionError, match="twin_consent"):
        gate.decide(event)


def test_runtime_exports_available_from_package_top_level() -> None:
    for name in (
        "RuntimeEvent",
        "PolicyGate",
        "FlightRecorder",
        "KillSwitch",
        "PolicyDecision",
    ):
        assert name in threat_lab.__all__
        assert getattr(threat_lab, name) is not None


def test_runtime_files_have_no_networking_imports() -> None:
    forbidden = re.compile(
        r"^\s*(?:import|from)\s+"
        r"(socket|ssl|urllib|http\.client|http\.server|requests|httpx|urllib3|aiohttp)\b",
        re.MULTILINE,
    )
    for filename in (
        "event.py",
        "policy.py",
        "recorder.py",
        "kill_switch.py",
        "__init__.py",
    ):
        source = (RUNTIME_DIR / filename).read_text(encoding="utf-8")
        assert forbidden.search(source) is None, filename
