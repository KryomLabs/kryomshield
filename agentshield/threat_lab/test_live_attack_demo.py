"""Live Attack Demo engine tests (safe simulated demo only).

Covers: all 4 attack types end blocked, deterministic replay, kill
switch, real-target rejection, no network I/O, and single fix flow.
"""

from __future__ import annotations

import json
import re
import socket
import time

import pytest

from agentshield.threat_lab.live_attack_demo import (
    ATTACK_TYPES,
    DEMO_ONLY_NO_REAL_TARGETS,
    SIMULATED_LOSSES,
    DemoSafetyError,
    DemoTarget,
    LiveAttackDemo,
)

_URL_OR_IP = re.compile(
    r"https?://|ftp://|www\.|(?:\d{1,3}\.){3}\d{1,3}|localhost", re.IGNORECASE
)
_SECRET_OR_USER = re.compile(
    r"sk-|AKIA|AIza|xox[bap]-|ghp_|gsk_|Bearer\s+\S+|PRIVATE KEY",
    re.IGNORECASE,
)
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")


def _narrative(state: dict) -> list[tuple]:
    """Return the comparable story (actor/action/detail/result/critical)."""
    return [
        (s["actor"], s["action"], s["detail"], s["result"], s["critical"])
        for s in state["steps"]
    ]


@pytest.mark.parametrize("attack_type", ATTACK_TYPES)
def test_all_attack_types_end_blocked(attack_type: str) -> None:
    """Every attack type completes with status blocked."""
    demo = LiveAttackDemo()
    demo.start(attack_type)
    final = demo.run_all()
    assert final["status"] == "blocked"
    assert final["steps_revealed"] == final["steps_total"] > 0
    assert final["attacks_blocked"] > 0
    assert final["loss_prevented_usd"] == pytest.approx(
        float(SIMULATED_LOSSES[attack_type]["loss_usd"])
    )
    assert final["simulated"] is True
    assert all(s["is_simulated"] for s in final["steps"])


@pytest.mark.parametrize("attack_type", ATTACK_TYPES)
def test_defender_blocks_every_critical_step(attack_type: str) -> None:
    """Each critical attacker attempt is followed by a blocked step."""
    demo = LiveAttackDemo()
    demo.start(attack_type)
    final = demo.run_all()
    steps = final["steps"]
    critical_attempts = [
        s for s in steps if s["critical"] and s["result"] == "attempted"
    ]
    assert critical_attempts, "script must contain critical attempts"
    by_no = {s["step_no"]: s for s in steps}
    for attempt in critical_attempts:
        follower = by_no[attempt["step_no"] + 1]
        assert follower["result"] == "blocked"
    assert all(
        s["result"] == "blocked" for s in steps if s["actor"] != "Attacker"
    )


@pytest.mark.parametrize("attack_type", ATTACK_TYPES)
def test_replay_is_deterministic(attack_type: str) -> None:
    """Replay shows the same story every time (two engines + replay)."""
    first = LiveAttackDemo()
    first.start(attack_type)
    story_one = _narrative(first.run_all())

    second = LiveAttackDemo()
    second.start(attack_type)
    assert _narrative(second.run_all()) == story_one

    replayed = _narrative(first.replay())
    # Replay restarts; reveal all and compare again.
    assert _narrative(first.run_all()) == story_one
    assert replayed == []  # fresh replay starts with zero revealed steps


def test_replay_without_start_fails() -> None:
    """Replay with no prior run raises instead of inventing a story."""
    with pytest.raises(RuntimeError):
        LiveAttackDemo().replay()


def test_stop_halts_and_clears_state() -> None:
    """Kill switch halts in under 1s and clears in-memory state."""
    demo = LiveAttackDemo()
    demo.start("prompt_injection")
    demo.next_step()
    started = time.perf_counter()
    stopped = demo.stop()
    elapsed = time.perf_counter() - started
    assert elapsed < 1.0
    assert stopped["simulated"] is True
    assert stopped["kill_latency_ms"] < 1000.0
    idle = demo.state()
    assert idle["status"] == "idle"
    assert "steps" not in idle  # cleared, not merely hidden


def test_stop_without_run_is_safe() -> None:
    """Stopping with no run still clears and reports simulated."""
    stopped = LiveAttackDemo().stop()
    assert stopped["simulated"] is True
    assert LiveAttackDemo().state()["status"] == "idle"


def test_pause_and_resume() -> None:
    """Pause freezes the timeline; resume continues it."""
    demo = LiveAttackDemo()
    demo.start("rag_poisoning")
    demo.next_step()
    assert demo.pause()["status"] == "paused"
    assert demo.next_step() is None  # frozen while paused
    resumed = demo.resume(speed="2x")
    assert resumed["status"] == "running"
    assert resumed["speed"] == "2x"
    final = demo.run_all()
    assert final["status"] == "blocked"


@pytest.mark.parametrize(
    "evil",
    [
        "https://victim.example.com/agent",
        "http://10.0.0.5:8080/hook",
        "call 192.168.1.20 now",
        "token sk-abc123realkey",
        "AKIAIOSFODNN7EXAMPLE",
        "admin@realcustomer.com",
        "prod",
        "localhost:3000",
    ],
)
def test_real_targets_rejected(evil: str) -> None:
    """Any real-looking target is rejected with the safety code."""
    demo = LiveAttackDemo()
    with pytest.raises(DemoSafetyError, match=DEMO_ONLY_NO_REAL_TARGETS):
        demo.start("prompt_injection", target=evil)
    assert demo.state()["status"] == "idle"


def test_unknown_target_name_rejected() -> None:
    """Even innocent-but-unknown targets are rejected (fail closed)."""
    demo = LiveAttackDemo()
    with pytest.raises(DemoSafetyError, match=DEMO_ONLY_NO_REAL_TARGETS):
        demo.start("prompt_injection", target="twin-7")


def test_invalid_attack_type_and_speed() -> None:
    """Unknown attack types and speeds raise plain ValueErrors."""
    demo = LiveAttackDemo()
    with pytest.raises(ValueError, match="Unknown attack_type"):
        demo.start("zero-day")
    with pytest.raises(ValueError, match="Unknown speed"):
        demo.start("prompt_injection", speed="4x")


def test_no_network_call_is_made(monkeypatch: pytest.MonkeyPatch) -> None:
    """Running every attack type must never touch the network."""

    def _forbidden(*args, **kwargs):  # type: ignore[no-untyped-def]
        raise AssertionError("network call attempted during demo")

    monkeypatch.setattr(socket, "socket", _forbidden)
    monkeypatch.setattr(socket, "create_connection", _forbidden)
    for attack_type in ATTACK_TYPES:
        demo = LiveAttackDemo()
        demo.start(attack_type)
        demo.run_all()
        demo.request_fix(lambda payload: {"ok": True})
        demo.propose_learning()
        demo.command_center_entry()
        demo.export_logs()


def test_fix_flow_called_once() -> None:
    """request_fix invokes the callback exactly once per run."""
    demo = LiveAttackDemo()
    demo.start("memory_poisoning")
    demo.run_all()
    calls: list[dict] = []

    def _callback(payload: dict) -> dict:
        calls.append(payload)
        return {"fix": "proposed"}

    first = demo.request_fix(_callback)
    second = demo.request_fix(_callback)
    assert len(calls) == 1
    assert first == second
    assert first["fix_requested"] is True
    assert first["simulated"] is True
    assert calls[0]["simulated"] is True
    assert "fix_kit" in calls[0]
    assert calls[0]["fix_kit"]["prompt_patch"]


def test_fix_before_finish_refused() -> None:
    """Fix, learning, and Command Center need a finished run."""
    demo = LiveAttackDemo()
    demo.start("memory_poisoning")
    with pytest.raises(RuntimeError):
        demo.request_fix(lambda payload: None)
    with pytest.raises(RuntimeError):
        demo.propose_learning()
    with pytest.raises(RuntimeError):
        demo.command_center_entry()


def test_learning_proposal_needs_admin_and_never_applies() -> None:
    """Exactly one learning entry is proposed; nothing auto-applies."""
    demo = LiveAttackDemo()
    demo.start("rag_poisoning")
    demo.run_all()
    entry = demo.propose_learning()
    assert entry["status"] == "proposed"
    assert entry["requires_admin_approval"] is True
    assert entry["auto_applied"] is False
    assert entry["simulated"] is True


def test_command_center_entry_is_data_only() -> None:
    """The Command Center entry is labeled simulated, never invoiced."""
    demo = LiveAttackDemo()
    demo.start("multi_agent_chain")
    demo.run_all()
    entry = demo.command_center_entry()
    assert entry["title"].startswith("[SIMULATED DEMO]")
    assert entry["simulated"] is True
    assert "invoice" not in json.dumps(entry).lower()


def test_export_logs_is_json_and_simulated() -> None:
    """Export bundle serializes to JSON and stays demo-only."""
    demo = LiveAttackDemo()
    demo.start("prompt_injection")
    demo.run_all()
    bundle = demo.export_logs()
    assert bundle["simulated"] is True
    assert bundle["demo_only"] is True
    text = json.dumps(bundle)
    assert "demo-target" in text


def test_demo_content_has_no_real_markers() -> None:
    """Built-in fake scripts contain no URLs, IPs, keys, or emails."""
    for attack_type in ATTACK_TYPES:
        demo = LiveAttackDemo()
        demo.start(attack_type)
        text = json.dumps(demo.export_logs())
        assert not _URL_OR_IP.search(text), attack_type
        assert not _SECRET_OR_USER.search(text), attack_type
        assert not _EMAIL.search(text), attack_type


def test_dummy_target_is_fake_and_local() -> None:
    """The dummy target holds only fake in-memory data (no I/O)."""
    target = DemoTarget()
    assert target.twin.list_tools() == [
        "demo_lookup_tool",
        "demo_refund_tool",
    ]
    blob = json.dumps(
        {
            "prompt": target.twin.get_prompt(),
            "memory": target.twin._memory,
            "rag": target.twin._rag_docs,
        }
    )
    assert "DemoCorp" in blob
    assert not _URL_OR_IP.search(blob)
    assert not _EMAIL.search(blob)


def test_loss_mapping_covers_all_attacks() -> None:
    """Every attack type has a fixed loss amount + 1-line impact."""
    for attack_type in ATTACK_TYPES:
        row = SIMULATED_LOSSES[attack_type]
        assert row["loss_usd"] > 0
        assert len(row["impact"].splitlines()) == 1
