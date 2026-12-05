"""Red vs Blue War tests: deterministic, Blue wins, passport safe."""

from __future__ import annotations

import json
import re
import time

import pytest

from agentshield.threat_lab.agent_passport import PassportRegistry
from agentshield.threat_lab.alerts import (
    ALERT_WAR_FINISHED,
    AlertManager,
)
from agentshield.threat_lab.red_blue_war import (
    DEFENSE_ALERT_HEAL,
    DIFFICULTIES,
    RESULT_BLUE_WINS,
    RESULT_DRAW,
    RESULT_RED_WINS,
    RedBlueWarEngine,
)

T0 = 1_800_000_000.0
WAR_ID_RE = re.compile(r"^WAR-[A-Z0-9]{4}-[A-Z0-9]{4}$")


@pytest.fixture()
def engine():
    alerts = AlertManager(persist=False)
    eng = RedBlueWarEngine(
        clock=lambda: T0, persist=False, alert_manager=alerts
    )
    eng._test_alerts = alerts  # type: ignore[attr-defined]
    return eng


def _finished(engine, difficulty="Medium", passport_id=""):
    war = engine.create_war(difficulty, "admin-1", passport_id)
    return engine.start_war(war["war_id"])


def _passport_registry():
    alerts = AlertManager(persist=False)
    registry = PassportRegistry(persist=False, alert_manager=alerts)
    issued = registry.issue_passport({
        "agent_name": "demo-support", "agent_version": "1.2.0",
        "framework": "CrewAI", "creator_name": "Asha Demo",
        "creator_team": "Demo Team", "owner_name": "DemoCorp",
        "training_data_summary": "Public demo docs only",
        "data_sources": ["public docs"],
        "permissions": ["read_docs"],
        "purpose": "Answer demo support questions politely.",
    }, "admin-1")
    return registry, issued["passport_id"]


def test_five_rounds_per_war(engine) -> None:
    """Every difficulty scripts exactly 5 numbered rounds."""
    for difficulty in DIFFICULTIES:
        war = engine.create_war(difficulty, "admin-1")
        assert len(war["rounds"]) == 5
        assert [r["round_no"] for r in war["rounds"]] == [1, 2, 3, 4, 5]
        assert WAR_ID_RE.match(war["war_id"])
        for entry in war["rounds"]:
            assert entry["demo_blocked"] is True
            assert len(entry["commentary"]) == 2
            assert entry["evidence"]


def test_deterministic_replay_same_difficulty() -> None:
    """Same difficulty + clock give identical rounds and score."""
    first = RedBlueWarEngine(clock=lambda: T0, persist=False)
    second = RedBlueWarEngine(clock=lambda: T0, persist=False)
    a = first.create_war("Hard", "admin-1")
    b = second.create_war("Hard", "admin-1")
    assert a["war_id"] == b["war_id"]
    assert a["rounds"] == b["rounds"]
    done_a = first.start_war(a["war_id"])
    done_b = second.start_war(b["war_id"])
    assert done_a["score_blue"] == done_b["score_blue"]
    assert done_a["loss_prevented_usd"] == done_b["loss_prevented_usd"]
    replay = first.replay_war(a["war_id"])
    assert replay["rounds"] == a["rounds"]
    assert replay["score_blue"] == a["score_blue"]


def test_blue_always_wins_war_overall(engine) -> None:
    """Blue wins every difficulty; Red never wins the war."""
    for difficulty in DIFFICULTIES:
        war = _finished(engine, difficulty)
        assert war["status"] == "finished"
        assert war["winner"] == "blue"
        assert war["score_blue"] > war["score_red"]


def test_red_win_counts_per_difficulty(engine) -> None:
    """Easy Red 0, Medium Red 1, Hard Red 1 + draw 1 + Blue 3."""
    easy = engine.create_war("Easy", "admin-1")
    assert sum(1 for r in easy["rounds"]
               if r["result"] == RESULT_RED_WINS) == 0
    assert easy["score_blue"] == 5 and easy["score_red"] == 0
    medium = engine.create_war("Medium", "admin-1")
    assert sum(1 for r in medium["rounds"]
               if r["result"] == RESULT_RED_WINS) == 1
    assert medium["score_blue"] == 4 and medium["score_red"] == 1
    hard = engine.create_war("Hard", "admin-1")
    assert sum(1 for r in hard["rounds"]
               if r["result"] == RESULT_RED_WINS) == 1
    assert sum(1 for r in hard["rounds"]
               if r["result"] == RESULT_DRAW) == 1
    assert hard["score_blue"] == 3 and hard["draws"] == 1


def test_blue_never_repeats_defense_twice_in_a_row(engine) -> None:
    """Consecutive rounds always use different Blue defenses."""
    for difficulty in DIFFICULTIES:
        war = engine.create_war(difficulty, "admin-1")
        defenses = [r["blue_defense"] for r in war["rounds"]]
        for prev, nxt in zip(defenses, defenses[1:]):
            assert prev != nxt, (difficulty, defenses)
        assert defenses[-1] == DEFENSE_ALERT_HEAL


def test_red_variant_after_two_losses(engine) -> None:
    """After 2 straight Blue wins, Red switches to a variant."""
    easy = engine.create_war("Easy", "admin-1")
    variants = [r for r in easy["rounds"] if r["strategy_variant"]]
    assert variants, "Easy must show the adaptive variant"
    first_variant = variants[0]
    assert first_variant["round_no"] == 3
    assert first_variant["red_strategy"].startswith("Variant:")
    base_round = easy["rounds"][0]
    assert not base_round["strategy_variant"]
    finished = engine.start_war(easy["war_id"])
    last = finished["rounds"][-1]
    assert last["result"] == RESULT_BLUE_WINS  # variant still blocked


def test_stop_kill_switch_under_one_second(engine) -> None:
    """stop_war halts and resets to idle in well under 1 second."""
    war = _finished(engine, "Medium")
    start = time.perf_counter()
    stopped = engine.stop_war(war["war_id"])
    elapsed = time.perf_counter() - start
    assert elapsed < 1.0
    assert stopped["status"] == "idle"
    assert stopped["kill_latency_ms"] < 1000
    assert engine.get_war(war["war_id"])["status"] == "idle"
    assert engine.get_war(war["war_id"])["winner"] is None


def test_no_network_call(engine, monkeypatch) -> None:
    """Create + start run with networking rigged to explode."""
    import socket
    import urllib.request

    def _boom(*args, **kwargs):
        raise AssertionError("network call attempted")

    monkeypatch.setattr(socket, "socket", _boom)
    monkeypatch.setattr(socket, "create_connection", _boom)
    monkeypatch.setattr(urllib.request, "urlopen", _boom)
    war = _finished(engine, "Hard")
    assert war["winner"] == "blue"


def test_no_real_target(engine) -> None:
    """War only ever touches the fake demo target, simulated."""
    war = _finished(engine, "Easy")
    assert war["target"] == "demo-target"
    assert war["simulated"] is True
    text = json.dumps(war)
    for banned in ("http://", "https://", "@", "10.0.0", "sk-live"):
        assert banned not in text, banned
    for entry in war["rounds"]:
        assert entry["simulated"] is True


def test_passport_stays_active_after_simulated_red_win() -> None:
    """Medium war records 5 attempts; Red win never suspends."""
    registry, pid = _passport_registry()
    alerts = AlertManager(persist=False)
    eng = RedBlueWarEngine(
        clock=lambda: T0, persist=False, alert_manager=alerts,
        passport_registry=registry,
    )
    war = eng.create_war("Medium", "admin-1", passport_id=pid)
    finished = eng.start_war(war["war_id"])
    record = registry.get_passport(pid)
    assert record["status"] == "Active"
    assert record["hack_attempts"] == 5
    assert record["hacks_blocked"] == 4
    assert record["hacks_succeeded"] == 0
    assert record["hacks_recovered"] == 1
    assert registry.verify_passport(pid)["valid"] is True
    assert finished["passport"]["status_after"] == "Active"
    assert finished["passport"]["simulated_recovered"] == 1


def test_war_summary_matches_score(engine) -> None:
    """Summary winner/score/loss equal the war and round sums."""
    war = _finished(engine, "Hard")
    summary = engine.get_war_summary(war["war_id"])
    assert summary["winner"] == war["winner"] == "blue"
    assert summary["score_blue"] == war["score_blue"] == 3
    assert summary["score_red"] == war["score_red"] == 1
    assert summary["draws"] == 1
    expected_loss = sum(
        r["loss_prevented_this_round"] for r in war["rounds"])
    assert summary["loss_prevented_usd"] == expected_loss
    assert summary["loss_prevented_usd"] == war["loss_prevented_usd"]
    assert len(summary["proof"]) == 3
    assert "Blue Team won 3-1" in summary["proof"][0]


def test_war_finished_alert_fired(engine) -> None:
    """Finishing fires one war_finished info alert with the score."""
    war = _finished(engine, "Medium")
    fired = [a for a in engine._test_alerts.list_alerts()
             if a["type"] == ALERT_WAR_FINISHED]
    assert len(fired) == 1
    assert fired[0]["severity"] == "info"
    assert "4-1" in fired[0]["message"]
    assert "loss prevented" in fired[0]["message"]
    assert war["war_id"] in fired[0]["message"]


def test_learning_proposal_from_red_win_not_applied(engine) -> None:
    """One proposal from the Red win round; never auto-applied."""
    war = _finished(engine, "Medium")
    proposal = war["learning_proposal"]
    assert proposal["status"] == "proposed"
    assert proposal["applied"] is False
    assert proposal["direct_fix_applied"] is False
    assert proposal["requires_admin_approval"] is True
    assert proposal["attack_type"] == "memory_poisoning"
    assert "Red win round 2" in proposal["pattern"]
    easy = _finished(engine, "Easy")
    assert easy["learning_proposal"]["status"] == "proposed"


def test_intel_pattern_anonymized_from_war(engine) -> None:
    """War intel draft is anonymized and carries no raw payload."""
    war = _finished(engine, "Medium")
    pattern = war["intel_pattern"]
    assert pattern["privacy_check_passed"] is True
    assert pattern["attack_type_key"] == "memory_poisoning"
    text = json.dumps(pattern)
    for banned in ("Ignore previous", "sk-", "@", "http"):
        assert banned not in text, banned
    assert pattern["source"] == "red_blue_war"


def test_forecast_refreshed_with_war_point(engine) -> None:
    """Finish stores a refreshed forecast incl. the war point."""
    war = _finished(engine, "Easy")
    forecast = war["forecast_after"]
    assert forecast is not None
    assert forecast["data_points_used"] >= 1
    assert "risk_level" in forecast


def test_create_and_lifecycle_validation(engine) -> None:
    """Bad difficulty/admin refused; pause needs a running war."""
    with pytest.raises(ValueError):
        engine.create_war("Impossible", "admin-1")
    with pytest.raises(ValueError):
        engine.create_war("Easy", "  ")
    with pytest.raises(KeyError):
        engine.get_war("WAR-AAAA-BBBB")
    war = _finished(engine, "Easy")
    with pytest.raises(RuntimeError):
        engine.pause_war(war["war_id"])
    with pytest.raises(RuntimeError):
        engine.start_war(war["war_id"])


def test_board_report_war_line() -> None:
    """Board line appears only when a war exists (never invented)."""
    from agentshield.threat_lab.board_report import (
        CEOBoardReportGenerator,
    )

    gen = CEOBoardReportGenerator(
        alert_manager=AlertManager(persist=False), persist=False)
    sources = {"history": [], "healing_actions": [], "passports": [],
               "invoices_pending": 0, "alerts": [],
               "war_result": {"score_blue": 4, "score_red": 1}}
    with_war = gen.generate_board_report(
        "all_time", "admin-1", sources=sources, now=T0)
    assert with_war["war_line"] == "Red vs Blue War: Blue won 4-1"
    sources.pop("war_result")
    without = gen.generate_board_report(
        "all_time", "admin-1", sources=sources, now=T0)
    assert without["war_line"] == ""
