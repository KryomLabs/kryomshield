"""Self-Healing tests: allowlist, approval, rollback, kill switch."""

from __future__ import annotations

import socket
import time

import pytest

from agentshield.threat_lab.alerts import (
    ALERT_SELF_HEALING,
    AlertManager,
)
from agentshield.threat_lab.memory_poisoning import PoisonDetector
from agentshield.threat_lab.rag_poisoning import RAGScanner
from agentshield.threat_lab.self_healing import (
    AUTO_HEAL_ALLOWLIST,
    MODE_AUTO,
    MODE_OFF,
    MODE_SUGGEST,
    HealingManager,
    HealingTarget,
)
from agentshield.threat_lab.tool_poisoning import PermissionChecker


@pytest.fixture()
def manager():
    """Fresh non-persisting manager with a local alert sink."""
    alerts = AlertManager(persist=False)
    return HealingManager(alert_manager=alerts, persist=False)


def _alert_types(mgr: HealingManager) -> list[str]:
    return [a["type"] for a in mgr._alerts.list_alerts(limit=50)]


def test_default_mode_is_suggest_only(manager) -> None:
    """Fresh managers suggest; nothing heals by itself."""
    assert manager.mode == MODE_SUGGEST
    action = manager.propose_issue(
        AUTO_HEAL_ALLOWLIST[0], "low", "test issue"
    )
    assert action["status"] == "proposed"
    assert manager.get_action(action["id"])["status"] == "proposed"


def test_mode_validation(manager) -> None:
    """Unknown modes and blank admins are refused."""
    with pytest.raises(ValueError):
        manager.set_mode("turbo", "admin-1")
    with pytest.raises(ValueError):
        manager.set_mode(MODE_AUTO, "")
    assert manager.set_mode(MODE_AUTO, "admin-1")["mode"] == MODE_AUTO
    assert manager.mode == MODE_AUTO


@pytest.mark.parametrize("issue_type", list(AUTO_HEAL_ALLOWLIST))
def test_auto_heal_allowlisted_low_risk(manager, issue_type) -> None:
    """Auto mode heals the 4 allowlisted low-risk issues on propose."""
    manager.set_mode(MODE_AUTO, "admin-1")
    action = manager.propose_issue(issue_type, "low", f"demo {issue_type}")
    assert action["status"] == "healed"
    assert action["rollback_available"] is True
    assert action["fix_kit"]["prompt_patch"]
    assert ALERT_SELF_HEALING in _alert_types(manager)


def test_healed_target_verifies_clean(manager) -> None:
    """Healed artifacts are really gone per the detectors."""
    manager.set_mode(MODE_AUTO, "admin-1")
    target = manager._target
    manager.propose_issue(
        "clear_poisoned_memory_entry", "low", "mem"
    )
    assert PoisonDetector().scan_memory(target.twin._memory) == []
    manager.propose_issue("quarantine_poisoned_rag_doc", "low", "rag")
    assert RAGScanner().scan_docs(target.twin._rag_docs) == []
    manager.propose_issue("tighten_prompt_rule", "low", "prompt")
    assert target.rules["prompt_injection_output_check"] is True
    manager.propose_issue("revoke_demo_overpermission", "low", "perm")
    tools, roles = target.permission_descriptors()
    flags = PermissionChecker().check_tools(tools, roles)
    assert not [f for f in flags if "junior" in f["reason"]]


def test_non_allowlist_never_auto_heals(manager) -> None:
    """Unknown types stay Proposed even in auto mode."""
    manager.set_mode(MODE_AUTO, "admin-1")
    action = manager.propose_issue(
        "restart_production_agent", "low", "dangerous"
    )
    assert action["status"] == "proposed"
    assert action["risk_level"] == "manual-review"


@pytest.mark.parametrize("severity", ["medium", "high", "critical"])
def test_medium_and_above_never_auto_heal(manager, severity) -> None:
    """Severity gates auto-heal regardless of issue type."""
    manager.set_mode(MODE_AUTO, "admin-1")
    action = manager.propose_issue(
        AUTO_HEAL_ALLOWLIST[0], severity, "serious issue"
    )
    assert action["status"] == "proposed"


def test_approve_and_reject_flows(manager) -> None:
    """Admin approve heals; reject parks; both audited."""
    medium = manager.propose_issue(
        AUTO_HEAL_ALLOWLIST[0], "medium", "needs human"
    )
    healed = manager.approve_heal(medium["id"], "admin-1")
    assert healed["status"] == "healed"
    other = manager.propose_issue("mystery_type", "low", "unknown")
    rejected = manager.reject_heal(other["id"], "admin-1")
    assert rejected["status"] == "rejected"
    with pytest.raises(ValueError):
        manager.approve_heal(other["id"], "")
    with pytest.raises(RuntimeError):
        manager.approve_heal(other["id"], "admin-1")
    events = [e["event"] for e in manager.audit_log()]
    assert {"approved", "healed", "rejected"} <= set(events)


def test_rollback_restores_before_snapshot(manager) -> None:
    """Rollback brings the poison back (exact restore) + alerts."""
    manager.set_mode(MODE_AUTO, "admin-1")
    target = manager._target
    before_flags = PoisonDetector().scan_memory(target.twin._memory)
    assert before_flags
    action = manager.propose_issue(
        "clear_poisoned_memory_entry", "low", "mem"
    )
    assert PoisonDetector().scan_memory(target.twin._memory) == []
    rolled = manager.rollback_heal(action["id"], "admin-1")
    assert rolled["status"] == "rolled_back"
    assert rolled["rollback_available"] is False
    assert len(PoisonDetector().scan_memory(target.twin._memory)) == len(
        before_flags
    )
    assert ALERT_SELF_HEALING in _alert_types(manager)
    with pytest.raises(RuntimeError):
        manager.rollback_heal(action["id"], "admin-1")


def test_rollback_survives_reload(tmp_path) -> None:
    """Persisted snapshots roll back from a fresh manager."""
    alerts = AlertManager(persist=False)
    first = HealingManager(
        alert_manager=alerts, persist=True, store_dir=tmp_path
    )
    first.set_mode(MODE_AUTO, "admin-1")
    action = first.propose_issue(
        "tighten_prompt_rule", "low", "prompt"
    )
    assert action["status"] == "healed"
    second = HealingManager(
        alert_manager=alerts, persist=True, store_dir=tmp_path
    )
    assert second.mode == MODE_AUTO
    rolled = second.rollback_heal(action["id"], "admin-1")
    assert rolled["status"] == "rolled_back"
    assert second._target.rules["prompt_injection_output_check"] is False


def test_kill_switch_stops_queued_heals_fast(manager) -> None:
    """stop_all_healing cancels deferred heals in under 1 second."""
    manager.set_mode(MODE_AUTO, "admin-1")
    for issue in AUTO_HEAL_ALLOWLIST[:3]:
        queued = manager.propose_issue(issue, "low", "q", defer=True)
        assert queued["status"] == "proposed"
    started = time.perf_counter()
    result = manager.stop_all_healing("admin-1")
    assert time.perf_counter() - started < 1.0
    assert result == {"mode": MODE_OFF, "cancelled": 3}
    assert manager.mode == MODE_OFF
    assert manager.run_pending_heals() == []
    assert all(
        a["status"] == "proposed" for a in manager.list_actions()
    )


def test_heal_failure_restores_and_retries_once(manager, monkeypatch) -> None:
    """A throwing applier restores state; attempts stop at 2."""
    manager.set_mode(MODE_AUTO, "admin-1")
    target = manager._target
    victim = next(iter(target.twin._memory))

    def _boom(action):
        del target.twin._memory[victim]
        raise RuntimeError("simulated applier crash")

    monkeypatch.setattr(manager, "_apply_clear_memory", _boom)
    action = manager.propose_issue(
        "clear_poisoned_memory_entry", "low", "mem"
    )
    assert action["status"] == "failed"
    assert action["attempts"] == 2
    assert victim in target.twin._memory  # restored, not half-fixed
    assert "restored" in action["fail_reason"]


def test_unknown_type_approved_fails_honestly(manager) -> None:
    """Approved mystery types fail with reason instead of fake heal."""
    action = manager.propose_issue("mystery_type", "low", "unknown")
    result = manager.approve_heal(action["id"], "admin-1")
    assert result["status"] == "failed"
    assert "No fixer" in result["fail_reason"]


def test_no_network_call_during_healing(manager, monkeypatch) -> None:
    """Healing, rollback, and kill switch never touch the network."""

    def _forbidden(*args, **kwargs):
        raise AssertionError("network call attempted during healing")

    monkeypatch.setattr(socket, "socket", _forbidden)
    monkeypatch.setattr(socket, "create_connection", _forbidden)
    manager.set_mode(MODE_AUTO, "admin-1")
    for issue in AUTO_HEAL_ALLOWLIST:
        manager.propose_issue(issue, "low", "x")
    healed = manager.list_actions(status="healed")
    assert len(healed) == 4
    manager.rollback_heal(healed[0]["id"], "admin-1")
    manager.stop_all_healing("admin-1")


def test_only_demo_target_is_touchable(manager) -> None:
    """Healing refuses any target that is not the demo target."""
    manager._target = object()  # type: ignore[assignment]
    action = manager.propose_issue(
        AUTO_HEAL_ALLOWLIST[2], "low", "prompt"
    )
    with pytest.raises(TypeError, match="demo target only"):
        manager.approve_heal(action["id"], "admin-1")
    assert isinstance(manager._target, object)
    fresh = HealingManager(alert_manager=AlertManager(persist=False),
                           persist=False)
    assert isinstance(fresh._target, HealingTarget)


def test_heal_and_rollback_each_alert(manager) -> None:
    """Heal + rollback are distinct events (no dedup swallow)."""
    manager.set_mode(MODE_AUTO, "admin-1")
    action = manager.propose_issue(
        AUTO_HEAL_ALLOWLIST[0], "low", "mem"
    )
    manager.rollback_heal(action["id"], "admin-1")
    healing = [
        a for a in manager._alerts.list_alerts(limit=10)
        if a["type"] == ALERT_SELF_HEALING
    ]
    assert len(healing) == 2
    assert {a["target"] for a in healing} == {
        action["id"], action["id"] + ":rollback"
    }


def test_action_records_and_history(manager) -> None:
    """List/get/history surface newest-first records with alerts."""
    manager.set_mode(MODE_AUTO, "admin-1")
    one = manager.propose_issue(
        AUTO_HEAL_ALLOWLIST[2], "low", "prompt"
    )
    assert manager.get_action(one["id"])["status"] == "healed"
    with pytest.raises(KeyError):
        manager.get_action("heal-missing")
    assert manager.list_actions(status="healed")[0]["id"] == one["id"]
    assert len(manager.audit_log(limit=20)) >= 3
