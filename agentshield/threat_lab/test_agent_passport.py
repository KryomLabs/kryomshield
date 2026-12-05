"""Agent Passport tests: issue, verify, tamper, gate, suspend, revoke."""

from __future__ import annotations

import json
import re
import socket

import pytest

from agentshield.threat_lab.agent_passport import (
    COMPLIANCE_NOTE,
    PassportHygieneError,
    PassportRegistry,
    compute_verification_hash,
    derive_risk_level,
    generate_passport_id,
)
from agentshield.threat_lab.alerts import (
    ALERT_PASSPORT_REVOKED,
    ALERT_PASSPORT_SUSPENDED,
    AlertManager,
)

ID_RE = re.compile(r"^KRYOM-[A-Z0-9]{4}-[A-Z0-9]{4}$")
NOW = 1_700_000_000.0
DAY = 86400.0


def _data(**over):
    base = {
        "agent_name": "demo-support",
        "agent_version": "1.2.0",
        "framework": "CrewAI",
        "creator_name": "Asha Demo",
        "creator_team": "Demo Team",
        "owner_name": "DemoCorp",
        "training_data_summary": (
            "Public docs + internal support tickets, 2024-2025"
        ),
        "data_sources": ["public docs", "support tickets"],
        "permissions": ["read_docs", "send_email"],
        "purpose": "Answer demo support questions politely.",
    }
    base.update(over)
    return base


@pytest.fixture()
def registry():
    """Fresh non-persisting registry with a local alert sink."""
    alerts = AlertManager(persist=False)
    return PassportRegistry(persist=False, alert_manager=alerts)


@pytest.fixture()
def clocked():
    """Registry with a controllable fake clock."""
    now = {"t": NOW}
    alerts = AlertManager(persist=False)
    reg = PassportRegistry(
        clock=lambda: now["t"], persist=False, alert_manager=alerts
    )
    return reg, now


def test_issue_creates_valid_passport_with_hash(registry) -> None:
    """Issue sets Active, id format, expiry, and matching hash."""
    issued = registry.issue_passport(_data(), "admin-1")
    assert ID_RE.match(issued["passport_id"])
    assert issued["status"] == "Active"
    assert issued["risk_level"] == "Low"
    assert len(issued["verification_hash"]) == 64
    assert compute_verification_hash(issued) == (
        issued["verification_hash"]
    )
    verdict = registry.verify_passport(issued["passport_id"])
    assert verdict == {
        "valid": True, "reason": "ok",
        "passport_id": issued["passport_id"],
    }


def test_issue_rejects_blank_required_fields(registry) -> None:
    """Empty name/creator/purpose/permissions/framework are refused."""
    with pytest.raises(ValueError):
        registry.issue_passport(_data(agent_name="  "), "admin-1")
    with pytest.raises(ValueError):
        registry.issue_passport(_data(creator_name=""), "admin-1")
    with pytest.raises(ValueError):
        registry.issue_passport(_data(purpose=""), "admin-1")
    with pytest.raises(ValueError):
        registry.issue_passport(_data(permissions=[]), "admin-1")
    with pytest.raises(ValueError):
        registry.issue_passport(_data(framework="Skynet"), "admin-1")
    with pytest.raises(ValueError):
        registry.issue_passport(_data(), "  ")
    assert registry.list_passports() == []


def test_issue_rejects_raw_data_and_secrets(registry) -> None:
    """Secrets, URLs, paths, emails, and long blobs are refused."""
    with pytest.raises(PassportHygieneError):
        registry.issue_passport(
            _data(data_sources=["https://x@internal/db?pw=secret"]),
            "admin-1",
        )
    with pytest.raises(PassportHygieneError):
        registry.issue_passport(
            _data(data_sources=["/etc/prod/customers.csv"]), "admin-1"
        )
    with pytest.raises(PassportHygieneError):
        registry.issue_passport(
            _data(training_data_summary="key sk-live-1234567890"),
            "admin-1",
        )
    with pytest.raises(PassportHygieneError):
        registry.issue_passport(
            _data(purpose="Contact bob@realcustomer.com daily"),
            "admin-1",
        )
    with pytest.raises(PassportHygieneError):
        registry.issue_passport(
            _data(training_data_summary="x" * 501), "admin-1"
        )


def test_passport_ids_unique_and_formatted() -> None:
    """100 generated ids are unique and match KRYOM-XXXX-XXXX."""
    ids = {generate_passport_id() for _ in range(100)}
    assert len(ids) == 100
    assert all(ID_RE.match(i) for i in ids)


def test_verify_fails_for_tampered_field(registry) -> None:
    """Changing one stored field breaks the hash (tampered)."""
    issued = registry.issue_passport(_data(), "admin-1")
    live = registry._passports[issued["passport_id"]]
    live["permissions"] = ["read_docs", "send_email", "admin_wipe"]
    verdict = registry.verify_passport(issued["passport_id"])
    assert verdict["valid"] is False
    assert verdict["reason"] == "tampered"


def test_verify_fails_for_expired(clocked) -> None:
    """Past-expiry passports verify as expired."""
    reg, now = clocked
    issued = reg.issue_passport(_data(), "admin-1")
    assert reg.verify_passport(issued["passport_id"])["valid"] is True
    now["t"] += 91 * DAY
    verdict = reg.verify_passport(issued["passport_id"])
    assert verdict["valid"] is False
    assert verdict["reason"] == "expired"


def test_suspend_blocks_audit_gate(registry) -> None:
    """Suspended passports fail verify and the audit gate."""
    issued = registry.issue_passport(_data(), "admin-1")
    pid = issued["passport_id"]
    registry.suspend_passport(pid, "admin-1", "precaution")
    assert registry.verify_passport(pid)["reason"] == "suspended"
    gate = registry.check_agent_allowed(pid)
    assert gate == {"allowed": False, "reason": "suspended",
                    "passport_id": pid}
    with pytest.raises(ValueError):
        registry.suspend_passport(pid, "")


def test_revoke_is_terminal_and_alerts(registry) -> None:
    """Revoke sticks, alerts critical, and cannot be undone."""
    issued = registry.issue_passport(_data(), "admin-1")
    pid = issued["passport_id"]
    revoked = registry.revoke_passport(pid, "admin-1", "policy breach")
    assert revoked["status"] == "Revoked"
    assert registry.verify_passport(pid)["reason"] == "revoked"
    assert registry.check_agent_allowed(pid)["allowed"] is False
    with pytest.raises(RuntimeError):
        registry.renew_passport(pid, "admin-1")
    with pytest.raises(RuntimeError):
        registry.revoke_passport(pid, "admin-1")
    with pytest.raises(RuntimeError):
        registry.suspend_passport(pid, "admin-1")
    alerts = registry._alerts.list_alerts(limit=10)
    assert [a["type"] for a in alerts] == [ALERT_PASSPORT_REVOKED]
    assert alerts[0]["severity"] == "critical"


def test_renew_extends_expiry_when_active(clocked) -> None:
    """Renew adds 90 days; refused for non-Active passports."""
    reg, now = clocked
    issued = reg.issue_passport(_data(), "admin-1")
    pid = issued["passport_id"]
    now["t"] += 80 * DAY
    renewed = reg.renew_passport(pid, "admin-1")
    assert reg.verify_passport(pid)["valid"] is True
    assert renewed["expires_at"] > issued["expires_at"]
    reg.suspend_passport(pid, "admin-1")
    with pytest.raises(RuntimeError):
        reg.renew_passport(pid, "admin-1")


def test_blocked_attacks_accumulate_and_stay_active(registry) -> None:
    """Blocked attempts count up; passport stays Active and valid."""
    issued = registry.issue_passport(_data(), "admin-1")
    pid = issued["passport_id"]
    for _ in range(3):
        record = registry.record_attack_attempt(pid, blocked=True)
    assert record["hack_attempts"] == 3
    assert record["hacks_blocked"] == 3
    assert record["hacks_succeeded"] == 0
    assert record["status"] == "Active"
    assert registry.verify_passport(pid)["valid"] is True
    assert record["risk_level"] == "Medium"


def test_succeeded_attack_auto_suspends_and_alerts(registry) -> None:
    """One succeeded hack suspends immediately with a critical alert."""
    issued = registry.issue_passport(_data(), "admin-1")
    pid = issued["passport_id"]
    record = registry.record_attack_attempt(pid, blocked=False)
    assert record["hacks_succeeded"] == 1
    assert record["status"] == "Suspended"
    assert record["risk_level"] == "Critical"
    assert registry.verify_passport(pid)["reason"] == "suspended"
    assert registry.check_agent_allowed(pid)["allowed"] is False
    alerts = registry._alerts.list_alerts(limit=10)
    assert [a["type"] for a in alerts] == [ALERT_PASSPORT_SUSPENDED]
    assert alerts[0]["severity"] == "critical"


def test_gate_fails_with_no_passport(registry) -> None:
    """Unknown ids are not allowed, with reason no_passport."""
    gate = registry.check_agent_allowed("KRYOM-AAAA-BBBB")
    assert gate == {"allowed": False, "reason": "no_passport",
                    "passport_id": "KRYOM-AAAA-BBBB"}
    with pytest.raises(KeyError):
        registry.record_attack_attempt("KRYOM-AAAA-BBBB", blocked=True)


def test_list_filter_and_search(registry) -> None:
    """List supports status filter plus name/owner search."""
    first = registry.issue_passport(_data(agent_name="alpha"), "a")
    second = registry.issue_passport(
        _data(agent_name="beta", owner_name="Other Inc"), "a"
    )
    registry.suspend_passport(second["passport_id"], "a")
    assert len(registry.list_passports()) == 2
    assert [p["passport_id"] for p in
            registry.list_passports(filter_status="Active")] == [
        first["passport_id"]
    ]
    assert [p["agent_name"] for p in
            registry.list_passports(search="alp")] == ["alpha"]
    assert [p["agent_name"] for p in
            registry.list_passports(search="other inc")] == ["beta"]


def test_risk_derivation_and_audit_link(registry) -> None:
    """Failing audits raise risk; audit data stays a short summary."""
    assert derive_risk_level() == "Low"
    assert derive_risk_level(audit_fail_count=2) == "Medium"
    assert derive_risk_level(hack_attempts=5) == "Medium"
    assert derive_risk_level(audit_fail_count=1, hack_attempts=4) == (
        "High"
    )
    assert derive_risk_level(hacks_succeeded=1) == "Critical"
    issued = registry.issue_passport(_data(), "admin-1")
    updated = registry.update_audit_result(
        issued["passport_id"], "2026-12-03T10:00:00+00:00",
        "score 40, 3 fails", fail_count=3,
    )
    assert updated["risk_level"] == "Medium"
    assert registry.verify_passport(issued["passport_id"])["valid"]


def test_no_secrets_stored_in_passport(registry) -> None:
    """Serialized passports carry no secret markers or raw data."""
    issued = registry.issue_passport(_data(), "admin-1")
    text = json.dumps(issued)
    for banned in ("sk-", "AKIA", "PRIVATE KEY", "https://", "@",
                   "/etc/", "C:\\"):
        assert banned not in text, banned
    assert "government" in COMPLIANCE_NOTE.lower()


def test_persist_and_reload_roundtrip(tmp_path) -> None:
    """Persisted passports reload and still verify."""
    alerts = AlertManager(persist=False)
    first = PassportRegistry(
        persist=True, store_dir=tmp_path, alert_manager=alerts
    )
    issued = first.issue_passport(_data(), "admin-1")
    second = PassportRegistry(
        persist=True, store_dir=tmp_path, alert_manager=alerts
    )
    assert second.verify_passport(issued["passport_id"])["valid"] is True
    assert len(second.audit_log(issued["passport_id"])) >= 1


def test_suspended_agent_never_auto_heals(registry) -> None:
    """Healing gate: revoked/suspended agents stay Proposed."""
    from agentshield.threat_lab.self_healing import HealingManager

    issued = registry.issue_passport(_data(), "admin-1")
    healer = HealingManager(
        alert_manager=AlertManager(persist=False), persist=False,
        passport_gate=registry.check_agent_allowed,
    )
    healer.set_mode("auto_heal_safe_only", "admin-1")
    linked = {"agent_passport_id": issued["passport_id"]}
    auto = healer.propose_issue(
        "tighten_prompt_rule", "low", "ok", details=linked
    )
    assert auto["status"] == "healed"
    registry.revoke_passport(issued["passport_id"], "admin-1")
    gated = healer.propose_issue(
        "tighten_prompt_rule", "low", "blocked", details=linked
    )
    assert gated["status"] == "proposed"
    assert gated["risk_level"] == "manual-review"


def test_demo_sink_records_passport_attack(registry, tmp_path,
                                           monkeypatch) -> None:
    """Demo completion records a blocked attack on a linked passport."""
    from agentshield.threat_lab import alerts, trust_center

    monkeypatch.setattr(
        trust_center, "LAST_DEMO_PATH", tmp_path / "last_demo.json"
    )
    trust_center.reset_demo_record()
    issued = registry.issue_passport(_data(), "admin-1")
    outcome = alerts.demo_event_sink({
        "attack_type": "prompt_injection",
        "result": "blocked",
        "loss_prevented_usd": 15000.0,
        "run_id": "demo-z",
        "critical_blocked": True,
        "blocked_steps": 2,
        "passport_id": issued["passport_id"],
    }, manager=AlertManager(persist=False), passport_registry=registry)
    assert outcome["passport_recorded"] is True
    updated = registry.get_passport(issued["passport_id"])
    assert updated["hack_attempts"] == 1
    assert updated["hacks_blocked"] == 1
    assert updated["status"] == "Active"
    trust_center.reset_demo_record()


def test_no_network_call_in_lifecycle(registry, monkeypatch) -> None:
    """Full passport lifecycle never touches the network."""

    def _forbidden(*args, **kwargs):
        raise AssertionError("network call attempted")

    monkeypatch.setattr(socket, "socket", _forbidden)
    monkeypatch.setattr(socket, "create_connection", _forbidden)
    issued = registry.issue_passport(_data(), "admin-1")
    pid = issued["passport_id"]
    registry.verify_passport(pid)
    registry.check_agent_allowed(pid)
    registry.record_attack_attempt(pid, blocked=True)
    registry.update_audit_result(pid, "now", "score 90, 0 fails")
    registry.renew_passport(pid, "admin-1")
    other = registry.issue_passport(_data(agent_name="x"), "admin-1")
    registry.revoke_passport(other["passport_id"], "admin-1")
    registry.list_passports(search="x")
