"""Alert engine tests: triggers, dedup, mocked sends, failure safety."""

from __future__ import annotations

import json

import pytest

from agentshield.threat_lab.alerts import (
    ALERT_TEST,
    AUTO_TRIGGERS,
    CHANNEL_IN_APP,
    CHANNEL_SLACK,
    CHANNEL_WHATSAPP,
    DEFAULT_SEVERITY,
    TEST_ALERT_TEXT,
    TRIGGER_AUDIT_COMPLETED,
    TRIGGER_CRITICAL_THREAT_BLOCKED,
    TRIGGER_DEMO_COMPLETED,
    TRIGGER_INVOICE_PAID,
    TRIGGER_LEARNING_AWAITING,
    AlertManager,
    DisabledWhatsAppSender,
    SlackSender,
    demo_event_sink,
    mask_secret,
    reset_default_manager,
)
from agentshield.threat_lab import trust_center
from agentshield.threat_lab.live_attack_demo import LiveAttackDemo


@pytest.fixture()
def manager():
    """Fresh non-persisting manager."""
    return AlertManager(persist=False)


@pytest.fixture()
def clock_manager():
    """Manager with a controllable fake clock (starts at 1000.0)."""
    now = {"t": 1000.0}
    mgr = AlertManager(clock=lambda: now["t"], persist=False)
    return mgr, now


@pytest.fixture(autouse=True)
def _isolated_trust(tmp_path, monkeypatch):
    """Keep trust persistence out of the repo during alert tests."""
    monkeypatch.setattr(
        trust_center, "LAST_DEMO_PATH", tmp_path / "last_demo.json"
    )
    trust_center.reset_demo_record()
    reset_default_manager()
    yield
    trust_center.reset_demo_record()
    reset_default_manager()


class _FakeWhatsApp:
    """Injectable test provider recording its sends."""

    name = "fake-test-provider"

    def __init__(self):
        self.sent: list[tuple[str, str]] = []

    def send(self, to: str, message: str) -> dict:
        self.sent.append((to, message))
        return {"ok": True}


class _BoomWhatsApp:
    """Provider that always explodes (failure-isolation tests)."""

    name = "boom"

    def send(self, to: str, message: str) -> dict:
        raise ConnectionError("whatsapp down")


def test_all_five_triggers_create_alerts(manager) -> None:
    """Each v1 trigger fires with its default severity, delivered."""
    fired = [
        manager.fire_critical_threat_blocked("Prompt Injection", 2),
        manager.fire_audit_completed(3, target="audit-1"),
        manager.fire_demo_completed("RAG Poisoning", 30000.0),
        manager.fire_learning_awaiting("refuse override pattern"),
        manager.fire_invoice_paid("INV-1"),
    ]
    types = [a["type"] for a in fired]
    assert types == list(AUTO_TRIGGERS)
    for alert in fired:
        assert alert["severity"] == DEFAULT_SEVERITY[alert["type"]]
        assert alert["delivered"] is True  # in-app always stores
        assert alert["deduped"] is False
    assert len(manager.list_alerts()) == 5


def test_dedup_within_five_minutes(clock_manager) -> None:
    """Same type + target resends once per 5 minutes; then again."""
    mgr, now = clock_manager
    first = mgr.fire_demo_completed("Prompt Injection", 15000.0)
    assert first["deduped"] is False
    now["t"] += 299.0
    dup = mgr.fire_demo_completed("Prompt Injection", 15000.0)
    assert dup["deduped"] is True
    assert len(mgr.list_alerts()) == 1
    # Different target is a different alert (no false dedup).
    other = mgr.fire_demo_completed("RAG Poisoning", 30000.0)
    assert other["deduped"] is False
    # After the window, the same alert fires again.
    now["t"] += 2.0
    again = mgr.fire_demo_completed("Prompt Injection", 15000.0)
    assert again["deduped"] is False
    assert len(mgr.list_alerts()) == 3


def test_slack_send_mocked_payload_has_no_secret(manager) -> None:
    """Mocked Slack post carries title/message/severity/link only."""
    seen: list[tuple[str, dict]] = []

    def _post(url: str, payload: dict) -> dict:
        seen.append((url, payload))
        return {"ok": True, "status": 200}

    webhook = "https://hooks.slack.com/services/T0/B0/S3CR3T"
    manager._slack = SlackSender(webhook, post_fn=_post)
    manager.enable(CHANNEL_SLACK)
    alert = manager.fire_test()
    assert len(seen) == 1
    url, payload = seen[0]
    assert url == webhook
    assert set(payload) == {"title", "message", "severity", "link"}
    assert "S3CR3T" not in json.dumps(payload)
    assert "S3CR3T" not in json.dumps(alert)
    slack_attempts = [
        a for a in alert["channels_attempted"]
        if a["channel"] == CHANNEL_SLACK
    ]
    assert slack_attempts and slack_attempts[0]["ok"] is True


def test_channels_disabled_by_default(manager) -> None:
    """Fresh managers send nowhere except in-app (always on)."""
    alert = manager.fire_test()
    channels = [a["channel"] for a in alert["channels_attempted"]]
    assert channels == [CHANNEL_IN_APP]
    assert alert["delivered"] is True
    with pytest.raises(ValueError):
        manager.disable(CHANNEL_IN_APP)


def test_whatsapp_disabled_by_default_never_fails(manager) -> None:
    """Unconfigured WhatsApp degrades to pending; flow continues."""
    manager.enable(CHANNEL_WHATSAPP)
    alert = manager.fire_test()
    wa = [
        a for a in alert["channels_attempted"]
        if a["channel"] == CHANNEL_WHATSAPP
    ]
    assert wa and wa[0]["ok"] is False
    assert wa[0]["reason"] == "provider_not_configured"
    assert alert["delivered"] is True  # in-app still stored
    assert DisabledWhatsAppSender().send("x", "y")["ok"] is False


def test_whatsapp_provider_injectable(manager) -> None:
    """Admin-plugged providers send without engine changes."""
    fake = _FakeWhatsApp()
    manager.set_whatsapp_sender(fake, to="+10000000001",
                                provider_name="fake-test-provider")
    manager.enable(CHANNEL_WHATSAPP)
    alert = manager.fire_test()
    wa = [
        a for a in alert["channels_attempted"]
        if a["channel"] == CHANNEL_WHATSAPP
    ]
    assert wa[0]["ok"] is True
    assert fake.sent and fake.sent[0][0] == "+10000000001"
    assert TEST_ALERT_TEXT in fake.sent[0][1]


def test_alert_failure_never_breaks_main_flow(manager) -> None:
    """Exploding senders are recorded; fire() still returns stored."""
    manager._slack = SlackSender(
        "https://hooks.slack.com/boom",
        post_fn=lambda url, payload: 1 / 0,
    )
    manager.enable(CHANNEL_SLACK)
    manager.set_whatsapp_sender(_BoomWhatsApp(), to="+1")
    manager.enable(CHANNEL_WHATSAPP)
    alert = manager.fire_test()  # must not raise
    assert alert["delivered"] is True  # in-app stored
    failures = [
        a for a in alert["channels_attempted"] if not a["ok"]
    ]
    assert len(failures) == 2
    assert manager.list_alerts()[0]["id"] == alert["id"]


def test_demo_sink_records_and_alerts() -> None:
    """demo_event_sink records trust data + fires two alerts."""
    mgr = AlertManager(persist=False)
    outcome = demo_event_sink({
        "attack_type": "memory_poisoning",
        "result": "blocked",
        "loss_prevented_usd": 45000.0,
        "run_id": "demo-x",
        "critical_blocked": True,
        "blocked_steps": 3,
    }, manager=mgr)
    assert outcome["recorded"] is True
    assert len(outcome["alerts"]) == 2
    assert trust_center.read_last_demo()["attack_type"] == (
        "memory_poisoning"
    )
    types = [a["type"] for a in mgr.list_alerts()]
    assert TRIGGER_DEMO_COMPLETED in types
    assert TRIGGER_CRITICAL_THREAT_BLOCKED in types


def test_demo_completion_hook_fires_sink_once() -> None:
    """LiveAttackDemo completion calls the sink exactly once."""
    events: list[dict] = []
    demo = LiveAttackDemo(event_sink=events.append)
    demo.start("prompt_injection")
    demo.run_all()
    demo.run_all()  # repeat finish must not re-emit
    assert len(events) == 1
    assert events[0]["attack_type"] == "prompt_injection"
    assert events[0]["critical_blocked"] is True


def test_demo_sink_failure_cannot_break_demo() -> None:
    """A throwing sink (or garbage event) never breaks the demo."""
    demo = LiveAttackDemo(event_sink=lambda e: 1 / 0)
    demo.start("rag_poisoning")
    assert demo.run_all()["status"] == "blocked"
    assert demo_event_sink({"nonsense": True})["recorded"] is False


def test_masking_never_returns_full_value() -> None:
    """mask_secret hides everything but a short tail (or all)."""
    assert mask_secret("") == ""
    assert mask_secret("   ") == ""
    assert mask_secret("ab") == "****"
    assert mask_secret("https://hooks.slack.com/S3CR3T") == "****CR3T"
    assert mask_secret("+15551234567") == "****4567"


def test_public_config_masks_secrets(manager) -> None:
    """Public config exposes masked values only, never full secrets."""
    webhook = "https://hooks.slack.com/services/T0/B0/SECRET9"
    manager.set_slack_webhook(webhook)
    manager.set_whatsapp_sender(_FakeWhatsApp(), to="+19998887777")
    cfg = manager.get_public_config()
    text = json.dumps(cfg)
    assert "SECRET9" not in text
    assert "+19998887777" not in text
    assert cfg["slack"]["webhook_masked"] == "****RET9"
    assert cfg["whatsapp"]["to_masked"] == "****7777"
    assert cfg["in_app"]["enabled"] is True
    with pytest.raises(ValueError):
        manager.set_slack_webhook("http://insecure-hook/x")
    with pytest.raises(ValueError):
        manager.set_slack_webhook("")


def test_test_alert_text_and_history_order(manager) -> None:
    """Fixed test text; history newest-first capped at 20."""
    alert = manager.fire_test()
    assert alert["type"] == ALERT_TEST
    assert alert["message"] == TEST_ALERT_TEXT
    assert "no real threat" in alert["message"]
    for i in range(25):
        manager.fire_invoice_paid(f"INV-{i}")
    history = manager.list_alerts()
    assert len(history) == 20
    assert history[0]["target"] == "INV-24"


def test_fire_validates_types_and_severity(manager) -> None:
    """Unknown trigger/severity/channel raise programmer errors."""
    with pytest.raises(ValueError):
        manager.fire("nope", "t", "m")
    with pytest.raises(ValueError):
        manager.fire(ALERT_TEST, "t", "m", severity="extreme")
    with pytest.raises(ValueError):
        manager.enable("carrier-pigeon")
