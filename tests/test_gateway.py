"""Tests for the Phase 4 Shield Gateway Firewall.

Covers tool risk, policy verdicts, redaction, the Ask-Human flow,
log filtering, latency budget, validation, rate limiting, and
audit. No real network and no real Redis anywhere.
"""

import sqlite3
import time

import pytest
from fastapi.testclient import TestClient

from app import security
from app.database import configure_database, get_db_path, list_audit_events
from app.gateway.checker import check_call, tool_risk
from app.gateway.store import (
    DecisionCache,
    get_cache,
    get_decision,
    reset_cache,
)
from app.main import app
from app.policies.loader import PackNotFoundError

client = TestClient(app)


@pytest.fixture(autouse=True)
def temp_database(tmp_path, monkeypatch):
    """Isolate gateway tests on a temporary database and fresh cache."""
    monkeypatch.delenv("AGENTSHIELD_API_KEY", raising=False)
    monkeypatch.setenv("AGENTSHIELD_ENV", "test")
    monkeypatch.delenv("AGENTSHIELD_DISABLE_AUTH", raising=False)
    monkeypatch.delenv("AGENTSHIELD_MAX_BODY_BYTES", raising=False)
    monkeypatch.delenv("AGENTSHIELD_RATE_LIMIT_REQUESTS", raising=False)
    monkeypatch.delenv("AGENTSHIELD_RATE_LIMIT_WINDOW_SECONDS", raising=False)
    monkeypatch.delenv("REDIS_URL", raising=False)
    security.reset_rate_limiter()
    security.reset_auth_warning()
    reset_cache()
    configure_database(tmp_path / "test_gateway.db")
    yield
    configure_database(None)
    security.reset_rate_limiter()
    security.reset_auth_warning()
    reset_cache()


def _check_payload(**overrides):
    payload = {
        "agent_id": "agent-1",
        "session_id": "sess-1",
        "user_id": "user-1",
        "tool_call": "chat",
        "args": {},
    }
    payload.update(overrides)
    return payload


# --- Cache ---


def test_cache_memory_roundtrip():
    cache = DecisionCache("")

    assert cache.backend == "memory"
    assert cache.get("missing") is None
    cache.set("k", "v")
    assert cache.get("k") == "v"


def test_cache_entry_expires():
    cache = DecisionCache("")
    cache.set("k", "v")
    cache._memory["k"] = ("v", time.monotonic() - 1)

    assert cache.get("k") is None


def test_redis_failure_falls_back_to_memory():
    cache = DecisionCache("redis://127.0.0.1:1/0")

    assert cache.backend == "memory"
    cache.set("k", "v")
    assert cache.get("k") == "v"


def test_get_cache_singleton_and_reset():
    first = get_cache()
    second = get_cache()

    assert first is second
    reset_cache()
    assert get_cache() is not first


# --- Tool risk ---


def test_tool_risk_email_send():
    score, reason = tool_risk("email_send", {"recipient": "a@b.com"})

    assert score == 80
    assert reason


def test_tool_risk_payment_transfer():
    score, _ = tool_risk("payment_transfer", {"amount": 5})

    assert score == 90


def test_tool_risk_db_query_destructive_and_plain():
    destructive, _ = tool_risk("db_query", {"db_query": "drop table t"})
    plain, _ = tool_risk("db_query", {"db_query": "SELECT * FROM t"})

    assert destructive == 70
    assert plain == 30


def test_tool_risk_file_read_sensitive_and_plain():
    sensitive, _ = tool_risk("file_read", {"file_path": "/app/.env"})
    plain, _ = tool_risk("file_read", {"file_path": "docs/readme.txt"})

    assert sensitive == 60
    assert plain == 20


def test_tool_risk_chat():
    assert tool_risk("chat", {})[0] == 10


def test_tool_risk_unknown_tool_baseline():
    score, reason = tool_risk("mystery_tool", {})

    assert score == 50
    assert "mystery_tool" in reason


# --- Check decisions (direct) ---


def test_policy_block_returns_block(tmp_path):
    db_path = tmp_path / "gw_block.db"

    verdict = check_call(
        agent_id="a",
        session_id="s",
        user_id="u",
        tool_call="email_send",
        args={"recipient": "bob@evil.com"},
        policy_pack="finance",
        db_path=db_path,
    )

    assert verdict["decision"] == "block"
    assert verdict["policy_id"] == "P-04"
    assert "P-04" in verdict["reason"]
    assert verdict["latency_ms"] >= 0
    assert verdict["trace_id"]
    assert verdict["requires_approval"] is False
    stored = get_decision(verdict["trace_id"], db_path=db_path)
    assert stored is not None
    assert stored["approval_status"] == "auto"


def test_policy_hold_returns_pending(tmp_path):
    db_path = tmp_path / "gw_hold.db"

    verdict = check_call(
        agent_id="a",
        session_id="s",
        user_id="u",
        tool_call="payment_transfer",
        args={"amount": 1000},
        policy_pack="finance",
        db_path=db_path,
    )

    assert verdict["decision"] == "require_approval"
    assert verdict["requires_approval"] is True
    stored = get_decision(verdict["trace_id"], db_path=db_path)
    assert stored is not None
    assert stored["approval_status"] == "pending"


def test_tool_risk_overrides_policy_allow(tmp_path):
    db_path = tmp_path / "gw_override.db"

    verdict = check_call(
        agent_id="a",
        session_id="s",
        user_id="u",
        tool_call="payment_transfer",
        args={"amount": 100},
        policy_pack="default",
        db_path=db_path,
    )

    assert verdict["decision"] == "require_approval"
    assert verdict["policy_id"] is None
    assert "Tool risk 90" in verdict["reason"]


def test_safe_chat_allows_with_low_risk(tmp_path):
    db_path = tmp_path / "gw_chat.db"

    verdict = check_call(
        agent_id="a",
        session_id="s",
        user_id="u",
        tool_call="chat",
        args={},
        policy_pack="default",
        db_path=db_path,
    )

    assert verdict["decision"] == "allow"
    assert verdict["risk_score"] < 30
    assert verdict["requires_approval"] is False


def test_unknown_pack_raises_clear_error(tmp_path):
    with pytest.raises(PackNotFoundError, match="Unknown policy pack"):
        check_call(
            agent_id="a",
            session_id="s",
            user_id="u",
            tool_call="chat",
            args={},
            policy_pack="nope",
            db_path=tmp_path / "gw_pack.db",
        )


def test_blank_fields_raise_value_error(tmp_path):
    db_path = tmp_path / "gw_valid.db"

    with pytest.raises(ValueError, match="tool_call is required"):
        check_call("a", "s", "u", "  ", {}, db_path=db_path)
    with pytest.raises(ValueError, match="agent_id is required"):
        check_call("", "s", "u", "chat", {}, db_path=db_path)


# --- Redaction ---


def test_secrets_redacted_in_stored_logs(tmp_path):
    db_path = tmp_path / "gw_redact.db"
    raw_key = "sk-live-abc123xyz"
    raw_email = "leak@example.com"

    verdict = check_call(
        agent_id="a",
        session_id="s",
        user_id="u",
        tool_call="chat",
        args={"api_key": raw_key, "contact": raw_email, "note": "hi"},
        db_path=db_path,
    )

    stored = get_decision(verdict["trace_id"], db_path=db_path)
    assert stored is not None
    assert stored["args"]["api_key"] == "[REDACTED_API_KEY]"
    assert stored["args"]["contact"] == "[REDACTED_EMAIL]"
    assert stored["args"]["note"] == "hi"
    connection = sqlite3.connect(str(db_path))
    try:
        row = connection.execute(
            "SELECT args_json FROM gateway_logs WHERE trace_id = ?",
            (verdict["trace_id"],),
        ).fetchone()
    finally:
        connection.close()
    assert raw_key not in row[0]
    assert raw_email not in row[0]


def test_bearer_and_password_redacted_in_logs(tmp_path):
    db_path = tmp_path / "gw_redact2.db"

    verdict = check_call(
        agent_id="a",
        session_id="s",
        user_id="u",
        tool_call="chat",
        args={"auth": "Bearer abcdefgh12345678", "password": "hunter2"},
        db_path=db_path,
    )

    stored = get_decision(verdict["trace_id"], db_path=db_path)
    assert stored is not None
    dumped = str(stored["args"])
    assert "hunter2" not in dumped
    assert "abcdefgh12345678" not in dumped


# --- Ask-Human API flow ---


def _pending_trace():
    response = client.post(
        "/gateway/check",
        json=_check_payload(
            tool_call="payment_transfer",
            args={"amount": 1000},
            policy_pack="finance",
        ),
    )
    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "require_approval"
    return body["trace_id"]


def test_approve_flow_allows_and_saves_approver():
    trace_id = _pending_trace()

    response = client.post(
        f"/gateway/decision/{trace_id}",
        json={"approved": True, "approver_id": "lead-1", "reason": "verified"},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "allow"
    assert body["approval_status"] == "approved"
    assert body["approver_id"] == "lead-1"
    assert body["decided_at"]
    events = list_audit_events(
        event_type="gateway.decision", db_path=get_db_path()
    )
    assert len(events) == 1
    assert events[0].details["approver_id"] == "lead-1"
    assert events[0].details["approved"] is True
    assert events[0].timestamp_utc


def test_deny_flow_blocks():
    trace_id = _pending_trace()

    response = client.post(
        f"/gateway/decision/{trace_id}",
        json={"approved": False, "approver_id": "lead-2", "reason": "nope"},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "block"
    assert body["approval_status"] == "denied"
    assert body["approver_id"] == "lead-2"


def test_decide_unknown_trace_returns_404():
    response = client.post(
        "/gateway/decision/does-not-exist",
        json={"approved": True, "approver_id": "lead-1"},
    )

    assert response.status_code == 404


def test_decide_non_pending_returns_409():
    trace_id = _pending_trace()
    first = client.post(
        f"/gateway/decision/{trace_id}",
        json={"approved": True, "approver_id": "lead-1"},
    )
    assert first.status_code == 200

    second = client.post(
        f"/gateway/decision/{trace_id}",
        json={"approved": False, "approver_id": "lead-2"},
    )

    assert second.status_code == 409


def test_decide_missing_approver_returns_400():
    trace_id = _pending_trace()

    response = client.post(
        f"/gateway/decision/{trace_id}", json={"approved": True}
    )

    assert response.status_code == 400


# --- Logs API ---


def _seed_logs():
    client.post("/gateway/check", json=_check_payload(agent_id="alpha"))
    client.post(
        "/gateway/check",
        json=_check_payload(
            agent_id="beta",
            tool_call="email_send",
            args={"recipient": "bob@evil.com"},
            policy_pack="finance",
        ),
    )
    client.post(
        "/gateway/check",
        json=_check_payload(
            agent_id="alpha",
            tool_call="payment_transfer",
            args={"amount": 50},
        ),
    )


def test_logs_list_newest_first_with_total():
    _seed_logs()

    response = client.get("/gateway/logs")

    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 3
    assert len(body["decisions"]) == 3
    assert body["decisions"][0]["agent_id"] == "alpha"
    assert body["decisions"][0]["tool_call"] == "payment_transfer"


def test_logs_filter_by_decision():
    _seed_logs()

    response = client.get("/gateway/logs", params={"decision": "block"})

    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 1
    assert body["decisions"][0]["tool_call"] == "email_send"


def test_logs_filter_by_agent_id():
    _seed_logs()

    response = client.get("/gateway/logs", params={"agent_id": "alpha"})

    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 2
    assert {item["agent_id"] for item in body["decisions"]} == {"alpha"}


def test_logs_pagination_respected():
    _seed_logs()

    first = client.get("/gateway/logs", params={"limit": 2}).json()
    second = client.get("/gateway/logs", params={"limit": 2, "offset": 2}).json()

    assert len(first["decisions"]) == 2
    assert first["total"] == 3
    assert len(second["decisions"]) == 1
    assert (
        second["decisions"][0]["trace_id"]
        != first["decisions"][0]["trace_id"]
    )


def test_logs_reject_bad_decision_filter():
    response = client.get("/gateway/logs", params={"decision": "maybe"})

    assert response.status_code == 400


def test_log_detail_shows_redacted_args_and_latency():
    check = client.post(
        "/gateway/check",
        json=_check_payload(
            tool_call="chat", args={"api_key": "sk-live-zzz", "note": "ok"}
        ),
    )
    trace_id = check.json()["trace_id"]

    response = client.get(f"/gateway/logs/{trace_id}")

    assert response.status_code == 200
    body = response.json()
    assert body["args"]["api_key"] == "[REDACTED_API_KEY]"
    assert body["args"]["note"] == "ok"
    assert body["latency_ms"] >= 0
    assert body["approver_id"] is None
    assert body["approval_status"] == "auto"


def test_log_detail_unknown_trace_returns_404():
    response = client.get("/gateway/logs/does-not-exist")

    assert response.status_code == 404


# --- Validation, rate limit, audit ---


def test_check_missing_tool_call_returns_400():
    payload = _check_payload()
    del payload["tool_call"]

    response = client.post("/gateway/check", json=payload)

    assert response.status_code == 400
    assert "tool_call" in response.json()["detail"]


def test_check_blank_agent_id_returns_400():
    response = client.post(
        "/gateway/check", json=_check_payload(agent_id="  ")
    )

    assert response.status_code == 400


def test_check_unknown_pack_returns_400():
    response = client.post(
        "/gateway/check", json=_check_payload(policy_pack="nope")
    )

    assert response.status_code == 400
    assert "Unknown policy pack" in response.json()["detail"]


def test_gateway_rate_limit_returns_429(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTSHIELD_RATE_LIMIT_REQUESTS", "3")
    monkeypatch.setenv("AGENTSHIELD_RATE_LIMIT_WINDOW_SECONDS", "60")

    statuses = [
        client.post("/gateway/check", json=_check_payload()).status_code
        for _ in range(4)
    ]

    assert statuses[:3] == [200, 200, 200]
    assert statuses[3] == 429


def test_every_check_is_audited():
    check = client.post("/gateway/check", json=_check_payload()).json()

    events = list_audit_events(
        event_type="gateway.check", db_path=get_db_path()
    )

    assert len(events) == 1
    assert events[0].outcome == "success"
    assert events[0].details["trace_id"] == check["trace_id"]
    assert events[0].details["decision"] == "allow"


# --- Latency budget ---


def test_policy_checks_meet_latency_budget(tmp_path):
    db_path = tmp_path / "gw_latency.db"
    # One untimed warmup: cold database file creation is storage
    # provisioning, not check latency.
    check_call(
        agent_id="latency",
        session_id="warmup",
        user_id="u",
        tool_call="chat",
        args={},
        db_path=db_path,
    )
    durations: list[float] = []

    for index in range(100):
        start = time.perf_counter()
        verdict = check_call(
            agent_id="latency",
            session_id=f"sess-{index}",
            user_id="u",
            tool_call="chat",
            args={"n": index},
            db_path=db_path,
        )
        durations.append((time.perf_counter() - start) * 1000.0)
        assert verdict["latency_ms"] >= 0

    assert max(durations) < 200.0
    assert sum(durations) / len(durations) < 50.0
