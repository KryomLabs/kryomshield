"""Intel feed adapter tests: local real, external empty-until-configured.

Proves the Gap 5 contract: the local adapter serves stored gateway
data, the external stub serves nothing and says unavailable, a custom
adapter can register and serve (pluggability is real, not a comment),
and the endpoint shape from the console contract is unchanged.
"""

import os

import pytest
from fastapi.testclient import TestClient

from app import database, security, settings
from app.intel import feeds
from app.main import app

client = TestClient(app)


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    """Isolate DB, settings storage, env, and feed registry per test."""
    for var in (
        "AGENTSHIELD_API_KEY",
        "AGENTSHIELD_DISABLE_AUTH",
        "AGENTSHIELD_ENV",
    ):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("AGENTSHIELD_ENV", "test")
    feeds.reset_registry()
    security.reset_rate_limiter()
    security.reset_auth_warning()
    environ_snapshot = dict(os.environ)
    settings.set_env_path(tmp_path / ".env")
    settings.reset_selection()
    database.configure_database(tmp_path / "test_intel_feeds.db")
    database.initialize_database()
    yield
    feeds.reset_registry()
    database.configure_database(None)
    settings.set_env_path(None)
    settings.reset_selection()
    os.environ.clear()
    os.environ.update(environ_snapshot)
    security.reset_rate_limiter()
    security.reset_auth_warning()


def _gateway_check(tool_call="search"):
    return client.post(
        "/gateway/check",
        json={
            "agent_id": "a1",
            "session_id": "s1",
            "user_id": "u1",
            "tool_call": tool_call,
            "args": {},
            "policy_pack": "default",
        },
    )


def test_local_adapter_serves_stored_decisions():
    assert _gateway_check("search").status_code == 200
    assert _gateway_check("exec").status_code == 200
    adapter = feeds.get_adapter("local")
    assert adapter is not None and adapter.configured is True
    status = adapter.status()
    assert status["gateway_events"] == 2
    rows = adapter.indicators(limit=10)
    assert len(rows) == 2
    assert {row["value"] for row in rows} == {"search", "exec"}
    assert all(row["source"] == "local-gateway" for row in rows)


def test_external_stub_is_empty_and_unavailable():
    adapter = feeds.get_adapter("external-stub")
    assert adapter is not None
    assert adapter.configured is False
    assert adapter.indicators() == []
    status = adapter.status()
    assert status["configured"] is False
    assert "not configured" in status["note"].lower()


def test_registry_lists_local_and_external():
    assert feeds.get_adapter("local") is not None
    assert feeds.get_adapter("nope") is None
    assert [adapter.name for adapter in feeds.list_adapters(kind="local")] == ["local"]
    assert [adapter.name for adapter in feeds.list_adapters(kind="external")] == ["external-stub"]


def test_custom_adapter_registers_and_serves():
    class DemoFeed(feeds.FeedAdapter):
        name = "demo"
        kind = "external"

        def status(self):
            return {"name": self.name, "configured": True}

        def indicators(self, limit=100):
            return [{"id": "i1", "value": "evil.example", "type": "domain"}]

    feeds.register_feed(DemoFeed())
    assert feeds.get_adapter("demo").indicators() == [
        {"id": "i1", "value": "evil.example", "type": "domain"}
    ]


def test_intel_status_shape_unchanged_with_registry():
    body = client.get("/api/console/intel-status").json()
    assert set(body) == {"local", "external"}
    assert set(body["local"]) == {
        "gateway_events",
        "blocked_tool_calls",
        "last_audit",
    }
    assert body["external"]["configured"] is False
    assert body["external"]["feeds"] == []


def test_intel_status_reflects_registered_feed():
    class DemoFeed(feeds.FeedAdapter):
        name = "demo"
        kind = "external"

        def __init__(self):
            self.configured = True

        def status(self):
            return {"name": self.name, "configured": True}

        def indicators(self, limit=100):
            return []

    feeds.register_feed(DemoFeed())
    body = client.get("/api/console/intel-status").json()
    assert body["external"]["configured"] is True
    assert body["external"]["feeds"] == ["demo"]
