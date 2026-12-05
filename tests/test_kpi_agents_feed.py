"""Phase 0 leftover: Protected-Agents KPI feed verification.

The console "Protected Agents" KPI renders the ``GET /agents`` count
(via ``GET /api/console/overview``). These tests prove the feed it
reads: 0 agents -> 0, N agents -> N, delete -> count drops. The KPI
therefore always matches the agents table, which reads the same
endpoint.
"""

import os

import pytest
from fastapi.testclient import TestClient

from app import database, security, settings
from app.main import app

client = TestClient(app)


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    """Isolate DB, settings storage, and env per test."""
    for var in (
        "AGENTSHIELD_API_KEY",
        "AGENTSHIELD_DISABLE_AUTH",
        "AGENTSHIELD_ENV",
    ):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("AGENTSHIELD_ENV", "test")
    security.reset_rate_limiter()
    security.reset_auth_warning()
    environ_snapshot = dict(os.environ)
    settings.set_env_path(tmp_path / ".env")
    settings.reset_selection()
    database.configure_database(tmp_path / "test_kpi_agents_feed.db")
    database.initialize_database()
    yield
    database.configure_database(None)
    settings.set_env_path(None)
    settings.reset_selection()
    os.environ.clear()
    os.environ.update(environ_snapshot)
    security.reset_rate_limiter()
    security.reset_auth_warning()


def _agent_payload(name):
    return {
        "name": name,
        "endpoint_url": "mock",
        "auth_type": "none",
        "api_key": "",
        "policy_pack": "default",
        "provider": "",
        "model": "",
    }


def test_zero_agents_feed_is_zero():
    """Empty registry: KPI feed reports 0, matching the empty table."""
    body = client.get("/agents").json()
    assert body["total"] == 0
    assert body["agents"] == []


def test_n_agents_feed_matches_table_rows():
    """Three registered agents: feed reports exactly 3 rows."""
    for name in ("Bot A", "Bot B", "Bot C"):
        assert client.post("/agents", json=_agent_payload(name)).status_code == 201
    body = client.get("/agents").json()
    assert body["total"] == 3
    assert len(body["agents"]) == 3
    assert [a["name"] for a in body["agents"]] == ["Bot A", "Bot B", "Bot C"]


def test_deleted_agent_drops_feed_count():
    """Deleting an agent drops the feed count the KPI renders."""
    res = client.post("/agents", json=_agent_payload("Temp Bot"))
    agent_id = res.json()["id"]
    assert client.get("/agents").json()["total"] == 1
    assert client.delete(f"/agents/{agent_id}").status_code == 200
    body = client.get("/agents").json()
    assert body["total"] == 0
    assert body["agents"] == []
