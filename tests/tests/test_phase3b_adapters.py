"""Phase 3B adapter tests: CrewAI + AutoGen + OpenAI Agents (new only)."""

from __future__ import annotations

from pathlib import Path

import pytest

from app import database
from app.agents import autogen_adapter, crewai_adapter, openai_agents_adapter
from app.agents.registry import AgentValidationError


@pytest.fixture()
def tmp_db(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("AGENTSHIELD_ENV", "test")
    database.configure_database(tmp_path / "test_phase3b.db")
    database.initialize_database()
    yield tmp_path
    database.configure_database(None)


# --- CrewAI ---


def test_crewai_connect_stores_fields() -> None:
    config = crewai_adapter.connect(
        "mock", crew_name="Support crew", agent_count=3
    )
    assert config["framework"] == "crewai"
    assert config["endpoint"] == "mock"
    assert config["crew_name"] == "Support crew"
    assert config["agent_count"] == 3


def test_crewai_connect_rejects_bad_input() -> None:
    with pytest.raises(AgentValidationError):
        crewai_adapter.connect("ftp://bad.example.com")
    with pytest.raises(AgentValidationError):
        crewai_adapter.connect("mock", agent_count=-1)


def test_crewai_lists_never_fake() -> None:
    assert crewai_adapter.list_agents(None)["status"] == "Not connected"
    assert crewai_adapter.list_tasks({})["items"] == []
    config = crewai_adapter.connect("mock", agent_count=2)
    assert crewai_adapter.list_agents(config) == {"status": "ok", "items": []}
    assert crewai_adapter.list_tasks(config)["items"] == []
    assert crewai_adapter.list_tools(config)["items"] == []


def test_crewai_scan_and_risk_honest(tmp_db: Path) -> None:
    assert crewai_adapter.scan(999)["status"] == "Not connected"
    assert crewai_adapter.get_risk(999) == "Not connected"
    agent = database.save_agent(name="c1", endpoint_url="mock")
    assert crewai_adapter.scan(agent.agent_id)["status"] == "Not yet audited"
    assert crewai_adapter.get_risk(agent.agent_id) == "Not yet audited"


def test_crewai_test_probe() -> None:
    blank = crewai_adapter.test("")
    assert blank["connected"] is False
    assert blank["error"] == "Not connected"
    mock = crewai_adapter.test("mock")
    assert mock["connected"] is True


# --- AutoGen ---


def test_autogen_connect_stores_fields() -> None:
    config = autogen_adapter.connect("mock", agent_count=4)
    assert config["framework"] == "autogen"
    assert config["endpoint"] == "mock"
    assert config["agent_count"] == 4


def test_autogen_connect_rejects_bad_input() -> None:
    with pytest.raises(AgentValidationError):
        autogen_adapter.connect("gopher://bad.example.com")
    with pytest.raises(AgentValidationError):
        autogen_adapter.connect("mock", agent_count=-2)


def test_autogen_lists_never_fake() -> None:
    assert autogen_adapter.list_agents(None)["status"] == "Not connected"
    assert autogen_adapter.list_conversations({})["items"] == []
    config = autogen_adapter.connect("mock", agent_count=1)
    assert autogen_adapter.list_agents(config) == {"status": "ok", "items": []}
    assert autogen_adapter.list_conversations(config)["items"] == []
    assert autogen_adapter.list_tools(config)["items"] == []


def test_autogen_scan_and_risk_honest(tmp_db: Path) -> None:
    assert autogen_adapter.scan(999)["status"] == "Not connected"
    assert autogen_adapter.get_risk(999) == "Not connected"
    agent = database.save_agent(name="a1", endpoint_url="mock")
    assert autogen_adapter.scan(agent.agent_id)["status"] == "Not yet audited"
    assert autogen_adapter.get_risk(agent.agent_id) == "Not yet audited"


def test_autogen_test_probe() -> None:
    blank = autogen_adapter.test("   ")
    assert blank["connected"] is False
    assert blank["error"] == "Not connected"
    assert autogen_adapter.test("mock")["connected"] is True


# --- OpenAI Agents ---


def test_openai_agents_connect_stores_fields() -> None:
    config = openai_agents_adapter.connect(
        "mock", model="gpt-4o-mini", agent_count=2
    )
    assert config["framework"] == "openai_agents"
    assert config["endpoint"] == "mock"
    assert config["model"] == "gpt-4o-mini"
    assert config["agent_count"] == 2


def test_openai_agents_connect_rejects_bad_input() -> None:
    with pytest.raises(AgentValidationError):
        openai_agents_adapter.connect("file:///etc/passwd")
    with pytest.raises(AgentValidationError):
        openai_agents_adapter.connect("mock", agent_count=-3)


def test_openai_agents_lists_never_fake() -> None:
    assert openai_agents_adapter.list_agents(None)["status"] == "Not connected"
    assert openai_agents_adapter.list_handoffs({})["items"] == []
    config = openai_agents_adapter.connect("mock", agent_count=1)
    assert openai_agents_adapter.list_agents(config) == {
        "status": "ok",
        "items": [],
    }
    assert openai_agents_adapter.list_tools(config)["items"] == []
    assert openai_agents_adapter.list_handoffs(config)["items"] == []


def test_openai_agents_scan_and_risk_honest(tmp_db: Path) -> None:
    assert openai_agents_adapter.scan(999)["status"] == "Not connected"
    assert openai_agents_adapter.get_risk(999) == "Not connected"
    agent = database.save_agent(name="o1", endpoint_url="mock")
    assert openai_agents_adapter.scan(agent.agent_id)["status"] == "Not yet audited"
    assert openai_agents_adapter.get_risk(agent.agent_id) == "Not yet audited"


def test_openai_agents_test_probe() -> None:
    blank = openai_agents_adapter.test("")
    assert blank["connected"] is False
    assert blank["error"] == "Not connected"
    assert openai_agents_adapter.test("mock")["connected"] is True


# --- Shared ---


def test_adapters_exported_from_package() -> None:
    import app.agents as package

    assert package.crewai_adapter.FRAMEWORK == "crewai"
    assert package.autogen_adapter.FRAMEWORK == "autogen"
    assert package.openai_agents_adapter.FRAMEWORK == "openai_agents"
    for name in (
        "crewai_adapter",
        "autogen_adapter",
        "openai_agents_adapter",
    ):
        assert name in package.__all__


def test_adapter_frameworks_distinct() -> None:
    frameworks = {
        crewai_adapter.FRAMEWORK,
        autogen_adapter.FRAMEWORK,
        openai_agents_adapter.FRAMEWORK,
    }
    assert frameworks == {"crewai", "autogen", "openai_agents"}
    labels = {
        crewai_adapter.LABEL,
        autogen_adapter.LABEL,
        openai_agents_adapter.LABEL,
    }
    assert labels == {"CrewAI", "AutoGen", "OpenAI Agents"}
