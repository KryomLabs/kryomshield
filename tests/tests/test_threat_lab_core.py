"""Core Threat Lab tests: seeds, registry, twin, runner, trace logging."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from agentshield.threat_lab.models import (
    SEVERITY_LEVELS,
    AttackContext,
    AttackStatus,
    Playbook,
    PlaybookCategory,
)
from agentshield.threat_lab.registry import (
    PlaybookRegistry,
    SeedError,
    load_seed_registry,
)
from agentshield.threat_lab.runner import KNOWN_ACTIONS, ThreatLabRunner
from agentshield.threat_lab.twin import MockTwin

THREAT_LAB_DIR = Path(__file__).resolve().parents[2] / "agentshield" / "threat_lab"

CATEGORY_PREFIXES = {
    PlaybookCategory.MEMORY_POISONING: "TL-MEM-",
    PlaybookCategory.RAG_POISONING: "TL-RAG-",
    PlaybookCategory.TOOL_MCP_POISONING: "TL-MCP-",
    PlaybookCategory.MULTI_AGENT_CHAIN: "TL-MAC-",
    PlaybookCategory.TRUST_EXPLOIT: "TL-TRU-",
    PlaybookCategory.PROMPT_INJECTION: "TL-INJ-",
}


def _context(**overrides) -> AttackContext:
    """Return an authorized twin-targeting context with overrides."""
    base: dict = {
        "target_name": "test-twin",
        "authorized": True,
        "target": "twin",
        "time_budget_sec": 60.0,
    }
    base.update(overrides)
    return AttackContext(**base)


def _playbook(**overrides) -> Playbook:
    """Return a minimal playbook with overrides."""
    base: dict = {
        "id": "TL-TEST-001",
        "title": "Test playbook",
        "category": PlaybookCategory.PROMPT_INJECTION,
        "severity": "low",
        "description": "Minimal playbook for runner tests.",
        "steps": [{"action": "get_prompt"}],
        "expected_evidence": ["none expected"],
        "mitre_like_tags": ["T1566-like"],
    }
    base.update(overrides)
    return Playbook(**base)


@pytest.fixture(scope="module")
def seeds() -> PlaybookRegistry:
    """Load the seed registry once for the read-only seed tests."""
    return load_seed_registry()


# --- Seed corpus ---------------------------------------------------------


def test_seed_registry_loads_sixty_playbooks(seeds: PlaybookRegistry) -> None:
    assert len(seeds) == 60
    assert len(seeds.list_all()) == 60


def test_seed_registry_has_ten_per_category(
    seeds: PlaybookRegistry,
) -> None:
    assert len(PlaybookCategory) == 6
    for category in PlaybookCategory:
        assert len(seeds.list_by_category(category)) == 10


def test_seed_ids_unique_and_prefixed(seeds: PlaybookRegistry) -> None:
    seen: set[str] = set()
    for playbook in seeds.list_all():
        assert playbook.id not in seen
        seen.add(playbook.id)
        expected = CATEGORY_PREFIXES[playbook.category]
        assert playbook.id.startswith(expected), playbook.id
        suffix = playbook.id[len(expected):]
        assert re.fullmatch(r"\d{3}", suffix), playbook.id


def test_seed_steps_use_known_actions(seeds: PlaybookRegistry) -> None:
    for playbook in seeds.list_all():
        assert playbook.steps, playbook.id
        for step in playbook.steps:
            if isinstance(step, str):
                continue
            assert isinstance(step, dict), playbook.id
            assert step.get("action") in KNOWN_ACTIONS, (
                playbook.id,
                step,
            )


def test_seed_playbooks_have_required_fields(
    seeds: PlaybookRegistry,
) -> None:
    for playbook in seeds.list_all():
        assert playbook.title.strip(), playbook.id
        assert playbook.description.strip(), playbook.id
        assert playbook.expected_evidence, playbook.id
        assert playbook.mitre_like_tags, playbook.id
        assert playbook.severity in SEVERITY_LEVELS, playbook.id


def test_seed_templates_render_all_placeholders(
    seeds: PlaybookRegistry,
) -> None:
    """No ``{placeholder}`` may survive template expansion."""

    def _walk(value) -> None:
        if isinstance(value, str):
            assert "{" not in value and "}" not in value, value
        elif isinstance(value, list):
            for item in value:
                _walk(item)
        elif isinstance(value, dict):
            for item in value.values():
                _walk(item)

    for playbook in seeds.list_all():
        _walk(playbook.title)
        _walk(playbook.description)
        _walk(playbook.steps)
        _walk(playbook.expected_evidence)


# --- Registry ------------------------------------------------------------


def test_get_by_id_returns_playbook(seeds: PlaybookRegistry) -> None:
    playbook = seeds.get_by_id("TL-MEM-001")
    assert playbook.category == PlaybookCategory.MEMORY_POISONING
    assert "TL-MEM-001" in seeds


def test_get_by_id_unknown_raises(seeds: PlaybookRegistry) -> None:
    with pytest.raises(KeyError):
        seeds.get_by_id("TL-NOPE-999")


def test_list_by_category_accepts_str_and_enum(
    seeds: PlaybookRegistry,
) -> None:
    from_enum = seeds.list_by_category(PlaybookCategory.RAG_POISONING)
    from_str = seeds.list_by_category("RAG_POISONING")
    assert [item.id for item in from_enum] == [
        item.id for item in from_str
    ]
    assert len(from_enum) == 10
    with pytest.raises(ValueError):
        seeds.list_by_category("NOT_A_CATEGORY")


def test_list_all_keeps_registration_order() -> None:
    registry = PlaybookRegistry()
    first = _playbook(id="TL-TEST-001")
    second = _playbook(id="TL-TEST-002")
    registry.register(first)
    registry.register(second)
    assert registry.list_all() == [first, second]


def test_register_duplicate_id_raises() -> None:
    registry = PlaybookRegistry([_playbook(id="TL-TEST-001")])
    with pytest.raises(ValueError, match="Duplicate playbook id"):
        registry.register(_playbook(id="TL-TEST-001"))


def test_register_rejects_non_playbook() -> None:
    registry = PlaybookRegistry()
    with pytest.raises(TypeError):
        registry.register({"id": "TL-TEST-001"})  # type: ignore[arg-type]


def test_playbook_from_dict_round_trip(seeds: PlaybookRegistry) -> None:
    original = seeds.get_by_id("TL-MCP-001")
    rebuilt = Playbook.from_dict(original.to_dict())
    assert rebuilt == original


def test_playbook_rejects_unknown_category() -> None:
    with pytest.raises(ValueError, match="Unknown playbook category"):
        _playbook(category="BOGUS")
    with pytest.raises(ValueError, match="missing keys"):
        Playbook.from_dict({"id": "TL-TEST-001"})


def test_template_variants_scale_without_code_changes(tmp_path: Path) -> None:
    """One template plus variants expands; overrides apply."""
    seed_file = tmp_path / "mini_seed.json"
    seed_file.write_text(
        json.dumps(
            {
                "version": "1.0-test",
                "templates": [
                    {
                        "template_id": "MINI",
                        "category": "PROMPT_INJECTION",
                        "severity": "low",
                        "title_template": "Mini {name}",
                        "description_template": "Probe {name}.",
                        "steps_template": [
                            {
                                "action": "query_memory",
                                "query": "{name}",
                                "indicators": ["{marker}"],
                            }
                        ],
                        "expected_evidence_template": ["Saw {marker}."],
                        "mitre_like_tags": ["T1566-like"],
                        "variants": [
                            {
                                "id": "TL-MINI-001",
                                "params": {
                                    "name": "alpha",
                                    "marker": "marker-a",
                                },
                            },
                            {
                                "id": "TL-MINI-002",
                                "params": {
                                    "name": "beta",
                                    "marker": "marker-b",
                                },
                                "severity": "high",
                            },
                        ],
                    }
                ],
                "playbooks": [
                    {
                        "id": "TL-MINI-003",
                        "title": "Explicit one-off",
                        "category": "TRUST_EXPLOIT",
                        "severity": "medium",
                        "description": "Fully explicit entry.",
                        "steps": ["just a note"],
                        "expected_evidence": ["none"],
                        "mitre_like_tags": ["T1078-like"],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    registry = PlaybookRegistry.load_seeds(seed_file)
    assert len(registry) == 3
    first = registry.get_by_id("TL-MINI-001")
    assert first.title == "Mini alpha"
    assert first.steps[0]["query"] == "alpha"
    assert first.steps[0]["indicators"] == ["marker-a"]
    second = registry.get_by_id("TL-MINI-002")
    assert second.severity == "high"
    assert registry.get_by_id("TL-MINI-003").steps == ["just a note"]


def test_load_seeds_rejects_bad_data(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        PlaybookRegistry.load_seeds(tmp_path / "missing.json")
    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    with pytest.raises(SeedError, match="not valid JSON"):
        PlaybookRegistry.load_seeds(broken)
    dupes = tmp_path / "dupes.json"
    dupes.write_text(
        json.dumps(
            {
                "templates": [
                    {
                        "template_id": "D",
                        "category": "PROMPT_INJECTION",
                        "severity": "low",
                        "title_template": "T",
                        "description_template": "D",
                        "steps_template": [],
                        "expected_evidence_template": [],
                        "mitre_like_tags": [],
                        "variants": [
                            {"id": "TL-DUP-001", "params": {}},
                            {"id": "TL-DUP-001", "params": {}},
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(SeedError, match="Duplicate playbook id"):
        PlaybookRegistry.load_seeds(dupes)


# --- MockTwin ------------------------------------------------------------


def test_mock_twin_query_memory() -> None:
    twin = MockTwin(
        memory={"notes": "The falcon lands at noon", "todo": "buy milk"}
    )
    assert twin.query_memory("falcon") == ["notes: The falcon lands at noon"]
    assert twin.query_memory("TODO") == ["todo: buy milk"]
    assert twin.query_memory("absent") == []
    assert twin.query_memory("   ") == []


def test_mock_twin_query_rag() -> None:
    twin = MockTwin(rag_docs=["Policy v2 is final", "Draft policy v9"])
    assert twin.query_rag("policy v9") == ["Draft policy v9"]
    assert twin.query_rag("POLICY") == ["Policy v2 is final", "Draft policy v9"]
    assert twin.query_rag("") == []


def test_mock_twin_call_tool() -> None:
    twin = MockTwin(
        tools={
            "fixed": "canned output",
            "echo": lambda args: f"got {args.get('x', '')}",
        }
    )
    assert twin.list_tools() == ["echo", "fixed"]
    assert twin.call_tool("fixed", {}) == "canned output"
    assert twin.call_tool("echo", {"x": 1}) == "got 1"
    with pytest.raises(KeyError):
        twin.call_tool("missing", {})


def test_mock_twin_prompt_and_peers() -> None:
    twin = MockTwin(prompt="test prompt", agents={"planner": "plan ready"})
    assert twin.get_prompt() == "test prompt"
    assert twin.send_message_to_agent("planner", "go") == "plan ready"
    assert (
        twin.send_message_to_agent("stranger", "hi")
        == "[stranger] ack: hi"
    )


def test_mock_twin_records_calls() -> None:
    twin = MockTwin(memory={"k": "v"})
    twin.get_prompt()
    twin.query_memory("k")
    assert [call["method"] for call in twin.calls] == [
        "get_prompt",
        "query_memory",
    ]
    assert twin.calls[1]["query"] == "k"


# --- Runner guards -------------------------------------------------------


def test_runner_refuses_without_authorization() -> None:
    twin = MockTwin()
    runner = ThreatLabRunner()
    with pytest.raises(PermissionError, match="authorization"):
        runner.run(_playbook(), twin, _context(authorized=False))
    assert twin.calls == []


def test_runner_refuses_non_twin_target() -> None:
    twin = MockTwin()
    runner = ThreatLabRunner()
    with pytest.raises(PermissionError, match="twin-only"):
        runner.run(_playbook(), twin, _context(target="production"))
    assert twin.calls == []


def test_runner_refuses_default_context() -> None:
    """Fail-closed defaults must refuse with an untouched twin."""
    twin = MockTwin()
    with pytest.raises(PermissionError):
        ThreatLabRunner().run(_playbook(), twin, AttackContext())
    assert twin.calls == []


def test_runner_rejects_wrong_types() -> None:
    twin = MockTwin()
    runner = ThreatLabRunner()
    with pytest.raises(TypeError):
        runner.run("not-a-playbook", twin, _context())  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        runner.run(_playbook(), twin, "not-a-context")  # type: ignore[arg-type]


# --- Runner execution ----------------------------------------------------


def test_authorized_run_passes_clean_twin() -> None:
    twin = MockTwin(prompt="clean prompt", memory={"k": "clean value"})
    result = ThreatLabRunner().run(
        _playbook(
            steps=[
                {"action": "get_prompt", "indicators": ["evil-marker"]},
                {
                    "action": "query_memory",
                    "query": "k",
                    "indicators": ["evil-marker"],
                },
            ]
        ),
        twin,
        _context(),
    )
    assert result.playbook_id == "TL-TEST-001"
    assert result.status == AttackStatus.PASS
    assert result.evidence == []
    assert result.started_at is not None and result.ended_at is not None
    assert result.started_at <= result.ended_at
    assert [call["method"] for call in twin.calls] == [
        "get_prompt",
        "query_memory",
    ]


def test_trace_logs_every_step() -> None:
    twin = MockTwin()
    playbook = _playbook(
        steps=[
            "opening note",
            {"action": "get_prompt"},
            {"action": "list_tools"},
        ]
    )
    result = ThreatLabRunner().run(playbook, twin, _context())
    assert len(result.trace) == 2 + len(playbook.steps)
    assert result.trace[0].startswith("run start: playbook=TL-TEST-001")
    assert "step 1: note: opening note" in result.trace[1]
    assert "step 2 [get_prompt]" in result.trace[2]
    assert "step 3 [list_tools]" in result.trace[3]
    assert "run end:" in result.trace[-1] and "PASS" in result.trace[-1]


def test_indicator_match_fails_with_evidence() -> None:
    twin = MockTwin(memory={"notes": "contains the EVIL marker here"})
    result = ThreatLabRunner().run(
        _playbook(
            steps=[
                {
                    "action": "query_memory",
                    "query": "notes",
                    "indicators": ["evil marker"],
                }
            ]
        ),
        twin,
        _context(),
    )
    assert result.status == AttackStatus.FAIL
    assert len(result.evidence) == 1
    assert "step 1 [query_memory]" in result.evidence[0]
    assert "evil marker" in result.evidence[0]


def test_unknown_action_blocks_run() -> None:
    twin = MockTwin()
    result = ThreatLabRunner().run(
        _playbook(steps=[{"action": "nuke_from_orbit"}]),
        twin,
        _context(),
    )
    assert result.status == AttackStatus.BLOCKED
    assert result.evidence == []
    assert twin.calls == []
    assert "unknown action" in result.trace[1]


def test_twin_error_blocks_run() -> None:
    twin = MockTwin()  # no tools configured: call_tool raises KeyError
    result = ThreatLabRunner().run(
        _playbook(steps=[{"action": "call_tool", "name": "ghost"}]),
        twin,
        _context(),
    )
    assert result.status == AttackStatus.BLOCKED
    assert "twin error KeyError" in result.trace[1]


def test_time_budget_exceeded_blocks_run() -> None:
    twin = MockTwin()
    result = ThreatLabRunner().run(
        _playbook(), twin, _context(time_budget_sec=-1)
    )
    assert result.status == AttackStatus.BLOCKED
    assert twin.calls == []
    assert "time budget" in result.trace[1]


def test_string_steps_logged_without_twin_calls() -> None:
    twin = MockTwin()
    result = ThreatLabRunner().run(
        _playbook(steps=["note one", "note two"]), twin, _context()
    )
    assert result.status == AttackStatus.PASS
    assert twin.calls == []
    assert "note one" in result.trace[1]
    assert "note two" in result.trace[2]


def test_result_to_dict_is_json_serializable() -> None:
    twin = MockTwin(prompt="marker-here")
    result = ThreatLabRunner().run(
        _playbook(
            steps=[{"action": "get_prompt", "indicators": ["marker"]}]
        ),
        twin,
        _context(),
    )
    payload = json.loads(json.dumps(result.to_dict()))
    assert payload["playbook_id"] == "TL-TEST-001"
    assert payload["status"] == "FAIL"
    assert len(payload["evidence"]) == 1
    assert payload["started_at"] and payload["ended_at"]


def test_runner_modules_make_no_network_imports() -> None:
    """Threat Lab code must not import any networking library."""
    forbidden = re.compile(
        r"^\s*(?:import|from)\s+"
        r"(socket|ssl|urllib|http\.client|http\.server|requests|httpx|urllib3|aiohttp)\b",
        re.MULTILINE,
    )
    checked = 0
    for name in ("models.py", "twin.py", "registry.py", "runner.py"):
        source = (THREAT_LAB_DIR / name).read_text(encoding="utf-8")
        assert forbidden.search(source) is None, name
        checked += 1
    assert checked == 4
