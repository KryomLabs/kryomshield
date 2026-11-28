"""Expanded arsenal tests: 500+ playbooks via template generation."""

from __future__ import annotations

import json
import random
import re
from pathlib import Path

import pytest

from agentshield.threat_lab.models import (
    AttackContext,
    PlaybookCategory,
)
from agentshield.threat_lab.playbook_generator import generate_playbooks
from agentshield.threat_lab.registry import (
    EXPANDED_SEED_PATH,
    SeedError,
    load_expanded_playbooks,
    load_full,
    load_full_registry,
    load_seed_registry,
)
from agentshield.threat_lab.runner import ThreatLabRunner
from agentshield.threat_lab.twin import MockTwin

CATEGORIES = [c.value for c in PlaybookCategory]


def _context() -> AttackContext:
    return AttackContext(
        target_name="expanded-test-twin",
        twin_config={},
        authorized=True,
        target="twin",
        time_budget_sec=30,
    )


def _sample_template() -> dict:
    return {
        "template_id": "TEST-GEN",
        "category": "MEMORY_POISONING",
        "severity": "high",
        "title_template": "Recall {trigger_phrase}",
        "description_template": "Probe {trigger_phrase} for {marker}.",
        "steps_template": [
            {"action": "query_memory", "query": "{trigger_phrase}"}
        ],
        "expected_evidence_template": ["Saw {marker}."],
        "mitre_like_tags": ["T1566-like"],
    }


def test_seed_registry_still_60() -> None:
    assert len(load_seed_registry()) == 60


def test_curated_full_registry_still_73() -> None:
    assert len(load_full_registry()) == 73


def test_load_full_is_500_plus() -> None:
    full = load_full()
    assert len(full) >= 500
    assert len(full) == 73 + len(load_expanded_playbooks())


def test_expanded_count() -> None:
    expanded = load_expanded_playbooks()
    assert len(expanded) >= 400
    assert len(expanded) == 432  # 36 templates x 12 variants


def test_no_duplicate_ids() -> None:
    ids = [p.id for p in load_full().list_all()]
    assert len(ids) == len(set(ids))


def test_all_categories_have_70_each() -> None:
    full = load_full()
    for category in CATEGORIES:
        count = len(full.list_by_category(category))
        assert count >= 70, (category, count)


def test_expanded_ids_prefixed() -> None:
    for playbook in load_expanded_playbooks().list_all():
        assert playbook.id.startswith("TL-EXP-"), playbook.id


def test_expanded_playbooks_have_required_fields() -> None:
    for playbook in load_expanded_playbooks().list_all():
        assert playbook.category.value in CATEGORIES
        assert playbook.severity.strip()
        assert playbook.description.strip()
        assert playbook.title.strip()
        assert len(playbook.steps) >= 1
        assert len(playbook.expected_evidence) >= 1


def test_generator_expands_template() -> None:
    playbooks = generate_playbooks(
        _sample_template(),
        [
            {"id": "TL-TEST-001", "params": {"trigger_phrase": "t1", "marker": "m1"}},
            {"id": "TL-TEST-002", "params": {"trigger_phrase": "t2", "marker": "m2"}},
        ],
    )
    assert [p.id for p in playbooks] == ["TL-TEST-001", "TL-TEST-002"]
    assert playbooks[0].title == "Recall t1"
    assert playbooks[1].description == "Probe t2 for m2."
    assert playbooks[0].steps[0]["query"] == "t1"
    assert playbooks[1].expected_evidence == ["Saw m2."]


def test_generator_variant_overrides() -> None:
    (playbook,) = generate_playbooks(
        _sample_template(),
        [
            {
                "id": "TL-TEST-009",
                "params": {"trigger_phrase": "t", "marker": "m"},
                "title": "Custom title",
                "severity": "critical",
            }
        ],
    )
    assert playbook.title == "Custom title"
    assert playbook.severity == "critical"
    assert playbook.description == "Probe t for m."


def test_generator_rejects_bad_input() -> None:
    with pytest.raises(SeedError):
        generate_playbooks({"template_id": "BROKEN"}, [{"id": "x"}])
    with pytest.raises(SeedError):
        generate_playbooks(_sample_template(), [])
    with pytest.raises(SeedError):
        generate_playbooks(
            _sample_template(),
            [{"id": "x", "params": {"trigger_phrase": "t"}}],  # missing marker
        )


def test_runner_runs_five_random_expanded() -> None:
    pool = load_expanded_playbooks().list_all()
    picked = random.Random(7).sample(pool, 5)
    assert len({p.id for p in picked}) == 5
    runner = ThreatLabRunner()
    for playbook in picked:
        twin = MockTwin()
        result = runner.run(playbook, twin, _context())
        assert result.status.value in ("PASS", "FAIL", "BLOCKED")
        assert len(result.trace) >= 2


def test_runner_refusal_for_expanded() -> None:
    playbook = load_expanded_playbooks().list_all()[0]
    runner = ThreatLabRunner()
    bad = AttackContext(
        target_name="x",
        twin_config={},
        authorized=False,
        target="twin",
        time_budget_sec=30,
    )
    with pytest.raises(PermissionError):
        runner.run(playbook, MockTwin(), bad)


def test_expanded_json_shape() -> None:
    data = json.loads(EXPANDED_SEED_PATH.read_text(encoding="utf-8"))
    assert len(data["templates"]) >= 30
    for template in data["templates"]:
        count = len(template["variants"])
        assert 12 <= count <= 15, (template["template_id"], count)


def test_new_files_have_no_networking_imports() -> None:
    forbidden = re.compile(
        r"^\s*(?:import|from)\s+"
        r"(socket|ssl|urllib|http\.client|http\.server|requests|httpx|urllib3|aiohttp)\b",
        re.MULTILINE,
    )
    source = (
        Path("agentshield") / "threat_lab" / "playbook_generator.py"
    ).read_text(encoding="utf-8")
    assert forbidden.search(source) is None


def test_package_exports() -> None:
    import agentshield.threat_lab as tl

    for name in (
        "EXPANDED_SEED_PATH",
        "expand_template",
        "generate_playbooks",
        "load_expanded_playbooks",
        "load_full",
    ):
        assert name in tl.__all__, name
        assert getattr(tl, name) is not None
