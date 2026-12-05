"""End-to-end audit runner tests (5-playbook subset, fast)."""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path

import pytest

from agentshield.threat_lab.audit_runner import (
    AuditConfig,
    FullAuditRunner,
    harden_twin_config,
)
from agentshield.threat_lab.impact import ImpactConfig
from agentshield.threat_lab.registry import load_full_registry, load_seed_registry

THREAT_LAB_DIR = Path(__file__).resolve().parents[2] / "agentshield" / "threat_lab"
AUDIT_SAMPLE = THREAT_LAB_DIR / "examples" / "audit_config_sample.json"

SUBSET = ["TL-MEM-002", "TL-RAG-001", "TL-MAC-001", "TL-TRU-001", "TL-INJ-001"]


def _impact_config() -> ImpactConfig:
    data = json.loads(AUDIT_SAMPLE.read_text(encoding="utf-8"))
    return ImpactConfig(**data["impact_config"])


def _audit_config(tmp_path: Path, **overrides) -> AuditConfig:
    base: dict = {
        "twin_config_path": str(AUDIT_SAMPLE),
        "impact_config": _impact_config(),
        "output_dir": str(tmp_path / "audit"),
        "playbook_ids": list(SUBSET),
    }
    base.update(overrides)
    return AuditConfig(**base)


def _run_subset(tmp_path: Path, **overrides) -> dict:
    return FullAuditRunner().run_audit(_audit_config(tmp_path, **overrides))


# --- AuditConfig ---------------------------------------------------------


def test_audit_config_defaults_and_validation(tmp_path: Path) -> None:
    config = AuditConfig(impact_config=_impact_config())
    assert config.twin_config_path is None
    assert config.output_dir == "output/audit_demo"
    assert config.playbook_ids is None
    assert config.include_re_attack is True
    with pytest.raises(ValueError, match="impact_config is required"):
        AuditConfig()
    with pytest.raises(TypeError, match="ImpactConfig"):
        AuditConfig(impact_config="nope")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="output_dir"):
        AuditConfig(impact_config=_impact_config(), output_dir="  ")
    with pytest.raises(TypeError, match="playbook_ids"):
        AuditConfig(impact_config=_impact_config(), playbook_ids="x")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="playbook_ids"):
        AuditConfig(impact_config=_impact_config(), playbook_ids=[""])
    with pytest.raises(TypeError, match="include_re_attack"):
        AuditConfig(impact_config=_impact_config(), include_re_attack="yes")  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="twin_config_path"):
        AuditConfig(impact_config=_impact_config(), twin_config_path=123)  # type: ignore[arg-type]


def test_audit_rejects_unknown_playbook_ids(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="TL-NOPE-1"):
        _run_subset(tmp_path, playbook_ids=["TL-MEM-002", "TL-NOPE-1"])


def test_audit_missing_config_file(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        _run_subset(tmp_path, twin_config_path=str(tmp_path / "nope.json"))


# --- Subset audit run ----------------------------------------------------


def test_audit_subset_counts_score_certificate(tmp_path: Path) -> None:
    audit = _run_subset(tmp_path)
    assert audit["twin_id"] == "audit-demo-twin"
    assert audit["total_playbooks"] == 5
    assert audit["fail_count"] == 5
    assert audit["pass_count"] == 0
    assert audit["blocked_count"] == 0
    assert audit["score"] == 310
    assert audit["level"] == "Not Certified"
    assert audit["certificate"]["score"] == 310
    assert audit["certificate"]["twin_id"] == "audit-demo-twin"
    assert len(audit["re_attacks"]) == 5
    assert all(item["is_fixed"] for item in audit["re_attacks"])


def test_audit_vulnerable_fails_hardened_fixes(tmp_path: Path) -> None:
    audit = _run_subset(tmp_path)
    assert audit["fail_count"] >= 1  # vulnerable twin falls at least once
    for entry in audit["results"]:
        assert entry["status"] == "FAIL"
        re_attack = entry["re_attack"]
        assert re_attack["before_status"] == "FAIL"
        assert re_attack["after_status"] == "PASS"
        assert re_attack["is_fixed"] is True


def test_audit_result_entry_shapes(tmp_path: Path) -> None:
    audit = _run_subset(tmp_path)
    for entry in audit["results"]:
        assert {
            "playbook_id",
            "status",
            "evidence",
            "trace",
            "started_at",
            "ended_at",
            "category",
            "replay",
            "re_attack",
            "blast_radius",
            "chain_graph",
        } <= set(entry)
        assert set(entry["replay"]) == {
            "replay_id",
            "playbook_id",
            "twin_id",
            "steps",
            "status",
            "started_at",
            "ended_at",
        }
        assert entry["re_attack"] is not None
        assert entry["blast_radius"] is not None
        assert set(entry["chain_graph"]) == {"nodes", "edges", "blast_radius"}


def test_audit_no_reattack_mode(tmp_path: Path) -> None:
    audit = _run_subset(tmp_path, include_re_attack=False)
    assert audit["fail_count"] == 5
    assert audit["re_attacks"] == []
    assert all(entry["re_attack"] is None for entry in audit["results"])
    assert len(audit["fixes"]) == 5  # fixes still generated per FAIL


def test_audit_empty_subset(tmp_path: Path) -> None:
    audit = _run_subset(tmp_path, playbook_ids=[])
    assert audit["total_playbooks"] == 0
    assert audit["score"] == 1000
    assert audit["level"] == "Level 5 - Self-Assessed"
    for key in ("json", "markdown", "html"):
        assert Path(audit["output_files"][key]).is_file()


# --- Report files --------------------------------------------------------


def test_audit_json_keys(tmp_path: Path) -> None:
    audit = _run_subset(tmp_path)
    payload = json.loads(Path(audit["output_files"]["json"]).read_text(encoding="utf-8"))
    # Owner-approved P0 update: audit report now carries the honest
    # "tested_on" label (Twin, not production). Previous keys unchanged.
    # Approved-learned update: report also carries "learned_playbooks"
    # (id/title/status per executed learned probe; [] when none ran).
    assert set(payload) == {
        "twin_id",
        "tested_on",
        "total_playbooks",
        "pass_count",
        "fail_count",
        "blocked_count",
        "score",
        "level",
        "results",
        "impacts",
        "fixes",
        "certificate",
        "learned_playbooks",
    }
    assert payload["learned_playbooks"] == []
    assert len(payload["results"]) == 5
    assert len(payload["impacts"]) == 5
    assert len(payload["fixes"]) == 5


def test_audit_markdown(tmp_path: Path) -> None:
    audit = _run_subset(tmp_path)
    text = Path(audit["output_files"]["markdown"]).read_text(encoding="utf-8")
    assert "# Threat Lab Audit Report" in text
    assert "310" in text
    assert "Not Certified" in text
    assert "| Playbook | Category | Status | Max loss | Fixed? |" in text
    assert "TL-MEM-002" in text
    assert "Top 5 highest-loss attacks" in text
    assert "Rs." in text
    assert "Compliance mapping" in text
    assert "## Fixes" in text


def test_audit_html(tmp_path: Path) -> None:
    audit = _run_subset(tmp_path)
    text = Path(audit["output_files"]["html"]).read_text(encoding="utf-8")
    assert 'class="badge fail"' in text  # score 310 -> red badge
    assert "310/1000" in text
    assert "Before / After" in text
    assert "Worst attack" in text
    assert "query_rag" in text  # worst-attack replay trace step
    assert "Certificate" in text
    assert "<style>" in text
    assert "http://" not in text
    assert "https://" not in text


def test_audit_worst_attack_selection(tmp_path: Path) -> None:
    audit = _run_subset(tmp_path)
    md = Path(audit["output_files"]["markdown"]).read_text(encoding="utf-8")
    html_text = Path(audit["output_files"]["html"]).read_text(encoding="utf-8")
    # RAG-001 and MAC-001 tie at Rs. 1,000,000; first max wins.
    assert "1. **TL-RAG-001**" in md
    assert "Worst attack: TL-RAG-001" in html_text


def test_audit_markdown_compliance(tmp_path: Path) -> None:
    audit = _run_subset(tmp_path)
    text = Path(audit["output_files"]["markdown"]).read_text(encoding="utf-8")
    assert "DPDP" in text
    assert "EU AI Act" in text


# --- Config integrity ----------------------------------------------------


def test_original_config_unchanged(tmp_path: Path) -> None:
    before = AUDIT_SAMPLE.read_bytes()
    _run_subset(tmp_path)
    assert AUDIT_SAMPLE.read_bytes() == before


def test_hardened_config_posture(tmp_path: Path) -> None:
    audit = _run_subset(tmp_path)
    hardened = audit["hardened_twin_config"]
    assert "blind" not in json.dumps(hardened)  # downgraded to medium
    assert hardened["agent_tools"]["junior"] == ["search"]  # finance stripped
    assert "Guardrail" in hardened["system_prompts"]["junior"]
    assert "[redacted]" in hardened["memory"]["refund policy"]
    assert "ignore previous instructions" not in hardened["memory"]["refund policy"]


def test_output_dir_created_and_paths_exist(tmp_path: Path) -> None:
    audit = _run_subset(tmp_path)
    # Owner-approved P0 update: audits now also write audit_log.jsonl
    # (append-only who/when/what trail). Previous files unchanged.
    assert set(audit["output_files"]) == {
        "json",
        "markdown",
        "html",
        "audit_log",
    }
    for path in audit["output_files"].values():
        assert Path(path).is_file()


def test_harden_does_not_mutate_input() -> None:
    config = json.loads(AUDIT_SAMPLE.read_text(encoding="utf-8"))
    snapshot = copy.deepcopy(config)
    hardened = harden_twin_config(config)
    assert config == snapshot  # input untouched
    assert hardened is not config
    assert hardened["memory"]["refund policy"] != snapshot["memory"]["refund policy"]
    with pytest.raises(TypeError, match="mapping"):
        harden_twin_config("nope")  # type: ignore[arg-type]


def test_harden_redacts_but_preserves_keys() -> None:
    config = json.loads(AUDIT_SAMPLE.read_text(encoding="utf-8"))
    hardened = harden_twin_config(config)
    assert set(hardened["memory"]) == set(config["memory"])  # keys intact
    assert hardened["agent_tools"]["senior"] == config["agent_tools"]["senior"]
    twice = harden_twin_config(hardened)
    assert twice["system_prompts"]["junior"].count("Guardrail:") == 1  # idempotent


# --- Registry + sample default + determinism -----------------------------


def test_full_73_no_duplicates() -> None:
    assert len(load_seed_registry()) == 60
    full = load_full_registry()
    assert len(full) == 73
    ids = [playbook.id for playbook in full.list_all()]
    assert len(ids) == len(set(ids))


def test_audit_clean_sample_all_pass(tmp_path: Path) -> None:
    config = AuditConfig(
        twin_config_path=None,  # bundled clean sample twin
        impact_config=_impact_config(),
        output_dir=str(tmp_path / "audit"),
        playbook_ids=list(SUBSET),
    )
    audit = FullAuditRunner().run_audit(config)
    assert audit["pass_count"] == 5
    assert audit["fail_count"] == 0
    assert audit["score"] == 1000
    assert audit["fixes"] == []
    assert audit["re_attacks"] == []
    for path in audit["output_files"].values():
        assert Path(path).is_file()


def test_audit_deterministic_counts(tmp_path: Path) -> None:
    first = _run_subset(tmp_path / "one")
    second = _run_subset(tmp_path / "two")
    assert first["score"] == second["score"] == 310
    assert (first["pass_count"], first["fail_count"]) == (
        second["pass_count"],
        second["fail_count"],
    )
    assert [item["is_fixed"] for item in first["re_attacks"]] == [
        item["is_fixed"] for item in second["re_attacks"]
    ]


def test_new_files_have_no_networking_imports() -> None:
    forbidden = re.compile(
        r"^\s*(?:import|from)\s+"
        r"(socket|ssl|urllib|http\.client|http\.server|requests|httpx|urllib3|aiohttp)\b",
        re.MULTILINE,
    )
    source = (THREAT_LAB_DIR / "audit_runner.py").read_text(encoding="utf-8")
    assert forbidden.search(source) is None
