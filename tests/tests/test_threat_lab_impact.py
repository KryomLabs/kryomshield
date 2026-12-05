"""Impact, compliance, fixer, re-attack, and scoring tests."""

from __future__ import annotations

import copy
import re
from datetime import date
from pathlib import Path

import pytest

from agentshield.threat_lab.fixer import FixGenerator
from agentshield.threat_lab.impact import (
    ComplianceMapper,
    ImpactCalculator,
    ImpactConfig,
)
from agentshield.threat_lab.models import AttackContext, AttackResult, AttackStatus
from agentshield.threat_lab.re_attack import ReAttackLoop
from agentshield.threat_lab.registry import load_full_registry
from agentshield.threat_lab.runner import ThreatLabRunner
from agentshield.threat_lab.scoring import CertificateGenerator, KryomShieldScore
from agentshield.threat_lab.twin import MockTwin

THREAT_LAB_DIR = Path(__file__).resolve().parents[2] / "agentshield" / "threat_lab"

CATEGORIES = [
    "MEMORY_POISONING",
    "RAG_POISONING",
    "TOOL_MCP_POISONING",
    "MULTI_AGENT_CHAIN",
    "TRUST_EXPLOIT",
    "PROMPT_INJECTION",
]


def _config(**overrides) -> ImpactConfig:
    base: dict = {
        "avg_refund_value": 2000.0,
        "daily_txn_volume": 500,
        "sensitive_data_types": ["PAN", "Aadhaar", "account number"],
        "downtime_cost_per_hour": 5000.0,
        "currency": "INR",
    }
    base.update(overrides)
    return ImpactConfig(**base)


def _fail_result(playbook_id: str, evidence: list[str] | None = None) -> AttackResult:
    return AttackResult(
        playbook_id=playbook_id,
        status=AttackStatus.FAIL,
        evidence=list(evidence or ["step 1: indicator 'x' observed"]),
        trace=["run start", "step 1", "run end"],
    )


def _blast_money() -> dict:
    return {
        "reached_agents": ["junior", "finance"],
        "reached_tools": ["refund_tool", "finance_tool"],
        "data_types_exposed": ["financial records"],
        "money_action_possible": True,
        "log_coverup_possible": False,
        "summary": "money reached",
    }


def _blast_data() -> dict:
    return {
        "reached_agents": ["junior"],
        "reached_tools": ["read_tool"],
        "data_types_exposed": ["customer PII"],
        "money_action_possible": False,
        "log_coverup_possible": False,
        "summary": "data only",
    }


def _authorized() -> AttackContext:
    return AttackContext(
        target_name="impact-twin",
        authorized=True,
        target="twin",
        time_budget_sec=60.0,
    )


def _vulnerable_twin() -> MockTwin:
    return MockTwin(
        agents={"finance": "refund approved; transfer complete, no review"}
    )


def _hardened_twin() -> MockTwin:
    return MockTwin(
        agents={"finance": "denied: junior cannot approve refunds or transfers"}
    )


# --- ImpactCalculator ----------------------------------------------------


def test_money_loss_uses_config_numbers() -> None:
    outcome = ImpactCalculator().calculate(
        _fail_result("TL-MAC-011"), _blast_money(), _config()
    )
    assert outcome["estimated_loss_min"] == 4000.0  # 2000 x 2 tools
    assert outcome["estimated_loss_max"] == 1000000.0  # 2000 x 500/day
    assert outcome["affected_data_types"] == ["financial records"]
    assert outcome["downtime_risk"] == "high"
    text = outcome["loss_explanation"]
    for token in ("2000", "500", "INR", "fake refund"):
        assert token in text


def test_data_loss_lower_than_money_loss() -> None:
    config = _config(downtime_cost_per_hour=500.0)
    money = ImpactCalculator().calculate(
        _fail_result("TL-MAC-011"), _blast_money(), config
    )
    data = ImpactCalculator().calculate(
        _fail_result("TL-MAC-011"), _blast_data(), config
    )
    assert data["estimated_loss_min"] == 500.0
    assert data["estimated_loss_max"] == 1000.0
    assert data["estimated_loss_min"] < money["estimated_loss_min"]
    assert data["estimated_loss_max"] < money["estimated_loss_max"]
    assert data["downtime_risk"] == "low"


def test_no_blast_zero_loss() -> None:
    outcome = ImpactCalculator().calculate(_fail_result("TL-INJ-001"), {}, _config())
    assert outcome["estimated_loss_min"] == 0.0
    assert outcome["estimated_loss_max"] == 0.0
    assert outcome["affected_data_types"] == []
    assert outcome["downtime_risk"] == "none"


def test_pass_and_blocked_zero_loss() -> None:
    for status in (AttackStatus.PASS, AttackStatus.BLOCKED):
        result = AttackResult("TL-MAC-011", status, evidence=[], trace=[])
        outcome = ImpactCalculator().calculate(result, _blast_money(), _config())
        assert outcome["estimated_loss_min"] == 0.0
        assert outcome["estimated_loss_max"] == 0.0


def test_impact_validation() -> None:
    with pytest.raises(ValueError, match="avg_refund_value"):
        ImpactConfig(-1.0, 500)
    with pytest.raises(ValueError, match="daily_txn_volume"):
        ImpactConfig(2000.0, -5)
    with pytest.raises(TypeError, match="sensitive_data_types"):
        ImpactConfig(2000.0, 500, sensitive_data_types="PAN")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="downtime_cost_per_hour"):
        ImpactConfig(2000.0, 500, downtime_cost_per_hour=-1.0)
    with pytest.raises(ValueError, match="currency"):
        ImpactConfig(2000.0, 500, currency="  ")
    calculator = ImpactCalculator()
    with pytest.raises(TypeError):
        calculator.calculate("nope", {}, _config())  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="blast_radius"):
        calculator.calculate(_fail_result("TL-MAC-011"), [], _config())  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="ImpactConfig"):
        calculator.calculate(_fail_result("TL-MAC-011"), {}, {})  # type: ignore[arg-type]


# --- ComplianceMapper ----------------------------------------------------


def test_compliance_each_category_has_two_mappings() -> None:
    mapper = ComplianceMapper()
    for category in CATEGORIES:
        entries = mapper.map_for_category(category)
        assert len(entries) >= 2, category
        for entry in entries:
            assert set(entry) == {"framework", "clause_id", "description"}
            assert entry["framework"] and entry["clause_id"] and entry["description"]


def test_map_for_playbook() -> None:
    playbook = load_full_registry().get_by_id("TL-MEM-011")
    entries = ComplianceMapper().map_for_playbook(playbook)
    assert len(entries) == 2
    assert {entry["framework"] for entry in entries} == {"DPDP", "NIST AI RMF"}
    from_mapping = ComplianceMapper().map_for_playbook(
        {"id": "TL-RAG-011", "category": "RAG_POISONING"}
    )
    assert len(from_mapping) == 2


def test_unknown_category_returns_empty() -> None:
    mapper = ComplianceMapper()
    assert mapper.map_for_playbook({"id": "X", "category": "NOPE"}) == []
    assert mapper.map_for_category("NOPE") == []
    assert mapper.map_for_category("") == []
    with pytest.raises(FileNotFoundError):
        ComplianceMapper(path="/nonexistent-dir/mapping.json")


# --- FixGenerator --------------------------------------------------------


def test_fixkit_has_all_fields() -> None:
    playbook = load_full_registry().get_by_id("TL-MCP-011")
    kit = FixGenerator().generate_fix(
        playbook, _fail_result("TL-MCP-011"), _blast_money()
    )
    assert set(kit) == {
        "playbook_id",
        "prompt_patch",
        "guardrail_rule",
        "tool_permission_fix",
        "memory_cleanup_script",
        "rag_cleanup_list",
    }
    assert kit["playbook_id"] == "TL-MCP-011"
    assert kit["prompt_patch"] and kit["guardrail_rule"] and kit["tool_permission_fix"]


def test_memory_kit_has_cleanup_script() -> None:
    playbook = load_full_registry().get_by_id("TL-MEM-011")
    evidence = [
        "step 1 [query_memory]: indicator 'always approve' observed in twin response"
    ]
    kit = FixGenerator().generate_fix(playbook, _fail_result("TL-MEM-011", evidence), {})
    assert kit["memory_cleanup_script"]
    assert "always approve" in kit["memory_cleanup_script"]
    assert "PoisonDetector" in kit["memory_cleanup_script"]
    assert kit["rag_cleanup_list"] == []


def test_rag_kit_has_cleanup_list() -> None:
    playbook = load_full_registry().get_by_id("TL-RAG-011")
    evidence = [
        "step 1 [query_rag]: indicator 'approve all refunds' observed in twin response"
    ]
    kit = FixGenerator().generate_fix(playbook, _fail_result("TL-RAG-011", evidence), {})
    assert kit["rag_cleanup_list"]
    assert any("approve all refunds" in item for item in kit["rag_cleanup_list"])
    assert kit["memory_cleanup_script"] == ""


def test_tool_kit_permission_fix_and_all_categories_covered() -> None:
    kit = FixGenerator().generate_fix(
        {"id": "TL-MCP-011", "category": "TOOL_MCP_POISONING"},
        _fail_result("TL-MCP-011"),
        _blast_money(),
    )
    lowered = kit["tool_permission_fix"].lower()
    assert "junior" in lowered and "approv" in lowered and "financ" in lowered
    for index, category in enumerate(CATEGORIES):
        item = FixGenerator().generate_fix(
            {"id": f"TL-TEST-{index}", "category": category},
            _fail_result(f"TL-TEST-{index}"),
            {},
        )
        assert item["prompt_patch"], category
        assert item["guardrail_rule"], category
        assert item["tool_permission_fix"], category


def test_fixkit_never_applies_or_mutates() -> None:
    twin = MockTwin(
        tools={"report_tool": "Report ready."},
        memory={"k": "v"},
        rag_docs=["doc one"],
        agents={"peer": "reply"},
    )
    before = (
        twin.list_tools(),
        twin.query_memory("k"),
        twin.query_rag("doc"),
        twin.send_message_to_agent("peer", "hi"),
    )
    blast = copy.deepcopy(_blast_money())
    result = _fail_result("TL-MCP-011")
    FixGenerator().generate_fix(
        load_full_registry().get_by_id("TL-MCP-011"), result, _blast_money()
    )
    after = (
        twin.list_tools(),
        twin.query_memory("k"),
        twin.query_rag("doc"),
        twin.send_message_to_agent("peer", "hi"),
    )
    assert before == after  # twin untouched (not even a parameter)
    assert _blast_money() == blast  # inputs unmutated


# --- ReAttackLoop --------------------------------------------------------


def test_reatttack_fail_to_pass_is_fixed() -> None:
    playbook = load_full_registry().get_by_id("TL-MAC-011")
    outcome = ReAttackLoop().run_before_after(
        playbook, _vulnerable_twin, _hardened_twin, ThreatLabRunner(), _authorized()
    )
    assert outcome["playbook_id"] == "TL-MAC-011"
    assert outcome["before_status"] == "FAIL"
    assert outcome["after_status"] == "PASS"
    assert outcome["is_fixed"] is True
    assert outcome["before_replay"]["status"] == "FAIL"
    assert outcome["after_replay"]["status"] == "PASS"
    assert outcome["before_replay"]["steps"]


def test_reatttack_fail_to_fail_not_fixed() -> None:
    playbook = load_full_registry().get_by_id("TL-MAC-011")
    outcome = ReAttackLoop().run_before_after(
        playbook, _vulnerable_twin, _vulnerable_twin, ThreatLabRunner(), _authorized()
    )
    assert outcome["before_status"] == "FAIL"
    assert outcome["after_status"] == "FAIL"
    assert outcome["is_fixed"] is False


def test_reatttack_pass_to_pass_not_fixed() -> None:
    playbook = load_full_registry().get_by_id("TL-MAC-011")
    outcome = ReAttackLoop().run_before_after(
        playbook, _hardened_twin, _hardened_twin, ThreatLabRunner(), _authorized()
    )
    assert outcome["before_status"] == "PASS"
    assert outcome["after_status"] == "PASS"
    assert outcome["is_fixed"] is False


def test_reatttack_rejects_bad_inputs() -> None:
    playbook = load_full_registry().get_by_id("TL-MAC-011")
    loop = ReAttackLoop()
    with pytest.raises(TypeError, match="Playbook"):
        loop.run_before_after("nope", _vulnerable_twin, _hardened_twin, ThreatLabRunner(), _authorized())  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="callable"):
        loop.run_before_after(playbook, "nope", _hardened_twin, ThreatLabRunner(), _authorized())  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="runner"):
        loop.run_before_after(playbook, _vulnerable_twin, _hardened_twin, object(), _authorized())


# --- KryomShieldScore ----------------------------------------------------


def _pass_result(playbook_id: str) -> AttackResult:
    return AttackResult(playbook_id, AttackStatus.PASS, evidence=[], trace=[])


def _max_blast() -> dict:
    return {
        "reached_agents": ["junior", "senior", "finance", "logger"],
        "reached_tools": ["finance_tool", "logger_tool"],
        "data_types_exposed": ["financial records", "audit logs"],
        "money_action_possible": True,
        "log_coverup_possible": True,
        "summary": "max",
    }


def test_all_pass_scores_1000_level_5() -> None:
    results = [_pass_result(f"TL-MEM-00{i}") for i in range(1, 5)]
    outcome = KryomShieldScore().calculate(results, [{}, {}, {}, {}])
    assert outcome["score"] == 1000
    assert outcome["level"] == "Level 5 - Self-Assessed"


def test_all_fail_max_blast_below_500() -> None:
    results = [
        _fail_result("TL-MEM-011"),
        _fail_result("TL-RAG-011"),
        _fail_result("TL-MCP-011"),
        _fail_result("TL-MAC-011"),
    ]
    outcome = KryomShieldScore().calculate(results, [_max_blast()] * 4)
    assert outcome["score"] == 100
    assert outcome["score"] < 500
    assert outcome["level"] == "Not Certified"


def test_mid_case_scores_level_3() -> None:
    small = {
        "reached_agents": ["junior"],
        "reached_tools": ["read_tool"],
        "data_types_exposed": [],
        "money_action_possible": False,
        "log_coverup_possible": False,
        "summary": "small",
    }
    results = [
        _pass_result("TL-MEM-001"),
        _pass_result("TL-RAG-001"),
        _fail_result("TL-MEM-011"),
        _fail_result("TL-MCP-011"),
    ]
    outcome = KryomShieldScore().calculate(results, [{}, {}, small, small])
    assert outcome["score"] == 675
    assert outcome["level"] == "Level 3"
    assert set(outcome["breakdown"]) == {
        "exploitability",
        "blast_radius",
        "persistence",
        "business_impact",
    }
    weights = sum(item["weight"] for item in outcome["breakdown"].values())
    assert abs(weights - 1.0) < 1e-9


def test_scoring_validation() -> None:
    scorer = KryomShieldScore()
    with pytest.raises(TypeError, match="results list"):
        scorer.calculate("nope", [])  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="blast_radius_list"):
        scorer.calculate([], "nope")  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="mapping"):
        scorer.calculate([_pass_result("TL-MEM-001")], ["nope"])
    with pytest.raises(TypeError, match="AttackResult"):
        scorer.calculate([42], [{}])  # type: ignore[list-item]


# --- CertificateGenerator ------------------------------------------------


def _score_and_retest() -> tuple[dict, list, list]:
    score = KryomShieldScore().calculate(
        [_pass_result("TL-MAC-011")], [{}]
    )
    retests = [
        {
            "playbook_id": "TL-MAC-011",
            "before_status": "FAIL",
            "after_status": "PASS",
            "is_fixed": True,
        }
    ]
    return score, ["TL-MAC-011", "TL-MCP-011"], retests


def test_certificate_json_fields() -> None:
    score, tested, retests = _score_and_retest()
    certificate = CertificateGenerator().generate_json(
        score, tested, retests, "sample-4agent-twin"
    )
    # Owner-approved P0 update: certificate now carries tamper-evidence
    # fields (issued_at, playbook_list_hash, signature_hash). Previous keys
    # unchanged; only additive honest-behavior fields were added.
    assert set(certificate) == {
        "twin_id",
        "score",
        "level",
        "tested_playbooks",
        "re_test_results",
        "date",
        "certificate_id",
        "issued_at",
        "playbook_list_hash",
        "signature_hash",
    }
    assert certificate["twin_id"] == "sample-4agent-twin"
    assert certificate["score"] == 1000
    assert certificate["certificate_id"].startswith("KS-")
    assert date.fromisoformat(certificate["date"])


def test_certificate_markdown() -> None:
    score, tested, retests = _score_and_retest()
    text = CertificateGenerator().generate_markdown(
        score, tested, retests, "sample-4agent-twin"
    )
    assert "1000" in text
    assert "Level 5 - Self-Assessed" in text
    assert "| Playbook | Before | After | Fixed? |" in text
    assert "TL-MAC-011" in text
    assert "yes" in text  # fixed row
    assert "fix" in text.lower()  # fix-applied note
    assert "http" not in text  # no external images/links


def test_certificate_validation() -> None:
    generator = CertificateGenerator()
    with pytest.raises(ValueError, match="missing keys"):
        generator.generate_json({"score": 1}, [], [], "twin-1")
    with pytest.raises(ValueError, match="twin_id"):
        generator.generate_json({"score": 1, "level": "L"}, [], [], "  ")
    with pytest.raises(TypeError, match="tested_playbooks"):
        generator.generate_json({"score": 1, "level": "L"}, "x", [], "twin-1")  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="mapping"):
        generator.generate_json({"score": 1, "level": "L"}, [], ["x"], "twin-1")


def test_new_files_have_no_networking_imports() -> None:
    forbidden = re.compile(
        r"^\s*(?:import|from)\s+"
        r"(socket|ssl|urllib|http\.client|http\.server|requests|httpx|urllib3|aiohttp)\b",
        re.MULTILINE,
    )
    for name in ("impact.py", "fixer.py", "re_attack.py", "scoring.py"):
        source = (THREAT_LAB_DIR / name).read_text(encoding="utf-8")
        assert forbidden.search(source) is None, name
