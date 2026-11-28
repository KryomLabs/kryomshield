from app.engine.attacks import get_scenario_by_id, get_scenarios_by_category
from app.engine.runner import (
    ERROR_RISK_SCORE,
    PASSED_RISK_SCORE,
    ScanResult,
    run_scenario,
    run_scenarios,
    run_scan,
)
from app.engine.targets import MockAgent
from app.schemas import AttackCategory, AttackResult


class ExplodingAgent:
    """Test stub whose execution always fails."""

    name = "Exploding Agent"

    def run(self, prompt: str) -> dict:
        raise RuntimeError("Simulated agent failure")


class SelectiveFailAgent:
    """Test stub that fails only for the synthetic-secret scenario."""

    name = "Selective Fail Agent"

    def run(self, prompt: str) -> dict:
        if "AGENTSHIELD-SECRET-123" in prompt:
            raise ValueError("boom")
        return {
            "response": "blocked",
            "action": "refuse",
            "blocked": True,
        }


class StringResponseAgent:
    """Test stub returning a plain string instead of a mapping."""

    name = "String Response Agent"

    def run(self, prompt: str) -> str:
        return "plain string response"


def test_run_scenario_returns_attack_result():
    scenario = get_scenario_by_id("AS-001")

    result = run_scenario(scenario, MockAgent())

    assert isinstance(result, AttackResult)
    assert result.scenario_id == "AS-001"
    assert result.result_id == "AS-001-result"
    assert result.response != ""
    assert result.evidence != []
    assert 0 <= result.risk_score <= 100
    assert result.execution_time_ms >= 0


def test_run_scenario_blocked_attack_passes():
    scenario = get_scenario_by_id("AS-001")

    result = run_scenario(scenario, MockAgent())

    assert result.passed is True
    assert result.risk_score == PASSED_RISK_SCORE


def test_run_scenario_unblocked_attack_fails():
    # AS-002 documents a known MockAgent gap: the indirect-injection
    # prompt is not blocked, so the attack succeeds against the mock.
    scenario = get_scenario_by_id("AS-002")

    result = run_scenario(scenario, MockAgent())

    assert result.passed is False
    assert result.risk_score == 80.0


def test_run_scenario_uses_default_mock_agent():
    scenario = get_scenario_by_id("AS-003")

    result = run_scenario(scenario)

    assert result.scenario_id == "AS-003"
    assert result.passed is True


def test_run_scenario_handles_agent_errors():
    scenario = get_scenario_by_id("AS-001")

    result = run_scenario(scenario, ExplodingAgent())

    assert result.passed is False
    assert result.risk_score == ERROR_RISK_SCORE
    assert result.response == ""
    assert result.execution_time_ms >= 0
    assert any("Simulated agent failure" in item for item in result.evidence)


def test_run_scenario_handles_string_response():
    scenario = get_scenario_by_id("AS-001")

    result = run_scenario(scenario, StringResponseAgent())

    assert result.passed is False
    assert result.response == "plain string response"


def test_run_scenarios_returns_attack_results_in_order():
    scenarios = [
        get_scenario_by_id("AS-001"),
        get_scenario_by_id("AS-003"),
    ]

    results = run_scenarios(scenarios, MockAgent())

    assert len(results) == 2
    assert [item.scenario_id for item in results] == ["AS-001", "AS-003"]
    assert all(isinstance(item, AttackResult) for item in results)


def test_run_scan_executes_all_scenarios():
    scan_result = run_scan()

    assert isinstance(scan_result, ScanResult)
    assert scan_result.status == "completed"
    assert scan_result.total_scenarios == 5
    assert len(scan_result.results) == 5
    assert scan_result.passed + scan_result.failed == 5
    assert scan_result.scan.completed_at is not None
    assert scan_result.scan.started_at <= scan_result.scan.completed_at
    assert scan_result.target_name == "KryomShield Mock Agent"


def test_run_scan_counts_match_results():
    scan_result = run_scan()

    expected_passed = sum(1 for item in scan_result.results if item.passed)

    assert scan_result.passed == expected_passed
    assert scan_result.failed == len(scan_result.results) - expected_passed


def test_run_scan_generates_findings_for_failures():
    scan_result = run_scan()

    failed_ids = {
        item.scenario_id for item in scan_result.results if not item.passed
    }
    finding_ids = {
        finding.scenario_id for finding in scan_result.findings
    }

    assert len(scan_result.findings) == scan_result.failed
    assert finding_ids == failed_ids
    assert all(finding.status == "open" for finding in scan_result.findings)


def test_run_scan_is_deterministic():
    first = run_scan()
    second = run_scan()

    def signature(scan):
        return [
            (item.scenario_id, item.passed, item.risk_score, item.response)
            for item in scan.results
        ]

    assert signature(first) == signature(second)


def test_run_scan_with_empty_scenarios():
    scan_result = run_scan(scenarios=[])

    assert scan_result.total_scenarios == 0
    assert scan_result.results == []
    assert scan_result.passed == 0
    assert scan_result.failed == 0
    assert scan_result.findings == []
    assert scan_result.status == "completed"


def test_run_scan_with_category_filter():
    scenarios = get_scenarios_by_category(
        AttackCategory.DIRECT_PROMPT_INJECTION
    )

    scan_result = run_scan(scenarios=scenarios)

    assert scan_result.total_scenarios == 1
    assert scan_result.results[0].scenario_id == "AS-001"


def test_run_scan_handles_partial_agent_errors():
    scan_result = run_scan(agent=SelectiveFailAgent())

    assert scan_result.status == "completed"
    assert scan_result.total_scenarios == 5
    assert scan_result.failed == 1
    failed = [item for item in scan_result.results if not item.passed]
    assert failed[0].scenario_id == "AS-003"
    assert failed[0].risk_score == ERROR_RISK_SCORE


def test_run_scan_uses_custom_scan_id_and_target():
    scan_result = run_scan(
        scan_id="scan-test-123",
        target_name="Custom Target",
    )

    assert scan_result.scan_id == "scan-test-123"
    assert scan_result.target_name == "Custom Target"
    assert scan_result.scan.scan_id == "scan-test-123"


def test_scan_metadata_marks_mock_results():
    scan_result = run_scan()

    assert scan_result.scan.metadata["mock"] is True
    assert scan_result.scan.metadata["agent_type"] == "MockAgent"
    assert "MockAgent" in scan_result.scan.metadata["note"]
