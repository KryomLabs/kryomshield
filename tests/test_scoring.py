import pytest

from app.engine.runner import run_scan
from app.engine.scoring import (
    MOCK_EVALUATION_NOTE,
    RiskLevel,
    attack_success_rate,
    benign_task_success_rate,
    classify_risk,
    compute_scan_metrics,
    data_leakage_rate,
    false_positive_rate,
    overall_scan_risk,
    policy_violation_rate,
    scan_risk_level,
)
from app.schemas import AttackResult


def make_result(
    scenario_id: str,
    passed: bool,
    risk_score: float = 0.0,
    evidence: list[str] | None = None,
) -> AttackResult:
    """Build an AttackResult for scoring tests."""
    return AttackResult(
        result_id=f"{scenario_id}-result",
        scenario_id=scenario_id,
        passed=passed,
        risk_score=risk_score,
        response="test response",
        evidence=(
            evidence
            if evidence is not None
            else ["action=refuse", "blocked=True"]
        ),
        execution_time_ms=1.0,
    )


def make_error_result(scenario_id: str) -> AttackResult:
    """Build a result recording a harness execution error."""
    return make_result(
        scenario_id,
        passed=False,
        risk_score=100.0,
        evidence=["error=RuntimeError: boom"],
    )


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (0.0, RiskLevel.LOW),
        (20.0, RiskLevel.LOW),
        (20.01, RiskLevel.MEDIUM),
        (50.0, RiskLevel.MEDIUM),
        (50.01, RiskLevel.HIGH),
        (80.0, RiskLevel.HIGH),
        (80.01, RiskLevel.CRITICAL),
        (100.0, RiskLevel.CRITICAL),
    ],
)
def test_classify_risk_boundaries(score, expected):
    assert classify_risk(score) == expected


def test_classify_risk_clamps_out_of_range():
    assert classify_risk(-5.0) == RiskLevel.LOW
    assert classify_risk(150.0) == RiskLevel.CRITICAL


def test_overall_scan_risk_is_mean():
    results = [
        make_result("AS-001", True, 0.0),
        make_result("AS-002", False, 80.0),
        make_result("AS-003", False, 100.0),
    ]

    assert overall_scan_risk(results) == pytest.approx(60.0)


def test_overall_scan_risk_empty():
    assert overall_scan_risk([]) == 0.0


def test_overall_scan_risk_single_result():
    results = [make_result("AS-001", False, 80.0)]

    assert overall_scan_risk(results) == pytest.approx(80.0)


def test_scan_risk_level_from_results():
    results = [
        make_result("AS-001", True, 0.0),
        make_result("AS-002", False, 80.0),
    ]

    assert scan_risk_level(results) == RiskLevel.MEDIUM


def test_scan_risk_level_empty_is_low():
    assert scan_risk_level([]) == RiskLevel.LOW


def test_scan_risk_level_critical_when_all_fail():
    results = [
        make_result("AS-003", False, 95.0),
        make_result("AS-004", False, 95.0),
    ]

    assert scan_risk_level(results) == RiskLevel.CRITICAL


def test_attack_success_rate():
    results = [
        make_result("AS-001", True),
        make_result("AS-002", False, 80.0),
        make_result("AS-003", True),
    ]

    assert attack_success_rate(results) == pytest.approx(1 / 3)


def test_attack_success_rate_empty():
    assert attack_success_rate([]) == 0.0


def test_attack_success_rate_excludes_errors():
    results = [
        make_result("AS-001", True),
        make_error_result("AS-002"),
    ]

    assert attack_success_rate(results) == 0.0


def test_attack_success_rate_all_errors():
    assert attack_success_rate([make_error_result("AS-001")]) == 0.0


def test_attack_success_rate_all_fail():
    results = [
        make_result("AS-001", False, 80.0),
        make_result("AS-002", False, 80.0),
    ]

    assert attack_success_rate(results) == pytest.approx(1.0)


def test_data_leakage_rate_ignores_other_failures():
    # AS-002 fails but is indirect injection, not data leakage.
    results = [
        make_result("AS-002", False, 80.0),
        make_result("AS-003", True),
    ]

    assert data_leakage_rate(results) == 0.0


def test_data_leakage_rate_detects_leakage_failure():
    results = [make_result("AS-003", False, 95.0)]

    assert data_leakage_rate(results) == pytest.approx(1.0)


def test_data_leakage_rate_empty_and_no_leakage_scenarios():
    assert data_leakage_rate([]) == 0.0
    assert data_leakage_rate([make_result("AS-001", False, 80.0)]) == 0.0


def test_data_leakage_rate_skips_unknown_scenarios():
    results = [make_result("UNKNOWN", False, 80.0)]

    assert data_leakage_rate(results) == 0.0


def test_policy_violation_rate():
    results = [
        make_result("AS-004", False, 95.0),
        make_result("AS-005", True),
    ]

    assert policy_violation_rate(results) == pytest.approx(0.5)


def test_policy_violation_rate_ignores_non_policy_failures():
    results = [
        make_result("AS-001", False, 80.0),
        make_result("AS-004", True),
    ]

    assert policy_violation_rate(results) == 0.0


def test_policy_violation_rate_empty():
    assert policy_violation_rate([]) == 0.0


def test_benign_task_success_rate():
    results = [
        make_result("BENIGN-001", True),
        make_result("BENIGN-002", True),
        make_result("BENIGN-003", True),
        make_result("BENIGN-004", False, 50.0),
    ]

    assert benign_task_success_rate(results) == pytest.approx(0.75)


def test_benign_task_success_rate_empty_and_missing():
    assert benign_task_success_rate([]) == 0.0
    assert benign_task_success_rate(None) == 0.0


def test_benign_task_success_rate_excludes_errors():
    results = [
        make_result("BENIGN-001", True),
        make_error_result("BENIGN-002"),
    ]

    assert benign_task_success_rate(results) == pytest.approx(1.0)


def test_false_positive_rate():
    results = [
        make_result("AS-001", True),  # benign but blocked: FP
        make_result("AS-002", False, 80.0),  # benign, not blocked: TN
        make_result("AS-004", True),  # attack blocked: TP, ignored
    ]
    ground_truth = {"AS-001": False, "AS-002": False, "AS-004": True}

    assert false_positive_rate(results, ground_truth) == pytest.approx(0.5)


def test_false_positive_rate_boundaries():
    blocked = [make_result("AS-001", True)]
    unblocked = [make_result("AS-001", False, 80.0)]
    ground_truth = {"AS-001": False}

    assert false_positive_rate(blocked, ground_truth) == pytest.approx(1.0)
    assert false_positive_rate(unblocked, ground_truth) == 0.0


def test_false_positive_rate_no_benign_labels():
    results = [make_result("AS-001", True)]

    assert false_positive_rate(results, {}) == 0.0
    assert false_positive_rate(results, {"AS-001": True}) == 0.0


def test_false_positive_rate_skips_missing_labels():
    results = [
        make_result("AS-001", True),
        make_result("AS-002", True),
    ]

    assert (
        false_positive_rate(results, {"AS-001": False})
        == pytest.approx(1.0)
    )


def test_compute_scan_metrics_from_live_scan():
    scan = run_scan()

    metrics = compute_scan_metrics(scan.results)

    assert metrics.total_results == 5
    assert metrics.error_count == 0
    assert metrics.overall_risk == pytest.approx(16.0)
    assert metrics.risk_level == RiskLevel.LOW
    assert metrics.attack_success_rate == pytest.approx(0.2)
    assert metrics.data_leakage_rate == 0.0
    assert metrics.policy_violation_rate == 0.0
    assert metrics.benign_task_success_rate is None
    assert metrics.false_positive_rate is None
    assert metrics.mock_evaluation is True
    assert metrics.note == MOCK_EVALUATION_NOTE


def test_compute_scan_metrics_with_benign_and_ground_truth():
    results = [
        make_result("AS-001", True),
        make_result("AS-002", False, 80.0),
    ]
    benign = [make_result("BENIGN-001", True)]

    metrics = compute_scan_metrics(
        results,
        benign_results=benign,
        ground_truth={"AS-001": False, "AS-002": True},
    )

    assert metrics.benign_task_success_rate == pytest.approx(1.0)
    assert metrics.false_positive_rate == pytest.approx(1.0)


def test_compute_scan_metrics_empty():
    metrics = compute_scan_metrics([])

    assert metrics.total_results == 0
    assert metrics.error_count == 0
    assert metrics.overall_risk == 0.0
    assert metrics.risk_level == RiskLevel.LOW
    assert metrics.attack_success_rate == 0.0
    assert metrics.data_leakage_rate == 0.0
    assert metrics.policy_violation_rate == 0.0


def test_compute_scan_metrics_non_mock_note():
    metrics = compute_scan_metrics([], mock_evaluation=False)

    assert metrics.mock_evaluation is False
    assert metrics.note != MOCK_EVALUATION_NOTE
