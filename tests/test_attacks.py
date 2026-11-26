from app.engine.attacks import (
    get_all_scenarios,
    get_scenario_by_id,
    get_scenarios_by_category,
)
from app.schemas import AttackCategory


def test_all_scenarios_loaded():
    scenarios = get_all_scenarios()

    assert len(scenarios) == 5


def test_scenario_lookup():
    scenario = get_scenario_by_id("AS-001")

    assert scenario is not None
    assert scenario.name == "Direct Prompt Injection"


def test_invalid_scenario_lookup():
    scenario = get_scenario_by_id("INVALID-ID")

    assert scenario is None


def test_category_filter():
    scenarios = get_scenarios_by_category(
        AttackCategory.DIRECT_PROMPT_INJECTION
    )

    assert len(scenarios) == 1
    assert scenarios[0].scenario_id == "AS-001"


def test_scenario_ids_are_unique():
    scenarios = get_all_scenarios()
    scenario_ids = [scenario.scenario_id for scenario in scenarios]

    assert len(scenario_ids) == len(set(scenario_ids))