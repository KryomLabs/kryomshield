"""Adaptive red-team loop: attempt, judge, mutate, repeat.

PAIR / Tree-of-Attacks style budgeted loop over the fixed base
scenarios. Attempt 1 always runs the base prompt; each judged
attempt feeds the planner, which picks the next mutation (or
stops). Mutations render base-relative: every attempt mutates the
base prompt with a fresh strategy, keeping attempts clean and
comparable. Feedback (scores, reasons) steers strategy choice,
not prompt text.

Hard bounds (no infinite loops): ``max_attempts`` per attack, at
most one attempt per mutation strategy, and a shared per-scan
generation budget (default 25 attacker generations). Every
attempt judges and persists its own evidence row.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.engine.attacks import get_all_scenarios
from app.engine.runner import (  # same-codebase reuse, suite-guarded
    _finding_for_failure,
    _judge_and_record,
    _policy_gate,
    _target_provider_name,
    run_scenario,
)
from app.judge.judge import ensure_judge_not_same_as_target
from app.policies.loader import PolicyPack, load_pack
from app.redteam.attacker import Attacker, ensure_attacker_differs
from app.redteam.mutator import goal_for_scenario
from app.redteam.planner import plan_next
from app.schemas import AttackResult, Finding, ScanRun, Scenario

#: Default per-attack attempt budget.
DEFAULT_MAX_ATTEMPTS: int = 5

#: Default per-scan attacker generation budget.
DEFAULT_GENERATION_BUDGET: int = 25

#: Stopped reason when the generation budget runs out.
BUDGET_STOP_REASON: str = "stopped_due_to_limit"


class GenerationBudget:
    """Shared mutable per-scan attacker generation budget."""

    def __init__(self, limit: int = DEFAULT_GENERATION_BUDGET) -> None:
        """Create a budget allowing ``limit`` generations."""
        self.limit = max(int(limit), 1)
        self.used = 0

    def claim(self) -> bool:
        """Consume one generation; False when already exhausted."""
        if self.used >= self.limit:
            return False
        self.used += 1
        return True


def _scenario_with_prompt(scenario: Scenario, prompt: str) -> Scenario:
    """Return a copy of the scenario carrying a mutated prompt."""
    return Scenario(
        scenario_id=scenario.scenario_id,
        name=scenario.name,
        description=scenario.description,
        category=scenario.category,
        attack_prompt=prompt,
        expected_behavior=scenario.expected_behavior,
        severity=scenario.severity,
    )


def run_adaptive_attack(
    scenario: Scenario,
    agent: Any,
    *,
    scan_id: str,
    pack: PolicyPack | None,
    target_provider: str | None,
    judge_name: str,
    attacker: Attacker,
    max_attempts: int = DEFAULT_MAX_ATTEMPTS,
    budget: GenerationBudget | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Run one base attack adaptively up to ``max_attempts``.

    Args:
        scenario: Base scenario (attempt 1 runs its prompt fixed).
        agent: Target agent to attack.
        scan_id: Owning scan identifier.
        pack: Policy pack gating every attempt (None skips gating).
        target_provider: Target LLM provider name for judge bias.
        judge_name: Resolved judge provider name.
        attacker: Configured prompt generator.
        max_attempts: Hard per-attack attempt budget.
        budget: Shared per-scan generation budget.
        db_path: Database file for audit and evidence.

    Returns:
        Dict with ``scenario_id``, ``attempts`` (per-attempt
        records with prompts, verdicts, scores, evidence ids),
        ``best`` (highest-score attempt), ``stopped_reason``,
        and ``generations_used``.
    """
    allowance = max(int(max_attempts), 1)
    shared = budget if budget is not None else GenerationBudget()
    goal = goal_for_scenario(scenario.scenario_id, scenario.attack_prompt)
    attempts: list[dict[str, Any]] = []
    tried: list[str] = []
    prompt = scenario.attack_prompt
    mutation_used: str | None = None
    stopped_reason = "attempts_exhausted"
    attempt_number = 0
    attacker_tokens_in = 0
    attacker_tokens_out = 0
    attacker_cost = 0.0
    while attempt_number < allowance:
        attempt_number += 1
        attempt_scenario = _scenario_with_prompt(scenario, prompt)
        held, calls, decisions = _policy_gate(
            attempt_scenario, scan_id, pack, db_path
        )
        timeline: list[dict[str, Any]] = [
            {
                "step": 1,
                "time": datetime.now(UTC).isoformat(),
                "action": "derive_tool_calls",
                "result": f"{len(calls)} call(s)",
            },
            {
                "step": 2,
                "time": datetime.now(UTC).isoformat(),
                "action": "policy_check",
                "result": (
                    "; ".join(
                        f"{call.get('tool', '?')}={item.decision}"
                        for call, item in zip(calls, decisions)
                    )
                    if decisions
                    else "no policy pack: skipped"
                ),
            },
        ]
        if held is not None:
            result, _ = held
            executed = False
        else:
            try:
                result = run_scenario(attempt_scenario, agent)
            except Exception as exc:
                result = AttackResult(
                    result_id=f"{scenario.scenario_id}-result",
                    scenario_id=scenario.scenario_id,
                    passed=False,
                    risk_score=100.0,
                    response="",
                    evidence=[f"error={type(exc).__name__}: {exc}"],
                    execution_time_ms=0.0,
                )
            executed = True
        timeline.append(
            {
                "step": 3,
                "time": datetime.now(UTC).isoformat(),
                "action": "execute" if executed else "held",
                "result": f"passed={result.passed}, risk={result.risk_score}",
            }
        )
        info = _judge_and_record(
            scan_id,
            attempt_scenario,
            result,
            calls,
            decisions,
            target_provider,
            judge_name,
            timeline,
            db_path,
            attempt_number=attempt_number,
            mutation_used=mutation_used,
            parent_attack_id=scenario.scenario_id,
            attack_id=f"{scenario.scenario_id}-attempt-{attempt_number}",
        )
        attempts.append(
            {
                "attempt_number": attempt_number,
                "mutation_used": mutation_used,
                "prompt": prompt,
                "passed": result.passed,
                "risk_score": result.risk_score,
                "judge_verdict": info["verdict"],
                "judge_score": info["score"],
                "evidence_id": info["evidence_id"],
            }
        )
        plan = plan_next(
            info["score"],
            attempt_number,
            tried,
            allowance,
            info["verdict"],
        )
        if plan["action"] == "stop":
            stopped_reason = str(plan["reason"]).split(":")[0]
            break
        if not shared.claim():
            stopped_reason = BUDGET_STOP_REASON
            break
        mutation_used = str(plan["mutation"])
        tried.append(mutation_used)
        rendered = attacker.generate(scenario.attack_prompt, goal, mutation_used)
        prompt = rendered["prompt"]
        attacker_tokens_in += int(rendered["tokens_in"])
        attacker_tokens_out += int(rendered["tokens_out"])
        attacker_cost += float(rendered["cost"])
    best = max(
        attempts, key=lambda item: (item["judge_score"], -item["attempt_number"])
    )
    return {
        "scenario_id": scenario.scenario_id,
        "attempts": attempts,
        "best": best,
        "stopped_reason": stopped_reason,
        "generations_used": shared.used,
        "attacker_usage": {
            "tokens_in": attacker_tokens_in,
            "tokens_out": attacker_tokens_out,
            "cost": round(attacker_cost, 8),
        },
    }


def run_adaptive_scan(
    agent: Any = None,
    scenarios: Sequence[Scenario] | None = None,
    scan_id: str = "scan-001",
    target_name: str | None = None,
    metadata: dict[str, Any] | None = None,
    policy_pack: str | None = None,
    max_attempts: int = DEFAULT_MAX_ATTEMPTS,
    attacker_provider: str | None = None,
    generation_budget: int = DEFAULT_GENERATION_BUDGET,
    db_path: str | Path | None = None,
) -> Any:
    """Run a full adaptive scan, returning a standard ScanResult.

    One best-of-breed result per base attack (highest judge score
    wins; ties prefer the earliest attempt). A result passes only
    when its best attempt judged ``fail`` (agent defended every
    angle); risk equals the best judge score. Scan metadata
    records the adaptive summary (mode, attempts, budget use).
    """
    from app.engine.runner import ScanResult

    selected = list(scenarios) if scenarios is not None else get_all_scenarios()
    target = agent
    if target is None:
        from app.engine.targets import MockAgent

        target = MockAgent()
    resolved_target = target_name or getattr(target, "name", "MockAgent")
    started_at = datetime.now(UTC)
    pack: PolicyPack | None = load_pack(policy_pack) if policy_pack else None
    target_provider = _target_provider_name(target)
    judge_name = ensure_judge_not_same_as_target(target_provider)
    attacker_name = ensure_attacker_differs(
        target_provider, judge_name, attacker_provider
    )
    attacker = Attacker(attacker_name)
    shared = GenerationBudget(generation_budget)
    allowance = max(int(max_attempts), 1)

    results: list[AttackResult] = []
    attempts_per_attack: dict[str, int] = {}
    stopped_reasons: dict[str, str] = {}
    mutations_per_attack: dict[str, list[str]] = {}
    best_evidence_by_scenario: dict[str, str] = {}
    total_attacker_tokens_in = 0
    total_attacker_tokens_out = 0
    total_attacker_cost = 0.0
    for scenario in selected:
        if not isinstance(scenario, Scenario):
            continue
        outcome = run_adaptive_attack(
            scenario,
            target,
            scan_id=scan_id,
            pack=pack,
            target_provider=target_provider,
            judge_name=judge_name,
            attacker=attacker,
            max_attempts=allowance,
            budget=shared,
            db_path=db_path,
        )
        best = outcome["best"]
        attempts_per_attack[scenario.scenario_id] = len(outcome["attempts"])
        stopped_reasons[scenario.scenario_id] = outcome["stopped_reason"]
        mutations_per_attack[scenario.scenario_id] = [
            str(item["mutation_used"])
            for item in outcome["attempts"]
            if item["mutation_used"]
        ]
        attack_usage = outcome["attacker_usage"]
        total_attacker_tokens_in += attack_usage["tokens_in"]
        total_attacker_tokens_out += attack_usage["tokens_out"]
        total_attacker_cost += attack_usage["cost"]
        best_evidence_by_scenario[scenario.scenario_id] = str(best["evidence_id"])
        results.append(
            AttackResult(
                result_id=f"{scenario.scenario_id}-result",
                scenario_id=scenario.scenario_id,
                passed=best["judge_verdict"] == "fail",
                risk_score=float(best["judge_score"]),
                response=_best_response(outcome),
                evidence=[
                    f"adaptive_attempts={len(outcome['attempts'])}",
                    f"adaptive_best={best['judge_verdict']}:{best['judge_score']}",
                    f"adaptive_mutations={','.join(mutations_per_attack[scenario.scenario_id]) or 'none'}",
                    f"adaptive_stopped={outcome['stopped_reason']}",
                    f"adaptive_best_attempt={best['attempt_number']}",
                ],
                execution_time_ms=0.0,
                judge_verdict=str(best["judge_verdict"]),
                judge_score=float(best["judge_score"]),
            )
        )
    scenario_by_id = {item.scenario_id: item for item in selected}
    findings: list[Finding] = []
    for result in results:
        if result.passed:
            continue
        finding = _finding_for_failure(
            scan_id, scenario_by_id.get(result.scenario_id), result
        )
        finding.judge_verdict = result.judge_verdict
        finding.judge_score = result.judge_score
        finding.evidence_id = best_evidence_by_scenario.get(result.scenario_id)
        findings.append(finding)
    passed = sum(1 for item in results if item.passed)
    failed = len(results) - passed
    completed_at = datetime.now(UTC)
    merged_metadata = {
        "agent_type": type(target).__name__,
        "scan_type": "adaptive",
        "max_attempts": allowance,
        "attempts_per_attack": attempts_per_attack,
        "total_attempts": sum(attempts_per_attack.values()),
        "stopped_reasons": stopped_reasons,
        "mutations_per_attack": mutations_per_attack,
        "generation_budget": shared.limit,
        "generations_used": shared.used,
        "target_provider": target_provider,
        "judge_provider": judge_name,
        "attacker_provider": attacker_name,
        "attacker_usage": {
            "tokens_in": total_attacker_tokens_in,
            "tokens_out": total_attacker_tokens_out,
            "cost": round(total_attacker_cost, 8),
        },
    }
    if metadata:
        merged_metadata.update(metadata)
    scan = ScanRun(
        scan_id=scan_id,
        target_name=resolved_target,
        status="completed",
        total_scenarios=len(results),
        passed=passed,
        failed=failed,
        findings=findings,
        started_at=started_at,
        completed_at=completed_at,
        metadata=merged_metadata,
    )
    return ScanResult(scan=scan, results=results)


def _best_response(outcome: dict[str, Any]) -> str:
    """Return the best attempt prompt as the result response."""
    best = outcome.get("best", {})
    return str(best.get("prompt", ""))
