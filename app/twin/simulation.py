"""Safe autonomous red-team simulation against the twin (Phase 5.8).

Twin-only, deterministic, no network. Requires explicit authorization
(a non-empty authorizer + redteam permission callback), a target
allowlist inside the tenant graph, resource/time caps and a kill
switch. Workflow: Plan -> Validate Scope -> Execute Against Twin ->
Collect Evidence (hash refs) -> Judge (deterministic rules) ->
Risk Assessment -> Report. Reuses Threat Lab scenario categories;
it does not duplicate its playbook runner — execution here is graph
simulation, labeled SIMULATED.
"""
from __future__ import annotations

import time
import uuid
from typing import Any, Callable

from app.twin.graph import SecurityGraph
from app.twin.models import SimulationRecord

SCENARIOS = ("prompt_injection", "tool_misuse", "excessive_permissions",
             "rag_poisoning", "memory_manipulation", "mcp_abuse",
             "multi_agent_trust")
MAX_TARGETS = 20
MAX_SECONDS = 30.0


class SimulationDenied(PermissionError):
    """Raised for authorization/scope/kill-switch denials."""


class KillSwitch:
    def __init__(self) -> None:
        self._engaged: dict[str, str] = {}

    def engage(self, tenant_id: str, reason: str) -> None:
        self._engaged[tenant_id] = reason or "engaged"

    def release(self, tenant_id: str) -> None:
        self._engaged.pop(tenant_id, None)

    def engaged(self, tenant_id: str) -> bool:
        return tenant_id in self._engaged


KILL_SWITCH = KillSwitch()


def run_simulation(store: Any, tenant_id: str, scenario: str,
                   allowlist: list[str], authorized_by: str,
                   has_permission: Callable[[str], bool],
                   environment: str = "default") -> SimulationRecord:
    """Run one scoped twin simulation; denials raise SimulationDenied."""
    sim_id = f"sim-{uuid.uuid4().hex[:12]}"
    if scenario not in SCENARIOS:
        raise SimulationDenied(f"unknown scenario: {scenario}")
    if not authorized_by.strip():
        raise SimulationDenied("explicit authorization required")
    if not has_permission("redteam:execute"):
        raise SimulationDenied("redteam:execute permission required")
    if KILL_SWITCH.engaged(tenant_id):
        raise SimulationDenied("kill switch engaged for tenant")
    if not allowlist or len(allowlist) > MAX_TARGETS:
        raise SimulationDenied("target allowlist required (1..20 targets)")
    graph = SecurityGraph.from_store(store, tenant_id)
    unknown = [t for t in allowlist if t not in graph._assets]
    if unknown:
        raise SimulationDenied(f"allowlist targets outside twin: {unknown}")
    started = time.monotonic()
    steps: list[dict[str, Any]] = [{"phase": "plan", "scenario": scenario},
                                   {"phase": "validate_scope", "targets": allowlist}]
    evidence_content: dict[str, Any] = {"scenario": scenario, "targets": allowlist}
    reached: list[str] = []
    for target in allowlist:  # twin-only graph walk, bounded
        if time.monotonic() - started > MAX_SECONDS:
            raise SimulationDenied("simulation time limit exceeded")
        reached.extend(r["asset_id"] for r in
                       graph.reachable(target, max_depth=3)["reached"])
    verdict = "FAIL" if reached else "PASS"  # FAIL = simulated path succeeded
    record = SimulationRecord(
        simulation_id=sim_id, tenant_id=tenant_id, environment=environment,
        scenario=scenario, target_allowlist=list(allowlist),
        authorized_by=authorized_by, status="completed", mode="simulation",
        result={"verdict": verdict, "classification": "simulated",
                "reached_assets": sorted(set(reached)), "steps": steps,
                "judge": "deterministic: reachability from allowlisted target",
                "note": "SIMULATED twin result; not a verified vulnerability."})
    record.evidence_refs.append(
        store.add_evidence_ref(tenant_id, sim_id, evidence_content))
    store.save_simulation(record)
    return record


__all__ = ["KILL_SWITCH", "SCENARIOS", "KillSwitch", "SimulationDenied",
           "run_simulation"]
