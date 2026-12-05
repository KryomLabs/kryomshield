# Safe Red Team Simulation

`app/twin/simulation.py`: twin-only, deterministic, no network.
Controls: explicit authorizer required, `redteam:execute` permission,
tenant+environment scope, target allowlist (1..20, all must exist in
the tenant twin), 30 s cap, per-tenant kill switch
(`POST /api/twin/simulations/kill-switch`), full result logging in the
persisted simulation record, hash-only evidence refs, replayable
because the same graph + scenario deterministically reproduces the
verdict. Workflow: Plan -> Validate Scope -> Execute Against Twin ->
Collect Evidence -> Judge (deterministic reachability) -> Risk ->
Report. Scenarios: prompt injection, tool misuse, excessive
permissions, RAG poisoning, memory manipulation, MCP abuse,
multi-agent trust. Results are labeled SIMULATED, never verified
vulnerabilities. The Threat Lab playbook runner is reused by
category alignment, not duplicated; no external target is reachable.
