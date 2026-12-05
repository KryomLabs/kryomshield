# Phase 5 Readiness

## Ready to build on (Phase 4 outputs)

- Tenant-scoped identity, RBAC, sessions, and audit-ready APIs.
- Durable jobs/schedules with tenant context and idempotency — the
  execution substrate for twin generation and continuous scanning.
- `IntegrationConnector` contract + LangGraph inventory connector
  producing twin-builder inputs without executing customer graphs.
- Evidence metadata stamping and tenant evidence authorization
  helpers for evidence-backed findings.
- Tier/feature-flag enforcement for packaging Phase 5 capabilities.

## Phase 5 scope (in order)

1. Twin builders: LangGraph first, then CrewAI/AutoGen/MCP/cloud
   inventory into faithful twins (extends `TwinProtocol`).
2. Security graph + cross-system attack-path discovery over twins.
3. Multi-stage simulation at fidelity (existing chain engine).
4. Real-asset blast radius + INR business impact (existing engines,
   real inputs).
5. FixKit → approval workflow → sandboxed execution → re-attack
   verification, all tenant-scoped and evidence-stamped.

## Entry criteria

Phase 5 starts only after: the Phase 4 test files execute green,
Docker boots with a passing `/health`, and the full existing suite
baseline is recorded. Until then Phase 5 work is design-only.
