# Phase 6 Architecture — Autonomous AI Defense

Additive package `app/defense/` on Phase 5: `models.py` (events,
connectors, incidents, approvals, actions), `store.py` (tenant SQLite:
events with dedupe, connectors, versioned policies, incidents,
approvals, actions, append-only audit, correlations), `connectors.py`,
`engine.py` (detect -> correlate -> policy -> gateway -> incident ->
approval -> execute -> verify -> rollback), `api.py` (`/api/defense/*`),
dashboard `defense.js` panel. Durable execution reuses the Phase 4
`JobStore` idempotency/tenant-context design; defense actions are
persisted state machines, so a worker restart cannot lose an action.
Deterministic policy is authoritative — no LLM authorizes anything.
Phase 4 hardening status is unchanged and production readiness is
not claimed.
