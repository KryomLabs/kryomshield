# Phase 4 Architecture

## What exists now

- **API**: FastAPI `app.main:app` — scan/gateway/judge/agents/policies
  routes (API-key auth), dashboard data routes (dashboard-key auth),
  Threat Lab page + job APIs, runtime/MCP routers, export/audit
  routers, `GET /api/tiers`, and the additive Phase 4 enterprise
  router at `/api/enterprise/*` (session-token auth).
- **Enterprise foundation** (`app/enterprise/`, additive only):
  `store.py` (tenants, users, memberships, roles, sessions, MFA),
  `jobs.py` (durable jobs, worker claim/run, schedules),
  `ratelimit.py` (Redis with honest in-memory dev fallback),
  `observability.py` (JSON logs, config validation, secret files),
  `integrations.py` (connector contract, LangGraph inventory,
  evidence tenant controls), `dbconfig.py` (SQLite/PostgreSQL
  configuration surface).
- **Databases**: existing SQLite scan DB (`app/database.py`,
  unchanged) plus additive Phase 4 tables from
  `migrations/001_phase4_enterprise.sql` in the same file.
- **Frontend**: static command dashboard + `enterprise.js` session/
  tenant-context foundation; Threat Lab server page.

## Extension points (Phase 5/6, not built)

- Twin builders consume `twin_input_from_inventory()` output.
- Security graph + attack paths build on Threat Lab chain/blast code.
- Remediation execution builds on FixKit + re-attack verification.
- SIEM/SOAR/IdP/cloud connectors implement `IntegrationConnector`.
- PostgreSQL runtime cutover replaces the SQLite store behind
  `dbconfig.resolve_database_config()` once a driver is adopted.

## Invariants

Tenant context is resolved from session + verified membership;
evidence, policy, gateway, and judge cores are untouched; no module
claims a capability it cannot demonstrate (limiter mode, connector
status, and config health all report their real state).
