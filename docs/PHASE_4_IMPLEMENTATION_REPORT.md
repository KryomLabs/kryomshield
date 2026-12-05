# KryomShield Phase 4 Implementation Report

Status: **PHASE 4 PARTIALLY COMPLETE — BLOCKERS REMAIN**
(verification blocked; see below)

## Milestone 4.1 — Bootable Application (implemented, NOT verified)

### Implemented

- Created `app/tiers.py`: server-side tier source of truth.
  - Active tier from `KRYOMSHIELD_TIER`, default least-privilege
    `startup`; unknown values fall back to `startup` with a warning.
  - `current_tier()` / `tier_has()` / `tier_config()`; unknown
    features deny by default.
  - Prices read from the existing
    `agentshield/threat_lab/pricing_tiers.json` (no duplication).
  - Enterprise-only flags: `continuous_monitor`,
    `multi_framework_agents`, `export_reports`, `audit_log_view`,
    `roles`.
- Wired `GET /api/tiers` in `app/main.py` and imported `tiers` there.
  This unblocks the previously crashing top-level imports in
  `app/export_api.py`, `app/audit_log_api.py`, and
  `app/threat_lab_page.py` (all import `app.tiers`).
- `Dockerfile`: now copies `agentshield/` (previously omitted, which
  broke `app/runtime_api.py` imports), creates a non-root `kryom`
  user, prepares a writable `data/` directory, and adds a
  `/health` HEALTHCHECK.
- `docker-compose.yml`: Redis bound to `127.0.0.1` only, append-only
  persistence with a named volume; API memory/CPU limits added.
- Added `tests/test_phase4_boot.py`: boot/import smoke, tier
  defaults and gating, `/api/tiers` shape, duplicate-route guard
  for `/api/tiers` and `/policies`.

### Corrected audit finding

`benchmark_runner.py` was reported missing in the master audit. It
exists at `benchmarks/benchmark_runner.py`, and
`tests/tests/test_benchmark_guard.py` inserts that directory into
`sys.path`. No restore was needed.

### Not verified (blocker)

This environment has no working shell (`windows_elevated setup
required` sandbox fault), so none of the following could be run:
`pytest`, `python -c "import app.main"`, `docker build`, or
`docker compose up`. Per Phase 4 rules, nothing here is claimed
verified. First actions once a shell exists:

1. `python -c "import app.main"` (expect clean import)
2. `pytest -q tests/test_phase4_boot.py`
3. `pytest -q` (full baseline; triage pre-existing failures)
4. `docker build -t kryomshield .` and container `/health` check

## Milestones 4.2–4.6 — implemented in code, NOT verified

- **4.2 Database**: `migrations/001_phase4_enterprise.sql` additive
  tables; `app/enterprise/dbconfig.py` SQLite/PostgreSQL config
  surface. PostgreSQL driver cutover remains (see migrations doc).
- **4.3 Identity**: `app/enterprise/store.py` — PBKDF2 passwords,
  hashed session tokens with expiry/revocation, TOTP MFA + recovery
  codes, 8-role deny-by-default RBAC, tenant membership isolation.
  API: `app/enterprise_api.py` at `/api/enterprise/*`.
- **4.4 Jobs**: `app/enterprise/jobs.py` durable idempotent jobs,
  backoff retries, schedules; `app/enterprise/ratelimit.py` Redis
  limiter with honest dev-only fallback.
- **4.5 Observability/secrets/evidence**: JSON log formatter, config
  validation (fail-closed production), `*_FILE` secrets, evidence
  tenant metadata + authorization helpers.
- **4.6 Integrations/frontend**: `IntegrationConnector` contract,
  LangGraph inventory connector (no execution), twin-input builder,
  `enterprise.js` session/tenant foundation + `/dashboard/enterprise.js`.
- Tests: `tests/test_phase4_boot.py`, `tests/test_phase4_enterprise.py`.
- Docs: `PHASE_4_ARCHITECTURE`, `PHASE_4_SECURITY_REVIEW`,
  `PHASE_4_DEPLOYMENT_GUIDE`, `PHASE_4_DATABASE_MIGRATIONS`,
  `PHASE_4_TEST_REPORT`, `PHASE_4_KNOWN_LIMITATIONS`,
  `PHASE_5_READINESS`.

Quality gates for 4.2–4.6 are **not passed**: they require executing
the tests and deployment checks listed in `PHASE_4_TEST_REPORT.md`,
which this environment cannot do. Milestone 4.7 (final enterprise
verification) is therefore still open.

## Known limitations carried forward

- `/api/tiers` currently uses the API-key dependency; dashboard
  fetches without a key rely on the existing loopback/test auth
  behavior and fall back to local tier buttons otherwise.
- Tier selection is deployment-level (`KRYOMSHIELD_TIER`), not
  per-tenant; per-tenant plans arrive with Module 4/5.
- Agent API keys still use the custom XOR scheme in
  `app/agents/registry.py` (replace with AEAD + KMS in 4.2/4.5).
- Provider keys persist in plaintext `.env` via `app/settings.py`
  (secret-manager integration point in Module 10).
