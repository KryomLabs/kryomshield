# Phase 4 Deployment Guide

## Local development stack

- Start: `uvicorn app.main:app --host 0.0.0.0 --port 8000`
- Open: `http://localhost:8000/dashboard` (not currently running —
  start the command first; status unverified in this environment).
- Containers: `docker compose up --build` (API on 8000, Redis
  localhost-only with persisted volume, API healthcheck on `/health`).

## Prerequisites

- Python 3.13, `pip install -r requirements.txt`
- Environment: copy `.env.example` to `.env`; set
  `AGENTSHIELD_API_KEY` (required in production),
  `KRYOMSHIELD_TIER` (startup|growth|enterprise),
  optional `REDIS_URL`, `DATABASE_URL`, `AGENTSHIELD_DB_PATH`.

## Production requirements

- Non-root container (Dockerfile `kryom` user), secrets via env or
  `*_FILE` mounts, Redis for distributed rate limiting, PostgreSQL
  per `docs/PHASE_4_DATABASE_MIGRATIONS.md` after driver cutover.
- Health: `/health` (open), `/ready` (dependency checks), `/metrics`.
- Workers: run `JobStore.run_once` handlers in a worker process;
  schedules advance via `enqueue_due_schedules()` on a timer.
- Backups: DB file + adjacent `.secret` file (see migrations doc).

## Upgrade / rollback

- Apply `migrations/*.sql` in order (idempotent, additive).
- Rollback: redeploy the previous image; Phase 4 tables are additive
  and can remain in place unused. Never drop tenant tables manually.

## Troubleshooting

- Startup config errors: `validate_config()` messages name the exact
  variable. Import failure after upgrade: confirm `app/tiers.py`
  deployed. 401 on dashboard data: set `KRYOMSHIELD_API_KEY` or use
  loopback. Rate limiting dev-only warning: set `REDIS_URL`.

## Not yet provided

Kubernetes manifests, TLS termination guidance, and multi-region
deployment are Phase 6 work; do not claim them from this guide.
