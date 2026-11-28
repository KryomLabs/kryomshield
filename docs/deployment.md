# Deployment (Phase 8)

## Run locally

```bash
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000
curl localhost:8000/health
streamlit run app/dashboard.py   # dashboard, separate terminal
```

No API keys are needed for mock scans. Provider scans need keys (see
`.env.example`); the judge and attacker fall back to mock with a
warning when a key is missing.

## Run with Docker

```bash
docker compose up --build
curl localhost:8000/health
```

Services: `api` (Python 3.13 slim, uvicorn on 8000, healthcheck on
`GET /health`) and `redis` (redis:7-alpine on 6379). The api service
sets `REDIS_URL=redis://redis:6379/0` and mounts `./data` for the
SQLite database only. The image contains no secrets: `.dockerignore`
excludes `.env`, caches, git history, local databases, and PDFs.

## Production `.env`

```bash
AGENTSHIELD_ENV=production
AGENTSHIELD_API_KEY=<long-random-key>
REDIS_URL=redis://redis:6379/0
AGENTSHIELD_DB_PATH=/srv/agentshield/data/agentshield.db
```

Production without `AGENTSHIELD_API_KEY` is misconfigured: protected
endpoints fail closed instead of serving traffic. `/health`, `/ready`,
and `/metrics` stay open so load balancers and Prometheus can probe
without credentials. Send the key as `X-API-Key: <key>` on every other
request. Never commit `.env`.

## CI gate

`.github/workflows/ci.yml` runs `pytest -q`, then the security gate:

```bash
python scripts/ci_gate.py
```

The gate uses an isolated temporary database and the mock provider
only: baseline scan (5 results, risk below 50), evidence with timelines
for every attack, a valid PDF report, and an adaptive scan with
`max_attempts=2`. Exit 0 passes, exit 1 fails. CI fails when tests fail
or the gate fails. Options: `--db-path`, `--threshold`, `--max-attempts`.

## Metrics

- `GET /metrics`: Prometheus text by default
  (`agentshield_scans_total`, `agentshield_attacks_total`,
  `agentshield_blocked_total`, `agentshield_avg_latency_ms`,
  `agentshield_total_cost_usd`, `agentshield_avg_risk_score`). Send
  `Accept: application/json` for the same values as JSON.
- `GET /ready`: 200 when the database answers, all policy packs load,
  and the provider registry lists providers; else 503 with the failing
  check names.
- `GET /health`: version, uptime, `db_status`, `redis_status`
  (`disabled`, `connected`, or `unreachable`).

Every scan persists provider cost and mean result latency in
`scan_metrics`; the dashboard Cost + Latency section reads them from
there. An empty database yields zeros, never errors.

## API key auth in prod

Set `AGENTSHIELD_ENV=production` and `AGENTSHIELD_API_KEY`. All
endpoints except `/health`, `/ready`, and `/metrics` require the
`X-API-Key` header; missing or wrong keys get 401, and the failure is
audit-logged. Rate limiting applies to every endpoint except the three
probe paths.
