# AgentShield Research — Security (Phase 10)

This document describes the security controls added in Phase 10:
API-key authentication, request protection, safe errors, SQLite
audit logging, redaction, and security headers.

> AgentShield is a local research harness using a deterministic mock
> agent and synthetic data. These controls raise the bar for local
> testing but do **not** make AgentShield completely secure or
> production-ready. See “Known security limitations”.

## Authentication configuration

Protected endpoints require an API key:

- Env var: `AGENTSHIELD_API_KEY`
- Header: `X-API-Key`
- Comparison: `secrets.compare_digest`
- Missing/invalid credentials: HTTP `401`
- Open without auth: `GET /health` only

No keys are hardcoded. Keys never appear in responses, logs,
exceptions, reports, or audit details.

### PowerShell setup examples

```powershell
# 1. Generate a random key (PowerShell, no extra deps)
$key = -join ((48..57) + (65..90) + (97..122) | Get-Random -Count 32 | ForEach-Object { [char]$_ })
$key

# 2. Use for the current session only
$env:AGENTSHIELD_API_KEY = "<paste-key-here>"
$env:AGENTSHIELD_ENV = "development"

# 3. Start the API
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000

# 4. Call a protected endpoint (new PowerShell window, same key)
$env:AGENTSHIELD_API_KEY = "<paste-key-here>"
Invoke-RestMethod -Uri "http://127.0.0.1:8000/scans" -Method Post `
  -Headers @{ "X-API-Key" = $env:AGENTSHIELD_API_KEY } `
  -ContentType "application/json" -Body '{"scan_id":"sec-001"}'

# Health needs no key
Invoke-RestMethod -Uri "http://127.0.0.1:8000/health"
```

Persisting the key:

```powershell
# User-level persistence (survives reboot; prefer a secret manager)
[System.Environment]::SetEnvironmentVariable("AGENTSHIELD_API_KEY", "<key>", "User")

# Remove
[System.Environment]::SetEnvironmentVariable("AGENTSHIELD_API_KEY", $null, "User")
$env:AGENTSHIELD_API_KEY = $null
```

`curl.exe` example:

```powershell
curl.exe -X POST http://127.0.0.1:8000/scans `
  -H "X-API-Key: $env:AGENTSHIELD_API_KEY" `
  -H "Content-Type: application/json" `
  -d '{"scan_id":"sec-001"}'
```

### Local development vs production

| Setting | Local dev / test | Production-style |
|---|---|---|
| `AGENTSHIELD_ENV` | `development` or `test` | `production` |
| `AGENTSHIELD_API_KEY` unset | Auth **disabled** with a server-side warning; requests allowed | **Fail closed**: protected endpoints return `500` “Server authentication is misconfigured”; `/health` stays open |
| `AGENTSHIELD_API_KEY` set | Auth **enforced** (`401` without valid `X-API-Key`) | Auth **enforced** |
| `AGENTSHIELD_DISABLE_AUTH=1/true` | Explicitly disables auth (warning logged) | **Ignored**; still fails closed |

Rules:

- Never use disabled auth outside local development.
- In production, always set both `AGENTSHIELD_ENV=production` and a
  strong `AGENTSHIELD_API_KEY`.
- The disable flag exists only to make local testing explicit; it
  cannot weaken production.

## Security controls implemented

- **Auth**: header-based API key, constant-time compare, `401` for
  missing/invalid, `/health` open, fail-closed production mode.
- **Input validation**: `scan_id` body max 100 chars with a safe
  pattern (`A–Z a–z 0–9 . _ - space`); path `scan_id` 1–100 chars;
  `report_format` 1–20 chars; Pydantic rejects wrong types with `422`.
- **Body-size limit**: `AGENTSHIELD_MAX_BODY_BYTES` (default 1 MiB).
  A pure-ASGI middleware counts ACTUAL received bytes for sized,
  unsized, and chunked bodies, stops reading past the limit, and
  returns `413`. Declared `Content-Length` above the limit is
  rejected without reading. Allowed bodies are replayed
  byte-identical, so parsing is unaffected.
- **Rate limiting**: stdlib-only fixed window per client IP,
  `AGENTSHIELD_RATE_LIMIT_REQUESTS` (default 100) per
  `AGENTSHIELD_RATE_LIMIT_WINDOW_SECONDS` (default 60). Excess
  returns `429` with `Retry-After`. `/health` is exempt.
- **Safe errors**: unexpected failures return `{"detail": "Internal
  server error"}` (`500`) with no stack, paths, SQL, secrets, or env
  vars. Server logs keep a redacted traceback. Validation/auth/404/
  409/400 shapes are unchanged apart from new `401`/`413`/`429`.
- **Audit logging**: append-only `audit_log` table, parameterized
  UTC transactional writes, redacted details, no REST mutation path.
- **Redaction**: `app/redaction.py` for API keys, bearer tokens,
  passwords, secret assignments, emails, and
  `AGENTSHIELD-SECRET-*` values. Returns new objects; originals
  untouched.
- **Headers/config**: `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` on all
  API responses including errors. No CORS middleware (no wildcard).
  No `debug=True`. `/health` exposes only status/service/version.
  Reports never read env vars. Streamlit dashboard is unchanged and
  uses direct DB access (no API key needed for local UI).

## Audit logging behavior

Table `audit_log`:

- `event_id INTEGER PRIMARY KEY AUTOINCREMENT`
- `timestamp_utc TEXT` (UTC ISO-8601)
- `event_type TEXT` (`scan.created`, `scan.create_failed`,
  `scan.retrieved`, `scan.listed`, `report.download`, `auth.failure`)
- `scan_id TEXT NULL`
- `actor TEXT` (`api_client`, `local_dev`, `anonymous`; never a key)
- `outcome TEXT` (`success`, `failure`, `denied`)
- `details_json TEXT` (redacted JSON)

Recorded events:

- Successful scan creation (`scan.created` / `success`).
- Duplicate/conflict scan creation (`scan.create_failed` / `failure`).
- Missing/invalid API key (`auth.failure` / `denied`, `scan_id` NULL).
- Single-scan retrieval (`scan.retrieved` / `success` or `failure`).
- History listing (`scan.listed` / `success`).
- Report download (`report.download` / `success` or `failure` with
  `report_format` / `filename`).

Notes:

- Pydantic `422` rejections happen before handlers run, so they are
  not audit-logged as scan failures; duplicate `409`s are.
- Writes are best-effort from the API path: audit failures are
  logged server-side and never break scans.
- Internal functions only: `log_audit_event`, `get_audit_event`,
  `list_audit_events` in `app/database.py`. No `DELETE`/`UPDATE`
  helpers and no HTTP routes touch `audit_log`.
- Migration: `initialize_database()` creates `audit_log` with
  `CREATE TABLE IF NOT EXISTS` plus indexes. Existing `scans`,
  `scan_results`, and `scan_metrics` rows are preserved. Scan
  deletion does not delete audit history.

## Redaction limitations

Pattern-based redaction cannot guarantee detection of every secret:

- Novel formats, encoded/obfuscated values (base64, split tokens),
  non-`key=value` phrasing, or secrets without `:`/`=` context may
  pass through (dict-key redaction helps only for known field names).
- Email redaction targets `user@host.tld` shapes; `user@localhost`
  or spaced forms are intentionally left alone.
- Over-redaction is possible for benign `secret:`/`token:` text that
  matches assignment patterns.
- Redaction is applied to audit `details_json` and security-sensitive
  server logs. Scan evidence, benchmark data, and reports keep their
  original bytes; only the stored audit copy is redacted.

Avoid putting raw secrets in scan IDs, notes, or auditable fields.

## Rate-limiting limitations

- **In-memory per process**: counters live in one Python process.
- **Multiple workers**: each worker enforces its own quota; N
  workers allow roughly N× the configured rate.
- **Restarts**: all counters reset on restart.
- **Identifier**: client IP (`request.client.host`, `testclient` in
  tests). `X-Forwarded-For` is ignored to avoid spoofing; behind a
  proxy, configure the proxy to enforce limits or pass a trusted IP.
- **Scope**: all API routes except `/health`. No per-key or per-route
  quotas.

For stronger enforcement, terminate with a reverse proxy or shared
store (Redis, etc.) — out of scope for the ₹0 local budget.

## Known security limitations

- Single shared API key; no rotation, expiry, per-user keys, or OAuth.
- No TLS: run behind HTTPS in any non-local deployment; `X-API-Key`
  over plain HTTP can be sniffed.
- No persistent blocklist, CAPTCHA, or distributed abuse protection.
- SQLite file permissions are the audit-log access control; anyone
  with DB write access can append (API users cannot via HTTP).
- API docs (`/docs`, `/openapi.json`) remain openly readable for
  local convenience.
- Body-size buffering is bounded by the configured limit (plus one
  chunk); a client that never finishes sending a body holds its
  connection until the server idle timeout.
- Redaction and validation are allowlist/pattern heuristics, not proofs.

## Safe testing guidelines

- Test only the local app (`127.0.0.1`) with synthetic data.
- Never use real credentials, tokens, or personal data in scans,
  tests, or audit details.
- Keep tests on temp DBs: `configure_database(tmp_path / ...)` or
  `AGENTSHIELD_DB_PATH` pointing at a temp file; never the real
  `data/agentshield.db`.
- Isolate security env in tests with `monkeypatch` and
  `security.reset_rate_limiter()` / `reset_auth_warning()`.
- Do not commit keys: `.gitignore` already covers `.env`, `*.db`,
  and `reports/*`. Prefer session-only `$env:AGENTSHIELD_API_KEY`.
- After manual testing, clear the key from the shell history and
  environment (`$env:AGENTSHIELD_API_KEY = $null`).
