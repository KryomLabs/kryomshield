# KryomShield (Phase 9)

KryomShield — The Shield for Every AI Agent — is the new brand for the
project formerly named AgentShield.

## Rebrand notes

- Display strings say KryomShield everywhere: API title, health
  payload (`app: KryomShield`), PDF cover (`KRYOMSHIELD`), both
  dashboards, docs, logs, and error messages.
- `app/branding.py` is the single source of truth (`BRAND_NAME`,
  `TAGLINE`, `COLORS`, `SERVICE_NAME`). UI code imports from it.
- Storage identifiers keep their old spelling on purpose so existing
  data keeps working: `data/agentshield.db`, `AGENTSHIELD_*`
  environment variables, `agentshield_*` Prometheus metric names,
  `agentshield-*` report filenames, and logger names. Endpoints and
  file paths are unchanged.

## Command dashboard

Start the API and open the dashboard in a browser:

```bash
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open `http://localhost:8000/dashboard`.

The static dashboard (`app/dashboard_web/index.html`, `style.css`,
`app.js`, no framework) shows the Global Security Score
(100 minus mean risk of the last 20 scans), KPI cards, the 7-layer
defense panel, a threat map plus agent risk table, provider health plus
a live incident feed (polls `/gateway/logs?limit=5` every 5 seconds),
a 30-day trend chart (Chart.js with an offline text fallback), and
compliance cards. Every figure comes from live API data (`/scans`,
`/gateway/logs`, `/metrics`, `/ready`, `/dashboard/layers`,
`/dashboard/providers`, `/dashboard/compliance`); an empty database
shows `0` or `--`, never invented numbers.

The **My Agents** panel (top of the dashboard) lists connected
apps with Test, Scan, Adaptive Scan, and Delete actions; the
**+ Connect App** button registers a new endpoint (see
`docs/connect.md`). The Settings modal now offers the five live
providers (OpenAI, Anthropic, Gemini, xAI, Meta Muse) with model
dropdowns fed by `/settings/catalog`.

The Streamlit dashboard (`app/dashboard.py`) is deprecated: it
shows a banner pointing at `http://localhost:8000/dashboard`,
and `GET /streamlit` redirects to the Command Dashboard. The
Streamlit files stay in the repo but receive no new features.

## Compliance formula

`GET /dashboard/compliance` scores every stored scan on three covers:

- SOC2: every attack has an OWASP mapping and a NIST mapping, and the
  scan stored at least one evidence row per executed attack.
- ISO 27001: the scan has audit-log history, evaluated policy
  decisions in its evidence, and stored evidence.
- GDPR: evidence exists and no stored response or output carries a
  secret marker (`agentshield-secret`, `sk-`).

Each card shows the share of passing scans as a percentage, or `--`
when no scans exist yet. A baseline mock scan passes all three covers
(5 evidence rows, full OWASP/NIST mapping, audit history, evaluated
policies, leak-free refusals), so a fresh setup honestly reads 100%.

## Provider selector how-to

One default provider, model, and API key for new scans:

1. Open the dashboard and click Settings (top right).
2. Pick a Provider; the Model list updates to that provider's models.
3. Paste the API key (password field) and click Save. The key is
   written to `.env` (mode 600) and process memory only — never the
   database, never logs, and APIs only ever return masks like
   `sk-****1234`.
4. Click Test Connection for a tiny chat call proving the key works.

The API equivalents: `GET /settings/catalog`,
`GET /settings/provider`, `POST /settings/provider`
`{provider, model, api_key}`, `POST /settings/provider/test`. All four
require the API key header when auth is enabled.

The saved default applies to Target, Judge, and Attacker on new scans;
an explicit `provider_name` (or `JUDGE_PROVIDER` / `ATTACKER_PROVIDER`)
still overrides it, and the `mock` default preserves the legacy keyless
path. Selectable providers beyond the implemented registry
(`mock`, `openai`, `anthropic`, `gemini`, `xai`, `meta_muse`)
return a clear not-implemented error from Test Connection and
scans until their provider lands. The selected model is honored by
scan targets; the judge and attacker use their provider's default
model. See `docs/providers.md` for the xAI and Meta Muse setup.
