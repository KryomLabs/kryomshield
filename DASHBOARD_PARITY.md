# Dashboard Parity Audit — classic vs platform vs console

Date: 2026-12-02. Read-only audit. Verdicts below come from reading
the actual files (paths + line evidence inline).

> **DELETION RECORD 2026-12-02:** the classic page (`/dashboard`:
> `index.html`/`app.js`/`style.css`/`enterprise.js`/`twin.js`/
> `defense.js`) and the platform shell (`/dashboard/platform`:
> `platform.html`/`.css`/`.js`) are **DELETED**. The console
> (`/dashboard/console`, 26 screens) is the **SINGLE SOURCE OF
> TRUTH**. All 9 retired URLs 302 to `/dashboard/console`
> (`app/dashboard_api.py`, `_RETIRED_FRONTEND_PATHS`); no saved link
> 404s. Kept alongside the console: `#/organization-profile`,
> `#/plans`, `/dashboard/threat-lab` (self-styled job manager),
> `#/onboarding`, login/signup. No backend endpoint was deleted.

## 1. Inventory

### Old (classic) dashboard — ~~`GET /dashboard`~~ DELETED 2026-12-02 (302 → `/dashboard/console`)

Single scrollable page, `app/dashboard_web/index.html` + `app.js`
(~3100 lines) with panel helpers `enterprise.js`, `twin.js`,
`defense.js`. Panels (each collapsible, draggable, resizable, with
Lock/Reset Layout buttons):

| Panel | File | What it shows |
|---|---|---|
| Header actions | index.html:49-58 | Connect App, Threat Lab link, Enterprise Platform link, Export PDF/CSV, Settings |
| My Agents + KPIs | index.html:63-124, app.js | Agent table w/ framework filter, Protected/Threats/Risk/Uptime KPIs |
| 7-Layer Defense | index.html:125 | Layer status list (`/dashboard/layers`) |
| Real-time Threat Map | index.html:136-184, app.js:1188+ | Leaflet map, location search, layer select, zoom, fullscreen, info window |
| Provider Gateway Health | index.html:185 | Provider status (`/dashboard/providers`) |
| Agent Risk + Trust | index.html:201 | Per-agent risk table |
| Live Incident Feed | index.html:217 | SSE incident stream |
| Attacks Blocked Trend | index.html:228 | Trend chart |
| Compliance | index.html:242 | ISO/SOC2/GDPR bars (`/dashboard/compliance`) |
| Enterprise Value | index.html:260-301 | Tier selector + pricing, ROI calculator, monitor table, framework health, checklist |
| Audit Log | index.html:304-321 | Searchable table + agent/action filters |
| Runtime Live (SIMULATED) | index.html:323-368, app.js:2768+ | Tool-call sandbox: Call Tool, Kill-Switch, Reset, Board Report |
| Digital Twin | index.html:370-396, twin.js | Refresh, Analyze Attack Paths, Blast Radius, Run Simulation |
| Autonomous Defense | index.html:398-418, defense.js | Refresh, Correlate Threats |
| Agent drawer | index.html:430 | Agent detail drawer |
| Provider Settings modal | index.html:436-471, app.js:2164+ | LLM provider/model/key/role + Save + Test Connection |
| Connect App modal | index.html:473-538 | Agent register: name, framework (+CrewAI/AutoGen fields), endpoint, auth, policy pack, provider/model |

### Threat Lab page — `GET /dashboard/threat-lab`

`app/threat_lab_page.py` (server-rendered HTML + inline JS) + job
APIs `/dashboard/threat-lab/api/...`: run scan jobs, job list,
per-job result view, report download, job delete. Referenced by
classic header, platform screen 09, console screen 09.

### Platform dashboard — ~~`GET /dashboard/platform`~~ DELETED 2026-12-02 (302 → `/dashboard/console`)

`platform.html` + `platform.js` (508 lines): sign-in gate, tenant
switcher, 24 thin screens (`VIEWS["01".."24"]`, hash `#screen-NN`),
each 1–3 API calls rendered as KPI lists. Screen 24 additionally has
an org onboarding editor (profile fields + Save), a plan chooser
(direct `POST /org/plan`, no payment), and an integration-center
list. Screens 09/12/22/23 link out to Threat Lab and exports.

### New console — `GET /dashboard/console` — SINGLE SOURCE OF TRUTH

`console.html` + `console-api.js` + `console-ui.js` + `console.js` +
6 view bundles + onboard + org. Hash-routed SPA: 26 sidebar screens
(command 01–04, twin 05–08, redteam 09–12, defense 13–16, intel
17–20, governance 21–24, plans 25, organization-profile 26) plus
hidden `#/onboarding` wizard. Full mapping: `API_MAPPING.md`.

## 2. Feature comparison

Status = state in the NEW console. EXISTS / MISSING / PARTIAL /
NOT NEEDED.

| Feature | Old Dashboard | Platform | New Console | Status |
|---|---|---|---|---|
| Connect App wizard (agent register + framework/endpoint/auth form) | Modal (index.html:473) | — | Org profile S4 registry form + list via `POST /agents` (console-views-org.js) | MIGRATED 2026-12-02 |
| Cloud connect (AWS/Azure/GCP) | — | — | Honest NOT IMPLEMENTED cards (wizard + org S4) | PARTIAL |
| Code connect (GitHub/GitLab) | — | — | Honest NOT IMPLEMENTED cards | PARTIAL |
| Agent install (key + heartbeat) | — | — | Wizard + org profile S4, real keys/heartbeat | EXISTS |
| Tenant API keys (mint/list/revoke/verify/last-used) | — (settings key is an LLM key, different thing) | — | Wizard + org profile S4/S9 | EXISTS |
| Provider Settings (LLM provider/model/key + Test Connection) | Modal (index.html:436, app.js:2164) | — | Screen 24 card + dialog drawer (console-views-gov.js) | MIGRATED 2026-12-02 |
| Threat Lab scan jobs (run/list/result/download/delete) | Full page (threat_lab_page.py) | Link only (screen 09) | Sim run + campaign history + exports; no per-job manager, no job download/delete UI | PARTIAL |
| Findings + severity lists | Threat-lab reports | Screens 02/11 | Screens 09/11 + twin findings | EXISTS |
| Scan history table | Threat-lab jobs + monitor table | — | Org profile S5 + screen 12 | EXISTS |
| Real-time Threat Map + search + layers + satellite + fullscreen | Leaflet + search + layer select + zoom + fullscreen + info window | — | Superior: 4 keyless layers, Nominatim search, reverse geocode, threat cards, SVG failover | EXISTS |
| Reports download PDF/CSV | Header buttons | Links (12/22/23) | Screen 12 + org profile S6 (real blobs/403s) | EXISTS |
| Compliance frameworks (ISO/SOC2/GDPR) | Panel (`/dashboard/compliance`) | Docs note only (21) | Screen 21 + org S6 (NIST honestly N/A) | EXISTS |
| Org profile (full identity + edit + history) | — | Thin editor (screen 24) | Full 11-section page #/26 | EXISTS |
| Team + invites + roles + logins | — | — | Org S3, real | EXISTS |
| Billing + plan + usage + upgrade requests | Tier selector (different pricing!) + ROI | Plan chooser (direct POST) | Plans page + org S7, request-only by design | EXISTS |
| Notifications prefs + profile dropdown | — | — | Topbar dropdowns + org S8 persisted | EXISTS |
| Developer API (keys, webhooks, rate limit, docs) | — | — | Org S9, real | EXISTS |
| Activity + audit + login history | Audit panel + filters | Audit lists (18/22) | Screen 22 + org S10 (tier 403 honest) | EXISTS |
| Danger Zone (export/transfer/delete) | — | — | Org S11, double-confirmed, audit-logged | EXISTS |
| Plans Pro/Pro Max/Pro Ultra | Different tiers (Startup/Growth/Enterprise, Rs L/Cr) | Direct chooser (pro/pro_max/pro_ultra) | Request-only cards, enforced record shown | EXISTS |
| Signup / Login / Session | Dashboard key only | Sign-in + tenant switcher | Sign-in + register + tenant switcher + states | EXISTS |
| Runtime Live sandbox (Call Tool, Kill-Switch toggle, Reset, Board Report) | Panel, `/api/runtime/*` (SIMULATED) | — | Screen 13 sandbox card, all 4 controls (console-views-defense.js) | MIGRATED 2026-12-02 |
| Blast Radius calculator UI | Twin panel button (`POST /api/twin/blast-radius`) | — | Screen 07 card + result panel (console-views-twin.js) | MIGRATED 2026-12-02 |
| Provider Gateway Health panel | Panel (`/dashboard/providers`) | — | Screen 13 card from `/api/provider-health` (console-views-defense.js) | MIGRATED 2026-12-02 |
| 7-Layer Defense panel | Panel (`/dashboard/layers`) | — | Screen 13 stack viz from `/dashboard/layers` (console-views-defense.js + console.css layer-stack) | MIGRATED 2026-12-02 |
| KPIs (protected, threats, risk, uptime) | 4 KPI cards | Screen 01/13 KPIs | Uptime KPI + per-provider detail card, screen 01 (console-views-command.js) | MIGRATED 2026-12-02 |
| Attacks Blocked Trend chart | Panel | — | Live Activity graph | EXISTS |
| Agent Risk + Trust table | Panel | — | Screen 19 + command trust table | EXISTS |
| Live Incident Feed | SSE panel | Screen 03/14 lists | Screens 03/14 | EXISTS |
| Agent detail drawer | Drawer | — | Drawers on every table | EXISTS |
| Twin refresh/analyze/simulate buttons | Twin panel | Screen 07/10 buttons | Screens 05–10 (analyze + sim + blast calculator) | EXISTS |
| Defense correlate button | Defense panel | Correlate lists (04/17/20) | Intel screens (auto + manual) | EXISTS |
| ROI calculator + Startup/Growth/Enterprise pricing | Enterprise panel | — | Deliberately absent (gov.js:120: no invented ROI advice) | NOT NEEDED |
| Continuous Monitoring table (per-twin scans/trend/alerts) | Enterprise panel | — | Screen 02 table from `/api/threat-map`; localStorage trend deliberately dropped | MIGRATED 2026-12-02 |
| Framework Health + Enterprise Checklist | Enterprise panel (upgrade-gated) | — | Screen 08 health from registry + synced tags; sales checklist dropped (NOT NEEDED) | MIGRATED 2026-12-02 |
| Layout lock/reset, drag/resize/collapse panels | All panels | — | Fixed layout; sidebar collapse only | NOT NEEDED |
| Framework filter + Enterprise upgrade badges | Agents toolbar | — | Upgrade cards instead | EXISTS |
| Threat Lab deep link from console | — | — | Fixed to `/dashboard/threat-lab` (console-views-redteam.js:59), route verified 200 | MIGRATED 2026-12-02 |

## 3. Migration list (MISSING → where in the new console)

Each line: what to migrate and where. Nothing deleted in this step.

1. Provider Settings modal (LLM provider/model/key + Test Connection) → new card on screen 24 Enterprise Administration (backend `settings_api.py` already exists). **MIGRATED 2026-12-02** (card + drawer, tests/test_console_parity_migration.py::test_migration_1_*).
2. Runtime Live sandbox (Call Tool + Kill-Switch TOGGLE + Reset + Board Report) → ~~screen 10 (toggle) + screen 13 (call sandbox)~~ **all four on screen 13 Defense Command**: kill/reset/stats share one twin_id+consent context, so splitting the toggle to screen 10 would orphan it; backend `/api/runtime/*` already exists. **MIGRATED 2026-12-02**.
3. Blast Radius button → screen 07 Attack Path Explorer; backend `POST /api/twin/blast-radius` already exists. **MIGRATED 2026-12-02**.
4. Provider Gateway Health panel → screen 13 Defense Command; backend `GET /api/provider-health` (+ `/dashboard/providers` stats) already exists. **MIGRATED 2026-12-02**.
5. Continuous Monitoring table (per-twin last/next scan, trend, alerts) → screen 02 Security Posture from existing `GET /api/threat-map`; no new endpoint needed; browser-history trend DROPPED (not migrated). **MIGRATED 2026-12-02**.
6. Framework Health + Enterprise Checklist → screen 08 Exposure Management (health from `GET /agents` + synced `GET /api/export/framework-tags`, no browser storage); sales checklist dropped (NOT NEEDED). **MIGRATED 2026-12-02**.
7. Agent registry Connect App form (framework/endpoint/auth fields) → ~~screen 19 via `POST /api/twin/agents`~~ **org profile S4 via `POST /agents`** (the registry endpoint the classic form uses; name/endpoint/auth/key/pack/provider/model + framework tag sync). **MIGRATED 2026-12-02**.
8. Fix console Threat Lab link `/dashboard#/threat-lab` → `/dashboard/threat-lab` (console-views-redteam.js:59). **MIGRATED 2026-12-02** (route verified 200 by test).
9. 7-Layer Defense viz → screen 13 Defense Command; backend `GET /dashboard/layers` already exists (PARTIAL uplift). **MIGRATED 2026-12-02**.
10. Provider-uptime KPI → screen 01 Command Center KPI row + per-provider detail card (data from `GET /api/provider-health`). **MIGRATED 2026-12-02**.

NOT NEEDED (deliberate, do not migrate): ROI calculator + old
Startup/Growth/Enterprise pricing (replaced by Pro plans); layout
drag/resize/lock (fixed console layout); platform direct plan-choose
(console is request-only by design); platform's 24 thin screens (all
superseded by the 26 full console screens).
