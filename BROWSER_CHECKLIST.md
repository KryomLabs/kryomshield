# Browser Pass Checklist — 24-screen console

No browser exists in the build environment, so this pass is owed to a
human with Chrome/Edge/Firefox. Work through every box with DevTools
open (Console + Network tabs). Mobile is explicitly NOT required:
desktop 1920×1080 is the supported surface.

## Setup

- [ ] Start: `.venv\Scripts\python.exe -m uvicorn app.main:app --port 8000`
- [ ] Open `http://127.0.0.1:8000/dashboard/console` (expect `#/command-center`)
- [ ] Open DevTools → Console: record every red error (expect zero)
- [ ] Open DevTools → Network: filter Fetch/XHR, record every non-2xx
      (expect none except documented 401/403s without a session/key)

## Global chrome (check on 3+ screens, then spot-check the rest)

- [ ] Sidebar shows all 24 modules grouped in 6 sections, active item
      highlighted, Collapse shrinks to icon rail on every screen
- [ ] Top bar identical everywhere: Menu, title, search, org, env,
      Alerts bell, avatar
- [ ] `#/command-center` … `#/enterprise-admin` deep links all render
      (paste each hash, no blank screen, no spinner forever)
- [ ] Reload on a deep link re-renders the same screen

## Screen walk (all 24 — mark each: renders / empty-honest / error?)

- [ ] 01 Main Command Center (KPIs, threat map, alerts, trust table)
- [ ] 02 Security Posture (posture %, layers, trend)
- [ ] 03 Live Activity Center (filters + timeline + graph)
- [ ] 04 Risk Intelligence (matrix cells, trend, exposure)
- [ ] 05 Digital Twin Overview (KPIs, by-kind, graph health, drift)
- [ ] 06 Asset Intelligence (search + kind filter + drawer)
- [ ] 07 Attack Path Explorer (Run analysis → paths + chain drawer)
- [ ] 08 Exposure Management (MCP/RAG KPIs, queue)
- [ ] 09 Red Team Command (authorization banner, last audit, history)
- [ ] 10 Attack Simulation Lab (confirm dialog → SIMULATED result)
- [ ] 11 AI Vulnerability Intelligence (severity filter + drawer)
- [ ] 12 Red Team Reports (summary + export links)
- [ ] 13 Defense Command (KPIs, policies, connectors, dry-run)
- [ ] 14 Incident Response (report → open → transition → closed)
- [ ] 15 Autonomous Remediation (propose → request → decide → execute
      → verify → rollback; SoD: second user must approve)
- [ ] 16 Defense Policy Center (rules table + save + invalid-JSON error)
- [ ] 17 Global Threat Intelligence (LOCAL panels + EXTERNAL
      UNAVAILABLE panel — must show zero external indicators)
- [ ] 18 Digital Forensics (investigations + timeline drawer)
- [ ] 19 AI Agent Intelligence (search + both tables)
- [ ] 20 Threat Correlation Center (Run → graph + leads)
- [ ] 21 Compliance Center (mapping-only banner, zero certification
      claims anywhere on the page)
- [ ] 22 Audit & Evidence Vault (search + both panels)
- [ ] 23 Executive Reports (KPIs, trend, outcomes)
- [ ] 24 Enterprise Administration (identity, billing note, health)

## Data-honesty probes (the important part)

- [ ] Fresh DB: every KPI shows `--`/`0`/N/A with a "why" note; no
      invented numbers anywhere (especially 01, 04, 21, 23)
- [ ] 0 agents: console 01 "Protected Agents" KPI reads 0 AND the
      org-profile S4 registry says "No connected apps yet" (same
      `/agents` feed; classic page deleted 2026-12-02)
- [ ] N agents: register 3 apps in org-profile S4, reload console
      01 — KPI reads 3 and matches registry rows; delete one via
      API → KPI drops to 2
- [ ] Settings → save with provider `nope`: error shows the REAL
      backend message from `data.detail` (never "unknown error")
- [ ] Demo mode does not exist in the console: confirm no
      `[SIMULATED - DEMO]` badge outside screen 10's labeled result
- [ ] Screen 10 result carries the SIMULATED badge with scenario,
      target, and stored simulation id
- [ ] Network tab: no request to any external host (no feeds, no CDN,
      no fonts, no analytics). Everything is same-origin.
- [ ] `localStorage`/`sessionStorage` (DevTools → Application): no
      full API keys, no passwords. Session token is tab-scoped with
      expiry (see Gap 3 note in AUDIT_REPORT.md).

## Session flows (need two users for SoD)

- [ ] Register + login on `/dashboard` (enterprise panel), reload
      console: avatar set, org lists the tenant, bell shows real count
- [ ] Tenant screens (05–08, 13–16, 20) load real tenant data
- [ ] Screen 15: requester proposes, DIFFERENT user approves
      (same-user approve must fail 403 with the SoD message)
- [ ] Log out on `/dashboard`, reload console: tenant screens show
      the sign-in requirement, global screens still load

## Sign-off

- [ ] Console errors: ___ (must be 0; paste any found below)
- [ ] Failed fetches: ___ (list each; 401/403 without session is OK)
- [ ] Fake-data sightings: ___ (must be 0; file as P0 if any)
- [ ] Tester: ___ Date: ___ Build: `git rev-parse --short HEAD` ___

## Automated coverage that already exists (no browser needed)

- `tests/test_console_shell.py`: shell serves with all script tags,
  design-system assets serve with correct content types, unknown
  console files 404, every registered console route returns 200, and
  `node --check` passes on all 9 console JS files (skipped only when
  node is absent).
- `tests/test_console_api.py`, `tests/test_intel_feeds.py`: every
  `/api/console/*` response shape, empty-DB honesty, and registry
  behavior the screens depend on.
