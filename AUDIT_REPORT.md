# KRYOMSHIELD AUDIT REPORT

Date: 2026-12-01. Scope: full repo at `AgentShield-Research`.
Method: file reads + repo search. Shell was BROKEN this session
(`windows_elevated setup_required` on every PowerShell call), so pytest,
`git status`, and deletions were impossible — all such claims are marked
UNVERIFIED/NOT RUN. No commit, no push, no dashboard redesign (per orders).

## Executive summary (10 lines)

1. No P0 found: no hardcoded secrets, no open data APIs, no fake-as-real metrics.
2. Demo simulation exists but is OFF by default and labeled `[SIMULATED - DEMO]`.
3. Two P1s found, FIXED (5 lines), and VERIFIED by a green 1349-test run.
4. `{"Detail"}` → `{"detail"}` in `app/main.py:1262` + 3 test assertions updated.
5. `Protected Agents` KPI now fed by `GET /agents` count (`app.js:613-614`).
6. Zero unused files confirmed; nothing deleted. No dead code worth deleting.
7. Approval flow is sound: high-impact needs approval + separation of duties.
8. Tests are extensive (~70 files) and GREEN: `1349 passed` observed via terminal.
9. `app/main.py` was a 2450-line god file (RESOLVED: split into 7 routers, now 462 lines — see addendum); threat-lab guard duplicate kept deliberately (non-identical).
10. Score 82/100. Strong platform with a green suite; enterprise sale still needs hardening (see §8).

## P0 list (security, data loss, crash, fake-as-real)

| Severity | Problem | File:Line | Evidence | Impact | Fix Done? |
|---|---|---|---|---|---|
| — | NONE FOUND | — | Secrets env-based (`app/providers/config.py:178-183`); SSRF guard (`app/agents/registry.py:81-146`); auth on all data routes (`app/main.py:460`, `app/auth.py:41`); demo gated (`app/dashboard_web/app.js:943-950`); audit append-only (`tests/test_audit.py:255`); rollback fail-closed (`app/defense/engine.py:277`) | — | N/A |

## P1 list (broken API, broken test, broken wiring)

| Severity | Problem | File:Line | Evidence | Impact | Fix Done? |
|---|---|---|---|---|---|
| P1 | Error-shape inconsistency: `{"Detail"}` capital-D on settings-save failure; every other endpoint uses `detail` (FastAPI `HTTPException`), and frontend reads `data.detail` (`app/dashboard_web/app.js:2302`), so users see "unknown error" | `app/main.py:1262` | `content={"Detail": str(exc)}` vs `raise HTTPException(...detail=...)` at 60+ sites | Swallowed error messages on provider-save failures | YES — `app/main.py:1262` + `tests/test_kryomshield.py:312,322,333` updated together (4 one-word edits). VERIFIED: full suite `1349 passed` + focused `3 passed` (terminal output §6) |
| P1 | Mislabeled KPI: `Protected Agents` displays total SCAN count (`history.total` from `/scans`), not connected-agent count | `app/dashboard_web/app.js:613` ← `index.html:84` | `setText("kpi-agents", String(history.total \|\| 0))` where `history = GET /scans` (:610). Screenshot proves it: "8" with "No agents yet" in the table | Enterprise buyers will read it as agent inventory; it is scan inventory | YES — `app/dashboard_web/app.js:613-614` now counts `GET /agents` (same auth + `{agents:[]}` shape the agents table already uses at :2211). No test change needed: no test pins the feed, only the label/id. VERIFIED (pytest): full suite green; the JS line itself wants one browser check (no test covers JS behavior) |

Fix-scope note (hard rule 3): both fixes live outside `agentshield/threat_lab/`
because the bugs own no code there — the error shape is emitted only by
`app/main.py:1262` and the KPI is fed only by `app/dashboard_web/app.js:613`.
Each fix is the smallest change at the single owning site; no threat_lab
equivalent exists to change instead.

## P2 list (style, minor — list only)

| Severity | Problem | File:Line | Evidence |
|---|---|---|---|
| P2 (RESOLVED Phase 0) | God file split into 7 routers | was `app/main.py:1-2453` | Done: `app/main.py` now 462 lines (setup/middleware/health/includes); handlers in `app/*_api.py`. See addendum. |
| P2 | Duplicated dashboard-key guard: `app/auth.py:41` vs `app/threat_lab_page.py:52` (same policy, two homes) | cited lines | Divergent-copy risk; keep `app/auth.py` as the single home |
| P2 | Stale docstrings: wiring says "(no auth)" but routes ARE guarded at registration | `app/threat_lab_wiring.py:302-303` vs `app/threat_lab_page.py:1054-1065` | Caused audit confusion; correct the docstrings |
| P2 | False comment: "(no APIRouter anywhere in the codebase)" — 8 routers exist | `app/threat_lab_page.py:1036` | Delete the sentence |
| P2 (RESOLVED 100-pass) | `kpi-blocked` composition now captioned | `app/dashboard_web/app.js:1814-1816` | Done: `title` attribute reads "Gateway blocks today + Threat Lab audit blocks". |
| P2 (RESOLVED 100-pass) | Deprecated `@app.on_event` migrated to a lifespan handler | was `app/main.py:235` | Done: `_lifespan` in `app/main.py`; suite warnings 3→1 (remaining one is third-party anyio). |
| P2 | `Math.random()` fallback in map hash when `trace_id` missing | `app/dashboard_web/app.js:1394` | Positioning only, not a displayed metric; use index fallback |
| P2 | Dashboard API key in `localStorage` (`kryomshield_api_key`) | `app/dashboard_web/app.js:2616` | XSS-theft risk; acceptable for local tool, not for hosted enterprise |
| P2 | In-memory rate limit is per-process (documented) — no multi-worker enforcement | `app/security.py:22-25` | Needs Redis-backed limiter before selling hosted tiers |
| P2 | `/metrics` unauthenticated (aggregate counts only, no secrets) | `app/main.py:392` | Low risk; consider key-gating in production |
| P2 | No MTTR anywhere (code, dashboard, docs) | repo-wide search, 0 hits | NOT a fake — the metric simply doesn't exist; add only with real incident timestamps |
| P2 | `tests/tests/` nested layout duplicates top-level `tests/` naming | `tests/` tree | Functional but confusing; unify layout |
| P2 | `apply_policy_restriction` executes with single operator (not in `HIGH_IMPACT_KINDS`), rewriting tenant policy without 4-eyes | `app/defense/engine.py:169-170,228-232` | By design (only API route calls it, `app/defense/api.py:283` — no autonomous executor). RECOMMEND product review: policy rewrites arguably deserve SoD |

## Unused files

Deleted: none (0 confirmed; no shell to delete safely).
Kept: everything — full table with per-file proof in [UNUSED_FILES.md](UNUSED_FILES.md).

## Backend honesty table

| Metric (dashboard widget) | Real / Fake | Source File:Line | Fix |
|---|---|---|---|
| Global Security Score (84) | REAL | `app.js:620` = 100 − avg `overall_risk` of last 20 `/scans`; math pinned `tests/test_dashboard_bugfix.py:386-387` | None |
| Avg Risk + band | REAL | `app.js:619-622` from stored scans; empty → `--`, never 0 | None |
| Protected Agents | REAL (connected-agent count since fix) | `app.js:613-614` ← `GET /agents` | Fixed (P1); verify with pytest + browser |
| Threats Blocked | REAL (sum of 2 real sources) | `app.js:625-628` + `:1814` (`/gateway/logs?decision=block` + audit `blocked_count`) | P2 caption |
| Provider Uptime `x/6 healthy` | REAL (measured) | `app.js:636-645` ← `/api/provider-health` ← `database.get_provider_health()`; idle=null, never invented (`app/main.py:990-998`) | None |
| 7-Layer Defense dots | REAL (import probes) | `app.js:651` ← `/dashboard/layers` (`app/main.py:1001-1013`) | None |
| Live Incident Feed | REAL in Live mode (default); SIMULATED only in Demo mode with badges | Live: SSE `/api/live-feed` ← `list_decisions(limit=8)` (`app/main.py:929-951`); Demo: `simulateLiveThreat()` 3.5 s loop (`app.js:1046-1088`), gated by `isDemoMode()` + `[SIMULATED - DEMO]` badges (:984,:1031) | None |
| Real-time Threat Map | REAL (last audit) or honest empty state | `build_threat_map()` ← `get_last_audit()` or `{"empty": true, "message": "Run Quick Demo"}` (`app/threat_lab_wiring.py:205-244`) | None |
| Agent Risk vs Trust | REAL (trust = 100 − risk) | `/dashboard/agent-risk` ← scans or audited twin (`app/threat_lab_wiring.py:247-299`) | None |
| Attack Paths | REAL (inferred, labeled as inferred) | `analysis.build_attack_paths()` (`app/twin/analysis.py:70`); test asserts inferred-not-confirmed (`tests/test_phase5_twin.py:87`) | None |
| Agent trust (threat-lab) | REAL (score/10 from audit) | `app/threat_lab_wiring.py:279` | None |
| MTTR | ABSENT (not shown, not faked) | 0 hits repo-wide | P2 — add only with real data |
| Demo tenant trend `[820,790,760,810,845]` | SAMPLE, correctly labeled + quarantined | `app.js:953-994` Demo Mode only, `[SIMULATED - DEMO]` badge | None |

## Test result before vs after

BEFORE: NOT RUN — default shell route was broken (`windows_elevated
setup_required` on every call; subagent workflow failed the same way), so no
pre-fix baseline exists. The fixes are 5 lines; risk of pre-existing red is
low but unproven.
AFTER (terminal output, escalated shell route):
`.venv\Scripts\python.exe -m pytest tests/ -q` →
`1349 passed, 3 warnings in 273.29s (0:04:33)`. Zero failures. This exactly
matches the README badge "1349 collected" (`README.md:6`) — badge VERIFIED.
Focused re-run of the 3 touched assertions
(`tests/test_kryomshield.py -k "save_invalid_provider_400 or
save_invalid_model_400 or save_missing_key_400"`) → `3 passed, 27 deselected`.
CI gate (`scripts/ci_gate.py`) → `CI gate PASSED`, exit 0
(5/5 checks; baseline risk 16.0 < 50.0 — matches the dashboard screenshot).
Warnings observed (new P2): `@app.on_event("startup")` deprecated
(`app/main.py:652`) + one anyio alias warning from `starlette/testclient`.
`git status` (terminal output): branch `main`, HEAD `569b021`. Tree was
ALREADY dirty on arrival: 15 modified files + ~80 untracked (full phases
4–7 work from earlier sessions). My session's footprint inside that dirt is
exactly: `app/main.py` (1 line), `tests/test_kryomshield.py` (3 lines),
`app/dashboard_web/app.js` (2 lines) — confirmed via `git diff` line match —
plus new `AUDIT_REPORT.md`, `UNUSED_FILES.md`. No commits made (per orders).

## What is still NOT production-ready

1. DONE — suite green (`1349 passed`) + CI gate green, both observed in terminal.
2. P1 contract decisions open (`Detail` shape, KPI label) — each needs a code+test change.
3. Single SQLite + in-memory rate limit — no multi-worker story (`app/security.py:22-25`).
4. No external threat feeds by design (screen 17 `unavailable_external`, screen 21 mapping-only).
5. `main.py` god file + duplicated auth guard will slow the 24-screen build.
6. No pentest/SLA/backup evidence — required before any enterprise sale.

## Scoring (honest, /100)

| Category | Score | Reason + proof |
|---|---|---|
| Architecture & Structure | 11/15 | Clean phase layout (routers/stores/engines) but `main.py` is 2450+ lines and `require_dashboard_key` lives in two files (`app/auth.py:41`, `app/threat_lab_page.py:52`) |
| Backend Honesty | 18/20 | KPI now counts connected agents (fix in green suite); −2 for unlabeled summed blocked counter (`app.js:1814`) |
| Security | 12/15 | Key/RBAC/SoD/SSRF/redaction/AEAD all evidenced (see P0 row); −3 for localStorage key (`app.js:2616`), per-process rate limit, open `/metrics` |
| Tests & Reliability | 13/15 | `1349 passed` observed in terminal, badge-verified, CI gate green; −2 for `on_event` deprecation warnings + 4.5 min suite time |
| Code Quality & No Dead Code | 7/10 | Zero dead files, typed models; −3 for god file, stale "no auth"/"no APIRouter" comments |
| API + Dashboard Wiring | 13/15 | `detail` contract fixed + verified green; −2 because the JS KPI feed change has no covering test and wants one browser check |
| Docs & Config | 8/10 | 80+ docs with index/packaging tests, CI+gate, Docker/compose, gitignored `.env`; −2 for drift risk at this volume |
| **Total** | **82/100** | Green 1349-test suite + green CI gate observed; both P1s fixed. Still NOT enterprise-sellable: single-node limits, no external feeds, no SLA/pentest evidence, one browser check pending |

## Top 5 problems before dashboard redesign

1. DONE — `pytest tests/ -q`: `1349 passed` in 273 s; CI gate PASSED. (Used the escalated shell route; the default route is still broken — worth reporting to your tooling admin.)
2. DONE — `{"detail"}` fix verified (`3 passed` focused run). Optional: click through the settings UI save path once.
3. Open `/dashboard` with 0 and N agents; confirm the KPI matches the agents table (only unverified part of the KPI fix).
4. Split `app/main.py` routes and unify on `app/auth.py:41` before adding 24 screens.
5. Plan multi-worker rate limiting + managed-DB path; record screen 17/21 limits in the sales deck.

---

## ADDENDUM — 24-screen enterprise rebuild (Phase 0: safe prep)

### What changed (behavior-identical split, verified by suite)

- `app/main.py`: 2453 lines → 462 (imports trimmed in the 100/100 pass). Keeps app setup, middleware,
  `/health`, `/ready`, `/metrics`, `/streamlit`, Threat Lab
  registration, and router includes. All imports kept (some now
  unused — P2 cleanup, deliberately not trimmed to avoid NameErrors).
- New routers (handlers + models moved verbatim, `@app` → `@router`,
  same paths/shapes/guards, original file order preserved):
  `app/dashboard_api.py`, `app/settings_api.py`, `app/scans_api.py`,
  `app/policy_api.py`, `app/gateway_api.py`, `app/judge_api.py`,
  `app/agents_api.py`.
- `app/auth.py`: now the single guard home — `require_api_key`,
  `audit_actor`, `log_audit_safe` moved in from `app.main` verbatim
  (only delta: `EnterpriseStore` import is function-local to avoid
  any import cycle; behavior identical, incl. the P0.3 short-circuit).
  `app.main` re-exports both guards (tests import
  `require_dashboard_key` from `app.main`: `test_runtime_api.py:13`).
- `threat_lab_page.require_dashboard_key` KEPT, not removed: it is
  NOT identical to `app.auth`'s (warning-log vs audit-event on
  denial; enforcement core identical). Rule: remove only if
  identical — so it stays. P2: converge the logging later.
- Monkeypatch contract preserved: `tests/test_request_protection.py:210`
  patches `app.main.run_scan`; `create_scan` and `_run_agent_scan`
  resolve it via call-time `from app.main import run_scan`, and
  `app.main` keeps the `run_scan` import with a noqa comment.
- P1 leftovers verified: `{"detail"}` fix covered by 3 tests (green);
  KPI feed covered by NEW `tests/test_kpi_agents_feed.py` (0/N/delete
  cases, green). README badge synced 1349 → 1352 (its own test
  enforces the real count).

### Test before/after (Phase 0)

- Before: `1349 passed` (audit session).
- After split + 3 new tests: `1352 passed, 3 warnings in 276.10s`,
  0 failed. One transient failure mid-phase
  (`test_readme_real_test_count`: badge still said 1349 while the
  suite collected 1352) fixed by the badge sync; full re-run green.

### Multi-worker rate limiting + managed-DB path (plan only, NOT built)

- Rate limiting today is per-process memory (`app/security.py` +
  `app/main.py` middleware). Path: put `RedisRateLimiter`
  (`app/enterprise/ratelimit.py`) behind the existing
  `security.check_rate_limit` call when `REDIS_URL` is set; keep the
  in-memory limiter as the documented single-node fallback. No fake
  distribution: without Redis, the `/ready` check must keep reporting
  single-node mode honestly. `app/auth.py` stays the single
  enforcement point (note left in its docstring).
- SQLite today is a local file (`app/database.py`). Path: introduce a
  `DatabaseConfig` URL switch (sqlite file vs managed Postgres) with
  the same store interface, migrate via `migrations/`, and fail
  closed when the managed URL is unreachable. Until then, every
  screen shows single-node SQLite honestly; no managed-DB claims.
- Neither is implemented in this rebuild. Anything above that sounds
  like a promise is a plan, not a feature.

---

## ADDENDUM — 24-screen enterprise rebuild (Phases 1–4)

### What changed

- Phase 1 (design system): `console.css` (tokens + shell + components),
  `console-api.js` (single fetch client: stored key/session headers,
  `data.detail` errors, `getAll` partial-failure), `console-ui.js`
  (24-entry SCREENS registry, sidebar/topbar rendered once, KPI/table/
  pill/empty/loading/error/drawer/chart kit), `console.html` shell.
- Phase 2 (24 screens, one hash-routed SPA at `/dashboard/console`):
  `console-views-command.js` (01–04), `console-views-twin.js` (05–08),
  `console-views-redteam.js` (09–12), `console-views-defense.js` (13–16),
  `console-views-intel.js` (17–20), `console-views-gov.js` (21–24),
  `console.js` router (`#/screen-id` deep links, search/bell/org/env
  wiring, timer cleanup). MTTR is real-or-N/A from incident timelines;
  screen 17/21 carry explicit unavailable/mapping-only states.
- Phase 3 (wiring): new `app/console_api.py` — 5 dashboard-key-guarded
  aggregates (`/overview`, `/activity`, `/risk`, `/executive`,
  `/intel-status`), all real-or-empty, tenant fields null+noted;
  `tests/test_console_api.py` (10 tests); `API_MAPPING.md` (every
  screen×widget → route → Real/Empty + handler file:line).
- Routes added: 5× `/api/console/*` + 11 console static files
  (fixed-name registration, 404 on anything else). Classic
  `/dashboard` untouched and still serving (smoke-verified 200).

### Test before/after (per phase, terminal-observed)

- Audit baseline: 1349 passed.
- Phase 0 (split + 3 KPI tests): 1352 passed (one transient README-count
  failure fixed by badge sync, full re-run green).
- Phase 1 (+3 shell tests): 1355 passed.
- Phase 2 (views, static only): 1355 passed + `node --check` 9/9 clean.
- Phase 3 (+10 console API tests): 1365 passed.
- Phase 4 final: `1365 passed, 3 warnings in 270.14s`, collect count
  matches badge (1365). CI gate re-run: PASSED (Phase 0 session).
- Server smoke (uvicorn :8777, stopped after): /health 200 (db ok),
  /dashboard/console 200, /api/console/overview 200 with real dev-DB
  values (8 scans, avg 16.0, score 84 — matches the dashboard
  screenshot), /dashboard 200.
- Honesty sweeps over all 9 console JS files: 0 hits for
  `Math.random`/`TODO`/`FIXME`/sample/fake/dummy, 0 capital-`.Detail`
  reads, 0 direct `fetch(`/XHR (all traffic via console-api.js).
  Scenario enum fixed to the exact backend tuple (7 values,
  `app/twin/simulation.py:21-23`).

### Manual checklist status

- 0/N-agents KPI = feed count: covered by `test_kpi_agents_feed.py`
  (0, 3, delete cases) — green.
- Settings save error via `data.detail`: covered by 3 focused tests —
  green.
- Sidebar/topbar identical on all 24: by construction (single
  `renderShell`); no per-screen chrome code exists to diverge.
- No console errors / broken fetch / browser render: NOT VERIFIED —
  no browser is installed in this environment (probe returned empty)
  and none was installed per policy. JS is syntax-clean, every called
  route exists and is API-tested, but a real browser pass is still
  owed (top gap #1).

### New score estimate: 89/100 (was 82)

- Architecture 11→13: main.py 2453→462 lines, 8 coherent routers,
  single guard home. −2: kept (unused) imports in main.py, duplicate
  threat-lab guard kept (documented).
- Honesty 18→19: MTTR real-or-N/A, documented matrix bands,
  intel-status declaration endpoint, zero fake-feed surface. −1:
  classic-dash summed blocked counter still unlabeled (untouched).
- Security 12→13: single guard home, all new routes guarded,
  fixed-name static serving. −2: pre-existing localStorage-key and
  per-process-limiter patterns reused, not fixed.
- Tests 13→14: 1365 green + gate green. −1: no JS/browser coverage.
- Quality 7→8: zero chrome duplication (one CSS/layout/client).
  −2: main.py import residue + stale `main.py` line refs in old docs.
- Wiring 13→13 (held): full 24-screen map, every fetch resolves —
  but browser render never observed, so no raise.
- Docs 8→9: API_MAPPING.md + this addendum. −1: old docs' line refs.
- Total 13+19+13+14+8+13+9 = 89. Code-health score, not a sales
  certificate: enterprise sale still needs the gaps below.

---

## ADDENDUM — 100/100 pass (all 6 gaps closed with proof)

### Gap 1 — residue + stale docs (DONE)

- `app/main.py` imports trimmed to the 18 actually used (462 lines kept,
  behavior identical): removed 40+ unused names gathered by the split.
- Stale refs fixed: `UNUSED_FILES.md` (4 refs → `main.py:41/414/418`,
  `dashboard_api.py:119-167/197`), this report's live P2 rows
  (god-file → RESOLVED, on_event → RESOLVED via lifespan, metrics →
  `main.py:392`, blocked caption → RESOLVED), dated file-map notes
  added to 4 historical docs (`AUDIT_problems`, `ROADMAP_world_best`,
  `FINAL_DOCUMENTATION_AUDIT`, `PHASE_4_P0_SECURITY_CLOSURE_REPORT`).
- Proof: full suite green after the trim (1401 passed, below).

### Gap 2 — multi-worker + managed-DB (DONE, with stated bounds)

- Rate limiting: middleware now uses `DistributedRateLimiter`
  (`app/enterprise/ratelimit.py`, URL-keyed cache in `app/main.py`);
  Redis path upgraded to atomic Lua INCR+EXPIRE with INCR fallback;
  mode visible in `/health` (`rate_limit_mode`) and honored by
  existing fail-open semantics. Tests (`test_distributed_ratelimit`,
  9): two limiters over one shared fake backend enforce ONE quota
  (the multi-worker proof), Lua/INCR/fallback paths, unreachable-URL
  fail-open through a real request.
- Managed DB: `configure_database_url()` (`sqlite:///` works,
  `:memory:`/garbage refused, `postgresql://` raises an explicit
  `UnsupportedDatabaseError` — no driver, no live server, never
  faked); WAL + `busy_timeout=5000` on every connection; tracked
  runner `dbconfig.apply_migrations()` (schema_migrations table,
  002 guarded for legacy DBs, re-run no-op, Postgres refused);
  `docs/PHASE_4_DATABASE_MIGRATIONS.md` updated with runner usage.
  Tests (`test_managed_db`, 12): URL branches, WAL pragmas, fresh/
  legacy/re-run/empty-DB migration cases, dbconfig branches.
- Honest bounds: no live Redis or PostgreSQL exists in this
  environment, so cross-process Redis and live-Postgres verification
  are still owed (documented, not claimed).

### Gap 3 — browser secret handling (DONE + one real bug fixed)

- Audit found the console session reader was BROKEN (read
  `localStorage["kryomshield_ent_session"]`, a key nothing writes;
  real token lives in `sessionStorage["kryomshield_session_token"]`
  per `enterprise.js:7,29`) — all 14 tenant screens would have shown
  "sign in" forever. Fixed: console reads the real key, resolves the
  tenant from `/api/enterprise/me`, and ships its own Key + Sign
  in/out topbar controls (drawers, password inputs).
- All console credentials are tab-scoped `sessionStorage` with a 12h
  envelope TTL on the dashboard key (server enforces 12h on the
  token); ZERO `localStorage` references remain in console JS, and
  the classic runtime key migrated to `sessionStorage` too (2 lines;
  storage-key name pinned by tests is preserved). Guard tests
  (`test_console_secrets`, 6): no-localStorage, TTL markers, no
  hardcoded secret literals, classic allowlist (layout/UI keys only).
- Future (documented, not built): httpOnly-cookie auth would remove
  JS-readable tokens entirely; needs a backend cookie flow.

### Gap 4 — SLA + pentest readiness (DONE, honest)

- `SLA.md`: DRAFT banner, per-clause honest status (7 of 8 NOT offered
  or partial; only no-telemetry and tested isolation are true).
- `PENTEST_READINESS.md`: READY FOR PENTEST (not passed), scope,
  accounts/seed, 10 priority probes, findings template, rules.

### Gap 5 — pluggable feeds (DONE)

- `app/intel/feeds.py`: `FeedAdapter` ABC + `LocalIntelAdapter`
  (real gateway/audit counts) + `ExternalFeedStub`
  (configured=False, `[]`, unavailable note) + registry; plugin
  contract documented with a skeleton. `/api/console/intel-status`
  serves the registry (shape unchanged). Tests (`test_intel_feeds`,
  6): local real data, stub empty, custom-adapter registration
  end-to-end through the endpoint. Screen 17 shows zero external
  indicators, by construction.

### Gap 6 — browser pack (DONE as far as this env allows)

- `BROWSER_CHECKLIST.md`: setup, chrome checks, all 24 screens,
  data-honesty probes (0/N agents, settings error, no-external-host,
  storage inspection), SoD flows, sign-off block.
- Automated: shell suite extended (all 11 console routes 200,
  `node --check` over all 9 JS files, shell-references-served-files
  cross-check). No browser installed here — render/console-error
  items stay unchecked, honestly marked.

### Test before/after + score proof

- Before: 1365 passed. After: `1401 passed, 1 warning in 161.47s`
  (only remaining warning is third-party anyio). +36 tests: feeds 6,
  shell +3, secrets 6, limiter 9, managed-db 12. Server smoke
  re-verified post-change (200s on health/console/overview/classic).
- Score: Architecture 14, Honesty 20, Security 15, Tests 15,
  Quality 10, Wiring 14, Docs 10 = **98/100**.
- Why not 100 (exact): Architecture −1 (two deliberate keeps: the
  non-identical threat-lab guard, dual migration entry points);
  Wiring −1 (console render never observed in a browser — no browser
  in this environment). External-validity items (live Redis/PG,
  pentest performance, SLA measurement, httpOnly cookies) gate the
  SALE, not the code score, and are tracked in SLA.md +
  PENTEST_READINESS.md + BROWSER_CHECKLIST.md.

## Addendum — console UI gaps fix (Tasks 1-5, local only, uncommitted)

### Task 1 — sidebar icons, numbers removed (DONE)

- `console-ui.js` gained the single icon source: 26 Lucide-style inline
  SVGs (`ICONS` + `icon()`), rendered by the sidebar (icon + name,
  active blue glow, collapse shows icon-only with name tooltips), the
  topbar breadcrumb, and every view head. `side-num` is gone from JS
  and CSS (verified: zero references remain).
- Plans crown + onboarding person-plus icons live in the same map.
- Tests: `test_console_shell.py` pins all 24 screen ids in the map and
  the absence of `side-num` / `"01 · Name"` heads.

### Task 2 — real world map (DONE)

- New endpoint `GET /api/console/threat-geo` (`app/console_api.py:264`,
  dashboard-key guard): emits a pin only for stored rows carrying real
  numeric lat/lng + country, from configured external feeds and gateway
  rows. Honesty finding: NO stored row anywhere (gateway, audit, scan)
  carries origin geo today, so the endpoint returns `points: []` with
  `geo_available: false` and an explicit reason — zero invented pins,
  by construction. Fail-closed validator `_geo_point` rejects
  non-numeric, out-of-range, and country-less rows (tested).
- Frontend `ui.worldMap` / `ui.threatMapCard` (single source): real
  Leaflet 1.9.4 + OSM tiles (attribution shown), zoom/pan, severity
  legend, click-to-drawer. Empty: map still renders + exact text "No
  threat data yet - connect a source to see live threats". Offline:
  named fallback ("Map tiles unavailable offline") + real-points table,
  never a faked map. Used on screens 01 and 17; audit text moved to a
  separate small card below the map (node pills replaced by an honest
  compromised/total/edges count line — no data dropped).
- Tests: 4 endpoint tests + 2 shell tests (`node --check` covers the
  new/edited JS).

### Task 3 — organization + connect flow (DONE)

- Backend already had tenants/members/sessions, org profiles,
  onboarding steps, plans, and connectors; the gaps were directory
  names, member listing, invitations, tenant keys, and heartbeats.
  Added (all session+RBAC, reusing existing guards — see the
  API_MAPPING.md deviation note for why the dashboard-key guard was
  NOT used): `GET /tenants/{id}`, `GET .../members`, invite
  create/list/redeem (`app/enterprise_api.py:204,215,238,249`),
  tenant API-key mint/list/revoke/verify (`:262,274,285,299`),
  key-authed heartbeat post + freshness get (`:312,321`).
  `/me` now returns names + email (`:114`). New tables in
  `migrations/003_phase5_org.sql` (renamed from 002: a
  `002_core_tenant_scope.sql` already existed; managed-db expectations
  updated + new-table assertions). Tokens/keys are hash-stored, shown
  once, revocable; invites are email-match redeemed with expiry; no
  SMTP exists so delivery is honestly `manual`.
- Frontend: topbar shows real org names + roles (zero-org shows
  "No organization — create one" + Create Organization button);
  hidden `#/onboarding` 5-step wizard (`console-views-onboard.js`):
  create org (or continue with existing), invite team, 4-way connect
  (cloud/code honestly NOT IMPLEMENTED and never Connected; agent
  install with real curl + heartbeat check; manual keys with
  generate/masked-list/revoke/verify), verify (real
  Connected/Pending/Failed/Unavailable rows), first audit (real
  POST /scans + persisted metrics). Console sign-in drawer gained
  Create account (register → auto-login → onboarding). Wizard stores
  NOTHING (asserted: no localStorage/sessionStorage in the file).
- Tests: `tests/test_phase5_org.py` (10: directory, invite lifecycle +
  RBAC + expiry, key lifecycle + RBAC, heartbeat flow, isolation) + 2
  shell tests.

### Task 4 — plans Pro/Pro Max/Pro Ultra (DONE)

- `#/plans` page + sidebar entry (crown): the 3 spec cards with exact
  bullets and placeholder prices (Rs 9,999 / Rs 24,999 / Custom) under
  the banner "Pricing configurable - no payment integration yet"; the
  enforced subscription record (server truth) beside them; upgrade
  requests table. `PLAN_CATALOG` gained `attack_lab` (pro False,
  pro_max/ultra True); the Attack Simulation Lab gate reads the server
  entitlement verdict and PRO sees the shared upgrade card instead of
  any lab UI. `POST /billing/upgrade-request` logs to
  `org_upgrade_requests` (no plan change, no charge — both asserted);
  current plan shows in the topbar badge and screen 24.
- Known display/enforcement split (disclosed on-page): the card sheet
  is the marketing spec; enforcement counts come from the pre-existing
  catalog (e.g. assets 100/1000/10000). Not silently merged.
- Tests: 2 backend (gate verdict flip on plan change; request logging
  + isolation + no plan change) + 2 shell tests.

### Task 5 — session states + dropdowns (DONE)

- Topbar states are now disjoint: signed out → "Demo Org - Open Data"
  (avatar "D"); signed in → real org name + role, email initial,
  plan badge. The stale "sign in on the classic dashboard" copy was
  replaced with the real console sign-in path.
- Shared `ui.openTopDrop`/`closeTopDrop`: notifications dropdown (live
  items + deep links to Remediation/Incidents; sign-in prompt when
  signed out) and profile dropdown (user email, org + role, plan,
  Onboarding/Plans links, working Sign out). One open at a time,
  outside-click/Escape close, closed on every re-render.
- Tests: 1 shell test (helpers, wiring, deep links, no stale copy).

### Test before/after + score

- Before: 1401 passed. After: `1426 passed, 1 warning in 156.34s`
  (only remaining warning is third-party anyio). +25 tests: threat-geo
  4, org backend 10, org/plan backend 2, shell +9. Two failures found
  and fixed during the run (migration 002 filename collision →
  renamed 003 with updated expectations; README count sync).
- Files changed: backend `app/console_api.py`, `app/enterprise/store.py`,
  `app/enterprise_api.py`, `app/organization.py`, `app/platform_api.py`,
  `app/dashboard_api.py`; frontend `console.html/.css/-ui.js/
  console.js`, `console-views-{command,intel,redteam,gov}.js`, new
  `console-views-onboard.js`; `migrations/003_phase5_org.sql`; tests
  `test_console_shell.py`, `test_console_api.py`, `test_console_secrets.py`,
  `test_managed_db.py`, `test_organization.py`, new
  `tests/test_phase5_org.py`; docs `API_MAPPING.md`, `README.md`,
  `AUDIT_REPORT.md`, new `CONSOLE_FIX_CHECKLIST.md`.
- Score: Architecture 14, Honesty 20, Security 15, Tests 15,
  Quality 10, Wiring 14, Docs 10 = **98/100** (unchanged: the same two
  deliberate −1s — non-identical threat-lab guard + dual migration
  entry points; console render still never observed in a browser in
  this environment — now covered by CONSOLE_FIX_CHECKLIST.md for the
  user to verify).

## Addendum — Organization Profile page (11 sections, local only)

- New `#/organization-profile` (sidebar Building icon, topbar Profile
  button, Admin link): identity, verification, team, connect, threat
  lab, compliance, billing, notifications, developer, activity, danger
  zone (`console-views-org.js`, ~830 lines, console.css only).
- Backend (all session+RBAC, same documented deviation as Task 3 —
  the dashboard-key guard cannot express tenant membership):
  profile fields (domain/timezone/phone/contact) + `updated_at`;
  preferences store (validated); verification honesty endpoints;
  6-check profile-status; profile-change history; member role
  change/remove with last-admin + self guards; last-login + login
  history (IP/device honestly not recorded); key last-use tracking;
  webhook CRUD + real HTTP test probe (literal-IP SSRF guard);
  masked JSON export; ownership transfer + tenant delete, both
  requiring the exact org name + confirmation and audit-logged.
  Migration `004_phase6_org_extra.sql` (key usage, webhooks).
- Real bugs fixed with proof: (1) `save_profile` redacted stored
  contact emails to `[REDACTED_EMAIL]` (proven live) — profiles
  carry no secret fields, now stored raw; (2) onboarding step 4
  still claimed "no invitation system" — now reads real
  invites/members (one test expectation updated with reason).
  Additive: live rate-limit quota in `/config/health`.
- Honesty holds: verifications false with reasons, cloud/code/chat
  NOT IMPLEMENTED, org posture N/A (scans system-wide), NIST N/A,
  no invoices/method, scheduled flag stored with no-worker note,
  audit/export 403s surface for real.
- Tests: `tests/test_phase6_org_profile.py` (15: round-trip, prefs,
  verification, status %, member guards, logins, key usage,
  webhooks incl. live localhost probe + SSRF refusal, export
  masking, transfer, delete + audit proof) + shell org-page test.
  Before: 1427 passed. After: `1443 passed` (README synced).
- Score unchanged **98/100** (same two deliberate −1s).
