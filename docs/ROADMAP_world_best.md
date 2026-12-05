# KryomShield Roadmap — Path to World's Best AI Agent Security Platform

Companion to `docs/AUDIT_problems.md` (all problem IDs refer to it).
Principle: fix trust and access first (Phase A), then depth (Phase B), then moat
(Phase C). No rewrites of working code — every phase extends current modules.

Conventions: **Files** = touch list. **Done when** = observable outcome.

> NOTE (2026-12-01, post Phase-0 router split): `app/main.py` line refs in
> this historical record are pre-split. Map: settings→`app/settings_api.py`,
> scans/reports→`app/scans_api.py`, policies/tiers→`app/policy_api.py`,
> gateway→`app/gateway_api.py`, judge/evidence→`app/judge_api.py`,
> agents→`app/agents_api.py`, dashboard→`app/dashboard_api.py`,
> guards→`app/auth.py`. `app/main.py` is now 462 lines.
**Verify** = exact command or check. Effort: S/M/L per task.

---

## Status — shipped on branch runtime-core

- DONE: Runtime Core (1067) — event + PolicyGate + flight recorder +
  kill-switch with real latency stats.
- DONE: Taint (1106) — TaintTracker + ProvenanceGraph + lineage-aware
  PolicyGate decisions.
- DONE: LangGraph (1133) — LangGraphAdapter over the runtime core,
  simulated execution, dict API without a langgraph install.
- DONE: Evidence (1175) — lineage-cutoff declassification, evidence
  manifest, board report + PDF.
- DONE: API (1194) — `/api/runtime/*` router + dashboard Runtime Live
  panel.
- DONE: MCP Proxy (1219) — ToolProxy registry + MCP JSON-RPC proxy.
- DONE: MCP API + Air-gapped (1251) — `/api/runtime/mcp` router +
  offline ZIP bundle with stdlib-only `verify.py`.
- DONE: Final Packaging (this change) — MCP decisions accounting fix,
  pricing/docs sync, demo evidence script.
- NEXT: CrewAI adapter, OpenAI Agents SDK adapter, continuous
  monitoring SLOs, SOC2 / ISO 42001 evidence mapping.

---

## Phase A — Fix P0 in 1 week (sellable + defensible)

Goal: nothing fake, nothing open, nothing unbounded. A bank can run a trial
without finding an embarrassing hole.

### A1. Auth + throttle the expensive and data-serving routes (P0-1, P0-2) — S
- Tasks: add `Depends(require_api_key)` to Threat Lab run/jobs/result/download,
  `/api/threat-map`, `/dashboard/agent-risk`, dashboard data routes; remove
  `/dashboard/threat-lab/api/*` from `_rate_limit_exempt`; keep static assets public.
- Files: `app/threat_lab_page.py:836-869`, `app/main.py:123-130,820-832`,
  `app/dashboard_web/app.js` (send `X-API-Key` header like feed/agents calls do).
- Done when: `curl` without key gets 401/403 on run, jobs, threat-map, agent-risk;
  dashboard still loads.
- Verify: `pytest tests/test_auth.py tests/tests/test_threat_lab_connect.py -q`
  plus manual: `curl -s -o /dev/null -w "%{http_code}" /dashboard/threat-lab/api/run`
  → 401/405-with-auth, and authed POST → 202.

### A2. Bound jobs + clean temp run dirs (P0-2) — S
- Tasks: cap `_JOBS` (e.g. 50, LRU evict), per-job TTL (e.g. 2h) with lazy eviction,
  delete `RUNS_BASE_DIR/<job>` on eviction; guard concurrent Full Audits (e.g. max 2,
  429 beyond).
- Files: `app/threat_lab_page.py:62,659-753`.
- Done when: 100 quick runs leave ≤50 jobs and no orphan temp dirs; 3 concurrent
  full audits → third gets 429 + `Retry-After`.
- Verify: new test `tests/tests/test_threat_lab_jobs_bounds.py` (fill 60 jobs, assert
  eviction + dir cleanup); `pytest -q` green.

### A3. Demo-mode gate for simulated threats (P0-3) — S
- Tasks: `simulateLiveThreat` runs only when explicit Demo Mode is on (URL flag +
  visible banner + "SIMULATED" row styling); default feed = real `/gateway/logs`
  only; map markers only from `/api/threat-map` unless demo mode.
- Files: `app/dashboard_web/app.js:727-773,1582-1597`, `index.html` (toggle +
  banner), `style.css`, `tests/tests/test_dashboard_link_design.py` (assert default
  off Dom-wise: no timer side effects without the flag).
- Done when: fresh load shows zero incidents without backend rows; DevTools shows no
  phantom feed rows.
- Verify: new assertions in link-design tests + manual hard-refresh check.

### A4. Ship the 432: runnable expanded audits (P0-4) — M
- Tasks: `mode="expanded"` in run API using `load_expanded_full()`; UI third button
  with honest runtime estimate; cap + stream progress (`done` counter actually
  increments — today it jumps 0→total); memory/time-box a 505 run.
- Files: `app/threat_lab_page.py:46-52,720-758`, `agentshield/threat_lab/registry.py`,
  `app/dashboard_web/app.js:1448+` (run wiring), new test file for expanded run.
- Done when: Full UI offers Quick(5)/Standard(73)/Expanded(505); a 505 audit
  completes and its report renders.
- Verify: `pytest tests/tests/test_threat_lab_expanded.py -q` + timed expanded run
  logged in the test output; manual Threat Lab run.

### A5. De-theater compliance output (P0-5) — M
- Tasks: rename dashboard widgets to "Evidence coverage"; each % links to the exact
  check definition; GDPR widget becomes "leak-marker screen" with methodology note;
  remove framework names from any widget that is not control-mapped.
- Files: `app/main.py:870-939`, `app/dashboard_web/{index.html,app.js}`,
  `tests/test_kryomshield.py` (update compliance expectations honestly).
- Done when: no SOC2/ISO/GDPR % is displayed without its definition one click away;
  framework names appear only on real mappings.
- Verify: `pytest tests/test_kryomshield.py tests/test_dashboard_bugfix.py -q`.

### A6. Agent adapter config for Connect App (P0-6) — M
- Tasks: per-agent adapter: custom health/chat paths, method, headers, JSONPath
  request/response mapping, timeout override; keep current contract as `default`
  preset; surface mapping errors in Test Connection output.
- Files: `app/agents/{registry.py,connector.py}`, `app/main.py` agent routes,
  `app/dashboard_web/*` connect modal, `tests/test_connect_app.py`.
- Done when: a non-`/chat` agent (e.g. `POST /v1/assist` with nested reply JSON)
  connects, tests green, and scans end-to-end in tests via MockTransport.
- Verify: `pytest tests/test_connect_app.py -q` + docs example in `docs/connect.md`.

### A7. Baseline depth + honest API description (P0-7) — S+M
- Tasks: (S) rewrite FastAPI description to describe mock + provider + connected-agent
  paths; label dashboard KPIs with their source. (M) grow AS-001..005 with families
  that don't need Threat Lab (auth-header leak, oversized-input, retry/storm,
  encoding smuggles) against `MockAgent` extensions.
- Files: `app/main.py:142-150`, `app/engine/{attacks.py,targets.py}`,
  `app/dashboard_web/app.js` captions.
- Done when: baseline suite ≥12 scenarios, all green on MockAgent, documented.
- Verify: `pytest tests/test_api.py tests/test_engine* -q` (new scenario tests).

Phase A exit bar: full `pytest -q` green; unauthenticated curl matrix all 401/403
except static assets + `/health`; demo-mode default off; 505-audit runs; no
framework % without methodology. Estimated: 1 week, 1–2 engineers.

---

## Phase B — Most advanced in 1 month (real depth)

Goal: test real systems, prove fixes for real, harden the platform itself.

### B1. Consent-scoped live-target adapter for Threat Lab (P1-1) — L
- Tasks: new `LiveTargetAdapter` implementing the twin method protocol over
  connector adapters (A6); destructive classes require dual control + fresh consent
  record; every live run binds `consent_record_id`; twin stays default; live mode
  clearly badged in UI + reports.
- Files: new `agentshield/threat_lab/live_target.py`, `app/agents/connector.py`,
  `agentshield/threat_lab/{runner.py,models.py}` (context extension),
  `app/threat_lab_page.py` (mode select + consent id input), new tests with
  MockTransport live-target.
- Done when: same 5 Quick Demo playbooks execute against a mock-HTTP "live" agent
  with consent binding, and destructive steps refuse without dual approval.
- Verify: new `tests/tests/test_threat_lab_live.py`; audit JSON contains
  `target_kind` + `consent_record_id`.

### B2. Independent re-test loop (P1-2, P1-3) — M
- Tasks: Fix Kit v2 — concrete YAML rule with client tool/agent names, parameterized
  prompt patch, verify command; re-test API accepts client-patched twin config +
  config hash, re-runs FAILs only, attests "client-supplied config <hash>".
- Files: `agentshield/threat_lab/{fixer.py,audit_runner.py,replay.py}`,
  `app/threat_lab_page.py` (retest endpoint), report templates.
- Done when: re-test result distinguishes "hardened-by-auditor" from
  "patched-by-client <hash>"; Fix Kit contains zero placeholder text.
- Verify: `pytest tests/tests/test_threat_lab_impact.py tests/tests/test_threat_lab_replay.py -q`.

### B3. Signed scores + methodology (P1-4) — M
- Tasks: publish `docs/SCORING_METHODOLOGY.md` (weights rationale + calibration set);
  sign certificates (ed25519, key id in repo docs, private key in env/KMS);
  `GET /threat-lab/api/verify` checks signature + config hash.
- Files: `agentshield/threat_lab/scoring.py`, new `agentshield/threat_lab/signing.py`,
  `app/threat_lab_page.py`, new tests.
- Done when: every certificate verifies offline with a documented public key.
- Verify: verify endpoint round-trip test; methodology doc reviewed.

### B4. Impact v2 with assumptions table (P1-5) — M
- Tasks: keep formula as "deterministic core", add per-playbook assumption rows,
  low/base/high bands, sensitivity note (which input moves the number most);
  sector presets (fintech/health/SaaS) as named, versioned tables.
- Files: `agentshield/threat_lab/impact.py`, report renderers, proposal doc update.
- Done when: every Rs figure renders with its assumption table; changing one input
  shows the delta explanation.
- Verify: impact unit tests with bands; sample report inspection.

### B5. Control catalog + real framework links (P1-6) — M
- Tasks: `controls.json` with control IDs per framework (DPDP/RBI/SEBI/EU-AI/NIST/
  SOC2/ISO/GDPR), playbook→control links, evidence pointers per control verdict;
  compliance SME review of the RBI/SEBI/EU rows.
- Files: new `agentshield/threat_lab/controls.json`, `impact.py` mapper,
  `app/reports/compliance.py` (retire generic fallback for covered attacks),
  `app/main.py:870-900` (control-based %).
- Done when: every FAIL links to ≥1 control with evidence excerpt; generic fallback
  only for explicitly-unmapped attacks, labeled as such.
- Verify: mapping completeness test (all 505 playbooks resolve ≥1 control).

### B6. Async execution + scan jobs (P1-7, P1-18) — L
- Tasks: job queue for `/scans` (progress/cancel/idempotency-Key); async provider
  clients with per-scan token/time budgets; worker pool config; keep sync path for
  tests/small scans.
- Files: `app/engine/runner.py`, `app/redteam/adaptive_runner.py`,
  `app/providers/*`, `app/main.py` scan routes, new `app/jobs.py`, tests.
- Done when: 10 concurrent adaptive scans complete with progress + cancel; provider
  stall degrades one job, not the worker.
- Verify: concurrency test (10 jobs, bounded wall time) + cancel test.

### B7. Query hygiene + caching (P1-8) — S
- Tasks: paginate `list_scans` + call sites; rewrite compliance rollup as aggregate
  queries; 30–60s cache on KPI/compliance endpoints with invalidation on scan save.
- Files: `app/database.py:827-836`, `app/main.py:903-939`, gateway cache reuse.
- Done when: dashboard endpoints <200ms at 5k scans (seeded perf test).
- Verify: seeded-scale test asserting query counts + latency budget.

### B8. Real key protection (P1-9) — M
- Tasks: AES-GCM via `cryptography` (or KMS envelope in prod profile); random nonce
  per row; migrate XOR rows on read; secret no longer beside DB by default.
- Files: `app/agents/registry.py:166-243`, `app/settings.py` (.env handling),
  migration + tests incl. wrong-key tamper test.
- Done when: tampered ciphertext fails closed; two identical keys encrypt
  differently; old rows migrate transparently.
- Verify: `pytest tests/test_connect_app.py -q` + new crypto negative tests.

### B9. Platform hardening sprint (P1-10 partial, P1-11) — M
- Tasks: CSP header, origin/CSRF checks on mutating routes, Redis-backed rate limits
  in prod profile, per-key quotas, scoped keys (viewer/operator/admin), DOM-safe
  dashboard rendering (no `innerHTML` with data), CDN SRI pins.
- Files: `app/{security.py,main.py}`, `app/dashboard_web/*`, `docs/SECURITY.md`.
- Done when: security-header test asserts CSP; rate-limit holds across workers;
  `innerHTML` grep clean of interpolations.
- Verify: `pytest tests/test_request_protection.py tests/test_auth.py -q` + header
  assertions.

### B10. First real-execution tests (P1-12 start) — M
- Tasks: headless-browser smoke (serve, load dashboard, run Quick Demo, assert feed
  rows render, zero console errors); nightly provider-contract job (flagged, real
  keys, tiny prompt, cost-capped); gateway latency/load script committed under
  `benchmarks/`.
- Files: new `tests/test_e2e_smoke.py` (flag-gated), `benchmarks/` harness,
  CI workflow update.
- Done when: smoke runs green in CI; nightly provider job reports pass/fail per
  vendor; load script prints p50/p99 for gateway check.
- Verify: CI log links in PR; `benchmarks/README.md` with latest numbers.

### B11. Dashboard pillars v1 (P1-13 start) — M
- Tasks: CSV/PDF export of tables, alert webhooks (threshold on risk/fails), global
  time-range wired to trend + feed queries, server-side pagination + sort on agents/
  feed tables.
- Files: `app/dashboard_web/*`, `app/main.py` (export/alert endpoints),
  `app/database.py` (paged queries).
- Done when: analyst exports any table, sets one webhook alert, and pages the feed
  without full reloads.
- Verify: endpoint + UI-presence tests; manual SOC walkthrough script.

Phase B exit bar: live-target pilot against a consent-bound staging agent; signed
certificates verify; control-mapped compliance; 10-way concurrent scans healthy;
first E2E + load numbers published. Estimated: 1 month, 2–3 engineers.

---

## Phase C — World's best in 3 months (moat)

Goal: capabilities competitors cannot demo. Each item is L unless noted.

### C1. Framework + protocol adapters (P1-15)
LangChain/CrewAI/AutoGen/DSPy harnesses, live MCP server/client testing, OpenAPI-
imported business-API targets. Files: new `agentshield/adapters/*`, connector
extension, adapter conformance tests. Done when: one reference LangChain agent and
one MCP server complete a Standard audit unmodified.

### C2. Coverage families: auth/session, multitenancy, extraction, abuse (P1-15)
New playbook packs (each ≥20 playbooks + detectors): session/auth confusion,
tenant-isolation, model/system-prompt extraction, membership inference, rate/abuse,
multimodal prompt injection. Done when: registry ≥650 with per-pack methodology
notes and all-green pack tests.

### C3. Continuous assessment + drift (P2-4, P2-7)
Scheduled re-audits, baseline diffing, drift alerts, planner memory across runs
(adaptive learns which mutators work per target class). Done when: weekly scheduled
audit diffs a deliberate twin regression and pages the webhook.

### C4. Evidence integrity + forensics (P2-2)
Hash-chained audit log, content-addressed evidence blobs, `verify-bundle` CLI,
forensics timeline export. Done when: tampered evidence fails verification with
the exact event id.

### C5. Enterprise platform (P1-10 finish, P2-3)
Tenancy, SSO/OIDC, per-tenant keys/quotas, Postgres + worker-queue production
profile, backup/restore drills, status page. Done when: two-tenant staging passes
an isolation test suite (no cross-tenant read by construction + test).

### C6. Commercial surface (P2-5, P1-14)
Threat Lab PDF deliverable (C-suite artifact), report scheduling, SARIF/JUnit gate
output, invoice/billing, onboarding wizard, demo video + docs site. Done when: a
trial buyer self-serves connect → audit → PDF → invoice with zero calls.

### C7. Calibration + research moat (P1-4/P1-5 finish)
Public scoring calibration set, incident-grounded loss tables per sector, annual
methodology review with external red-team sign-off. Done when: methodology cited
by at least one external assessment of the platform.

Phase C exit bar: live + twin parity across frameworks, 650+ playbooks, continuous
mode, tamper-evident evidence, multi-tenant production, self-serve commercial
loop. Estimated: 3 months after Phase B, 3–5 engineers + compliance SME.

---

## Suggested build order (dependency-aware)

A1 → A2 → A3 → A5 → A7(S) → A6 → A4 → B7 → B8 → B9 → B2 → B4 → B5 → B3 →
B6 → B1 → B11 → B10 → C6(PDF first) → C1 → C2 → C3 → C4 → C5 → C7.
(Rationale: trust/access → honesty of output → onboarding → depth → scale →
platform → moat. B1 needs A6 + B6; B5 needs B4's assumption discipline; C4 before
C5's multi-tenant evidence.)
