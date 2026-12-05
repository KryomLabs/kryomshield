# KryomShield Gap Audit — Problems List

Date: 2026-11-28. Scope: entire repo (`app/`, `agentshield/`, `tests/`, `docs/`).
Method: every claim below cites code that was read in this session. No invented features.
Counts verified this session: **505 playbook variants in JSON** (60 seed + 432 expanded +
4 memory + 4 RAG + 5 chain, 0 duplicate ids), **943 tests collected**, `benchmarks/` empty
(0 files), zero TODO/FIXME/placeholder markers in code, zero WebSocket/SSE/StreamingResponse
usages, zero playwright/selenium/locust/k6 references.

> NOTE (2026-12-01, post Phase-0 router split): `app/main.py` line refs in
> this historical record are pre-split. Map: settings→`app/settings_api.py`,
> scans/reports→`app/scans_api.py`, policies/tiers→`app/policy_api.py`,
> gateway→`app/gateway_api.py`, judge/evidence→`app/judge_api.py`,
> agents→`app/agents_api.py`, dashboard→`app/dashboard_api.py`,
> guards→`app/auth.py`. `app/main.py` is now 462 lines
> (setup/middleware/health/includes).

Honest baseline first (so the roadmap does not rewrite working code):
- Twin safety contract is real and enforced (`agentshield/threat_lab/runner.py:96-114`
  refuses non-twin runs; consent checklist exists at `docs/audit_checklist.md:6-8`).
- 5 provider integrations are real httpx code (`app/providers/`: openai/anthropic/gemini/
  xai/meta_muse), all key handling masked, secrets gitignored and untracked (verified).
- SQLite layer has real indexes (`app/database.py:219-319`), parameterized UTC
  transactions, gateway log pagination (`app/gateway/store.py:270-298`).
- Client proposal is honest about twin-only scope (`docs/client_proposal_8L.md:96-106`).
- Gateway verdict path, judge bias control, redaction, body limits, security headers
  are implemented, not stubbed.

Priorities: **P0** = must fix now (demo breaks, paid audit blocked, or attacker wins).
**P1** = needed for "most advanced platform". **P2** = nice to have.
Effort: S = Small (hours–1 day), M = Medium (days), L = Large (weeks).

---

## P0 — Must fix now

### P0-1. Threat Lab run/jobs/download endpoints are unauthenticated AND rate-limit exempt
- Files: `app/threat_lab_page.py:659-753` (jobs), `:802-869` (result/download routes),
  `:854-859` (registration without `Depends`), `app/main.py:123-130` (exempt).
- What breaks: anyone with the URL can start CPU-heavy Full Audits in a loop, poll any
  job id, and download any finished audit. No ownership, no key, no throttle.
- Why it matters: a bank's first question is access control. An open,
  expensive-compute endpoint is a finding against KryomShield itself, plus a trivial
  DoS (see P0-2).
- Effort: S (add `Depends(require_api_key)` + remove `/dashboard/threat-lab/api/*`
  from the exempt list).

### P0-2. Dashboard, threat-map, and agent-risk APIs are open; jobs + temp dirs grow unbounded
- Files: `app/main.py:820-832` (`/dashboard`, assets, layers, providers — no auth),
  `app/threat_lab_page.py:854-857` (`/api/threat-map`, `/dashboard/agent-risk` — no auth),
  `app/threat_lab_page.py:659-692` (`_JOBS` in-memory dict, no TTL, no max jobs, full
  audit dicts in RAM), `:62` + `:730` (run dirs under system tempdir, never cleaned).
- What breaks: client scan data is world-readable on the network; repeated audits eat
  RAM (job dicts) and disk (tempdir) until the process/host degrades. No cleanup job
  exists anywhere (verified: no ttl/expire/cleanup in the module).
- Why it matters: data exposure + resource exhaustion are both audit-stoppers.
- Effort: S (auth on data routes) + S (job TTL/eviction + tempdir cleanup on completion).

### P0-3. Live Incident Feed and map markers show SIMULATED threats as live data
- Files: `app/dashboard_web/app.js:727-773` (`simulateLiveThreat` every 3500 ms,
  synthetic prompt-injection/jailbreak/exfil/tool-abuse events),
  `:733` + `:1582-1597` (synthetic items prepended into `#incident-feed`, capped at 8).
- What breaks: the "Live" feed and pulsing map dots are partly fabricated on a timer,
  mixed with real `/gateway/logs` rows with no visual distinction. A technical buyer
  will open DevTools, see no network call behind new incidents, and distrust every
  number on the screen.
- Why it matters: trust is the product. One caught fabrication kills an 8L deal.
- Effort: S (gate simulation behind an explicit "Demo mode" toggle, default off;
  label simulated rows).

### P0-4. Client is sold "500+" but the product runs 73 playbooks
- Files: `agentshield/threat_lab/registry.py:482-542` (73 curated vs 500+ generated),
  `app/threat_lab_page.py:731,741` (Full Audit = `load_full_registry()` = 73),
  `app/threat_lab_page.py:319-322` (UI says "73 playbooks"),
  `agentshield/threat_lab/playbooks_expanded.json` (432 real variants, unreachable).
- What breaks: the 432 expanded playbooks are dead inventory — no UI button, no API
  mode, no audit path executes them. Verified counts: 505 total variants exist;
  Full Audit runs 73; Quick Demo runs 5 (`threat_lab_page.py:46-52`).
- Why it matters: any claim above 73 in a sales conversation is currently
  undeliverable from the product surface.
- Effort: M (add `mode="expanded"` path + UI option + runtime/memory validation of a
  505-playbook audit; tests only ever run 5 expanded playbooks —
  `tests/tests/test_threat_lab_expanded.py:150-156`).

### P0-5. SOC2/ISO/GDPR percentages are evidence-presence heuristics, labeled as compliance
- Files: `app/main.py:870-900` (`_scan_compliance`: SOC2 = has-evidence + static
  mapping tables exist; ISO = evidence + any audit row + any policy row;
  GDPR = evidence + no leak-marker substring), `app/main.py:903-939` (serves the %).
- What breaks: percentages move with mapping-table presence, not with control
  effectiveness. GDPR "pass" is a substring scan over synthetic evidence. A
  compliance officer will treat this as compliance theater.
- Why it matters: mislabeled compliance output is worse than none — legal and
  reputation risk in a bank deal.
- Effort: M (rename to "evidence coverage", or implement per-control evidence
  checks with control IDs and methodology notes).

### P0-6. Connect App only works if the client agent speaks KryomShield's custom /chat contract
- Files: `app/agents/connector.py:59-155` (`GET /health` then `POST /chat`
  `{message:"ping"}`), `:179-260` (`HttpAgent` posts `{message}` per prompt, reads
  `response/text/reply/message/output` + `blocked/action`).
- What breaks: real bank/fintech agents expose business APIs, not `/health` + `/chat`.
  No OpenAPI import, no custom request/response mapping, no mTLS, auth is Bearer-or-
  nothing, single fixed 10s timeout (`connector.py:27`). Onboarding fails on day one
  for any agent that is not built for this contract.
- Why it matters: "Connect App" is the wedge into a client estate. If it only fits
  mock-shaped agents, there is no deployment.
- Effort: M (adapter config: custom paths, method, headers, JSONPath in/out mapping,
  per-agent timeout; keep `/chat` as default).

### P0-7. Dashboard KPIs (non-Threat-Lab path) rest on 5 hardcoded toy scenarios
- Files: `app/engine/attacks.py:5-90` (AS-001..AS-005, fixed prompts),
  `app/engine/targets.py:26-86` (`MockAgent` keyword matcher),
  `app/main.py:142-150` (API description still claims "All scans use the
  deterministic mock agent" — stale vs the real `ProviderAgent`/`HttpAgent` paths).
- What breaks: protected-agents/threats-blocked/avg-risk/compliance all derive from
  five fixed prompts unless the buyer runs Threat Lab. Shallow by default; the API
  description misstates the system to every API consumer.
- Why it matters: the first dashboard impression is "scanner with 5 tests".
- Effort: S (fix description; label baseline vs Threat Lab depth) + M (grow baseline
  suite or route default KPIs through Threat Lab results).

---

## P1 — Needed for most-advanced platform

### P1-1. Threat Lab cannot test a REAL agent — twin/simulation only (biggest capability gap)
- Files: `agentshield/threat_lab/runner.py:28-32` (twin methods only, no HTTP),
  `agentshield/threat_lab/twin.py:52-53` (even "vulnerable" twin is in-memory),
  `agentshield/threat_lab/models.py:187-210` (`target` must be `"twin"`).
- What breaks: all 505 playbooks execute against local doubles. Memory/RAG/tool/peer
  behavior is simulated (`memory_playbooks`/`rag_playbooks` + `RetrievalSimulator`,
  `PoisonDetector`), never observed from the client's stack. Nothing here measures a
  production-shaped system.
- Why it matters: "Red Team Operation + Auditor + Fixer" that never touches the real
  system is an architecture review with extra steps. Every serious competitor
  (prompt-security suites, DAST-style agent testers) executes against a live target.
- Effort: L (consent-scoped live-target adapter behind dual control: replay the same
  playbook steps through `HttpAgent`-style connectors with destructive classes
  gated; keep twin as default).

### P1-2. Re-attack proves the fix on the twin, not on the client's system
- Files: `agentshield/threat_lab/re_attack.py` (before/after on supplied twins),
  `agentshield/threat_lab/audit_runner.py:284-292` (hardened twin = poison stripped
  + prompts prefixed — the "fix" is constructed by the auditor, then the auditor
  grades it), tests assert `all(is_fixed)` (`tests/tests/test_threat_lab_audit.py:96`).
- What breaks: FAIL→PASS is circular by construction: whoever builds the hardened
  twin decides the outcome. No independent verification against patched client code.
- Why it matters: "proof the fix works" does not survive a skeptical CISO review.
- Effort: M (re-test hook: client applies Fix Kit, KryomShield re-runs fails against
  a fresh twin built from client-supplied patched config, with config-hash
  attestation already available via `TwinSnapshot`).

### P1-3. Fix Kit is generic per-category prose, not concrete per-playbook patches
- Files: `agentshield/threat_lab/fixer.py:39-121` (three template dicts keyed by
  category: `_PROMPT_PATCHES`, `_GUARDRAIL_RULES`, `_PERMISSION_FIXES`),
  `:189+` (`FixGenerator` fills the same template per FAIL).
- What breaks: every memory-poisoning FAIL gets the same prompt patch text; no diff,
  no file/line target, no YAML rule with the client's tool names, no test to confirm.
  "Copy-paste ready" overstates it.
- Why it matters: remediation quality is half the 8L value story.
- Effort: M (per-playbook kits: concrete YAML rule with actual tool/agent names from
  the twin config, parameterized prompt patch, plus a one-command verify step).

### P1-4. Score weights, thresholds, and certificate are self-declared, unsigned
- Files: `agentshield/threat_lab/scoring.py:31-49` (WEIGHTS + LEVELS 700/500,
  documented constants with no validation study), `:208+` (`CertificateGenerator`
  JSON/Markdown, self-issued, no signature).
- What breaks: 0–1000 score and "Level 5 Certified" are KryomShield asserting about
  KryomShield. No inter-rater data, no benchmark calibration, no tamper evidence.
- Why it matters: a certificate a vendor prints for itself carries no weight in
  procurement or with regulators.
- Effort: M (publish scoring methodology + calibration set; sign certificates with
  a documented key; add verify endpoint).

### P1-5. Rs loss is arithmetic on 3 inputs, no uncertainty, no empirical grounding
- Files: `agentshield/threat_lab/impact.py:107-194`
  (`avg_refund_value × multiplier`, `× daily volume`, `downtime_cost × hours`).
- What breaks: point ranges with 2-decimal precision imply measurement; they are
  multiplication. No confidence intervals, no incident-data calibration, no
  per-sector loss tables.
- Why it matters: the number the CFO remembers must be defensible. Today it is a
  formula wearing a rupee sign (proposal is honest about this —
  `docs/client_proposal_8L.md:66-67,112-114` — but "most advanced" needs more).
- Effort: M (ranges with stated assumptions + sensitivity table; L for calibrated
  actuarial tables).

### P1-6. Compliance mapping is 12 pointers + static tables; RBI/SEBI/EU thin
- Files: `agentshield/threat_lab/compliance_mapping.json` (6 categories × 2 entries;
  repeated `DPDP/Section 8`, vague clause_ids like `AI-guidance`),
  `app/reports/compliance.py:17-51` (6 OWASP entries, 5 NIST mappings, generic
  `LLM01`/`Map` fallback for every unknown attack).
- What breaks: any attack outside AS-001..005 or the 6 Threat Lab categories gets a
  generic label. No control-level evidence linkage, no DPDP notice/consent/breach
  workflow mapping, no RBI/SEBI clause depth.
- Why it matters: "mapped to DPDP/RBI/SEBI/EU AI Act/NIST" currently means "a JSON
  row names them".
- Effort: M (control catalog with IDs, per-playbook control links, evidence pointers;
  methodology doc reviewed by a compliance SME).

### P1-7. Everything blocking: sync scans, sequential adaptive LLM calls, no queues
- Files: `app/engine/runner.py:596` (`def run_scan`, sync),
  `app/redteam/adaptive_runner.py:111-123` (sequential attempts; each = target +
  judge + attacker provider calls), `app/providers/*_provider.py` (sync httpx,
  30s timeout + retries in `app/providers/base.py:40-109`), no `BackgroundTasks`
  on `/scans` (only Threat Lab uses background jobs).
- What breaks: one adaptive scan against real providers holds a worker for minutes;
  concurrent client scans serialize; provider outage = slow 30s×retry failures
  inline in the request.
- Why it matters: 10 parallel client agents = unusable latency on a single worker.
- Effort: L (job queue + worker pool for scans with progress/cancel; async provider
  clients; per-scan budgets already partially exist via `max_attempts`).

### P1-8. Full-table scan listing + N+1 compliance endpoint
- Files: `app/database.py:827-836` (`list_scans`: `SELECT *` no LIMIT),
  `app/main.py:910-916` + `:878-889` (compliance loops every scan × results +
  evidence + audit queries).
- What breaks: dashboard compliance and KPI endpoints degrade linearly with history;
  at 1000+ scans this is seconds per page load. (Gateway logs are properly capped —
  `app/gateway/store.py:270-298` — scans were missed.)
- Why it matters: the dashboard gets slower the more the client uses the product.
- Effort: S (LIMIT/OFFSET params + aggregate queries; cache compliance rollups).

### P1-9. Agent API keys use homemade XOR "encryption" (deterministic, malleable)
- Files: `app/agents/registry.py:188-243` (SHA-256 keystream XOR, no nonce, same
  plaintext+context = same ciphertext), `:166-185` (secret file beside the DB,
  chmod-600 best-effort with warning fallback).
- What breaks: not AEAD — no integrity, deterministic ciphertext leaks key reuse,
  secret colocated with ciphertext. Anyone exfiltrating the data dir gets both.
- Why it matters: KryomShield stores credentials for client agents. A security
  product with DIY crypto fails vendor review on sight.
- Effort: M (replace with AES-GCM via `cryptography` or OS keyring/KMS envelope;
  migrate existing rows).

### P1-10. Single shared API key; no RBAC, SSO, tenancy, per-key limits
- Files: `app/security.py` (one `X-API-Key`; "No user management or OAuth" —
  `app/security.py:3`), own docs confirm gaps (`docs/SECURITY.md:191`,
  `docs/MASTER_ARCHITECTURE.md:39` "Absent | NOT IMPLEMENTED").
- What breaks: no per-user/per-client keys, no rotation/expiry, no roles (viewer vs
  operator), no tenant isolation — one bank's scans sit beside another's with one
  key between them and the world.
- Why it matters: multi-client operation is impossible to sell or operate safely.
- Effort: L (scoped keys + roles + tenant column + migration; SSO after).

### P1-11. Missing hardening basics: no CSP/CORS/CSRF; in-memory rate limit; static JS strings in innerHTML
- Files: verified absence of CSP/CORS/CSRF middleware (`app/main.py` only sets
  `X-Frame-Options: DENY` at `:409,590`); rate limit is per-process memory with
  optional Redis; `app/dashboard_web/app.js` uses `innerHTML` only with static
  strings (`:434,444,1515…` — low risk today, but any future interpolation of API
  data becomes stored XSS against the analyst).
- What breaks: clickjacking partly covered; script-injection, cross-site, and
  multi-worker rate-limit bypass are not. Dashboard routes are also exempt from
  rate limiting (`app/main.py:123-130`), compounding P0-1.
- Why it matters: "attack the attacker-tool" is the first red-team exercise a bank
  runs on a vendor.
- Effort: S (CSP + CSRF on cookie-less API via origin checks where needed; Redis
  rate-limit default in prod profile) + S (innerHTML → textContent/DOM builders).

### P1-12. 943 tests, zero real execution: no E2E, browser, provider, load, or chaos coverage
- Files: all provider/connector tests use `httpx.MockTransport` + `TestClient` +
  tmp DBs (`tests/test_providers.py:3`, `tests/test_five_providers.py:5`,
  `tests/test_connect_app.py:6`); dashboard tests assert substrings
  (`tests/tests/test_dashboard_*.py`); `benchmarks/` empty (0 files, verified);
  no playwright/selenium/locust/k6 anywhere (verified absence).
- What breaks: the suite proves the code agrees with itself. It cannot catch: real
  provider drift, Leaflet CDN breakage, JS runtime errors, layout regressions,
  slow endpoints, or any failure that only appears with real latency/traffic.
- Why it matters: "943 passing" overstates reliability to buyers and to the team.
- Effort: M (smoke E2E: boot server, run scan, load dashboard in headless browser,
  run Quick Demo; provider contract tests behind a nightly flag) + M (load harness
  for gateway check + scans endpoints).

### P1-13. Dashboard is pretty but not best-in-world: no export/alerts/time-range/filters
- Files: `app/dashboard_web/index.html` (verified: no export/alert/webhook/time-range/
  filter/pagination controls), caps in `app/dashboard_web/app.js:640,1071,1359`
  (40 map nodes), `:733` (8 feed rows), `:1519` (10 agents), `:1579`
  (feed polls `limit=5`), `:2018` (5s polling; no push — no WebSocket/SSE anywhere).
- What breaks vs Wiz/Palo Alto/Datadog: no scheduled reports, no alert rules or
  notifications, no global time picker, no table search/sort/pagination, no
  KPI→evidence drill-down, no multi-workspace views, no audit-view logging.
- Why it matters: SOC buyers compare against these exact bars.
- Effort: M per pillar (start: export + alert webhooks + time-range + server-side
  pagination).

### P1-14. The 8L audit has no PDF deliverable (PDF exists only for 5-scenario scans)
- Files: `app/threat_lab_page.py:813-817` (Threat Lab download allowlist: json/md/
  html only) vs `app/reports/pdf.py` (PDF generator wired to baseline scans only).
- What breaks: the paid deliverable cannot be handed to a board/CISO as the one
  artifact they actually open. HTML export exists but prints poorly and carries no
  signature block.
- Why it matters: deliverable format is part of the 8L promise.
- Effort: M (Threat Lab PDF: cover, score, worst attacks, blast map, impact,
  fixes, compliance, certificate + verify hash).

### P1-15. Attack coverage holes a "world's best" claim cannot survive
- Files: categories fixed at 6 (`agentshield/threat_lab/models.py:32`);
  chain depth is template-driven pairs/triples (`playbooks_expanded.json:441-482`);
  gateway knows 5 tools (`app/gateway/checker.py:44-71`, unknown = baseline 50).
- Missing with no code path: live-LLM red team inside Threat Lab (judge/attacker
  providers exist only in the baseline engine), framework adapters
  (LangChain/CrewAI/AutoGen/MCP-client), live MCP server testing, auth/session and
  multi-tenant isolation tests, multimodal, supply-chain/IaC, model-extraction/
  membership-inference, rate/abuse testing, drift/regression testing across runs.
- Why it matters: each missing family is a competitor's slide.
- Effort: L (prioritize: live-target adapter P1-1 first, then framework adapters +
  auth/session packs).

### P1-16. Two dashboards, one team: Streamlit legacy + dashboard_web split
- Files: `app/dashboard.py` + `app/dashboard_data.py` (Streamlit, pandas/plotly)
  vs `app/dashboard_web/` (static JS); `/streamlit` route (`app/main.py:1913`,
  rate-limit exempt at `:123-130`).
- What breaks: every metric ships twice or drifts; Streamlit pulls heavy deps for a
  surface the product no longer leads with.
- Why it matters: maintenance drag + a second unauthenticated surface.
- Effort: S (deprecate/flag-gate Streamlit) → M (remove + migrate any unique views).

### P1-17. deepseek/kimi/llama selectable but unimplemented; Meta Muse is env-var DIY
- Files: `app/settings.py:36-98` (catalog lists 8 providers; comment at `:37-39`
  admits the rest "report a clear not-implemented error"), `app/providers/` has
  only openai/anthropic/gemini/xai/meta_muse/mock; `tests/test_five_providers.py:
  447-459` (Meta Muse fails without hand-set `META_MUSE_BASE_URL`).
- What breaks: UI offers choices that error at scan time; Meta Muse needs manual
  env surgery per install.
- Why it matters: selectable-but-broken erodes demo confidence.
- Effort: S (hide unimplemented entries until adapters land) + M per provider.

### P1-18. No scan lifecycle: no cancel, no progress stream, no idempotency, no retention
- Files: `/scans` POST is synchronous with no job handle (contrast Threat Lab jobs);
  no `DELETE /scans`, no retention/purge policy in code (only agent delete at
  `app/main.py:1984`); consent is a paper checklist (`docs/audit_checklist.md:6-8`)
  while code checks only boolean flags (`agentshield/threat_lab/runner.py:96-114`).
- What breaks: long scans can't be cancelled or resumed; duplicate submits double
  bill compute; client data has no documented expiry; consent isn't bound to a run
  record.
- Why it matters: enterprise operations basics.
- Effort: M (scan jobs + cancel + idempotency key; retention config + purge
  endpoint; consent-record id on every audit).

---

## P2 — Nice to have (after P0/P1)

- **P2-1. API maturity:** no `/v1` versioning, no OpenAPI security scheme for the key
  (own arch doc flags it — `docs/MASTER_ARCHITECTURE.md:45`), no SARIF/JUnit export
  (`scripts/ci_gate.py` prints PASS/FAIL only). Effort: M.
- **P2-2. Evidence integrity:** SQLite audit log without hash chaining or signatures;
  report tampering is undetectable. Effort: M.
- **P2-3. Postgres/queue profile:** single SQLite writer + sync gateway write per
  check (`app/gateway/store.py:123+`) caps inline-firewall throughput. Effort: L.
- **P2-4. Analytics:** cross-run trends, drift alerts, cost guard, per-asset rollups —
  all PLANNED in master docs, none in code. Effort: L.
- **P2-5. Commercial surface:** no invoice/billing, no report scheduling, no demo
  video referenced in docs, README is Day-1 minimal (`README.md:34-36`). Effort: M.
- **P2-6. Gateway depth:** static risk table + 5 tools (`app/gateway/checker.py:44-71`);
  destructive-SQL/file-path heuristics are substring checks (`:38-41`). Effort: M.
- **P2-7. Adaptive depth:** `max_attempts=5` (`app/redteam/adaptive_runner.py:40`),
  mutator library is string rewrites (`app/redteam/mutator.py`); no planner learning
  across runs. Effort: L.
- **P2-8. Deterministic demo staleness:** Quick Demo always runs the same 5 playbooks
  to the same FAILs/score 310 (`app/threat_lab_page.py:46-52`,
  `tests/tests/test_threat_lab_audit.py:91`). Effort: S (rotate demo subset + label).
- **P2-9. Frontend hardening:** kill remaining `innerHTML`, add CSP nonces, pin/verify
  CDN assets (Leaflet/Chart.js SRI), offline-first audit views. Effort: M.
- **P2-10. Docs drift:** master docs describe a 226-test world and PLANNED systems as
  current (`docs/MASTER_*.md`, `docs/FINAL_*`); README says "Day 1"
  (`README.md:36`). Reconcile or archive. Effort: S.

---

## Top 5 blockers (why not world's best today)

1. **Twin-only Threat Lab (P1-1).** 505 playbooks never touch a real system. The core
   product verb — "we attack your agent" — is currently "we attack our model of
   your agent."
2. **Open + expensive endpoints (P0-1, P0-2).** Unauthenticated audit runs and
   world-readable dashboards fail the first vendor security review.
3. **Simulated "live" feed (P0-3).** Fabricated incidents on a timer destroy the one
   asset a security product cannot buy back: trust.
4. **73-vs-500+ execution gap (P0-4).** The arsenal exists as JSON but the product
   cannot run it.
5. **Self-attested compliance + certificate (P0-5, P1-4).** Heuristic percentages and
   a self-printed certificate will not survive a bank CISO or regulator.
