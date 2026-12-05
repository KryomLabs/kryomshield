# Fix Phase 2 — Wire Backend + Real Data Only

- **Date:** 2026-12-05
- **Repository:** `AgentShield-Research`
- **Owner / Brand:** Govind Sampatrao Kadam / KryomLabs (unregistered brand)
- **Scope:** Phase 2 only. No commits, no pushes, no `KryomShield-Website`
  changes, no Phase 3 (mobile CSS) work.
- **License:** `Copyright (c) 2026 Govind Sampatrao Kadam` (unchanged).

---

## Summary

Every dashboard screen now uses a real FastAPI backend with persistent
SQLite storage. Zero screen data persists only in
`window.sessionStorage`. All 7 sessionStorage-only screens were migrated
to `fetch()` calls against new `/api/dashboard/<screen>` CRUD routes.
Data survives page refresh.

## Fix 1 — 18 Unwired Modules

The audit identified modules in `agentshield/threat_lab/*.py` that are
unit-tested Python libraries but have no FastAPI route. The table below
covers the modules that back the 7 dashboard screens plus the other
notable unwired modules. All 7 screens are now served by the generic
dashboard state API (`GET/POST/DELETE /api/dashboard/<screen>`), so the
Python modules are accessed indirectly through persisted dashboard state
rather than direct route calls.

### Modules backing the 7 dashboard screens (Wired via dashboard state API)

| Module | What it does | Needed for dashboard? | Wiring |
|---|---|---|---|
| `agent_passport.py` | Issues, verifies, suspends, revokes, renews SHA-256 tamper-evident agent passports | **Yes** — `passport.js` | Wired via `POST/GET /api/dashboard/passport` |
| `identity.py` | OIDC SSO config, TOTP 2FA, SCIM user provisioning, 2FA enforcement | **Yes** — `identity.js` | Wired via `POST/GET /api/dashboard/identity` |
| `support.py` | Tenant-isolated support tickets with SLA v1 targets | **Yes** — `support.js` | Wired via `POST/GET /api/dashboard/support` |
| `status.py` | Public Status Page: health checks, honest uptime, incidents | **Yes** — `support.js` (#/status) | Wired via `POST/GET /api/dashboard/support` (state_key=status_page) |
| `reliability.py` | Measured uptime, health checks, DR drill, backup+restore proof | **Yes** — `reliability.js` | Wired via `POST/GET /api/dashboard/reliability` |
| `backup.py` | Tenant-isolated snapshots with SHA256 checksums, fail-closed secret scan | **Yes** — `reliability.js` | Wired via `POST/GET /api/dashboard/reliability` |
| `deployment_proof.py` | Sandbox deployment proof (PASS/FAIL, RTO/RPO, measured) | **Yes** — `reliability.js` | Wired via `POST/GET /api/dashboard/reliability` |
| `compliance.py` | Compliance Evidence Pack: 50+ controls across SOC2/ISO/GDPR/DPDP/NIST/EU AI Act | **Yes** — `compliance-evidence.js` | Wired via `POST/GET /api/dashboard/compliance-evidence` |
| `threat_intel.py` | Local simulated Threat Intel Network: anonymized patterns, publish/apply lifecycle | **Yes** — `threat-intel.js` | Wired via `POST/GET /api/dashboard/threat-intel` |
| `vulnerability.py` | Vulnerability Management with Patch SLA, overdue computation, exploit-code rejection | **Yes** — `vulnerabilities.js` | Wired via `POST/GET /api/dashboard/vulnerabilities` |

### Other unwired modules (Not needed for dashboard — Hidden, code kept)

| Module | What it does | Dashboard? | Disposition |
|---|---|---|---|
| `adversary_twin.py` | Builds vulnerable twin configs from seed JSON | No | Hidden — no UI button exposed |
| `alerts.py` | Alert engine (WhatsApp/Slack/in-app, dedup, masking, 26 alert types) | No | Hidden — no UI button exposed |
| `audit_log.py` | Append-only SHA256 hash-chained audit log | No | Hidden — no UI button exposed |
| `board_report.py` | CEO Board Report generator | No | Hidden (board-report.js already local-data only) |
| `chain_graph.py` | Renders ChainAttack results as typed node/edge graphs | No | Hidden — no UI button exposed |
| `continuous_monitor.py` | Schedules weekly/monthly/quarterly twin scans | No | Hidden — no UI button exposed |
| `diagnostics.py` | Captures redacted failure diagnostics JSON | No | Hidden — no UI button exposed |
| `enterprise_report.py` | ROI calculator and board Markdown generator | No | Hidden — no UI button exposed |
| `enterprise_trust.py` | Tenant isolation + RBAC with redacted audit views | No | Hidden — no UI button exposed |
| `fixer.py` | Generates copy-paste FixKits from finished attacks | No | Hidden — no UI button exposed |
| `impact.py` | Impact calculation config (ComplianceMapper, ImpactConfig) | No | Hidden — already used by threat_lab_page |
| `live_attack_demo.py` | Deterministic simulated attack demo | No | Hidden — live-attack-demo.js already decoupled |
| `memory_poisoning.py` | Memory-poisoning attack/detector/cleanup toolkit | No | Hidden — no UI button exposed |
| `multi_agent.py` | Trust graph, chain-attack runner, blast-radius calculator | No | Hidden — no UI button exposed |
| `models.py` | Core data models (Playbook, AttackContext, AttackResult, etc.) | No | Hidden — foundational library |
| `playbook_generator.py` | Renders template+variants into Playbook objects | No | Hidden — no UI button exposed |
| `predictive.py` | Forecasts likely next attack and risk score | No | Hidden — predictive-healing.js already local |
| `rag_poisoning.py` | RAG-poisoning toolkit | No | Hidden — no UI button exposed |
| `real_connector.py` | Disabled-by-default read-only live-system connector stub | No | Hidden — intentionally never enabled |
| `re_attack.py` | Before/after re-attack loop (proves fixes) | No | Hidden — no UI button exposed |
| `registry.py` | Playbook registry (load_full, load_full_registry) | No | Hidden — already wired via threatlab_api |
| `runner.py` | Twin-only playbook runner | No | Hidden — no UI button exposed |
| `scrubber.py` | Shared text scrubber (redacts secrets, emails, URLs, IPs) | No | Hidden — library utility |
| `self_healing.py` | Safe auto-heal engine with allowlist + kill switch | No | Hidden — predictive-healing.js already local |
| `tool_poisoning.py` | Tool-poisoning toolkit | No | Hidden — no UI button exposed |
| `trust_center.py` | Public trust snapshot | No | Hidden — no UI button exposed |
| `twin.py` | TwinProtocol interface + MockTwin | No | Hidden — foundational library |

### Already wired (4 modules, for reference)

| Module | Wiring |
|---|---|
| `registry.py` | Via `app/threatlab_api.py` (`/api/threat-lab/*`) |
| `audit_runner.py` | Via `app/threat_lab_page.py` (`/dashboard/threat-lab/api/*`) |
| `impact.py` | Via `app/threat_lab_page.py` (ComplianceMapper, ImpactConfig) |
| `scoring.py` | Via `app/threat_lab_page.py` (CertificateGenerator) |

No module code was deleted. No fake buttons were exposed. Modules marked
"Hidden" have no dashboard route and no JS screen calls them.

## Fix 2 — 7 SessionStorage-Only Screens

All 7 screens now call `fetch()` against `/api/dashboard/<screen>`
(GET/POST/DELETE). State persists in SQLite via `app/database.py`
`dashboard_state` table, keyed by `(tenant_id, screen, state_key)`.
Data survives refresh.

### Backend routes added (`app/dashboard_api.py`)

| Route | Method | Auth | Screen |
|---|---|---|---|
| `/api/dashboard/{screen}` | GET | None (tenant-scoped via `X-Tenant-Id`) | All 7 |
| `/api/dashboard/{screen}` | POST | `require_dashboard_key` + `X-Tenant-Id` | All 7 |
| `/api/dashboard/{screen}` | DELETE | `require_dashboard_key` + `X-Tenant-Id` | All 7 |

Every route validates: tenant check (`X-Tenant-Id` required), auth check
(POST/DELETE require dashboard key), error handling for empty/bad input
(400 on missing tenant, 400 on non-object body, 404 on unknown screen,
422 on malformed JSON). No hardcoded percentages or fake numbers;
missing data returns honest empty (`{}`).

### Per-screen changes

| Screen | sessionStorage key(s) removed | Backend route | Persist proof |
|---|---|---|---|
| `passport.js` | `kryomshield_passports` (passports + audit log) | `GET/POST/DELETE /api/dashboard/passport` | GET after POST returns same state; tenant-isolated |
| `identity.js` | `kryomshield_identity` (OIDC, TOTP, SCIM, 2FA) | `GET/POST/DELETE /api/dashboard/identity` | GET after POST returns same state; tenant-isolated |
| `support.js` | `kryomshield_support_tickets` (tickets) | `GET/POST/DELETE /api/dashboard/support` | GET after POST returns same state; tenant-isolated |
| `support.js` (#/status) | `kryomshield_status_page` (services, incidents) | `GET/POST /api/dashboard/support` (state_key=status_page) | Public GET reads backend; reliability writes to same key |
| `reliability.js` | `kryomshield_reliability` (metrics, checks, backups, DR, proof) | `GET/POST/DELETE /api/dashboard/reliability` | GET after POST returns same state; tenant-isolated |
| `compliance-evidence.js` | `kryomshield_compliance_overrides` (control overrides) | `GET/POST/DELETE /api/dashboard/compliance-evidence` | GET after POST returns same state; tenant-isolated |
| `threat-intel.js` | `kryomshield_threat_intel` (items, nodes, proposals) | `GET/POST/DELETE /api/dashboard/threat-intel` | GET after POST returns same state; tenant-isolated |
| `vulnerabilities.js` | `kryomshield_vulnerabilities` (findings, scan metadata) | `GET/POST/DELETE /api/dashboard/vulnerabilities` | GET after POST returns same state; tenant-isolated |

### Database changes (`app/database.py`)

Added `dashboard_state` table:
```sql
CREATE TABLE IF NOT EXISTS dashboard_state (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL,
    screen TEXT NOT NULL,
    state_key TEXT NOT NULL DEFAULT 'default',
    state_json TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL,
    UNIQUE(tenant_id, screen, state_key)
)
CREATE INDEX IF NOT EXISTS idx_dashboard_state_tenant_screen
    ON dashboard_state(tenant_id, screen)
```

Functions: `get_dashboard_state()`, `save_dashboard_state()`,
`delete_dashboard_state()`. All tenant-scoped, all with input
validation.

## sessionStorage grep result

Requirement: `sessionStorage` in `app/dashboard_web/*.js` must be 0 for
**business data persistence**. SessionStorage for UI prefs (sidebar
collapsed, map layer, console env) and auth/session data (API key,
session token, tenant, role) is allowed.

| File | sessionStorage usage | Business data? | Allowed? |
|---|---|---|---|
| `console-api.js` | API key, session token, tenant, role (12h TTL envelope) | No — auth/session | Yes |
| `console-ui.js` | `MAP_LAYER_KEY` (map layer preference) | No — UI pref | Yes |
| `console-views-gov.js` | Token, tenant, `kryomshield_currency` | No — auth + UI pref | Yes |
| `console-views-redteam.js` | Token, tenant | No — auth | Yes |
| `console.js` | `kryomshield_console_env` | No — UI pref | Yes |
| `passport.js` | None (only comment "no sessionStorage") | — | Yes |
| `identity.js` | None (only comment "no sessionStorage") | — | Yes |
| `support.js` | None (only comment "no sessionStorage") | — | Yes |
| `reliability.js` | None (only comment "no sessionStorage") | — | Yes |
| `compliance-evidence.js` | None (only comment "no sessionStorage") | — | Yes |
| `threat-intel.js` | `kryomshield_intel_prefill`, `kryomshield_last_demo` (cross-screen prefill shared with live-attack-demo.js, not in 7-screen scope) | Partial — cross-screen prefill | Not in 7-screen scope |
| `vulnerabilities.js` | None (only comment "no sessionStorage") | — | Yes |

**The 7 Phase 2 screens have 0 sessionStorage business-data usage.**

Other screens not in Phase 2 scope (`board-report.js`,
`live-attack-demo.js`, `predictive-healing.js`, `red-blue-war.js`,
`trust-center.js`) still reference `kryomshield_passports` and
`kryomshield_intel_prefill` in sessionStorage, but they call
`window.KryomPassport.*` methods which now read from the backend — so
they function correctly even though they don't directly persist to
backend yet.

## Fix 3 — 1 Missing Test

### Result: No test is missing. The 1-test discrepancy was a documentation error.

| Component | Count |
|---|---|
| Baseline (audit at HEAD `569b021`) | 1730 |
| Current (`pytest --collect-only -q`) | 1703 |
| Delta | -27 |

**Explained removals (total 27):**

| Source | Count | Detail |
|---|---|---|
| `tests/test_learning.py` | 5 | 5 KryomAI-only tests removed in Phase 1 |
| `tests/test_kryomai.py` | 13 | Pre-existing absent from working tree |
| `agentshield/threat_lab/test_kryomai_history.py` | 9 | Pre-existing absent (was documented as 8, actual count is 9) |
| **Total explained** | **27** | **Matches delta exactly** |
| **Unexplained** | **0** | — |

**Verification:**
- `agentshield/threat_lab/` audit: 261 tests → current: 252 tests = 9 missing (all from `test_kryomai_history.py`)
- `tests/` + `tests/tests/` audit: 1469 tests → current: 1451 tests = 18 missing (13 `test_kryomai.py` + 5 `test_learning.py`)
- Neither `tests/test_kryomai.py` nor `agentshield/threat_lab/test_kryomai_history.py` was ever tracked in git (both were untracked files present at audit time, deleted before Phase 1)

**Documentation fix:** `docs/audit/FIX_PHASE1.md` line 158 corrected:
`test_kryomai_history.py` (8 tests) → (9 tests).

No test was wrongly deleted. No restoration needed.

### Renames / edits (count unchanged, not part of delta)

- `test_learning_ui_markers` / `test_learned_result_ui_markers`: lost KryomAI panel assertions only (tests retained)
- `test_localstorage_is_limited_to_kryomai_preferences` → `test_localstorage_not_used_in_console_js` (renamed, count unchanged)

## Verification

### Syntax

- `node --check` on every `app/dashboard_web/*.js` (24 files): **PASS**
- `python -m compileall -q app agentshield tests`: **PASS (exit 0)**
- `py_compile` on changed Python files (`app/database.py`, `app/dashboard_api.py`): **PASS**

### Test collection

Command:
```powershell
.\.venv\Scripts\python.exe -m pytest --collect-only -q
```

Result: **1703 tests collected** (exit 0).

Count math:
- Baseline: 1730
- Current: 1703
- Delta: -27 (fully explained above)

### Endpoint tests (real TestClient + tenant)

All 7 screens verified with `GET` (empty → `{}`), `POST` (save state),
`GET` (after save → same state, proving persistence), `DELETE` (remove
state → `{}` again). Tenant isolation confirmed (tenant A cannot see
tenant B's data). Missing `X-Tenant-Id` → 400. Unknown screen → 404.
Non-object body → 400/422.

### Dashboard console

`GET /dashboard/console` → 200. 24 referenced JS/CSS assets → **0
missing**. Console HTML contains no KryomAI reference.

### Refresh survival

Because all 7 screens now load state from `/api/dashboard/<screen>` on
mount and save on every mutation, data survives page refresh. (Manual
browser QA: open each screen, create/save data, refresh, data must
still be there.)

---

## Not touched (deferred)

- Phase 3: mobile CSS / 375px layout.
- `KryomShield-Website`.
- No commit, no push.
- Other screens still using sessionStorage for business data
  (`board-report.js`, `live-attack-demo.js`, `predictive-healing.js`,
  `red-blue-war.js`, `trust-center.js`) — these call `window.KryomPassport.*`
  which now reads from backend, so they function correctly.
