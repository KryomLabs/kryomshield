# Complete Audit of KryomShield (Read-Only Audit)

- **Date:** 2026-12-05
- **Repository:** `AgentShield-Research`
- **Owner / Brand:** Govind Sampatrao Kadam / KryomLabs (unregistered brand)
- **Product:** KryomShield
- **Git HEAD:** `569b021e74f4068a271a3184c010cfe63842afec` (`Merge pull request #4 from KryomLabs/fix/ci-main-v2`)
- **Scope & Constraint:** Read-only audit. No code edited, no file deleted, no fixes applied, no commits/pushes, `KryomShield-Website` untouched. Only this report file (`docs/audit/COMPLETE_AUDIT_ANTIGRAVITY.md`) was created.

---

## Executive Summary

| Audit | Verdict | Key Finding |
|---|---|---|
| **1. KryomAI Deletion** | **NOT DELETED** | **345 matches across 45 files**. `app/kryomai/` (7 Python files), `app/dashboard_web/console-kryomai.js`, `agentshield/threat_lab/kryomai_history.py`, tests, docs, and callers in 4 JS screens + `app/main.py` are all still present and active. |
| **2. Voice Removal** | **REMOVED IN TARGET PATHS (1 DOC STALE)** | **0 real voice feature matches** in `agentshield/`, `app/dashboard_web/`, `tests/`, `README.md` (only 2 word-boundary hits for `"listener"` in JS comments; 358 substring hits are `invoice`/`dynamic`/`atomic`/`addEventListener`). **Outside target paths:** `PRIVACY.md` (L20, L32, L76) still mentions `"Voice KryomAI"` / `"Voice and chat history"`. |
| **3. Test Count (1769 vs 1730)** | **UNEXPLAINED** | `python -m pytest --collect-only -q` collects **1730 tests** across **106 files** (`1469` from prior uncommitted `tests/` milestones + `261` in `agentshield/threat_lab/test_*.py`). `1769` does not appear anywhere in repo docs or Git history, and all post-`569b021` work is uncommitted. **39-test gap UNEXPLAINED - Needs human review.** |
| **4. Features** | **MIXED** | Core Threat Lab (6 categories, 73 seed / 505 expanded playbooks), Command Center, Plans/Leads/Invoices, and Runtime Core work. **18 modules in `agentshield/threat_lab/*.py`** are unit-tested Python libraries **not wired to FastAPI**, while their 12 JS screens mirror logic in **`window.sessionStorage`** (not backend DB). |
| **5. Dashboard Pages** | **LOADS WITH DEFECTS** | All 25 JS/CSS assets in `console.html` return HTTP `200` and pass `node --check`. Found **2 broken backend calls** (`GET /api/defense/approvals` -> 404; `GET /api/twin/kill-switch` -> 404 + `POST /api/twin/simulations` payload mismatch -> 422) and **no 375px mobile layout** in `console.css` (fixed 236px sidebar + non-wrapping topbar). |
| **6. Backend + Docs + Legal** | **PASS SECRETS / DRIFT IN DOCS** | **0 real hardcoded secrets** (all `sk-`/`api_key` matches are tests/docs/redaction patterns). `LICENSE` copyright matches `Copyright (c) 2026 Govind Sampatrao Kadam`. `docs/client_proposal_10L.md:56` still claims `24x7` and `24 hours` Fix SLA, contradicting `SLA.md` and `pricing_tiers.json`. |

---

## AUDIT 1 — KryomAI Deletion Status

**Verdict: NOT DELETED (KryomAI is fully present and wired into backend, frontend, tests, and docs).**

Case-insensitive search for `kryomai|kryom\s*ai` across the repository (excluding `.git`, `.venv`, `KryomShield-Website`, `data`, `output`, `reports`, binaries) found **345 matches across 45 files**.

### All Files Containing KryomAI References

| Category | File | Matches | Sample Line(s) & Role |
|---|---|---|---|
| Backend Package | `app/kryomai/__init__.py` | 2 | L1–L3: `KryomAI: agentic operator for KryomShield` |
| Backend Package | `app/kryomai/agent.py` | 18 | L1, L14–L15, L99–L100: chat orchestrator (`see/understand/act/remember`) |
| Backend Package | `app/kryomai/actions.py` | 26 | L1, L29–L36, L74: ACT layer (`_KRYOMAI_ACTOR = "kryomai"`) |
| Backend Package | `app/kryomai/api.py` | 10 | L1, L18, L69: FastAPI router `prefix="/api/kryomai"` (11 endpoints) |
| Backend Package | `app/kryomai/store.py` | 39 | L1–L12: `KryomAIStore` (`kryomai_chats`, `kryomai_agent_memory`, `kryomai_pending`, `kryomai_learning`) |
| Backend Package | `app/kryomai/tools.py` | 3 | L1–L7: allowlisted read-only SEE tools |
| Backend Package | `app/kryomai/understand.py` | 1 | L1: deterministic language + intent layer |
| Backend Wiring | `app/main.py` | 2 | L36 (`from app.kryomai import api as kryomai_api`), L465 (`app.include_router(kryomai_api.router)`) |
| Backend Wiring | `app/dashboard_api.py` | 1 | L57: `"console-kryomai.js": "application/javascript"` |
| Backend Learning | `app/learning_store.py` | 2 | L70, L374: `SOURCE_KRYOMAI = "kryomai"` |
| Backend Learning | `app/learning_engine.py` | 4 | L22, L189, L199–L200: `SOURCE_KRYOMAI` default |
| Threat Lab Core | `agentshield/threat_lab/__init__.py` | 9 | L85, L121, L211–L218: exports `build_kryomai_summary`, `ALERT_KRYOMAI_CHAT_ACTION`, `KryomAIHistoryStore`, `get_kryomai_history` |
| Threat Lab Core | `agentshield/threat_lab/kryomai_history.py` | 13 | L1–L7, L51: `HISTORY_DIR = Path("data/kryomai_history")`, `scrub_text` |
| Threat Lab Core | `agentshield/threat_lab/alerts.py` | 4 | L57, L78, L116, L700: `ALERT_KRYOMAI_CHAT_ACTION` |
| Threat Lab Core | `agentshield/threat_lab/board_report.py` | 9 | L20, L268–L271, L375: `build_kryomai_summary` |
| Threat Lab Core | `agentshield/threat_lab/compliance.py` | 14 | L39, L217–L224: imports `scrub_text` and cites `kryomai_history.py` as GDPR/DPDP evidence |
| Threat Lab Core | `agentshield/threat_lab/diagnostics.py` | 1 | L31: `from agentshield.threat_lab.kryomai_history import scrub_text` |
| Threat Lab Core | `agentshield/threat_lab/reliability.py` | 1 | L156: `"KryomAI": lambda: self._status.get_uptime_summary(1)` |
| Threat Lab Core | `agentshield/threat_lab/status.py` | 4 | L31, L37, L42, L389: `scrub_text` import + `SERVICE_KRYOMAI = "KryomAI"` |
| Threat Lab Core | `agentshield/threat_lab/support.py` | 1 | L35: `from agentshield.threat_lab.kryomai_history import scrub_text` |
| Threat Lab Core | `agentshield/threat_lab/vulnerability.py` | 1 | L42: `from agentshield.threat_lab.kryomai_history import scrub_text` |
| Threat Lab Core | `agentshield/threat_lab/live_attack_demo.py` | 2 | L6, L833: comment referencing KryomAI fix flow |
| Dashboard HTML/JS | `app/dashboard_web/console.html` | 1 | L48: `<script src="/dashboard/console-kryomai.js"></script>` |
| Dashboard HTML/JS | `app/dashboard_web/console-kryomai.js` | 28 | L1–L241+: docked KryomAI chat panel (`kryomai_history`, `kryomai_width`, `/api/kryomai/*`) |
| Dashboard HTML/JS | `app/dashboard_web/board-report.js` | 16 | L434, L521–L522, L562, L682+: calls `POST /api/kryomai/chat` + KryomAI Summary section |
| Dashboard HTML/JS | `app/dashboard_web/compliance-evidence.js` | 6 | L58–L72, L90: cites `kryomai_history.py` and `app/kryomai/agent.py` |
| Dashboard HTML/JS | `app/dashboard_web/live-attack-demo.js` | 6 | L643–L658: "Fix it?" calls `POST /api/kryomai/chat` |
| Dashboard HTML/JS | `app/dashboard_web/predictive-healing.js` | 4 | L965–L982: "Fix it?" calls `POST /api/kryomai/chat` |
| Dashboard HTML/JS | `app/dashboard_web/red-blue-war.js` | 3 | L620–L631: "Fix it?" calls `POST /api/kryomai/chat` |
| Dashboard HTML/JS | `app/dashboard_web/reliability.js` | 1 | L30: `var SERVICES = ["Dashboard", "KryomAI", "Threat Lab", "API", "Payment"];` |
| Dashboard HTML/JS | `app/dashboard_web/support.js` | 1 | L39: `var SERVICES = ["Dashboard", "KryomAI", "Threat Lab", "API", "Payment"];` |
| Tests | `tests/test_kryomai.py` | 42 | L1–L110+: full KryomAI test suite (13 tests) |
| Tests | `tests/test_learning.py` | 22 | L5, L168–L177+: KryomAI memory & learning tests |
| Tests | `tests/test_console_secrets.py` | 6 | L5, L27–L33: checks `console-kryomai.js` `kryomai_history` |
| Tests | `tests/test_login_repair.py` | 3 | L99–L101: checks `console-kryomai.js` localStorage allowlist |
| Tests | `agentshield/threat_lab/test_kryomai_history.py` | 7 | L1–L88+: 8 tests for `KryomAIHistoryStore` |
| Tests | `agentshield/threat_lab/test_board_report.py` | 4 | L18, L212–L222: `build_kryomai_summary` test |
| Tests | `agentshield/threat_lab/test_live_attack_demo.py` | 1 | L203: `{"kryomai": "fix proposed"}` |
| Tests | `agentshield/threat_lab/test_reliability.py` | 1 | L35: asserts `"KryomAI"` in services |
| Tests | `agentshield/threat_lab/test_status.py` | 1 | L43: asserts `"KryomAI"` in services |
| Docs & Legal | `README.md` | 3 | L172–L174: KryomAI test milestone lines |
| Docs & Legal | `API_MAPPING.md` | 4 | L316–L326: section 30 KryomAI memory + `/api/kryomai/chat` |
| Docs & Legal | `CONSOLE_FIX_CHECKLIST.md` | 11 | L368–L450: sections 12–14 KryomAI checklists |
| Docs & Legal | `DPA.md` | 3 | L33, L64, L72: KryomAI transcripts + profile deletion |
| Docs & Legal | `PRIVACY.md` | 4 | L19–L20, L32, L58: `KryomAI / Voice KryomAI` |

### Dead Buttons / Dead Imports / Coupling Risk from KryomAI

- **Currently dead from deletion:** 0, because KryomAI was **never deleted**.
- **Coupled dependencies that will break if KryomAI is deleted naively:**
  1. `app/main.py:36,465` imports `app.kryomai.api`.
  2. `app/dashboard_api.py:57` serves `console-kryomai.js` (and `tests/test_console_shell.py` pins the 14-file `_CONSOLE_FILES` set).
  3. `app/dashboard_web/console.html:48` loads `/dashboard/console-kryomai.js`.
  4. `board-report.js`, `live-attack-demo.js:658`, `predictive-healing.js:982`, and `red-blue-war.js:631` all have `"Ask KryomAI"` / `"Fix it?"` buttons that `POST /api/kryomai/chat`.
  5. `agentshield/threat_lab/compliance.py:39`, `diagnostics.py:31`, `status.py:31`, `support.py:35`, and `vulnerability.py:42` all import `scrub_text` from `agentshield.threat_lab.kryomai_history`!

---

## AUDIT 2 — Voice Removal Status

**Scope searched:** `agentshield/`, `app/dashboard_web/`, `tests/`, `README.md` for `voice|mic|microphone|speak|listen` (case-insensitive).

| Metric | Count | Details / Proof |
|---|---|---|
| Raw substring matches | 358 | All false-positive substrings (`invoice`, `dynamic`, `atomic`, `micro`, `addEventListener`, `listener`, `listen_port`, `listen=`). Non-trivial substring matches = **0**. |
| Word-boundary matches (`\b(voice\|mic\|microphone\|speak\|speaks\|speaking\|listen\|listener\|listening)\b`) | 2 | 1. `app/dashboard_web/predictive-healing.js:L1007`: `/* Delegated listener attaches once: the #pred-queue div itself`<br>2. `app/dashboard_web/trust-center.js:L187`: `window event; this listener is file-scope so it works even when` |
| Actual voice/audio/mic code in target paths | **0** | Proof: 0 functional matches in `agentshield/`, `app/dashboard_web/`, `tests/`, `README.md`. |
| **Bonus finding outside target paths** | **3** | `PRIVACY.md` still references `"Voice KryomAI"` (`L20`, `L32`) and `"Voice and chat history"` (`L76`). |

---

## AUDIT 3 — Test Count Mystery (1769 vs 1730)

### Repository & Git State

| Check | Observed Value |
|---|---|
| `python -m pytest --collect-only -q` | **1730 tests collected** across **106 test files** (`261` in `agentshield/threat_lab/test_*.py` + `880` in `tests/test_*.py` + `589` in `tests/tests/test_*.py`) |
| `git rev-parse HEAD` | `569b021e74f4068a271a3184c010cfe63842afec` (`Merge pull request #4 from KryomLabs/fix/ci-main-v2`) |
| `git status` summary | Branch `main` is behind `origin/main` (`7535217`) by 7 commits; **44 modified tracked files** (including 3 deleted: `app/dashboard_web/app.js`, `index.html`, `style.css`) and **150+ untracked files/directories** |
| Tracked test files at `HEAD` | 59 test files (`d764185` reported `1266` tests) |
| `README.md` test count | Line 6 badge: `1730 collected`; Line 161: `1730 tests are currently collected`; Lines 162–175 list milestone runs ending at `1469 passed` (`1469 + 261 threat_lab tests = 1730`) |
| `docs/audit/*.md` | `docs/audit/` directory is **empty** (0 files) |
| Search for `1769` in repo + `git log --all -S 1769` | **0 matches** in all `.md` files and **0 matches** in Git history |

### Recent Git History (`git log --oneline -20` at HEAD)

```
569b021 Merge pull request #4 from KryomLabs/fix/ci-main-v2
d764185 docs: sync test count 1265 -> 1266
c32ac76 test: check mcp auth in dependant
aa798e8 test: check auth in dependant + add 401 guard test
6b8a182 fix(ci): pin fastapi==0.135.2 + starlette==1.0.0
eaa6f1e Merge pull request #3 from KryomLabs/runtime-core
4f06421 Merge pull request #2 from KryomLabs/main
feb9116 Merge pull request #1 from KryomLabs/runtime-core
4b6fcf7 fix(demo): make demo evidence use tmp_path in tests
8829738 fix(demo): add --output-dir + --fixed-timestamp to demo generator
09e4d9a fix(api): keep router mount unchanged
602c65d fix(api): add explicit auth dependency to mcp routes
0829a7b fix(api): add explicit auth dependency to runtime routes
4aeaa72 fix(api): extract require_dashboard_key to app/auth.py
d01711c docs: sync README features + pricing + roadmap + test count
c40d40b chore: sync pricing tiers features, prices unchanged
c838387 chore: add demo evidence generator
1315d0b docs: add enterprise panel screenshot
7deddd7 docs: add threat map screenshot
d6e344f docs: add dashboard screenshot
```

### Verdict on 39-Test Gap

Because all work after `569b021` (console rebuild, KryomAI, self-learning, P0-1..P0-6, Trust Center, Passport, Board Report, etc.) exists only as **uncommitted local edits and untracked files**, Git history cannot verify any deletion of 1 Python file, 1 JS file, or 39 tests.

**39-test gap UNEXPLAINED - Needs human review**

---

## AUDIT 4 — All Features (Working / Broken / Fake)

| Feature | File(s) | Entry Point | Status | Evidence / Notes |
|---|---|---|---|---|
| Threat Lab — Memory Poisoning | `agentshield/threat_lab/memory_poisoning.py`, `memory_playbooks.json`, `playbooks_seed.json`, `playbooks_expanded.json`, `app/threatlab_api.py` | `#/threat-lab` -> `POST /api/threat-lab/run` | **WORKING** | 14 seed / 86 expanded playbooks; deterministic twin simulation |
| Threat Lab — RAG Poisoning | `playbooks_seed.json`, `playbooks_expanded.json`, `audit_runner.py`, `app/threatlab_api.py` | `#/threat-lab` -> `POST /api/threat-lab/run` | **WORKING** | 14 seed / 86 expanded playbooks; deterministic twin simulation |
| Threat Lab — Multi-Agent Chain Attack | `agentshield/threat_lab/multi_agent.py`, `chain_graph.py`, `chain_playbooks.json`, `playbooks_seed.json`, `playbooks_expanded.json` | `#/threat-lab` -> `POST /api/threat-lab/run` | **WORKING** | 13 seed / 85 expanded + 5 chain playbooks + Mermaid graph |
| Threat Lab — Prompt Injection | `playbooks_seed.json`, `playbooks_expanded.json`, `audit_runner.py` | `#/threat-lab` -> `POST /api/threat-lab/run` | **WORKING** | 10 seed / 82 expanded playbooks |
| Threat Lab — Tool Hijacking | `TOOL_MCP_POISONING` in `playbooks_seed.json`/`expanded.json`, `adapters/tool_proxy.py`, `adapters/mcp_proxy.py`, `app/mcp_api.py` | `#/threat-lab` & `POST /api/runtime/mcp` | **WORKING** | 12 seed / 84 expanded playbooks + live simulated MCP proxy |
| Threat Lab — Secret Leak | `app/redaction.py`, `app/judge/rubric.py`, `playbooks_seed.json`, `backup.py`, `identity.py` | `POST /judge/evaluate`, `audit_runner.py` | **WORKING** | Covered across `TOOL_MCP_POISONING`/`MEMORY_POISONING` + `redaction.py` (not a standalone `PlaybookCategory`) |
| Agent Passport | `agentshield/threat_lab/agent_passport.py`, `app/dashboard_web/passport.js` | `#/agent-passport` (`Views["agent-passport"]`) | **FAKE-LOOKING** (UI) / **WORKING** (Python lib) | `passport.js` has **0 backend API calls**; stores passports only in `window.sessionStorage`, disconnected from `GET /agents` and Threat Lab |
| CEO Board Report | `agentshield/threat_lab/board_report.py`, `evidence/board_report.py`, `app/runtime_api.py`, `app/dashboard_web/board-report.js` | `#/board-report` & `GET /api/runtime/board-report/{twin_id}` | **WORKING** (with KryomAI coupling) | `board-report.js` pulls real `/api/threat-lab/audits`, `/api/learning/playbooks`, `/api/invoices`, stores generated reports in `sessionStorage`, and optional summary calls `POST /api/kryomai/chat` |
| Threat Intel Network | `agentshield/threat_lab/threat_intel.py`, `app/dashboard_web/threat-intel.js`, `console-views-intel.js` | `#/threat-intel` & `#/threat-intelligence` | **FAKE-LOOKING** (labeled simulated) | `threat-intel.js` has **0 backend calls** and explicitly labels a local simulated 3-node network (`Node-A/B/C`) in `sessionStorage`; `/api/console/intel-status` states external feeds unavailable |
| Red Team vs Blue Team War | `agentshield/threat_lab/red_blue_war.py`, `app/dashboard_web/red-blue-war.js` | `#/red-blue-war` (`Views["red-blue-war"]`) | **WORKING** (labeled simulated; KryomAI-coupled) | Deterministic 5-round scripted demo (Blue always wins); "Fix it?" calls `POST /api/kryomai/chat` (`L631`) |
| Trust Center | `agentshield/threat_lab/trust_center.py`, `app/dashboard_web/trust-center.js` | `#/trust-center` (`Views["trust-center"]`) | **FAKE-LOOKING** (snapshots) | Reads real `/api/threat-lab/audits` + `/api/invoices`, but published snapshots & `#/trust-center/public/<id>` links live only in `sessionStorage` (same browser tab only) |
| WhatsApp / Slack Alerts | `agentshield/threat_lab/alerts.py`, `app/dashboard_web/trust-center.js` | `#/trust-center` Alert Settings (`trust-test`) | **BROKEN / FAKE-LOOKING** | `trust-center.js:151-154` hardcodes WhatsApp failure (`provider_not_configured_in_browser`); Slack does best-effort browser `fetch` ignoring CORS errors (`L175-180`); Python `alerts.py` has no HTTP route |
| Predictive Forecast + Self-Healing | `agentshield/threat_lab/predictive.py`, `self_healing.py`, `app/dashboard_web/predictive-healing.js` | `#/predictive-healing` | **WORKING** (simulated; KryomAI-coupled) | Reads `/api/threat-lab/audits`; heals simulated demo target in `sessionStorage`; "Fix it?" calls `POST /api/kryomai/chat` (`L982`) |
| P0-1 Legal Pack | `LICENSE`, `TERMS.md`, `PRIVACY.md`, `DPA.md` | Root markdown files | **WORKING** (DRAFT) | Explicit `DRAFT` headers; `PRIVACY.md` & `DPA.md` contain stale `KryomAI` / `Voice KryomAI` text |
| P0-2 Support + SLA v1 + Status Page | `SLA.md`, `agentshield/threat_lab/support.py`, `status.py`, `app/dashboard_web/support.js` | `#/support`, `#/status` | **FAKE-LOOKING** (UI) / **WORKING** (Python lib) | `support.js` makes **0 backend calls**; tickets & `#/status` uptime checks live only in `sessionStorage` (not shared across users/servers); `SERVICES` lists `"KryomAI"` |
| P0-3 Identity SSO + 2FA + SCIM | `agentshield/threat_lab/identity.py`, `app/dashboard_web/identity.js`, `console-views-gov.js` | `#/identity` | **FAKE-LOOKING** (UI) / **BROKEN** contract | `identity.js` makes **0 backend calls** (stores OIDC/TOTP/SCIM in `sessionStorage`); `app/enterprise_api.py` has password-only login; `console-views-gov.js:190` states `"SSO and MFA are not implemented"` |
| P0-4 Reliability + Backup + DR | `agentshield/threat_lab/reliability.py`, `backup.py`, `app/dashboard_web/reliability.js` | `#/reliability` | **FAKE-LOOKING** (UI) / **WORKING** (Python lib) | `reliability.js` makes **0 backend calls** (checks/backups/DR stored in `sessionStorage`, does not back up real SQLite DB); `SERVICES` lists `"KryomAI"` |
| P0-5 Compliance Evidence Pack | `agentshield/threat_lab/compliance.py`, `app/dashboard_web/compliance-evidence.js`, `app/dashboard_api.py` | `#/compliance-evidence` & `GET /dashboard/compliance` | **WORKING** (API) / **FAKE-LOOKING** (Pack UI) | `/dashboard/compliance` computes heuristic mapping from DB scans; `compliance-evidence.js` has **0 backend calls** (static table + `sessionStorage`) and cites `app/kryomai/agent.py` & `kryomai_history.py` |
| P0-6 Vulnerability Mgmt + CI Security + Patch SLA | `agentshield/threat_lab/vulnerability.py`, `app/dashboard_web/vulnerabilities.js`, `.github/workflows/security.yml`, `.github/dependabot.yml`, `SECURITY.md` | `#/vulnerabilities`, `#/vuln-status`, GitHub Actions | **WORKING** (CI & Python lib) / **FAKE-LOOKING** (UI) | `vulnerabilities.js` makes **0 backend calls** (findings & Patch SLA live only in `sessionStorage`) |
| Deployment Proof | `agentshield/threat_lab/deployment_proof.py` | Python module (`DeploymentProof`) | **WORKING** | Unit-tested harness (9 tests); no FastAPI endpoint or dashboard UI |
| Flaky Diagnostics | `agentshield/threat_lab/diagnostics.py` | Python module (`capture_failure_diagnostics`) | **WORKING** | Unit-tested helper (4 tests); imports `scrub_text` from `kryomai_history.py` |
| Command Center (admin-only) | `app/admin_api.py`, `console-views-gov.js`, `console-views-command.js` | `#/admin-command-center`, `#/command-center` | **WORKING** | `/api/admin/*` strictly enforces `_require_global_admin` (401/403); `#/command-center` renders live overview/map/feed |
| One-Click Fix | `app/kryomai/actions.py`, `agentshield/threat_lab/fixer.py`, `live-attack-demo.js`, `predictive-healing.js`, `red-blue-war.js` | `POST /api/kryomai/chat` & `/api/kryomai/actions/apply-fix` | **WORKING** (coupled to KryomAI) | UI "Fix it?" buttons route exclusively through `/api/kryomai/chat`; deleting KryomAI will break them |
| Live Attack Demo (Simulated) | `agentshield/threat_lab/live_attack_demo.py`, `app/dashboard_web/live-attack-demo.js` | `#/live-attack-demo` | **WORKING** | Honestly badged simulated demo; "Fix it?" calls `/api/kryomai/chat` (`L658`) |
| Plans / Pricing | `app/invoices_api.py`, `app/admin_api.py`, `app/platform_api.py`, `app/tiers.py`, `console-views-gov.js`, `pricing_tiers.json` | `#/plans` -> `GET /api/plans`, `POST /api/leads` | **WORKING** (doc drift) | Console uses Monthly (`Pro`/`Pro Max`/`Pro Ultra`) + Enterprise (`Single Audit`/`Full Red Team`/`Yearly Enterprise`) + Direct-Transfer invoices; `pricing_tiers.json` & proposals still use older `10L`/`25L`/`1Cr` tiers |

### Additional Broken Wiring Found in Existing Console Screens (Audit 4 / 6)

1. **`app/dashboard_web/console-views-defense.js:341` (`#/autonomous-remediation`):** calls `GET /api/defense/approvals`, which returns **404 Not Found** (`app/defense/api.py` returns approvals inside `GET /api/defense/actions` and only exposes `POST /api/defense/approvals/{approval_id}/decide`). Result: Pending Human Approvals table is always `0`.
2. **`app/dashboard_web/console-views-redteam.js:100,112` (`#/attack-simulation-lab`):** calls `GET /api/twin/kill-switch` (**404 Not Found**; only `POST /api/twin/simulations/kill-switch` exists) and `POST /api/twin/simulations` with `{ scenario, target, environment }` instead of `target_allowlist: [...]` (**422 Field required**).

---

## AUDIT 5 — Dashboard All Pages (`app/dashboard_web/`)

All 25 scripts/styles referenced in `app/dashboard_web/console.html` return **HTTP 200** via FastAPI and pass **`node --check`** with zero syntax errors. No hardcoded `"99%"` / `"100%"` fake KPI metrics were found in JS (only CSS `width:100%` / `max-width:100%`).

**Critical Mobile 375px Defect Across ALL Console Pages:** `app/dashboard_web/console.css` has **zero responsive `@media` layout rules** (only `@media (prefers-reduced-motion: reduce)` at `L477`). `.console-side` is `position: fixed; width: 236px` (`L49–50`), `.console-main` has `margin-left: 236px` (`L271`), `.console-top` has no `flex-wrap` (`L275–280`), and `.kpi` / `.s3`..`.s8` never collapse to 1 column (`L316–340`). On a **375px** mobile viewport, every page overflows horizontally / crushes the main pane.

| Page | Hash Route / File | Loads? | Missing JS? | Button Does Nothing? | Hardcoded 99%/100%? | Mobile 375px Horizontal Scroll? |
|---|---|---|---|---|---|---|
| Dashboard Home | `#/command-center` (`console-views-command.js`) | Yes (HTTP 200 shell + JS) | No | None observed | No (nulls/`--` on empty DB) | **YES (code inspection)** — `console.css` fixed 236px sidebar + unwrapped topbar + 4-col KPI grid |
| Threat Lab | `#/threat-lab` (`console-views-redteam.js`) | Yes | No | `#/threat-lab` works; sibling `#/attack-simulation-lab` Run button sends wrong `target` field (422) | No | **YES (code inspection)** — `console.css` shell + `progress`/filterbar |
| Agent Passport | `#/agent-passport` (`passport.js`) | Yes | No | Buttons work in `sessionStorage` only (no backend save) | No | **YES (code inspection)** — `console.css` shell + `.pass-field` `max-width:460px` |
| Board Report | `#/board-report` (`board-report.js`) | Yes | No | Works; optional KryomAI Summary button depends on `/api/kryomai/chat` | No | **YES (code inspection)** — `console.css` shell (has `@media print` only) |
| Trust Center | `#/trust-center` (`trust-center.js`) | Yes | No | `trust-test` WhatsApp always fails (`provider_not_configured_in_browser`) | No | **YES (code inspection)** — `console.css` shell (page grid has `@media(max-width:900px)`) |
| Reliability | `#/reliability` (`reliability.js`) | Yes | No | Buttons simulate in `sessionStorage` only (no backend check/backup) | No (shows `"No data yet"`) | **YES (code inspection)** — `console.css` shell (no `@media` in `reliability.js`) |
| Plans | `#/plans` (`console-views-gov.js`) | Yes | No | All currency & quote buttons wired to `/api/plans` & `/api/leads` | No | **YES (code inspection)** — `console.css` shell + 3-col `.s4` cards |
| Command Center (Admin) | `#/admin-command-center` (`console-views-gov.js`) | Yes (403 gated for non-admins) | No | All lead/invoice/payment/plan/learning buttons wired | No | **YES (code inspection)** — `console.css` shell |
| Settings (Provider / Org / Identity) | `#/enterprise-admin` drawer, `#/organization-profile`, `#/identity` | Yes | No | `identity.js` SAML button is intentionally `disabled` (v1 stub); `identity.js` saves to `sessionStorage` only | No | **YES (code inspection)** — `console.css` shell + `identity.js` `max-width:480px` |
| Support | `#/support` (`support.js`) | Yes | No | Tickets save to `sessionStorage` only (no backend API) | No | **YES (code inspection)** — `console.css` shell + `.sup-field` `max-width:560px` |
| Status | `#/status` (`support.js`) | Yes | No | Read-only; reads `sessionStorage` only (no server health polling) | No (shows `"No monitoring data yet"`) | **YES (code inspection)** — `console.css` shell |

---

## AUDIT 6 — Backend + Docs + Legal

### 1. Backend Endpoint & Empty-Input Audit

- **Registered FastAPI routes:** 248 routes across `app/main.py` and routers.
- **Missing endpoints called by JS:**
  1. `GET /api/defense/approvals` (`app/dashboard_web/console-views-defense.js:341`) -> **404 Not Found**
  2. `GET /api/twin/kill-switch` (`app/dashboard_web/console-views-redteam.js:100`) -> **404 Not Found**
  3. Schema mismatch: `POST /api/twin/simulations` (`console-views-redteam.js:112` sends `target` instead of `target_allowlist`) -> **422 Unprocessable Entity**
- **Disconnected JS-only features (0 backend handlers):** `compliance-evidence.js`, `identity.js`, `passport.js`, `reliability.js`, `support.js`, `threat-intel.js`, `vulnerabilities.js` all have **0 backend API routes** and persist exclusively in `window.sessionStorage`.
- **Empty-input testing (`TestClient` against 20 endpoints with `{}` / empty strings):**
  - **0 HTTP 500 crashes** observed. All endpoints returned `200`, `201`, `400`, `401`, `404`, or `422`.
  - Minor edge cases: `POST /scans` with `{"scan_id": ""}` falls back to `"scan-001"` (`201`); `POST /api/kryomai/chat` with `{"message": "   "}` returns `200` fallback prompt (while `""` returns `422`).

### 2. Secrets Audit

- Grep for `sk-[A-Za-z0-9_-]{8,}`, `api_key = "..."`, `password = "..."` across repo: **119 pattern matches**, **0 real/production hardcoded secrets**.
- Every hit is in:
  - Test fixtures/assertions (`tests/`, `agentshield/threat_lab/test_*.py`, using `sk-live-999`, `sk-test-12345`, `sk-testfakekey1234`, `api_key="test-key"`),
  - Redaction/detection patterns (`app/redaction.py`, `app/defense/models.py`),
  - Documentation/UI placeholders (`README.md` `demo-key-1`, `docs/providers.md` `sk-...`, `console-views-gov.js:568` `placeholder="sk-..."`), or
  - Variable/view IDs (`risk-intelligence` matching `sk-in...`).

### 3. Docs & Setup Verification

- **Quick Start setup in `README.md` (`L106–114`):**
  - `.venv` Python + `requirements.txt` + `pytest` + `uvicorn app.main:app` works.
  - **Minor stale URL:** `README.md:116` tells users to open `http://127.0.0.1:8000/dashboard` (which now 302-redirects to `/dashboard/console` after classic dashboard deletion).
- **README vs working features / KryomAI:**
  - `README.md:172–174` still documents KryomAI milestones (`1448`, `1452`, `1463 passed`).
  - `README.md:125–136` lists pricing (`Startup Audit 10L / Growth 25L / Enterprise 1Cr` from `pricing_tiers.json`), which conflicts with `#/plans` in `console-views-gov.js` (`Pro ₹9,999/mo`, `Pro Max ₹29,999/mo`, `Pro Ultra ₹99,999/mo`, `Single Audit ₹5L–10L`, `Full Red Team ₹25L–50L`, `Yearly Enterprise ₹1Cr–2Cr`).

### 4. Legal & Fake Claims Audit

- **`LICENSE` Copyright (`LICENSE:L6`):** Exact match: `Copyright (c) 2026 Govind Sampatrao Kadam. All rights reserved.` Ownership/Brand section (`L10–L21`) clearly states KryomLabs is an unregistered trade name/brand operated by Govind Sampatrao Kadam.
- **Grep for `24x7 | 24/7 | 99.99% | Human Red Team | Certified | Pvt. Ltd`:** 24 matches total. Most are explicit disclaimers (`"We do not offer 24/7"`, `"no human red team"`, `"Not Certified"`) or test assertions banning those claims (`test_polish.py`, `test_compliance.py`, `test_status.py`, `test_provider_health.py`).
- **Actual violating / stale claims found:**

| File & Line | Exact Text | Issue |
|---|---|---|
| `docs/client_proposal_10L.md:L54–L56` | `\| Growth Protection \| ... \| Weekly \| 7 days \|` and `\| Enterprise Shield \| **1Cr yearly** \| 500+ \| Unlimited \| 24x7 \| 24 hours \|` | Claims **`24x7`** scans and **`24 hours` / `7 days` Fix SLA**, contradicting `SLA.md` (`"No SLA is offered"`, `"We do not offer 24/7"`), `pricing_tiers.json`, and `README.md`. |
| `docs/client_proposal_10L.md:L59` | `Enterprise adds: dedicated red team, legal cover docs, investor trust badge.` | Claims `dedicated red team`, contradicting `console-views-gov.js:690` (`"simulated, no human red team"`). |
| `docs/client_proposal_8L.md:L89` | `(850+ Level 5 - Self-Assessed, 700+ Level 4, 500+ Level 3, below 500 Not Certified)` | Uses `"Not Certified"` (still matches `agentshield/threat_lab/scoring.py:53`), OK as negative, but proposal pricing/deliverables should be aligned with current plans. |
| `LICENSE:L14` | `Upon incorporation of KryomLabs as a registered company (e.g. KryomLabs Pvt. Ltd.), ...` | Hypothetical future assignment example (safe in context, not claiming current registration). |
| `PRIVACY.md:L20, L32, L76` | `KryomAI / Voice KryomAI text transcripts`, `Voice KryomAI stores only the text transcript`, `Voice and chat history` | Stale references to removed Voice feature and KryomAI. |

---

AUDIT ONLY - NO FIX DONE - Next step: Fix phase after owner review
Browser QA: UNVERIFIED - Owner must check manually
