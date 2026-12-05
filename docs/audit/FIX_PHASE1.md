# Fix Phase 1 — Critical Only

- **Date:** 2026-12-05
- **Repository:** `AgentShield-Research`
- **Owner / Brand:** Govind Sampatrao Kadam / KryomLabs (unregistered brand)
- **Scope:** Phase 1 critical fixes only. No commits, no pushes, no
  `KryomShield-Website` changes, no Phase 2/3 work.

---

## 1. KryomAI deletion

At the start of this phase the working tree had already lost
`app/kryomai/`, `agentshield/threat_lab/kryomai_history.py`,
`app/dashboard_web/console-kryomai.js`, and the `app/main.py` mount
(partial prior cleanup). This phase removed the remaining live
references and repaired two files that the partial delete had left
syntactically broken.

### Removed / cleaned

| File | Change |
|---|---|
| `app/dashboard_web/board-report.js` | Removed the `kryomai_summary` field, the KryomAI Summary section from the preview and exported HTML, `kryomaiOut` state, `kryomaiMessage()`, `askKryomai()`, the `/api/kryomai/chat` call, and the saved-report KryomAI render. Board Report is now real local data only. |
| `agentshield/threat_lab/live_attack_demo.py` | Repaired a docstring that the prior partial delete had split (`"""Record a fix-kit proposal..."""` inside a docstring), which caused a repo-wide `SyntaxError`. |
| `agentshield/threat_lab/board_report.py` | Repaired a broken `build_board_summary` docstring that caused a repo-wide `SyntaxError`. |
| `tests/test_learning.py` | Deleted the KryomAI-only chat/feedback/confidence tests and the KryomAI panel assertions. |
| `tests/test_console_secrets.py` | Removed the `console-kryomai.js` special case; console file count 12 -> 11; now asserts no console JS uses `localStorage`. |
| `tests/test_login_repair.py` | Removed the `console-kryomai.js` localStorage assertion branch. |
| `README.md` | Removed the KryomAI milestone lines; test count 1730 -> 1703 (see below). |
| `DPA.md` | Removed KryomAI transcript and "KryomAI history export / Delete From Profile" data/subject-rights claims. |
| `PRIVACY.md` | Removed the stale KryomAI/Voice collection, retention, and rights text. |
| `API_MAPPING.md` | Removed the KryomAI section title, paragraph, and two KryomAI API rows. |
| `CONSOLE_FIX_CHECKLIST.md` | Removed the KryomAI-language section and KryomAI learning bullets; renumbered sections. |
| `docs/audit/KRYOMAI_REMOVED.md` | New one-line record: `KryomAI removed by owner decision`. |

### "Fix it?" callers

The three feature screens were already off KryomAI in the working
tree and were verified:

- `live-attack-demo.js` -> creates a labeled simulated incident via
  real `POST /api/defense/incidents`.
- `predictive-healing.js` -> applies a local simulated fix through
  `applyFix()` / `verifyFix()`; no dead button.
- `red-blue-war.js` -> no KryomAI call; simulated war flow only.
- `board-report.js` -> the "Ask KryomAI" summary was removed, not
  left as a dead button.

### Grep result (case-insensitive)

| Path | KryomAI / Kryom AI matches |
|---|---|
| `app/` | **0** |
| `agentshield/` | **0** |
| `tests/` | **0** |
| `README.md` | **0** |
| `docs/` active docs (excluding historical audit) | **0** |

Exceptions kept intentionally:

- `docs/audit/KRYOMAI_REMOVED.md` — the single allowed line
  `KryomAI removed by owner decision`.
- `docs/audit/COMPLETE_AUDIT_ANTIGRAVITY.md` — the historical audit
  report still quotes the old KryomAI state. It is a record of the
  pre-fix repository, not product code, so it was not rewritten.
- `PRIVACY.md` contains the honest sentence "KryomAI and Voice
  removed" as required by Fix 3 (root file, outside the `app/`,
  `agentshield/`, `tests/`, `README.md`, `docs/` grep scope).

---

## 2. Broken endpoints fixed

All three were exercised with a real `TestClient` session + tenant
and returned `200`.

| Endpoint | Fix | Verified result |
|---|---|---|
| `GET /api/defense/approvals` | Added a real backend route returning the tenant's stored approvals. Frontend now reads actions + approvals from the existing `GET /api/defense/actions` (single real call). | `200` `{"approvals": [...]}` |
| `GET /api/twin/kill-switch` | Added a real backend read route returning `{"armed": not engaged, "kill_switch_engaged": ...}`. | `200` `{"armed": true, ...}` |
| `POST /api/twin/simulations` | Frontend now sends `target_allowlist: [target]` instead of `target`, matching `SimIn`. | `200` (was `422`) |

Dashboard asset check (TestClient): `GET /dashboard/console` -> `200`,
24 referenced JS/CSS assets -> **0 missing**, console HTML contains no
KryomAI reference.

---

## 3. Fake claims / voice leftover removed

### `PRIVACY.md`

- Removed all stale `Voice KryomAI` / `Voice and chat history`
  mentions (collection, retention, rights).
- Replaced with the honest phrase **"KryomAI and Voice removed"** and
  wording that no chat/voice transcripts are collected or retained.

### `docs/client_proposal_10L.md`

Aligned with `SLA.md` and `agentshield/threat_lab/pricing_tiers.json`:

- Removed `24x7`, `24 hours` / `7 days` Fix SLA, and
  `dedicated red team`.
- Now states: business-hours, best-effort support; no SLA offered
  until SLA v1 DRAFT is signed off by the owner; daily automated
  scans at Enterprise; simulated red-team review only; no human red
  team; no round-the-clock coverage; framework mapping is not
  certification.
- "within 24 hours" -> "within 1 business day".

Grep result in `docs/client_proposal_10L.md`:

| Claim | Matches |
|---|---|
| `24x7` / `24/7` | **0** |
| `99.99%` | **0** |
| `Human Red Team` | **0** (only honest negative "no human red team") |
| `Dedicated Red Team` | **0** |
| `24 hours` / `7 days` | **0** |

`LICENSE` was left unchanged:
`Copyright (c) 2026 Govind Sampatrao Kadam. All rights reserved.`

---

## 4. Verification

### Syntax

- `node --check` on every `app/dashboard_web/console*.js`,
  `board-report.js`, `console-views-defense.js`,
  `console-views-redteam.js`: **PASS**.
- `python -m compileall -q app agentshield tests`: **PASS (exit 0)**.
- `py_compile` on changed Python files: **PASS**.

### Test collection

Command:

```powershell
.\.venv\Scripts\python.exe -m pytest --collect-only -q
```

Result: **1703 tests collected** (exit 0).

Count note: the complete audit baseline was 1730. This phase removed
**5 KryomAI-only tests** from `tests/test_learning.py`:

1. `test_kryomai_second_same_question_uses_memory`
2. `test_kryomai_does_not_repeat_failed_fix`
3. `test_feedback_not_helpful_asks_and_saves_improvement`
4. `test_confidence_low_on_new_pattern`
5. `test_kryomai_answers_playbook_run_status`

The other part of the audit-baseline difference predates this phase:
`tests/test_kryomai.py` (13 tests) and
`agentshield/threat_lab/test_kryomai_history.py` (9 tests) were
already absent from the working tree, so they could not be collected
at Phase 1 start. Two other tests were edited (not removed):
`test_learning_ui_markers` / `test_learned_result_ui_markers` only
lost their KryomAI panel assertions, and
`test_localstorage_is_limited_to_kryomai_preferences` was renamed to
`test_localstorage_not_used_in_console_js`.

No full test suite run was performed in this phase (collect-only was
requested).

---

## 5. Not touched (deferred)

- The 18 unwired `agentshield/threat_lab/*.py` modules.
- The 7 `sessionStorage`-only screens.
- Mobile CSS / 375px layout.
- `KryomShield-Website`.
- No commit, no push.

Browser QA of console runtime errors is still owner-manual
(TestClient confirms 0 missing assets; JS runtime console output was
not executed in a browser here).
