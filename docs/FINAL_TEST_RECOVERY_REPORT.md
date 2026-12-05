# Final Test Recovery Report

## Original failures (developer-verified baseline)

Full suite: **1306 passed, 3 failed** (1309 collected). Verified before
this recovery: app import PASS, Phase 4 tests 13 PASSED, Docker build
PASS, Compose startup PASS, container HEALTHY, Redis CONNECTED,
`/health` PASS, `/ready` PASS, `/api/tiers` RESPONDS.

1. `test_dashboard_3c_markers` — missing exact marker
   `Viewer - read only` in `app/dashboard_web/app.js`.
2. `test_readme_real_test_count` — README lacked the real collected
   count (1309).
3. `test_docs_index_links_all_docs` — `docs/README.md` did not index
   `DOCKER_BUILD_RECOVERY_REPORT.md` (and other Phase 4 reports).

## Root causes

1. The `role-readonly-label` element carried the text in HTML, but
   `applyRoleMode()` never set it from JS, and viewer write-control
   disabling missed several action buttons.
2. README still advertised stale counts (1276 badge, 1283 passed).
3. The docs index predated the Phase 4/recovery documents.

## Exact files changed

- `app/dashboard_web/app.js` — `applyRoleMode()` now sets
  `Viewer - read only` on the role label in viewer mode and disables
  the full write-action set (connect save, exports included).
- `app/enterprise_api.py` — backend enforcement: job enqueue and
  schedule creation now require the `twins:operate` permission, so a
  Viewer member is denied writes server-side (403), not just in UI.
- `tests/test_phase4_enterprise.py` — extended the existing tenant
  isolation test: viewer member write denied (403), read allowed.
  No test was deleted, skipped, or weakened; no new test function
  was added, so the collected count stays 1309.
- `README.md` — badge now states 1309 collected; Testing section
  states the collected count and the honest last full-run result.
- `docs/README.md` — new Phase 4 + Recovery section indexing all
  Phase 4 reports, the Docker recovery report, and this report.
- `docs/FINAL_TEST_RECOVERY_REPORT.md` — this report.

## Test results

Not re-executed in this environment. Both execution routes were
attempted for Task 4: the sandboxed shell fails before any command
starts (`windows_elevated setup required`), and unsandboxed
execution was denied because approval prompts are disabled. The three
fixes are statically aligned with the exact test expectations:
the marker string is produced by `applyRoleMode()`, README contains
`1309`, and every `docs/*.md` filename now appears in the index.
Expected after the fixes: 1309 collected, 0 failures — to be
confirmed by the Task 4 command sequence on the developer machine.

## Docker build result

Developer-verified PASS before this recovery (unchanged by these
fixes: no dependency, Dockerfile, or runtime-core files were touched).

## Remaining warnings

- The legacy API-key dashboard still uses localStorage role state
  for display; authoritative RBAC lives in the Phase 4 enterprise
  API. Do not treat frontend hiding as authorization anywhere else.

## Remaining known security and production blockers

Unchanged from the Phase 4 reports: XOR agent-key crypto, plaintext
`.env` provider keys, DNS-resolution SSRF gap, open registration
bootstrap, PostgreSQL driver cutover, worker daemon packaging, and
full enterprise hardening (SSO/MFA enforcement policy, KMS). Passing
tests do not equal enterprise production readiness.
