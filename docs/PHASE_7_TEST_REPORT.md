# Phase 7 Test Report

Premium redesign adds `test_premium_design_system_assets` (tokens,
reduced-motion, focus states, responsive breakpoint, status bar and
breadcrumb markers, and survival of the verified auth markers), for
6 tests total. Authentication code was not modified during the
redesign; its regression tests below must stay green.

New suite: `tests/test_phase7_platform.py` (6 tests) — 24-screen
registry integrity and honest statuses, platform shell/CSS/JS
serving with guarded-action and real-API markers, API RBAC (401/403),
tenant-scoped search, billing honesty (`payment: NOT_IMPLEMENTED`,
empty invoices), notifications.

Auth-fix regression tests (added with the frontend authentication
fix): sign-in/register/create-tenant UI markers and
`kryomEnterprise.login` wiring, view gating
(`if (!AUTHENTICATED || !TENANT)`), `/me` status checked (401 never
masked), misleading classic-dashboard instruction removed, tokens
never logged (`console.log` absent), invalid credentials -> 401 with
no session, bogus/expired session -> 401 on protected routes,
multiple tenants from `/me`, cross-tenant search isolation.
Fresh-browser and new-tab behavior are browser-level checks:
sessionStorage is per-tab, so a new tab must show the sign-in gate
(not protected data); this is asserted by the gating tests at the
asset level and requires a host browser pass for end-to-end proof.

Execution: host-run required. A focused-suite attempt from the
delivery session failed before process start
(`windows_elevated setup_required` — the shell sandbox never
started), so no pytest or browser QA output exists from this
session and none is claimed. Run on a working host:

    python -m pytest tests/test_phase7_platform.py tests/test_phase6_defense.py tests/test_phase5_twin.py tests/test_phase4_enterprise.py -q
    python -m pytest tests/ -q

Expected collected count: 1345 (README updated; confirm from the
run's `--collect-only` output). Browser-based accessibility,
responsive, fresh-tab/new-tab QA and desktop/tablet screenshots are
pending a host browser run. No existing test was modified or weakened.
