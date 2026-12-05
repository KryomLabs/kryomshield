# Phase 6 Test Report

New suite: `tests/test_phase6_defense.py` (8 tests) — ingestion
dedupe/replay, cross-tenant isolation, secret rejection, detection +
correlation escalation, policy dry-run/versioning, gateway
fail-closed + approval decisions, incident lifecycle + audit,
high-impact approval with separation of duties, verified remediation
+ rollback, real `local_twin` connector vs fixture connectors,
credential-reference rejection, API RBAC (401/403), dashboard wiring.

Execution (host evidence): focused run gave **26 passed, 3 failed**
— all three failures were `sqlite3.OperationalError: table
defense_events has 8 columns but 9 values were supplied`. Root
cause: the event INSERT listed 9 placeholders for 8 columns. Fix
applied: `app/defense/store.py` event INSERT now uses 8 placeholders.
Re-run required on the host to confirm 29/29:

    python -m pytest tests/test_phase6_defense.py tests/test_phase5_twin.py tests/test_phase4_enterprise.py -q
    python -m pytest tests/ -q

Delivery-session run was unavailable (shell sandbox). Original
required run:

    python -m pytest tests/test_phase6_defense.py tests/test_phase5_twin.py tests/test_phase4_enterprise.py -q
    python -m pytest tests/ -q

README collected count rises to 1339 with the 8 new tests; update
the README count from the actual `pytest --collect-only` output of
that run. No existing test was modified or weakened.
