# Organization Test Report

New suite: `tests/test_organization.py` (4 tests) — plan catalog
(prices unset, entitlement ladder), profile save + completeness,
onboarding steps with invite honestly UNAVAILABLE, plan selection
with literal subscription state, entitlement denial at limit,
integration state accuracy (Kubernetes UNAVAILABLE, local_twin not
fake-connected), cross-tenant profile isolation + write rejection,
unsafe URL rejection, deny-by-default entitlements.

Execution: host-run required (delivery-session shell unavailable).

    python -m pytest tests/test_organization.py tests/test_phase7_platform.py -q
    python -m pytest tests/ -q

Expected collected count: 1349. No existing test modified.
