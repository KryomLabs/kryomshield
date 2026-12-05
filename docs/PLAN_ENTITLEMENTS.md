# Plan Entitlements

Per-plan entitlements: organizations, members, assets, AI agents,
digital_twin, red_team level, autonomous_defense, integrations,
evidence retention days, exports, admin controls, support.
Enforcement is backend: `check_entitlement` (deny-by-default for
unknown features) is consulted by `GET /api/platform/org/entitlement`
and by twin asset creation in `POST /api/twin/assets` (new assets
beyond the plan's asset limit get 403; updates to existing assets
are unaffected). Frontend plan display never acts as the enforcement
point. Limits: PRO 100 assets / PRO MAX 1000 / PRO ULTRA 10000.
