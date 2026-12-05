# Phase 7 Architecture — Premium Enterprise Platform

New shell at `/dashboard/platform` (platform.html/css/js) alongside
the unchanged classic dashboard. Backend addition: `app/platform_api.py`
(`/api/platform/*`: screen registry, tenant search, notifications,
billing foundation). All other screens consume existing APIs:
`/api/twin/*` (Phase 5), `/api/defense/*` (Phase 6),
`/api/enterprise/*` (Phase 4), `/api/export/*`, `/api/tiers`.
Hash-routed views render on demand with loading/empty/error states;
no unbounded datasets (lists capped server- and client-side).
