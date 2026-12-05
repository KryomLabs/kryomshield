# Integration Center

`GET /api/platform/integrations` returns one card per connector kind
with state (CONNECTED / FIXTURE / NOT CONNECTED / UNAVAILABLE),
supported capabilities, required permissions (read by default),
last sync (null until a real sync), data freshness, and the tenant
disconnect path (disable config). Only `local_twin` is executable;
all Phase 6 fixture adapters remain FIXTURE; Kubernetes and
GitHub/GitLab are UNAVAILABLE (not implemented). Credentials exist
only as server-side references — never in frontend responses or
logs. Write/remediation scopes require explicit authorization
beyond the read-only default and are not granted by this UI.
