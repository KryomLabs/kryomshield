# Organization Security

Unchanged Phase 4 guarantees: session validation, PBKDF2 passwords,
hashed session tokens, tenant membership RBAC, append-only audit.
Organization endpoints resolve tenant from verified membership on
every request; profile writes require `assets:manage` and reject
tenant mismatches (403, covered by tests). Profile payloads are
redacted before persistence and unsafe URL schemes are rejected.
Plan entitlements are enforced server-side; frontend checks are
display only. No protected API was made public, no token is exposed
in responses, and autonomous actions remain behind Phase 6 policy
approval.
