# Enterprise Administration

Screen 24 shows the signed-in user's verified tenants/roles
(`/api/enterprise/me`), plan/tier, subscription state, and billing
notes. Administration itself uses existing Phase 4 APIs: tenant
creation, membership/role management (`users:manage`), jobs and
schedules. Role/permission visibility comes from
`ROLE_PERMISSIONS`; enforcement is server-side on every router —
hiding a control in the UI is never the security boundary.
Retention settings and organization-level config beyond plan tier
are not implemented and are labeled as such in the UI copy.
