# Enterprise Onboarding

Implemented on existing Phase 4 identity: registration + login/logout
(`/api/enterprise/auth/*`), tenant creation with creator as org_admin,
invitation-equivalent membership via tenant member administration
(`POST /api/enterprise/tenants/{id}/members`, `users:manage`), tenant
selection from verified memberships (`/api/enterprise/me`), MFA
(TOTP + recovery codes) in `EnterpriseStore`, role assignment from
the Phase 4 role catalog. Connector configuration happens in the
Twin/Defense integration screens with credential references only.
Not implemented: password recovery flow and email invitations — no
Phase 4 weakening was introduced to add them; both are reported as
gaps, not simulated.
