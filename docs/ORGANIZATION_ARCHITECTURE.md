# Organization Architecture

One organization = one existing Phase 4 tenant. `app/organization.py`
adds only what was missing: company profile (`org_profiles`),
onboarding progress (`org_onboarding`), and subscription selection
(`org_subscriptions`) in the same SQLite DB. Personal identity stays
in EnterpriseStore users; ownership is the tenant membership role
(creator = org_admin). All workspace data (twin, defense, evidence,
audit) was already tenant-keyed and remains server-enforced. No
duplicate auth, tenant, or billing system was created.
