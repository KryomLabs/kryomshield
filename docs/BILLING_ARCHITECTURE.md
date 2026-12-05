# Billing Architecture

Foundation only. Plans, feature entitlements, and current tier come
from the existing catalog via `tiers.tier_config()`
(`GET /api/platform/billing/plans`); subscription state per tenant is
`plan_configured_no_payment_provider` (`GET
/api/platform/billing/subscription`). Payment execution:
**NOT_IMPLEMENTED** — no provider is configured, no charge has ever
been executed, invoices are an empty list (never fabricated).
Catalog prices are pre-existing data and are not validated market
pricing. Usage tracking is currently limited to platform counts
(assets, events, actions); metered billing is future work behind an
explicitly configured and tested provider integration.
