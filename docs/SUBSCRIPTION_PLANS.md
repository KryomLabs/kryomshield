# Subscription Plans

Machine-readable catalog `PLAN_CATALOG` in `app/organization.py`:
PRO, PRO MAX, PRO ULTRA. Every price is `null` with
`price_note: unset_until_approved` — no final pricing is invented.
Selection persists per tenant (`POST /api/platform/org/plan`).
Subscription status is literally
`not_subscribed_payments_not_configured` until a verified payment
transaction exists. UI copy: **PAYMENTS NOT CONFIGURED**. Legacy
Phase 4 tiers map startup->PRO, growth->PRO MAX, enterprise->PRO
ULTRA for display continuity.
