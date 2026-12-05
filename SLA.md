# KryomShield Service Level Agreement (SLA) v1

SLA v1 - Effective Date: [EFFECTIVE_DATE] - Requires owner sign-off before offering to customers.

Service provider: Govind Sampatrao Kadam (operating as KryomLabs brand).

This SLA v1 is written to be signed. It promises only what we can
staff and measure today. Until the owner signs off and the
monitoring start date below is filled in, this document is the
agreed target text and no SLA is offered yet (see TERMS.md).

## 1. Scope

- Applies to: paid KryomShield plans (hosted or self-hosted) named
  in a signed order, covering the Dashboard and API for that
  tenant.
- Does not apply to: free, demo, trial, or beta use; Live Attack
  Demo, Red vs Blue War, or Threat Lab simulated runs (all demo
  data is excluded); or customer-caused issues (Section 7).

## 2. Support Hours

- Business Hours: [SUPPORT_HOURS, e.g. Mon-Fri 9am-6pm IST],
  excluding public holidays in [SUPPORT_REGION].
- Emergency: for Critical security issues (Section 3), we accept
  reports at any time via [SUPPORT_EMAIL] and respond on a
  best-effort basis outside Business Hours. We do not offer 24/7
  staffed human support in v1.

## 3. Response Targets

First Response means the first human reply from our support team.
Auto-replies and ticket confirmations do not count.

| Severity | Meaning | First Response target |
|---|---|---|
| Critical | System down or security breach affecting the tenant | 4 business hours |
| High | Major feature broken, no workaround | 8 business hours |
| Medium | Feature impaired, workaround exists | 24 business hours (1 business day) |
| Low | Question, minor issue, feature request | 48 business hours (2 business days) |

Resolution times depend on the issue; we update the ticket at
least once per business day while it is open.

## 4. Uptime Target

- Target: 99.5% monthly uptime for the paid Dashboard + API,
  measured per calendar month.
- Excluded from the measurement: scheduled maintenance (Section
  5), client-caused outages, third-party provider outages, and
  force majeure.
- Footnote: Uptime is measured from Status Page health checks
  starting [MONITORING_START_DATE] = date of first health check
  after P0-4. Before that date, no uptime credit applies and no
  uptime figure is claimed. Until checks exist, the Status Page
  honestly shows "No data yet". See Reliability page for measured
  uptime.

## 5. Scheduled Maintenance

We announce scheduled maintenance at least 48 hours in advance on
the Status Page ([STATUS_PAGE_URL]) and by email to tenant admins.
Emergency security maintenance may be shorter; we announce it as
soon as practical.

## 6. Service Credits

If measured monthly uptime (after [MONITORING_START_DATE]) falls
below the Section 4 target, the tenant may claim a credit:

| Monthly uptime | Credit |
|---|---|
| Below 99.5% | [TO_BE_CONFIRMED_BY_OWNER] % of that month's fee |
| Below 99.0% | [TO_BE_CONFIRMED_BY_OWNER] % of that month's fee |
| Below 95.0% | [TO_BE_CONFIRMED_BY_OWNER] % of that month's fee |

Credits are applied to the next invoice and are the
sole and exclusive remedy for uptime failures under this SLA. Credit
percentages take effect only once the owner fills them in and
signs off.

## 7. Exclusions

This SLA does not cover: demo or free tiers; beta features labeled
as such; Live Attack Demo / War simulated results; client
misconfiguration or exceeded plan limits; outages of third-party
providers, networks, or payment rails; or force majeure events.

## 8. Support Contact

- Support: [SUPPORT_EMAIL] or a Support Ticket in the product
  (Support page). Critical security issues: [SECURITY_EMAIL].
- Status Page: [STATUS_PAGE_URL] (placeholder until configured).

## 9. How to Claim

Open a Support Ticket within 7 days of the incident with severity
and business impact. We verify against Status Page health checks
and audit logs and reply inside the ticket. Approved credits
appear on the next invoice.

## 10. Order of Documents

If this SLA conflicts with TERMS.md or PRIVACY.md, the signed
customer agreement controls; otherwise the more specific document
for the topic controls (privacy topics: PRIVACY.md and DPA.md).

---
SLA v1 text ends. Owner sign-off: ____________________  Date:
[EFFECTIVE_DATE]. No SLA is offered to any customer until this is
signed and [MONITORING_START_DATE] is filled in.
