# GAP LIST — To Beat Wiz (P0 Features Only)

These are real, testable, buildable features that work without paid APIs
or real hacking. All run locally on the owner's laptop. None are fake
or inflated. Build in priority order.

## P0 Gap 1 — Auto-Calculate Compliance Score from Scan Evidence

**What:** Wire `agentshield/threat_lab/compliance.py` to
`/api/dashboard/compliance-evidence` so the Compliance Evidence Pack
screen shows real calculated scores instead of manual entry.

**Why it beats Wiz:** Wiz shows compliance posture from real scan
data. KryomShield should too — calculated from actual twin audit
results, not manual control overrides.

**Testable:** POST scan results → GET /api/dashboard/compliance-evidence
returns computed SOC2/ISO/GDPR percentages from `threat_lab_page.ComplianceMapper`.

**Files to touch:** `app/dashboard_api.py`, `app/dashboard_web/compliance-evidence.js`

---

## P0 Gap 2 — Auto-Calculate Passport Risk from agent_passport.py

**What:** Wire `agentshield/threat_lab/agent_passport.py` to
`/api/dashboard/passport` so passport risk levels are calculated from
real passport operations (issue, verify, suspend, revoke, renew).

**Why it beats Wiz:** Real agent identity risk scoring from actual
passport lifecycle events, not manually assigned risk levels.

**Testable:** Issue passport → GET /api/dashboard/passport shows
calculated risk_level from `agent_passport.py` functions.

**Files to touch:** `app/dashboard_api.py`, `app/dashboard_web/passport.js`

---

## P0 Gap 3 — Auto-Calculate Reliability Score from reliability.py

**What:** Wire `agentshield/threat_lab/reliability.py` to
`/api/dashboard/reliability` so uptime, backup, and DR metrics are
computed from real measured data.

**Why it beats Wiz:** Real SLA measurement from actual health checks
and DR drills, not manually entered percentages.

**Testable:** Run health check → GET /api/dashboard/reliability returns
calculated uptime percentage from `reliability.py` metrics.

**Files to touch:** `app/dashboard_api.py`, `app/dashboard_web/reliability.js`

---

## P0 Gap 4 — Real-Time Scan Progress Polling

**What:** Add WebSocket or SSE-based live progress for Threat Lab audit
runs, replacing the current polling fallback.

**Why it beats Wiz:** Enterprise buyers expect live progress on long
running security audits.

**Testable:** Start Full Audit (73 playbooks) → progress bar updates
in real time without page refresh.

**Files to touch:** `app/dashboard_api.py`, `app/dashboard_web/console-views-redteam.js`

---

## P0 Gap 5 — Multi-Tenant Isolation Verification Dashboard

**What:** Admin screen that proves tenant A cannot see tenant B's
scans, passports, or dashboard state. Shows cross-tenant access
attempts all denied.

**Why it beats Wiz:** Enterprise buyers demand proof of tenant
isolation before signing.

**Testable:** Create two tenants → save data as tenant A → attempt to
read as tenant B → all 403/404.

**Files to touch:** `app/dashboard_web/console-views-gov.js` (enterprise-admin view)

---

## P0 Gap 6 — Policy Pack Management UI

**What:** UI to create, edit, and assign gateway policy packs per tenant.

**Why it beats Wiz:** Granular policy control is an enterprise must-have.

**Testable:** Create policy pack → assign to tenant → gateway checks
use the assigned pack.

**Files to touch:** `app/dashboard_web/console-views-gov.js`, `app/policies/loader.py`

---

## P0 Gap 7 — Gateway Decision Review Workflow

**What:** Queue of pending gateway decisions requiring human approval,
with approve/reject buttons and audit trail.

**Why it beats Wiz:** Human-in-the-loop for critical tool calls is a
key enterprise differentiator.

**Testable:** Gateway blocks call → appears in review queue → admin
approves → call retried and allowed.

**Files to touch:** `app/dashboard_web/console-views-defense.js` (incident-response view)

---

## P0 Gap 8 — Agent Heartbeat Monitoring

**What:** Connected agents send heartbeat; dashboard shows online/offline
status with last-seen timestamps.

**Why it beats Wiz:** Real-time agent fleet visibility.

**Testable:** Connect agent → heartbeat updates → dashboard shows
"connected" with last_seen timestamp.

**Files to touch:** `app/dashboard_web/console-views-twin.js` (agent-intelligence view)

---

## What Is NOT a Gap (Already Working)

- Threat Lab twin audits (73 playbooks, quick/full/expanded)
- Agent Passport CRUD with backend persistence
- Compliance Evidence Pack (manual entry, backend persisted)
- Dashboard responsive (all 6 breakpoints)
- Test suite (1703 tests)
- Security headers, rate limiting, audit log
- SLA v1 honest terms (no 24/7, no 99.99%)
- PRIVACY.md (KryomAI and Voice removed)