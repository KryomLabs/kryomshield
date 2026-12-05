# Console API Mapping — 24 screens + Plans + Onboarding

> Console is the SINGLE SOURCE OF TRUTH since 2026-12-02: the
> classic page and platform shell are DELETED and their URLs 302 to
> `/dashboard/console` (see `DASHBOARD_PARITY.md` deletion record).

Shell: `/dashboard/console` (`app/dashboard_web/console.html`). One hash-routed
SPA; sidebar/topbar render once (`console-ui.js` `renderShell`), views lazy
render on `#/screen-id` (`console.js`). Backend `File:Line` below names the
handler `def` (verified by grep). Frontend refs name the view file + renderer
function. Legend: **Real** = stored SQLite data or deterministic calc;
**Empty** = honest empty state when no rows; **Demo** = badged simulated.

Auth: all NEW `/api/console/*` routes use `require_dashboard_key`
(`app/auth.py`, single guard home). Twin/defense/enterprise/platform routes
use their pre-existing session-token auth; the SPA sends the stored session
and shows the sign-in requirement without one. All errors are lowercase
`{"detail": ...}`; the client reads `data.detail` only.

Deliberate deviation (Task 3): the new org/member/invite/key/heartbeat
routes use the existing session+RBAC guards (`_current_user`,
`_require_permission`, `_require_member` in `app/enterprise_api.py`),
NOT the dashboard-key guard. The dashboard key cannot express tenant
membership: guarding org management with it would let any key holder
manage any org. No new auth logic was invented; the established
tenant-scoped pattern was reused. The key-authed heartbeat endpoint
verifies the tenant API-key hash exactly like login verifies a
password hash.

## 01 Main Command Center (`console-views-command.js` Views["command-center"])

| Widget | API Route | Real / Empty / Demo | File:Line |
|---|---|---|---|
| Security Score, Avg Risk, Protected Agents, Threats Blocked, Provider Uptime KPIs | GET /api/console/overview | Real (nulls when no scans) | app/console_api.py:52 |
| Global Threat Map (real Leaflet, keyless layers, search, click-drawer) | GET /api/console/threat-geo + Nominatim geocode (keyless, frontend-only) | Real pins only; Empty map + "No threat data yet - connect a source to see live threats" when no geo source | app/console_api.py:264; console-ui.js worldMap/wireMapSearch |
| Last Audit Summary (small card below map) | GET /api/threat-map | Real last audit, else Empty ("Run Quick Demo") | app/threat_lab_wiring.py:205 |
| Critical Alerts | GET /api/live-feed?once=1 | Real (last 8 decisions) | app/dashboard_api.py:197 |
| Defense Status | GET /api/defense/overview + /metrics (session) | Real, else sign-in Empty | app/defense/api.py:81,311 |
| Threat Analytics bars | GET /api/live-feed?once=1 | Real per-tool counts | app/dashboard_api.py:197 |
| Agent Trust table | GET /dashboard/agent-risk | Real scan/audit rows | app/threat_lab_wiring.py:247 |
| MTTR KPI | GET /api/defense/incidents (session) | Real mean over closed timelines, else N/A + why | app/defense/api.py:215 |
| Provider Uptime Detail (per-provider success %) | GET /api/provider-health | Real status + measured 100*(scans-errors)/scans; N/A when scans=0 | app/dashboard_api.py:244 |

## 02 Security Posture (`Views["security-posture"]`)

| Widget | API Route | Real / Empty / Demo | File:Line |
|---|---|---|---|
| Posture Score + SOC2/ISO/GDPR | GET /dashboard/compliance | Real % or null ("Not yet audited") | app/dashboard_api.py:348 |
| Defense Layers | GET /dashboard/layers | Real import probes | app/dashboard_api.py:245 |
| Control Effectiveness | GET /gateway/logs?limit=200 | Real allow/block split | app/gateway_api.py (logs handler) |
| Historical Risk Comparison | GET /scans | Real last-10 risk bars | app/scans_api.py:435 |
| Vulnerability Distribution | GET /api/twin/findings (session) | Real by-severity, else sign-in Empty | app/twin/api.py:282 |
| Misconfiguration Trends | — (no source) | Empty + need note (no fake trend) | — |
| Continuous Monitoring table | GET /api/threat-map | Real last-audit row (score/next run); localStorage trend NOT migrated | app/threat_lab_wiring.py:205 |

## 03 Live Activity Center (`Views["live-activity"]`)

| Widget | API Route | Real / Empty / Demo | File:Line |
|---|---|---|---|
| Activity Graph + Event Timeline + filters | GET /api/console/activity?limit=200 | Real merged gateway+audit, newest-first | app/console_api.py:99 |

## 04 Risk Intelligence (`Views["risk-intelligence"]`)

| Widget | API Route | Real / Empty / Demo | File:Line |
|---|---|---|---|
| Score, Trend, Matrix, Exposure, Reduction | GET /api/console/risk | Real; matrix = documented count bands; impact empty w/o audit | app/console_api.py:145 |

## 05 Digital Twin Overview (`console-views-twin.js` Views["twin-overview"])

| Widget | API Route | Real / Empty / Demo | File:Line |
|---|---|---|---|
| Asset/relationship/finding/snapshot KPIs + by-kind | GET /api/twin/overview (session) | Real tenant counts | app/twin/api.py:87 |
| Graph Health | GET /api/twin/graph (session) | Real nodes/edges/cycles | app/twin/api.py:221 |
| Snapshots | GET /api/twin/snapshots (session) | Real list or Empty | app/twin/api.py:290 |
| Drift Comparison | GET /api/twin/drift?before&after (session) | Real diff on demand | app/twin/api.py:305 |

## 06 Asset Intelligence (`Views["asset-intelligence"]`)

| Widget | API Route | Real / Empty / Demo | File:Line |
|---|---|---|---|
| Inventory table + search/kind filter + drawer | GET /api/twin/assets (session) | Real tenant rows | app/twin/api.py:109 |

## 07 Attack Path Explorer (`Views["attack-path-explorer"]`)

| Widget | API Route | Real / Empty / Demo | File:Line |
|---|---|---|---|
| Paths table + chain drawer (explicit Run) | POST /api/twin/attack-paths/analyze (session) | Real INFERRED paths; Empty when none | app/twin/api.py:231 |
| Blast Radius calculator (explicit Calculate) | GET /api/twin/assets + POST /api/twin/blast-radius (session) | Real reachability + assumptions; financial omitted w/o cost inputs | app/twin/api.py:108,247 |

## 08 Exposure Management (`Views["exposure-management"]`)

| Widget | API Route | Real / Empty / Demo | File:Line |
|---|---|---|---|
| MCP/RAG KPIs | GET /api/twin/mcp + /rag (session) | Real inventories | app/twin/api.py:199,210 |
| API endpoints, identities, queue | GET /api/twin/assets + /findings (session) | Real filtered rows | app/twin/api.py:109,282 |
| Framework Adapters | GET /api/twin/frameworks (session) | Real + backend fixture note | app/twin/api.py:190 |
| Surface Trend | — (no series source) | Empty + need note | — |
| Framework Health | GET /agents + GET /api/export/framework-tags | Real connected/total per framework; untagged = Custom | app/agents_api.py:178; app/export_api.py:284 |

## 09 Red Team Command (`console-views-redteam.js` Views["red-team-command"])

| Widget | API Route | Real / Empty / Demo | File:Line |
|---|---|---|---|
| Authorization banner | — (static honest copy) | N/A (policy text, no numbers) | — |
| Audit Score KPIs + Last Audit | GET /api/threat-map | Real last audit or Empty | app/threat_lab_wiring.py:205 |
| Simulations count | GET /api/twin/simulations (session) | Real count or sign-in Empty | app/twin/api.py:257 (POST) / list via store |
| Campaign History | GET /api/audit-log?limit=200 | Real scan/threat rows; 403 → upgrade Empty | app/audit_log_api.py:39 |

## 10 Attack Simulation Lab (`Views["attack-simulation-lab"]`)

| Widget | API Route | Real / Empty / Demo | File:Line |
|---|---|---|---|
| Plan gate (PRO sees Upgrade card, no lab UI) | GET /api/platform/org/entitlement?feature=attack_lab (session) | Real server verdict; attack_lab=false on pro | app/platform_api.py:315 via app/organization.py PLAN_CATALOG |
| Scenario builder + confirmed Run | POST /api/twin/simulations (session) | Demo: SIMULATED badge + stored result | app/twin/api.py:257 |
| Kill-switch state | GET /api/twin/kill-switch (session) | Real armed/disarmed | app/twin/api.py:274 |

## 11 AI Vulnerability Intelligence (`Views["vulnerability-intelligence"]`)

| Widget | API Route | Real / Empty / Demo | File:Line |
|---|---|---|---|
| Prioritized findings + evidence drawer | GET /api/twin/findings (session) | Real; no CVE IDs invented | app/twin/api.py:282 |

## 12 Red Team Reports (`Views["red-team-reports"]`)

| Widget | API Route | Real / Empty / Demo | File:Line |
|---|---|---|---|
| Executive Summary | GET /api/threat-map | Real last audit or Empty | app/threat_lab_wiring.py:205 |
| Export PDF/CSV | GET /api/export/pdf + /csv | Real files; 403 tier-gated server-side | app/export_api.py:251,268 |
| Tier features note | GET /api/tiers | Real tier payload | app/policy_api.py (tiers handler) |

## 13 Defense Command (`console-views-defense.js` Views["defense-command"])

| Widget | API Route | Real / Empty / Demo | File:Line |
|---|---|---|---|
| Detection/incident/approval KPIs | GET /api/defense/metrics (session) | Real tenant metrics | app/defense/api.py:311 |
| Policies, Connectors | GET /api/defense/overview (session) | Real tenant state | app/defense/api.py:81 |
| Enforcement Activity | GET /api/defense/audit?limit=15 (session) | Real entries | app/defense/api.py:328 |
| Policy Check dry-run | POST /api/defense/policy/evaluate (session) | Real decision on demand | app/defense/api.py:196 |
| Provider Gateway Health | GET /api/provider-health | Real healthy/down/idle per provider | app/dashboard_api.py:244 |
| 7-Layer Defense stack | GET /dashboard/layers | Real import probes, order from backend registry | app/dashboard_api.py:257 |
| Runtime Live Sandbox (Call Tool, kill toggle, Reset, Board Report) | /api/runtime/tool-call, /approve, /kill, /reset, /stats/{id}, /board-report/{id} | Real twin-sim verdicts, SIMULATED-TWIN badged; consent-gated 403 | app/runtime_api.py:160,181,192,200,218,238 |

## 14 Incident Response (`Views["incident-response"]`)

| Widget | API Route | Real / Empty / Demo | File:Line |
|---|---|---|---|
| KPIs + incident table + drawer | GET /api/defense/incidents (session) | Real tenant incidents | app/defense/api.py:215 |
| Report Incident | POST /api/defense/incidents (session) | Real create | app/defense/api.py:204 |
| Transition | PUT /api/defense/incidents/{id} (session) | Real; backend validates (400 shown) | app/defense/api.py:223 |

## 15 Autonomous Remediation (`Views["autonomous-remediation"]`)

| Widget | API Route | Real / Empty / Demo | File:Line |
|---|---|---|---|
| Flow KPIs + actions table | GET /api/defense/actions (session) | Real tenant actions | app/defense/api.py:302 |
| Pending approvals + decide | GET/POST /api/defense/approvals* (session) | Real; SoD enforced server-side | app/defense/api.py:251,263 |
| Propose / execute / verify / rollback | POST /api/defense/actions* (session) | Real; confirms before execute/rollback | app/defense/api.py:236,278,290 |

## 16 Defense Policy Center (`Views["defense-policy-center"]`)

| Widget | API Route | Real / Empty / Demo | File:Line |
|---|---|---|---|
| Active policy rules | GET /api/defense/policy (session) | Real version+rules | app/defense/api.py:180 |
| Save policy | PUT /api/defense/policy (session) | Real; JSON validated client+server | app/defense/api.py:187 |
| Pack library | GET /policies | Real packs | app/policy_api.py (list handler) |
| Exceptions | — (not in schema) | Empty + honest not-modeled note | — |

## 17 Global Threat Intelligence (`console-views-intel.js` Views["threat-intelligence"])

| Widget | API Route | Real / Empty / Demo | File:Line |
|---|---|---|---|
| Local intel panel | GET /api/console/intel-status | Real local counts | app/console_api.py:319 via app/intel/feeds.py LocalIntelAdapter |
| External feeds panel | GET /api/console/intel-status | Empty: configured=false, feeds=[] | app/console_api.py:319 via app/intel/feeds.py ExternalFeedStub |
| Blocked tools chart | GET /gateway/logs?limit=200 | Real local blocks | app/gateway_api.py (logs handler) |
| Threat Origins map (real Leaflet, keyless layers, search) | GET /api/console/threat-geo | Real pins only; Empty map + honest text when no geo source | app/console_api.py:264; console-ui.js worldMap |
| Map summary (separate card below map) | GET /api/threat-map | Real last audit or Empty | app/threat_lab_wiring.py:205 |

## 18 Digital Forensics (`Views["digital-forensics"]`)

| Widget | API Route | Real / Empty / Demo | File:Line |
|---|---|---|---|
| Investigations | GET /api/defense/incidents (session) | Real tenant incidents | app/defense/api.py:215 |
| Timeline + custody drawer | GET /api/defense/audit?limit=200 (session) | Real stored entries | app/defense/api.py:328 |

## 19 AI Agent Intelligence (`Views["agent-intelligence"]`)

| Widget | API Route | Real / Empty / Demo | File:Line |
|---|---|---|---|
| Connected Apps | GET /agents | Real registry rows | app/agents_api.py:183 |
| Twin AI Agents + block counts | GET /api/twin/agents + /gateway/logs (session) | Real; blocks joined on agent_id | app/twin/api.py:156 |

## 20 Threat Correlation Center (`Views["threat-correlation"]`)

| Widget | API Route | Real / Empty / Demo | File:Line |
|---|---|---|---|
| Correlation graph + leads (explicit Run) | POST /api/defense/correlate (session) | Real groups; node size/color = stored risk | app/defense/api.py:164 |

## 21 Compliance Center (`console-views-gov.js` Views["compliance-center"])

| Widget | API Route | Real / Empty / Demo | File:Line |
|---|---|---|---|
| Coverage KPIs + framework table + gaps | GET /dashboard/compliance | Real % or null; mapping-only banner, no certification | app/dashboard_api.py:348 |

## 22 Audit & Evidence Vault (`Views["audit-evidence-vault"]`)

| Widget | API Route | Real / Empty / Demo | File:Line |
|---|---|---|---|
| Global Audit Log + search | GET /api/audit-log?limit=200 | Real rows; 403 → upgrade Empty | app/audit_log_api.py:39 |
| Defense Audit | GET /api/defense/audit?limit=200 (session) | Real entries or sign-in Empty | app/defense/api.py:328 |

## 23 Executive Reports (`Views["executive-reports"]`)

| Widget | API Route | Real / Empty / Demo | File:Line |
|---|---|---|---|
| Score/scans/blocks/incidents KPIs + trend + outcomes | GET /api/console/executive | Real globals; tenant fields null+noted | app/console_api.py:211 |
| Compliance snapshot | GET /dashboard/compliance | Real or "Not yet audited" | app/dashboard_api.py:348 |
| Exports | GET /api/export/pdf + /csv | Real files; tier-gated | app/export_api.py:251,268 |

## 24 Enterprise Administration (`Views["enterprise-admin"]`)

| Widget | API Route | Real / Empty / Demo | File:Line |
|---|---|---|---|
| Identity & tenants + create tenant + onboarding link | GET /api/enterprise/me (names+email), POST /tenants (session) | Real memberships | app/enterprise_api.py:114,132 |
| Billing (current plan + Plans link) | GET /api/platform/billing/plans + /subscription (session) | Real config; payment NOT_IMPLEMENTED repeated | app/platform_api.py:103,378 |
| System health | GET /health, /ready, /api/tiers | Real statuses | app/main.py (health/ready), tiers |
| Integrations + Deployment Config | GET /api/platform/integrations, /api/enterprise/config/health (session) | Real JSON or sign-in Empty | app/platform_api.py:323; app/enterprise_api.py:666 |
| SSO/MFA/API keys | — (not implemented) | Honest not-claimed notes, no fake status | — |
| Provider Settings (LLM) card + dialog drawer | GET /settings/catalog + /settings/provider, POST /settings/provider + /settings/provider/test | Real catalog/selection; Save shows backend 400 verbatim; test probes saved selection | app/settings_api.py:57,67,77,117 |
| Sales Leads inbox (admin only) | GET /api/leads (session + users:manage) | Real newest-first leads; 403 honest empty for non-admins | app/leads_api.py:84 |

## Shell chrome (all screens, `console-ui.js` + `console.js`)

| Widget | API Route | Real / Empty / Demo | File:Line |
|---|---|---|---|
| Sidebar (role-filtered, SVG icons, active glow, collapse+tooltips) | Local SCREENS registry + ICONS; role from stored session (no fetch) | Admin/signed-out: full registry incl. Command Center; signed-in client: My Organization/My Threat Lab/Advanced Threat Lab/My Reports/My Plans only | console-ui.js renderShell/icon |
| Org selector (real names + roles) + Create Organization button | GET /api/enterprise/me (session) | Real tenants; switch = real tenant header; zero-org shows create button | app/enterprise_api.py:114 |
| Plan badge | GET /api/platform/billing/subscription (session) | Real plan name, hidden when signed out | app/platform_api.py:378 |
| Open-data state | — (no session) | "Demo Org - Open Data"; tenant panels show sign-in Empty | console-ui.js refreshTopMeta |
| Environment selector | sessionStorage; sent as twin env param | Real parameter (sim/import env) | console.js |
| Notifications dropdown | GET /api/platform/notifications (session) | Real pending approvals/open incidents + deep links | app/platform_api.py:90 |
| Profile dropdown (org, plan, sign out) | GET /api/enterprise/me + /billing/subscription (session) | Real user/org/plan; sign out revokes server-side | app/enterprise_api.py:114; app/platform_api.py:378 |
| Sign in / Create account | POST /api/enterprise/auth/register + /auth/login | Real PBKDF2 accounts + 12h sessions | app/enterprise_api.py:88,98 |
| Global search drawer | GET /api/platform/search?q= (session) | Real tenant results, capped 100 | app/platform_api.py:70 |

## 25 Plans & Billing (`console-views-gov.js` Views["plans"])

| Widget | API Route | Real / Empty / Demo | File:Line |
|---|---|---|---|
| Currency toggle India (INR) / Global (USD), default INR | Client-side re-render, choice in sessionStorage | N/A (display state, no fetch) | console-views-gov.js planCurrency/renderPlans |
| Monthly cards Pro / Pro Max / Pro Ultra (final premium prices + features + badges) | Static final sheet; Request Quote buttons | Display per spec; no gateway, no discount, no offer | console-views-gov.js MONTHLY_PLANS |
| One-time cards Single Audit / Full Red Team / Yearly Enterprise | Static final sheet; Contact Sales buttons | Display per spec; DIRECT ONLY note | console-views-gov.js ENTERPRISE_PLANS |
| Monthly vs Enterprise difference table (6 rows) | Static copy per spec | N/A (explanatory text) | console-views-gov.js DIFF_ROWS |
| Why Premium note | Static copy per spec | N/A (no competitor names, no fake claims) | console-views-gov.js renderPlans |
| Request form drawer (Name, Company, Email, Phone, Plan auto-filled, Message) | POST /api/leads (public, validated) | Real persisted lead; exact 24h + Direct Bank Transfer success copy | app/leads_api.py:52 |
| Current subscription strip (signed in only) | GET /api/platform/billing/subscription (session) | Real plan_id/status; payment DIRECT ONLY | app/platform_api.py:378 |

## 26 Organization Profile (`console-views-org.js` Views["organization-profile"])

| Section | API Route | Real / Empty / Demo | File:Line |
|---|---|---|---|
| 1 Identity (fields + edit + logo URL) | GET /api/enterprise/tenants/{id}, GET+PUT /api/platform/org/profile (session) | Real tenant + profile; PUT diffs into history; contact email round-trips raw (redaction bug fixed) | app/enterprise_api.py:193; app/platform_api.py:136,148 |
| 2 Verification + complete % | GET /org/verification, POST /org/verify-domain, GET /org/profile-status (session) | Both verifications honestly false; 6 real checks + percent + missing actions | app/platform_api.py:192,210,219 |
| 3 Team (roles, logins, invites) | .../members GET+PUT+DELETE, .../member-logins, .../invites (session) | Real memberships; last login = last session or N/A; invite tokens manual | app/enterprise_api.py:208,362,382,400,215 |
| 4 Connect (cloud/code/agent/keys/chat) | GET /api/platform/integrations, .../api-keys (session) | Twin/keys real; cloud/code/chat honestly NOT IMPLEMENTED, never Connected | app/platform_api.py:323; app/enterprise_api.py:262 |
| 4b Connected App Registry (form + list) | GET /agents + POST /agents, POST /api/export/framework-tags (best-effort tag) | Real registry rows; key encrypted, mask only back; 400 shown verbatim | app/agents_api.py:137,178; app/export_api.py:290 |
| 5 Threat Lab (scans, posture, schedule) | GET+POST /scans, PUT /org/preferences (dashboard key + session) | Real global scans (labeled not-org-scoped); org posture N/A with reason | app/scans_api.py:231,430; app/platform_api.py:174 |
| 6 Compliance + reports | GET /dashboard/compliance, GET /api/export/pdf + /csv | Real pcts or N/A (NIST N/A); downloads are live blobs or real 403 | app/dashboard_api.py:359; app/export_api.py:250,267 |
| 7 Billing + usage + Pay Invoice | GET /billing/subscription + /upgrade-requests, GET /api/twin/overview + /agents, GET /api/invoices + POST .../proof (session) | Real enforced record; usage from live counts; own Direct-Transfer invoices + UTR proof upload; upgrade requests still log-only | app/platform_api.py:378,370; app/twin/api.py:86,155; app/invoices_api.py |
| 8 Notifications | GET+PUT /org/preferences (session) | Real persisted toggles; consumers: none yet (disclosed) | app/platform_api.py:166,174 |
| 9 Developer (keys, webhooks, limits) | .../api-keys, .../webhooks CRUD + /test, GET /config/health (session) | Real keys (last-used tracked); webhook test = real HTTP result; live quota | app/enterprise_api.py:262,425,442,454,469,496,666 |
| 10 Activity (audit, logins, history) | GET /api/audit-log (tier-gated), .../login-history, GET /org/profile-history | Real rows or real 403; IP/device not recorded (stated) | app/audit_log_api.py:38; app/enterprise_api.py:412; app/platform_api.py:265 |
| 11 Danger (export, transfer, delete) | GET .../export, POST .../transfer, DELETE .../tenants/{id} (session) | Real JSON export (masked); transfer/delete need exact org name + confirm; audit-logged | app/enterprise_api.py:532,562,590 |

## Onboarding wizard — hidden route `#/onboarding` (`console-views-onboard.js` Views["onboarding"])

| Step | API Route | Real / Empty / Demo | File:Line |
|---|---|---|---|
| 1 Create Organization (name/domain/industry/size/contact) | POST /api/enterprise/tenants + PUT /api/platform/org/profile (session) | Real tenant + profile; existing orgs listed from /me | app/enterprise_api.py:132; app/platform_api.py:148 |
| 2 Invite Team (email + Admin/Analyst/Viewer) | POST+GET /api/enterprise/tenants/{id}/invites, GET .../members (session) | Real token invite, manual delivery (no SMTP); token shown once | app/enterprise_api.py:204,215,238 |
| 2b Redeem (invitee path) | POST /api/enterprise/invites/redeem (session) | Real membership iff session email matches invite | app/enterprise_api.py:249 |
| 3a Cloud Connector (AWS/Azure/GCP) | — (not implemented) | Honest NOT IMPLEMENTED; setup guidance is docs text, never Connected | — |
| 3b Code Connector (GitHub/GitLab) | — (not implemented) | Honest NOT IMPLEMENTED; never Connected | — |
| 3c Agent Install (key + curl heartbeat + check) | POST .../api-keys, POST /api/enterprise/agent-heartbeat (key), GET .../agent-heartbeat (session) | Real key mint (once), real stored heartbeat + freshness | app/enterprise_api.py:262,312,321 |
| 3d Manual API Key (generate/list/revoke/verify) | POST+GET+DELETE .../api-keys, POST .../api-keys/verify (session) | Real hash-stored keys, masked list, real verify | app/enterprise_api.py:262,274,285,299 |
| 4 Verify Connection | GET /api/platform/integrations + heartbeat statuses (session) | Real Connected/Pending/Failed/Unavailable rows | app/platform_api.py:323 |
| 5 Run First Audit | POST /scans (dashboard key) | Real persisted scan + metrics | app/scans_api.py:231 |

## 27 Admin Command Center — hidden route `#/admin-command-center` (`console-views-gov.js` Views["admin-command-center"])

Admin-only by server verdict: every `/api/admin/*` route 401s anonymous and 403s global clients (existing session auth + global_role check, no new auth). Clients opening the hash see "Access Denied - Admins only" with zero admin data. Sidebar is role-filtered: Admins keep the full registry incl. Command Center; signed-in clients see only My Organization / My Threat Lab / Advanced Threat Lab / My Reports / My Plans. Login redirects Admin → `#/admin-command-center`, Client → `#/dashboard/console` (own org alias). Direct Bank Transfer only — no gateway.

| Widget | API Route | Real / Empty / Demo | File:Line |
|---|---|---|---|
| Top cards (clients, pending, threats today, revenue paid, pending) | GET /api/admin/overview (admin) | Real counts + sums; threats = today's gateway DENYs | app/admin_api.py |
| Client Requests table + Accept/Reject/View Details | GET /api/admin/leads, GET .../leads/{id}, PUT .../accept + .../reject (admin) | Real leads + backend prices; Accept creates invoice, never activates | app/admin_api.py; app/organization.py (OrgStore leads/invoices) |
| Invoices & Proofs + PDF + Verify & Mark Paid / Reject Proof | GET /api/admin/invoices (+/{id}, +/{id}/pdf), GET /api/admin/payments, POST .../verify + .../reject-proof (admin) | Real invoice rows + proofs; PDF rendered offline via reportlab; Paid only via verify (activates plan + auto-starts first scan + audit) | app/admin_api.py; app/invoices_pdf.py |
| All Plans + Edit Price | GET /api/admin/plans, PUT /api/admin/plans/{id} (admin) | Real backend-stored prices; edits persist + reflect live | app/admin_api.py; app/organization.py (plan_prices) |

## 28 Client billing — Pay Invoice + public prices (`console-views-org.js` S7, `console-views-gov.js` plans)

| Widget | API Route | Real / Empty / Demo | File:Line |
|---|---|---|---|
| S7 Pay Invoice list + proof form (UTR + receipt + amount + date) + PDF | GET /api/invoices (+/{id}, +/{id}/pdf), POST .../proof (session, own-data only) | Real own invoices; upload → Proof Uploaded, never Paid; 403 for others' | app/invoices_api.py |
| Plans sheet live prices (Request Quote only, no Edit Price) | GET /api/plans (public) | Real backend prices override built-in fallback amounts | app/invoices_api.py; console-views-gov.js refreshPlanPrices |

## 29 Advanced Threat Lab — console route `#/threat-lab` (`console-views-redteam.js` Views["threat-lab"])

Migrated 1:1 from the retired classic page (same twin dropdown incl. `audit_config_sample.json`, same `avg_refund_value`/`daily_txn_volume`/`downtime_cost_per_hour` defaults 2000/500/50000, same Quick Demo 5 / Full Audit 73 / Expanded 500+ buttons, same progress/cancel flow, same worst-attack/compliance/chain-graph/replay/fix-kit/certificate sections, same json/md/html report downloads, same twin-only warning). Old URLs `/dashboard/threat-lab` + `/threat-lab` 302 to `/dashboard/console#/threat-lab`. Scoped: clients run/list their own org; Admins list all orgs with a selector. Finished runs persist to the org AND feed `/api/threat-map`, so Red Team Command + Red Team Reports update as before. Export CSV stays in Red Team Reports (not duplicated).

| Widget | API Route | Real / Empty / Demo | File:Line |
|---|---|---|---|
| Run Audit form + 3 buttons + progress + Cancel | POST /api/threat-lab/run, GET .../jobs/{id}, DELETE .../jobs/{id} (session + tenant) | Real FullAuditRunner jobs; 202 queued, 2s poll, ETA, cancel flag | app/threatlab_api.py; app/threat_lab_page.py (engine) |
| Results (score/counts/worst/compliance/graph/replay/fix/cert/downloads) | GET .../jobs/{id}/result, GET .../download?file=json\|md\|html (session + tenant; 404 foreign) | Real audit sections; disk paths never leak (download URLs only) | app/threatlab_api.py; app/threat_lab_page.py summarize_audit_full |
| Audit History (+ Admin org selector) | GET /api/threat-lab/audits (+?tenant_id=, ?all_orgs=true admin-only) | Real per-org persisted rows; empty state when none | app/threatlab_api.py; app/organization.py (threatlab_audits) |

## 30 Self-Learning — Threat Lab Learning card + Admin Learning (`console-views-redteam.js`, `console-views-gov.js`)

Additive engine on top of the existing audit/fix flows: every finished audit, red-team simulation, and defense execute appends a redacted row to `learning_memory` via guarded hooks that can never fail the run. Novel audit patterns become DRAFT `learned_playbooks` (deduped); only a global-Admin decision activates (`approved`) or blocks forever (`rejected`) — drafts are invisible to clients. **Approved = Executed:** every console audit start compiles the org's approved rows into real executable `Playbook` re-probes (`TL-LEARNED-*`, safe read-only twin steps + learned indicators) and appends them to the run-list after the registry playbooks; each runs failure-isolated (errors log + record BLOCKED, audit continues, cancel still propagates). Results carry a `learned_playbooks` section (id/title/status/evidence) through the audit dict, JSON report, persisted summary, and full-result API. Failed red-team attacks store the why + a suggested `redteam_variants` entry so the next run does not repeat the base attack. Approval Gate still applies to every fix.

| Widget | API Route | Real / Empty / Demo | File:Line |
|---|---|---|---|
| Threat Lab Learning card (Total Playbooks 73 + N Learned, learned table w/ LEARNED badge, variants) | GET /api/learning/stats, GET /api/learning/playbooks?status=approved, GET /api/learning/variants?last_run=true (session + tenant) | Real learned rows; clients see counts + "KryomShield learned N new protections for you" only, Admins see full tables | app/learning_api.py; app/learning_store.py; app/learning_engine.py |
| Audit execution of approved learned playbooks + "Learned Playbooks Used: N" result card | POST /api/threat-lab/run (auto-appends compiled TL-LEARNED-* probes to the run-list), GET .../jobs/{id}/result (learned_playbooks section) | Real execution inside FullAuditRunner (failure-isolated per playbook); totals = registry + learned | agentshield/threat_lab/audit_runner.py (extra_playbooks); app/learning_engine.py (compiler); app/threatlab_api.py; app/threat_lab_page.py (summaries) |
| Admin Learning KPI + Learned Playbooks - Pending Approval (Approve/Reject) | GET /api/learning/stats?all_orgs=true, GET /api/learning/playbooks?status=draft&all_orgs=true, POST .../playbooks/{id}/approve + .../reject (global Admin only; clients 403) | Real totals/pending/success-rate + draft rows; decisions audit-logged | app/learning_api.py; app/admin_api.py (auth pattern) |
