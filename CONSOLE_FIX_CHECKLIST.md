# Console Fix Checklist — icons + map + org flow (user verification)

> 2026-12-02: classic `/dashboard` page and `/dashboard/platform`
> shell are DELETED; both URLs 302 to `/dashboard/console`. The
> console is the SINGLE SOURCE OF TRUTH. Checks below referencing
> only the console remain valid; anything naming the old pages is
> obsolete.

No browser exists in this environment, so these checks must be run by a
human with a browser. Start the server, open the console, and confirm
each row. Take one screenshot per section.

```powershell
# terminal 1: start the server (from the repo root)
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
# browser: http://127.0.0.1:8000/dashboard/console
```

## 0. Console health (all screens)

- [ ] No console errors: open DevTools → Console, reload, click through
      screens. Expect zero red errors.
- [ ] No failed fetches: DevTools → Network, reload each screen. Expect
      no 4xx/5xx except 401s on tenant endpoints while signed out
      (those render the "Sign in required" empty state, not a blank).
- [ ] Sidebar is identical on every screen: icon + name, no 01/02
      numbers anywhere. Collapse (Collapse button) shows icons only
      with name tooltips on hover.
- [ ] Topbar breadcrumb shows the screen icon + name (no numbers).

## 1. Sidebar icons (Task 1)

- [ ] Each of the 25 sidebar entries shows a line-style SVG icon, no
      emoji, no numbers. Spot-check: Command Center (grid), Live
      Activity (pulse), Digital Twin (nodes), Red Team Command
      (crosshair), Defense Command (shield-check), Global Threat
      Intelligence (globe), Plans & Billing (crown, last entry).
- [ ] Active entry glows blue (left bar + icon glow).
- [ ] View headers (h1) show the same icon as the sidebar entry.

## 2. Real world map (Task 2 + tile-policy fix + Google-Maps-like UX)

Tiles: Leaflet + Esri keyless layers ONLY
(`server.arcgisonline.com`). CARTO is BANNED (its CDN started
returning key-required tiles); direct OSM tile-server use was
removed earlier (usage-policy 403s). No Google Maps API, no
Mapbox, no keyed provider anywhere.

- [ ] Screen 01 "Global Threat Map": a real pannable/zoomable dark
      world map (Esri attribution visible), NOT text, NOT a
      screenshot, NO "403 Access blocked" tiles, and NO
      key-required tiles anywhere.
- [ ] Street Dark / Street Light test (Esri-only fix): both MUST show
      a real map. DevTools → Network: tile requests go to
      `server.arcgisonline.com` only; **zero** requests to
      `basemaps.cartocdn.com`, `tile.openstreetmap.org`, `mapbox`,
      or `googleapis`; **zero** 403s.
- [ ] Layer test: top-right switcher has Street Dark (default), Street
      Light, Street, Satellite, Hybrid. One click switches; Hybrid
      shows satellite + labels; reload keeps your last choice.
      Country/city names stay visible on Dark/Light/Hybrid (explicit
      label overlays); pure Satellite has none by design.
- [ ] DevTools Console shows "KRYOMSHIELD MAP TILES:" with the exact
      tile URLs in use (proves fresh JS, not cached). See MAP_DEBUG.md
      if tiles still look stale (hard refresh steps).
- [ ] No demo toggle anywhere on the map: no "Show Demo Threats"
      button, no sample pins. Only real pins from threat-geo, or the
      honest empty state.
- [ ] Search test: type "Pune" → suggestions with City/State/Country →
      select "Pune, India" → map flies there (city zoom) and a card
      reads "Pune, India - 0 threats found" + "No threat data yet for
      this location - connect a source". Repeat for "India" (country
      zoom), "USA", and "London". Never any invented threat for a
      city.
- [ ] Click anywhere on the map: reverse-geocoded City, Country + its
      threat card appear. Click a pin (when real pins exist): drawer
      with threat details, city, country, severity, time.
- [ ] "My Location" button: with permission, flies to you; denied →
      honest message. Fullscreen button expands the map; zoom +/-
      works (Leaflet control, left side).
- [ ] Empty state: with no geo source the map still renders and a bar
      reads exactly "No threat data yet - connect a source to see live
      threats".
- [ ] Legend (bottom-right): Severity high/medium/low colors.
- [ ] Audit text is NOT inside the map: "Last Audit Summary" is a
      separate small card below the map.
- [ ] Screen 17 "Threat Origins (local geo)": same map component, same
      layers/search/empty state, same separate summary card.
- [ ] Zero pins appear out of nowhere: with no data there are no pins.
      (Pins require stored lat/lng, which no current source writes.)
- [ ] Offline/tile-failure fallback: in DevTools → Network, block all
      tile hosts (or go offline) and reload. After 3 failed tiles the
      card switches to the offline SVG schematic: dark continent
      outlines, gray country TEXT labels + hollow city squares
      (geography, not threats), same legend, same empty-state text,
      zoom buttons, drag-pan, disabled search box + "Offline - map
      tiles unavailable", and a corner note "Offline schematic —
      coastlines simplified". Never 403 tiles, never a blank map.

## 3. Organization + connect flow (Task 3)

- [ ] Signed out: topbar org slot reads "Demo Org - Open Data".
- [ ] Sign in (top-bar Sign in) or Create account with a 12+ char
      password. New account with zero orgs: topbar reads
      "No organization — create one" and a "Create Organization"
      button appears.
- [ ] Click it → `#/onboarding` 5-step wizard with stepper:
  1. [ ] Create Organization: fill name/domain/industry/size, Create.
         Org appears in the topbar by NAME (not an id).
  2. [ ] Invite Team: invite an email as Analyst. A token is shown
         ONCE with "no SMTP configured" note. Members table lists you;
         invites table lists pending.
  3. [ ] Connect Company: Cloud and Code cards read NOT IMPLEMENTED
         and never Connected. Agent Install mints a key and prints a
         curl command — copy it, run it in a terminal, then "Check
         heartbeat" reads Connected. Manual API Key generates a
         once-shown key, masked list, revoke works.
  4. [ ] Verify Connection: Run checks → real rows (Connected /
         Pending / Failed / Unavailable). Paste-verify a key → Valid.
  5. [ ] Run First Audit: needs the dashboard key (top-bar Key button
         on a secured server). Runs POST /scans, shows persisted
         metrics, links to Command Center.
- [ ] Skipping connect leaves honest empty states, no fake data.
- [ ] DevTools → Application → Session Storage: invite tokens and
      tenant API keys NEVER appear (only the dashboard key envelope,
      session token, tenant id, env label).

## 4. Plans — FINAL premium sheet (rebuilt; old placeholder sheet gone)

- [ ] Sidebar "Plans & Billing" (crown) → `#/plans`. Currency toggle
      defaults India (₹); Global switches all 6 cards to $ instantly,
      no reload.
- [ ] Monthly: Pro ₹9,999/$199, Pro Max ₹29,999/$599 (Most Popular),
      Pro Ultra ₹99,999/$1,999 (Best Value), exact feature bullets,
      "Request Quote" buttons. One-time: Single Audit
      ₹500,000–1,000,000/$15–30k, Full Red Team
      ₹2,500,000–5,000,000/$75–150k (Most Advanced), Yearly
      Enterprise ₹10,000,000–20,000,000 (₹10M–₹20M)/$150–300k
      (Enterprise), "Contact Sales" buttons. 100% English, no
      discount, no offer, no gateway.
- [ ] Difference table (6 rows) + Why Premium note render verbatim.
- [ ] Any card button → drawer with "Our team will contact you.
      Payment via Direct Bank Transfer / Invoice." + form (Name,
      Company, Email, Phone, Plan auto-filled, Message). Submit →
      "Request received. Our team will contact you in 24 hours.
      Payment via Direct Bank Transfer / Invoice."
- [ ] Screen 24 "Sales Leads" card: signed-out → sign-in prompt;
      non-admin → "Admins only"; org admin → newest-first table with
      the submitted lead.
- [ ] Signed in: current-subscription strip shows server plan/status.
      Topbar plan badge + screen 24 billing card unchanged.
- [ ] On PRO, open Attack Simulation Lab → Upgrade card (no lab UI, no
      fake data). "Request PRO MAX" logs a request id; the plan does
      NOT change and no payment is taken.

## 5. Session + dropdowns (Task 5)

- [ ] Signed out: avatar shows "D", profile dropdown reads
      "Demo Org - Open Data" (never mixed with signed-in org data).
- [ ] Signed in: topbar shows real org name + role, avatar shows your
      initial. Profile dropdown shows user email, org + role, plan,
      and working Sign out (top-bar button still says Sign out too).
- [ ] Bell: count badge matches pending approvals + open incidents;
      clicking opens the dropdown with items linking to the right
      screens (approvals → Remediation, incidents → Incidents).
      Signed out, the bell shows the sign-in prompt, not items.

## 6. Organization Profile (11 sections)

Open `#/organization-profile` from the sidebar (Building icon), the
topbar "Profile" button, or Admin → Organization Profile. Requires
sign-in + an org; signed out shows the sign-in state.

- [ ] S1 Identity: all fields render (logo placeholder or URL image,
      read-only org id, created/updated). Edit Profile → change 2
      fields → Save → "(N field(s) changed)" → values persist after
      reload. Bad URL shows the honest 422 error.
- [ ] S2 Verification: Domain/Email read Not Verified with reason;
      Verify shows NOT IMPLEMENTED (never fake Verified); complete %
      bar + missing list with working Complete links.
- [ ] S3 Team: members with roles, last login (or N/A), invites with
      Pending/Accepted/Expired. Invite works (token shown once),
      role change persists, Remove asks + works.
- [ ] S4 Connect: cloud/code/chat rows read NOT IMPLEMENTED or Not
      Connected and never Connected. Agent mint prints a working curl;
      key generate shows once; revoke works.
- [ ] S5 Threat Lab: with the dashboard key, history + failed totals
      show; without it, the honest key error shows. Run New Scan
      persists; scheduled toggle saves (note says no worker yet).
- [ ] S6 Compliance: ISO/SOC2/GDPR % or N/A with label; NIST N/A.
      PDF/CSV download from live data, or the real tier 403. No fake
      links.
- [ ] S7 Billing: plan badge, usage counts vs enforced limits, split
      disclosed, no invoices + no method, Plans link.
- [ ] S8 Notifications: toggle channels + severity + summaries → Save
      → reload → still set (backend persisted).
- [ ] S9 Developer: key create (once) / revoke; webhook add / test
      (real HTTP result) / toggle / delete; live rate-limit quota;
      /docs link opens.
- [ ] S10 Activity: audit rows or honest tier 403; login history with
      "not recorded" IP/device; profile history shows Old → New;
      search filters.
- [ ] S11 Danger: export downloads real JSON (masked); transfer needs
      exact org name + confirm and swaps roles; delete needs exact
      name + confirm and removes the org (use a throwaway org).

## 7. Delete old company account (done 2026-12-02, local only)

Old test org `KryomCode` (tenant `e053d32c30f8450ab50010ded39dc516`)
with member `govindkadam0369@gmail.com` (org_admin) was removed via
real backend delete, not frontend hide. Steps to reproduce on any
throwaway org:

- [ ] Sign in, create a session, note the tenant id + exact org name.
- [ ] `GET /api/orgs` BEFORE: list contains the old org.
- [ ] `DELETE /api/enterprise/tenants/{id}` with
      `{"confirm_name": "<exact org name>"}` as org_admin.
- [ ] Backend removes: tenant row, memberships, invites, API keys,
      heartbeats, webhooks, org profiles/preferences/history,
      tenant leads, tenant-scoped scans. Global/unassigned scans stay.
- [ ] Audit proof: `audit_log` rows `tenant.deleted` + `user.deleted`
      carry who (actor + email), when (timestamp_utc), which org
      (tenant_id + name) and counts (members/leads/scans).
- [ ] `GET /api/orgs` AFTER: old org absent. Global tenant list empty
      when it was the only org. Scans count unchanged (8 kept).
- [ ] Orphaned test users (zero remaining orgs) deleted + audit-logged
      so the personal email can sign up fresh. No other org touched.

## 8. New personal Admin signup (verify in browser)

First personal signup becomes Admin automatically when no Admin
exists yet. Only ONE Admin is created by signup; later signups and
all company-email signups become Client.

- [ ] Open console, top-bar Sign in → Create account shows: Name,
      Personal Email, Password (12+ chars), Company Name optional
      (e.g. `KryomShield Admin` / `KryomLabs`).
- [ ] Sign up with a personal email (gmail/outlook/yahoo/icloud/proton)
      as the first account → lands on `#/admin-command-center`
      (Personal Admin card + orgs + leads), not the client dashboard.
- [ ] `GET /api/enterprise/me` shows `global_role: admin`,
      `display_name`, `company`. `GET /api/orgs` lists your orgs.
- [ ] Second signup (any email) → `global_role: client`, lands on
      `#/onboarding`. Company email as first signup → client too.
- [ ] Client opening `#/admin-command-center` sees `Admins only`.
- [ ] Promotion: Admin `PUT /api/enterprise/users/{id}/global-role`
      `{"role": "admin"}` works; the same call as Client → 403.
- [ ] pytest stays green incl. `tests/test_personal_admin_signup.py`
      (6 tests: admin-first, client-second, company-email, promote
      guardrail, old-org-gone, signup/redirect markers).

## 9. Admin Command Center + Direct payment (verify in browser)

Owner console at `#/admin-command-center`, backend-gated (every
`/api/admin/*` 403s clients). Direct Bank Transfer only — no
gateway, no card input anywhere.

- [ ] Login as Admin → lands on `#/admin-command-center`. Sidebar
      shows the full registry incl. Command Center.
- [ ] Login as Client → lands on `#/dashboard/console` (own org).
      Sidebar shows ONLY My Organization, My Threat Lab, My Reports,
      My Plans — never Command Center, never admin screens.
- [ ] Client opening `#/admin-command-center` sees exactly
      `Access Denied - Admins only` and no admin data (server 403).
- [ ] Top cards read live numbers: Total Clients, Pending Requests,
      Live Threats Today, Total Revenue Paid, Total Pending Payment.
- [ ] Client Requests table: Company, Contact, Plan, Amount (INR +
      USD from backend prices), Date, Status. View Details opens the
      request drawer. Reject asks + marks Rejected (no invoice).
- [ ] Accept → invoice created (Invoice Sent), plan NOT activated
      yet (org still on PRO). Invoice PDF downloads and shows Invoice
      Number, Company, Plan, INR + USD amounts, bank/UPI/GST
      placeholders, 50% Advance / 50% After Report terms.
- [ ] Client org profile §7 Billing shows the invoice under
      `Pay Invoice` with PDF download. Submit proof: UTR Number +
      Receipt file name + Amount Paid + Date → status Proof Uploaded.
      Plan still NOT active.
- [ ] Admin invoice row shows the proof. `Verify & Mark Paid` →
      Paid: plan activates for that org, first scan auto-starts,
      audit log records payment + activation. `Reject Proof` → Rejected
      with reason; client may upload a corrected proof.
- [ ] All Plans lists the 6 plans with backend prices. Edit Price →
      Save persists server-side; `#/plans` sheet and new invoices
      show the edited price (no redeploy, no hardcode).
- [ ] Client `#/plans` shows Request Quote only: no Edit Price
      button, no leads list anywhere on the page.
- [ ] DevTools Network as Client: zero response bodies containing
      other orgs' rows; `/api/admin/*` calls return 403.
- [ ] Map, org profile, plans sheet, and session behavior unchanged
      (re-run §§1–6 spot checks + full pytest green).

## 10. Login repair: no 500, no demo, real auth only (2026-12-02)

Bug: after Admin login, `#/admin-command-center` showed `Could not
load this panel - Internal server error`; client org page also
errored. Root cause (server traceback): `OrgStore.initialize()`
ran `CREATE INDEX idx_leads_status ON sales_leads(status)` BEFORE
backfilling the `status` columns on legacy DBs → `sqlite3
.OperationalError: no such column: status` → 500 on every
`/api/admin/*` and `/api/invoices` call. Fresh test DBs never hit
it (table created with the columns). Fixed by migrating columns
first, index second; live DBs self-heal on the next request
(requires a server restart to pick up the code).

- [ ] Restart the server, login as Admin → Command Center loads
      with live numbers (zeros on empty data: 0 clients, 0 pending,
      0 threats, 0 revenue) — no `Internal server error`.
- [ ] Login as Client → lands on `#/dashboard/console` (own org);
      org profile §7 Billing loads invoices without panel errors.
- [ ] Sign-in drawer offers ONLY Email + Password (+ Name/Company
      on signup) with Sign in + Create account. No demo button, no
      auto-fill, no guest login anywhere in the console.
- [ ] Wrong password → honest error, no session. Right password →
      session works. Passwords stored PBKDF2-hashed, never plain.
- [ ] Logout → session revoked server-side; refresh asks to sign
      in again (open-data state, never a silent demo login).
- [ ] `tl-viewer-label` still renders on the legacy Threat Lab
      page (stays hidden); its localStorage role flag is gone —
      tier/auth gating is backend-only now.
- [ ] Note kept as-is: `Demo Org - Open Data` is the signed-out
      open-data label, not a login (no session, no credentials);
      `Quick Demo` is a Threat Lab audit mode, not an account.
- [ ] pytest green incl. `tests/test_login_repair.py` (5 tests:
      empty-DB overview 200 + zeros, legacy-DB migration 200 +
      backfill, no-demo-strings sweep, real-login/wrong-password,
      logout-revokes + anon-401).

## 11. Threat Lab migration: classic retired, console owns it

Old `/dashboard/threat-lab` page deleted; its behavior migrated 1:1
to console `#/threat-lab` (sidebar `Advanced Threat Lab`, visible
to Admin + Client). Old URLs 302 to `/dashboard/console#/threat-lab`.
Engine untouched: same FullAuditRunner, same sample twin, same cost
math, same 5/73/500+ playbooks. New runs are tenant-scoped and
persisted to the org; finished runs still feed Threat Map +
Red Team Reports. Export CSV stays in Red Team Reports (not duped).

- [ ] Sidebar shows `Advanced Threat Lab` for Admin and Client
      (client list: My Organization, My Threat Lab, Advanced Threat
      Lab, My Reports, My Plans). Footer Threat Lab button opens
      `#/threat-lab` in the same tab.
- [ ] View shows the twin-only warning banner, then Run Audit with
      twin dropdown (Sample Vulnerable Twin + Paste JSON),
      `avg_refund_value` 2000, `daily_txn_volume` 500,
      `downtime_cost_per_hour` 50000.
- [ ] Three buttons run the real backend: Quick Demo (5, seconds),
      Full Audit (73, minutes), Expanded (500+, longer). Status +
      progress bar + ETA + Cancel behave as before.
- [ ] Results show score/level/counts, Worst Attack + loss +
      compliance, Chain Graph tables + Mermaid, Replay
      before/after, Fix Kit, Certificate + json/md/html downloads.
- [ ] Audit History lists this org's runs (View reopens results).
      Admin sees an org selector incl. All orgs; clients never see
      other orgs' jobs or audits (404).
- [ ] After a run, Red Team Command findings + Red Team Reports
      summary update from the new audit (same as classic runs).
- [ ] Old bookmarks `GET /dashboard/threat-lab` and `/threat-lab`
      302 to `/dashboard/console#/threat-lab` (no 404, no 200 page).
- [ ] No second Threat Lab UI: only `Views["threat-lab"]` in
      `console-views-redteam.js`; no `/dashboard/threat-lab` links
      in shipped console files; engine stays in
      `app/threat_lab_page.py` + `agentshield/threat_lab/`.
- [ ] pytest green incl. `tests/test_threatlab_migration.py`
      (7 tests: redirects, view markers, cross-org 404s, quick +
      full real runs + persistence + threat-map feed, no-dupe
      sweep, export-card intact).

## 12. Self-Learning for KryomShield (local only, no commit)

Additive engine: guarded hooks append redacted rows to
`learning_memory` after audits, simulations, and fixes. No
audit/fix/approval logic changed;
Approval Gate still gates every fix.

- [ ] Run a Quick Demo audit → Threat Lab Learning card shows
      "Total Playbooks: 73 + N Learned"; `GET /api/learning/memory`
      holds one entry per failed playbook (no secrets in rows).
- [ ] Novel pattern audit → draft appears in Admin Command Center
      "Learned Playbooks - Pending Approval" (Attack Type,
      Evidence, Confidence, Approve/Reject). Draft is NOT in the
      approved list and clients cannot see it.
- [ ] Admin Approve → playbook Active (approved list + Threat Lab
      table with LEARNED badge). Admin Reject → blocked forever
      (never in the approved list). Client Approve/Reject → 403.
- [ ] Failed red-team simulation → Learning card shows "Red Team
      learned N new variants from last run" + variant rows; next
      variant name differs from the base attack.
- [ ] Admin Command Center shows the Learning card (Total Learned,
      Pending Approval, Approved, Rejected, Success Rate).
      Clients see only "KryomShield learned N new protections
      for you" in Threat Lab.
- [ ] pytest green incl. `tests/test_learning.py` (audit entry,
      draft-not-active, approve/reject, client-blocked, red-team
      variants, redaction, UI markers).

## 13. Approved = Executed: learned playbooks run in audits (local only, no commit)

Every console audit start compiles the org's approved learned rows
into executable `TL-LEARNED-*` re-probes (safe read-only twin
steps + learned indicators) appended after the registry run-list.
Registry behavior unchanged; each learned probe is
failure-isolated (error → logged + BLOCKED, audit continues).

- [ ] Approve a draft → run Quick Demo → job total is 5 + N and
      the result shows "Learned Playbooks Used: N" with names +
      statuses; `total_playbooks` counts registry + learned.
- [ ] Rejected and draft playbooks never appear in any run-list
      or result (`learned_playbooks` stays empty, totals unchanged).
- [ ] A failing learned probe never crashes the audit: the run
      completes, the learned entry records BLOCKED + error note,
      and all original playbooks still report results.
- [ ] Full loop: Audit 1 (novel pattern) → draft → Admin approve
      → Audit 2 runs the new playbook → persisted audit history
      carries the learned section.
- [ ] pytest green incl. the execution tests in
      `tests/test_learning.py` (approve-runs, reject/draft-skip,
      survive-failure, end-to-end loop, markers).
