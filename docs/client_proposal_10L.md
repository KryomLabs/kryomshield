# KryomShield Red Team Audit - 10L Startup Audit

One safety check of your AI agent system, on a safe test copy. No
production touch, no real user data, no real money movement.

## Problem

One AI agent mistake can be expensive: a wrong refund, a leaked
customer record, a tool used by the wrong agent. Clients usually put
one big incident at **Rs 2-5 Cr** (their own estimate — a configurable
range, not our promise and never a guarantee). A 10L audit that finds
the gaps first costs a fraction of that.

## What We Do

- Run **73 attack playbooks** (prompt injection, memory poisoning, RAG
  poisoning, tool/MCP abuse, multi-agent chains, trust exploits).
- All attacks run on a **Twin** — a test copy you share — **not on
  production**. The runner refuses any non-twin target by design.
- Gate every tool call live with **Runtime Core**: PolicyGate verdicts
  (ALLOW / DENY / REQUIRE_APPROVAL), taint + provenance tracing, and
  a kill-switch — all simulated against the twin.
- Re-test every FAIL after your team applies the Fix Kit.

## Deliverables (Startup - 10L)

1. **Rs Impact Report** — worst attacks with rupee loss math from your
   inputs (avg refund, daily volume, downtime cost), plus a per-fail
   exploit trace.
2. **Signed Certificate** — score out of 1000 + level, with sha256
   signature hash you can verify. Self-issued; verify via hash.
3. **Fix Kit** — per-fail prompt patch, guardrail rule, tool permission
   fix, plus memory/RAG cleanup pointers.
4. **1 Re-test** — before FAIL → after PASS proof on the hardened twin.
5. **Report files** — `audit_report.json` + `.md` + `.html` (offline).
6. **Evidence manifest ZIP + board report PDF** — tamper-evident
   Evidence manifest with verdict counts, chain verification, denial
   traces, and score/1000; the air-gapped ZIP verifies offline via
   `verify.py`.

## Timeline (3 Days)

- **Day 1** — Scope + twin access: you share the twin config + impact
  inputs, we validate with the 5-playbook Quick Demo.
- **Day 2** — Full 73-playbook audit + Rs report + Fix Kit + certificate.
- **Day 3** — Fix review call + 1 re-test + final signed certificate.
- Full evidence pack (manifest ZIP + board report PDF) ships within
  2 weeks of twin access.

## Pricing (Upgrade Table)

| Plan | Price | Playbooks | Systems | Scans | Fix support |
|---|---|---|---|---|---|
| Startup Audit | **10L one-time** | 73 | 1 | 1 + 1 re-test | Best effort, business hours |
| Growth Protection | **25L quarterly** | 200+ | 5 | Weekly | Best effort, business hours (no SLA) |
| Enterprise Shield | **1Cr yearly** | 500+ | Unlimited | Daily automated | Best effort, business hours (no SLA) |

Growth adds: Board report + DPDP/RBI/SEBI/EU AI Act/NIST coverage
(mapping, not certification). Enterprise adds: scheduled simulated
red-team review (best effort; no human red team), legal cover drafts
for counsel review, and an investor trust packet. No round-the-clock
coverage is offered. SLA v1 is a DRAFT that requires owner sign-off
before any SLA applies. Full tier detail:
`agentshield/threat_lab/pricing_tiers.json`.

## Why Us

- **Twin-safe** — production is never touched; the tool refuses it.
- **Signed** — every certificate carries a verifiable sha256 hash.
- **Honest labeling** — twin-only scope printed on every report;
  simulated demo rows are badged `[SIMULATED - DEMO]`, never mixed
  silently with real data.
- **Live/Demo mode** — the dashboard defaults to real data; demo mode
  is explicit and labeled.

## Next Step

1. Sign the one-page consent form (names the twin + test window).
2. Share twin access: twin config JSON + impact inputs + allowlist of
   in-scope tools (see `docs/audit_checklist.md`).
3. We run Day 1 validation within 1 business day of receiving access.
