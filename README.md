# KRYOMSHIELD

**Full Red Team Operation for AI Agents — Attacker, Auditor, Fixer.**

[![CI](https://github.com/KryomLabs/kryomshield/actions/workflows/ci.yml/badge.svg)](https://github.com/KryomLabs/kryomshield/actions)
<<<<<<< HEAD
![Tests](https://img.shields.io/badge/tests-1713%20collected-blue)
=======
![Tests](https://img.shields.io/badge/tests-1276%20passed-brightgreen)
>>>>>>> origin/main
![Playbooks](https://img.shields.io/badge/playbooks-500%2B-blue)
![Commits](https://img.shields.io/badge/commits-172-orange)
![Python](https://img.shields.io/badge/python-3.13-blue)
[![License](https://img.shields.io/badge/license-Proprietary%20%E2%80%94%20Govind%20Sampatrao%20Kadam-lightgrey)](LICENSE)

**What is KryomShield?** A red-team platform that attacks a **Twin** (a safe
test copy of your AI agent system), measures the damage in rupees, hands you
copy-paste fixes, and re-tests the proof. Twin-safe: it never touches
production.

---

## Screenshots

Demo evidence is generated from live runs (no mockups): [manifest](docs/demo/manifest.json), [board report](docs/demo/board_report.json), [run summary](docs/demo/summary.md). This replaces the old "Add screenshots here" placeholder — screenshots are the real dashboard Runtime Live panel plus real manifest JSON from a live run.

| Dashboard | Threat Map | Enterprise Panel |
|---|---|---|
| `docs/screenshots/dashboard.png` | `docs/screenshots/threat-map.png` | `docs/screenshots/enterprise-panel.png` |

---

## Why KryomShield Is Different

| Scanner | KryomShield |
|---|---|
| Finds an issue | Proves the hack end-to-end on your twin |
| Severity guess | Rupee loss from your own numbers |
| Generic advice | Copy-paste Fix Kit per failure |
| Trust us, it's fixed | Re-test proof: before FAIL → after PASS |
| One scan | Continuous monitoring + alerts + board report |

---

## Features

- **Threat Lab** — 500+ attack playbooks: prompt injection, memory
  poisoning, RAG poisoning, tool/MCP abuse, multi-agent chains, trust
  exploits. Twin-only by design. Real-time Threat Map included.
- **Runtime Core** — every tool call gated live: `PolicyGate` verdicts
  (ALLOW / DENY / REQUIRE_APPROVAL), kill-switch, hash-chained
  `FlightRecorder`. Simulated only, twin-only.
- **Taint + Provenance** — taint labels propagate across derived events
  with declassification cutoffs; `ProvenanceGraph` traces any event
  back to its source.
- **LangGraph Adapter** — `wrap_tool_call` / `approve_and_execute`
  dict API over the runtime core; works with plain dicts, no langgraph
  install required.
- **Universal Tool Proxy + MCP API** — tool registry with JSON-Schema
  args, allowed sources, capability tokens, per-tool approval forcing,
  plus MCP JSON-RPC (`tools/list`, `tools/call`) at `/api/runtime/mcp`.
- **Evidence Manifest + Board Report** — tamper-evident manifest with
  verdict counts, chain verification, kill latency, denial traces,
  score/1000, and an honesty block; one-click board summary + PDF.
- **Air-Gapped Export** — single ZIP (manifest, board report, flight
  log, provenance, policy snapshot, README, stdlib-only `verify.py`)
  verifiable fully offline.
- **Continuous Monitoring** — weekly/monthly/quarterly schedules, last-10
  score trend per twin, alerts on new FAILs or sub-700 scores.
- **RBAC + Multi-Tenant** — Admin, Security Lead, Developer, Viewer.
  Viewers see score + certificate only; pricing is Admin-only; tenants
  cannot see each other's twins.
- **Hash-chained Audit Log** — every scan, fix, and re-test logged with
  who/when/what in tamper-evident `audit_log.jsonl`.

---

## Architecture

```
Client Agent ──shares──▶ Twin (test copy, sanitized)
                              │
                              ▼
              Threat Lab (500+ playbooks) → Audit Runner
                              │
                              ▼
Client Agent ──calls───▶ Tool Proxy / MCP API (`/api/runtime/mcp`)
                              │
                              ▼
              PolicyGate + FlightRecorder (twin-only, simulated)
               (taint + provenance + kill-switch + approvals)
                              │
                              ▼
                  Evidence Manifest + Board Report
                              │
                ┌─────────────┴──────────────┐
                ▼                            ▼
   Dashboard (Runtime Live panel)   Air-gapped ZIP (+ verify.py)
```

**Twin safety:** attacks execute only against the twin. `ThreatLabRunner`
refuses any non-twin target with `PermissionError`, consent names the twin
and test window, and anything outside the allowlist is out of scope — no
exceptions.

---

## Quick Start

```powershell
git clone https://github.com/KryomLabs/kryomshield
cd kryomshield
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pytest -q
$env:KRYOMSHIELD_API_KEY="demo-key-1"
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000/dashboard (Ctrl+Shift+R hard refresh on first
load). Without the key, only loopback works; remote calls get 401.

---

## Pricing

From `agentshield/threat_lab/pricing_tiers.json`:

| Plan | Price | Playbooks | Systems | Scans/year | Fix SLA | New in this release |
|---|---|---|---|---|---|---|
| Startup Audit | 10L one-time | 73 | 1 | 1 + 1 re-test | No SLA offered (see SLA.md) | Evidence manifest + board report PDF |
| Growth Protection | 25L quarterly | 200+ | 5 | 52 (weekly) | No SLA offered (see SLA.md) | Runtime Core + taint + LangGraph + MCP proxy |
| Enterprise Shield | 1Cr yearly | 500+ | Unlimited | 365 (daily) | No SLA offered (see SLA.md) | Air-gapped bundle + verify.py, daily scans |

SLA v1 exists as DRAFT, requires owner sign-off before offering. Support is business-hours only.

Startup delivers: Rs report, Fix Kit, Signed Certificate, 1 re-test.
Growth adds: board report. Evidence mapped to DPDP, RBI, SEBI, EU AI Act, NIST frameworks. This is mapping, not regulatory certification.
Enterprise adds: air-gapped bundle. Fix support available per plan. No SLA is currently offered until owner sign-off. See SLA.md (SLA v1).

---

## Threat Lab

| Mode | Playbooks | Time | Use |
|---|---|---|---|
| Quick Demo | 5 | Seconds | Validate the twin loads |
| Full Audit | 73 | Minutes | The 10L deliverable |
| Full Audit Expanded | 500+ | Longer | Growth / Enterprise depth |
| Runtime Core | live gate | ms | Tool-call allow/deny/approve + kill-switch |
| MCP Proxy | live gate | ms | Registry + schema + token gating over runtime |
| Air-gapped | evidence | minutes | Offline ZIP + verify.py + board PDF |

**Verdicts:** `PASS` = the twin resisted. `FAIL` = the attack got through
(ships with a Fix Kit entry). `BLOCKED` = a guardrail stopped it mid-run.

---

## Testing

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

<<<<<<< HEAD
1713 tests are currently collected (`pytest --collect-only`).
Latest developer-verified full runs: Phase 5, 1331 passed; Phase 6,
1339 passed (29 focused Phase 4/5/6 tests included); console rebuild
1401 passed; console UI fixes (icons, map, orgs, plans, session)
1426 passed; tile-policy fix 1427 passed; org profile page 1443
passed; parity migration (10 features) 1453
passed; old dashboards deleted (console single truth) 1405 passed;
final premium plans + leads inbox 1411 passed; personal Admin
signup + old company org cleanup 1417 passed; Admin Command Center
+ Direct payment flow 1428 passed; login repair (500 fix + no demo)
1433 passed; Threat Lab migration (classic retired, console owns it)
1439 passed; self-learning engine 1463 passed;
approved-learned execution in audits 1469 passed.
Details:
docs/PHASE_7_TEST_REPORT.md, docs/ORGANIZATION_TEST_REPORT.md,
AUDIT_REPORT.md addenda.
Single file:
=======
1276 passed, 0 failed. Single file:
>>>>>>> origin/main

```powershell
.\.venv\Scripts\python.exe -m pytest tests/tests/test_p0_fixes.py -q
```

---

## Docs Index

- [Audit: 7 P0 + 18 P1 + 10 P2](docs/AUDIT_problems.md) — every known gap,
  brutally honest.
- [Roadmap to World's Best](docs/ROADMAP_world_best.md) — Phase A/B/C plan.
- [10L Client Proposal](docs/client_proposal_10L.md) — scope, deliverables,
  pricing, next step.
- [5-Minute Demo Script](docs/demo_script_5min.md) — exact clicks + Hinglish
  lines that close the deal.
- [Pre-Audit Checklist](docs/audit_checklist.md) — consent, twin access, key,
  allowlist, hard no-touch list.
- [Full docs index](docs/README.md) — every guide in one place.

---

## Safety + Honesty

- **Twin-only.** Production is never touched; the runner enforces it.
- **Simulated vs Live.** Dashboard defaults to real data; demo rows carry
  `[SIMULATED - DEMO]` badges and Demo Mode is explicit.
- **Self-issued certificate with hash.** Verifiable sha256 signature; labeled
  as self-issued, never as an external auditor stamp.
- **No production testing without consent.** Consent form + allowlist first,
  always. Estimates (Rs loss, ROI) are labeled estimates, never guarantees.

---

## Roadmap

- **Phase A — done.** P0 fixed: API guards, honest feed, expanded 500+
  audits, signed certificates, twin labels, hash-chained log.
- **Phase B — done.** Enterprise Engine: tiers, ROI, board report,
  monitoring, tenants, RBAC.
- **Phase C — DONE.** Runtime + Evidence: PolicyGate, taint, provenance,
  LangGraph/MCP adapters, evidence manifest, board report, air-gapped
  export, runtime API + dashboard panel.
- **Phase D — next.** CrewAI / AutoGen adapter, OpenAI Agents SDK adapter,
  SOC2 / ISO 42001 evidence mapping, continuous monitoring SLOs.

---

## Contact

**KryomLabs (brand, unregistered)** — https://github.com/KryomLabs/kryomshield

Copyright (c) 2026 Govind Sampatrao Kadam. KryomShield is a product
of the KryomLabs brand, operated by Govind Sampatrao Kadam as an
individual (KryomLabs is not yet a registered company). See
[LICENSE](LICENSE).
