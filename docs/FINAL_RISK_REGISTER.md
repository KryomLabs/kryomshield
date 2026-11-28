# KryomShield — Final Risk Register

> Risks, blockers, and NEEDS VERIFICATION items for implementation.
> Likelihood × Impact before mitigation; owner = workstream that retires it.
> Plan: [FINAL_IMPLEMENTATION_PLAN.md](FINAL_IMPLEMENTATION_PLAN.md).
> Audit: [FINAL_DOCUMENTATION_AUDIT.md](FINAL_DOCUMENTATION_AUDIT.md).

## 1. Blockers (resolve before/with first task)

| ID | Risk | L×I | Mitigation / owner |
|---|---|---|---|
| R1 | 226-passed rerun has no recorded evidence (command/commit/output) | M×H | WS0-T0: owner re-runs and records before WS0-T1 diff is judged |
| R2 | Shell unavailable in audit session: git status, DB presence, benchmarks unverified | M×M | WS0-T4 verifies with shell: `git status`, tracked-files check, DB inventory |
| R3 | Unpinned deps + bogus `httpx2` make installs non-reproducible | H×M | WS0-T1 pins + lockfile; removal safety already verified (audit §4) |

## 2. Implementation risks

| ID | Risk | L×I | Mitigation / owner |
|---|---|---|---|
| R4 | Co-design drift (WS4↔WS5, WS6↔WS7 contracts diverge) | M×H | Binding sub-sequence (plan §16): contract tests before paired merges |
| R5 | Dual data-access layer during WS1 transition (raw SQL + SQLAlchemy) | M×M | Dual-run with round-trip tests; old path retired in WS1 DoD, not later |
| R6 | Tenant-isolation hole in new queries | M×H | Tenant predicate review checklist + isolation attack tests mandatory (G3) |
| R7 | Attacker-model disobedience / cost blowup in WS6 campaigns | M×H | Ceilings enforced outside the model; budgets + dual control; mock-first |
| R8 | Judge cost/latency/disagreement in WS7 | M×M | Deterministic checkers always run; ensembles + review queue; calibration tracked |
| R9 | Sandbox escape (WS6 process / WS8 container) | L×H | Egress deny-by-default, caps, secret-less env; escape = launch blocker |
| R10 | Vendor API drift across 6 initial adapters | M×M | Contract suite per adapter; registry capability flags; per-adapter owner |
| R11 | Flaky CI gates erode trust (WS12) | M×M | Determinism investment; flaky-aware retries; advisory-first rollout |
| R12 | Latency vs safety tension on P1–P3 (WS13) | M×M | I/O-free P1; measured SLOs only; cache + local model before AI paths |
| R13 | Alert/approval fatigue (WS13) | M×L | Expiry + default-deny; anomaly tuning; approval-SLA dashboard |
| R14 | Frontend capacity / widget scope creep (WS10) | M×M | Parity declaration gates new widgets; Streamlit stays for local |
| R15 | Framework churn in control mappings (WS9) | M×L | Versioned, reviewed mapping data; never LLM-generated at report time |
| R16 | Hardening never "done" (WS11 open-ended) | H×L | Timebox + this register; spanning split (11a base, 11b validation) |
| R17 | WS14 findings requiring rework | H×M | Budget rework time in WS14; design-partner early exposure |
| R18 | Secrets/keys leaking into traces, logs, reports, chat | M×H | `CredentialReference` handles only; redaction defense-in-depth; secret-scan in CI (G3) |
| R19 | Evidence tampering / repudiation | L×H | Append-only hash chain + signatures + `verify-bundle`; chain verified on read |
| R20 | Scope abuse by red team beyond grant | L×H | Pinned scope hash; ceilings outside attacker; dual control; attempt audit |

## 3. Accepted / deferred (not risks to action now)

- Seven-layer PDF lineage unverifiable (brief concepts preserved verbatim).
- Pricing/billing, SaaS multi-tenancy, K8s, microservices: explicitly deferred per ADR-1/ADR-10 and WS14+.
- `docs/SECURITY.md` "no hardcoded keys" vs test dummy `TEST_KEY` (audit A7): negligible; one-line clarification rides with WS0-T3.

## 4. NEEDS VERIFICATION ledger

| Item | Unblocked by |
|---|---|
| 226-test execution evidence | WS0-T0 (shell + pytest) |
| `data/agentshield.db` presence, schema version, tracked status | WS0-T4 (shell + git) |
| `reports/demo-001.*` tracked status; `benchmarks/` contents | WS0-T4 (shell + git) |
| `httpx2` non-installability on PyPI (removal already safe: zero references) | WS0-T1 clean install |
| Blueprint-PDF seven-layer names | Owner document search (non-blocking) |

## 5. Contingency rules

- Any migration that cannot downgrade cleanly is rejected at review (G6).
- Any workstream missing its rollback path does not merge.
- A sandbox escape or tenant-isolation failure anywhere halts its milestone
  until closed; both are launch blockers by definition.
- If shell remains unavailable at WS0 start, T1 proceeds (file edits only)
  but T0 evidence must come from an owner-side run before T1 merges.
