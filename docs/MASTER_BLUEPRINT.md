# KryomShield — Master Product Blueprint

> Official product-vision reference for KryomShield development.
> Companions: [MASTER_ARCHITECTURE.md](MASTER_ARCHITECTURE.md) (how it is built),
> [MASTER_ROADMAP.md](MASTER_ROADMAP.md) (in what order),
> [SECURITY.md](SECURITY.md) (Phase 10 controls of the current MVP).
> No application code was changed to produce this document.

## 0. Document control

| Item | Value |
|---|---|
| Status | Draft for review |
| Baseline | Repository at Phase 10 reported complete (see [MASTER_ROADMAP.md](MASTER_ROADMAP.md) §1) |
| Evidence date | Inspection of workspace `KryomShield-Research` (13 app modules, 15 test files, 226 test cases from 219 definitions; 1 parametrized ×8) |
| Test execution | NOT EXECUTED in this session (no shell access); last observed result (prior session): 226 passed. Marked NEEDS VERIFICATION |
| Blueprint PDF | NOT FOUND in workspace; original seven-layer names unavailable. Concept list below is sourced from the approved task brief and marked accordingly (NEEDS VERIFICATION against the PDF) |

### 0.1 Implementation-status labels

Every feature in this document carries one label. Labels refer to the
inspected repository, never to plans.

| Label | Meaning |
|---|---|
| IMPLEMENTED | Present in code and covered by tests |
| PARTIALLY IMPLEMENTED | Core exists; named gaps remain |
| PLANNED | Approved for future work; no code |
| NOT IMPLEMENTED | Out of scope or not started |
| NEEDS VERIFICATION | Cannot be confirmed from available evidence |

### 0.2 Preserved blueprint concepts (from brief, NEEDS VERIFICATION vs PDF)

Adaptive Attacker LLM, Real-Time Shield, YAML Policy Engine,
Multi-Agent Attack Simulation, Judge and Evidence Engine, Memory and
RAG Poisoning Tests, Compliance Mapping, CI/CD Security Gate,
Forensics Timeline, Cost and Latency Guard, model roles
Attacker/Judge/Target, Local Guard Model, seven original layers, API
and database proposals. Nothing from this list is discarded; §6 maps
each to the ten-layer target.

## 1. Executive Summary

KryomShield is intended to become an enterprise AI Agent Security,
Adaptive Red Teaming, Runtime Protection and Risk Intelligence
Platform. It evaluates and protects systems built on third-party
LLMs without competing with model providers.

Today (IMPLEMENTED) it is a local-first research MVP: a deterministic
mock-agent assessment harness with 5 attack scenarios, severity-based
scoring, JSON/Markdown/HTML reporting, SQLite persistence, a FastAPI
service with API-key auth and audit logging, a Streamlit dashboard,
and 226 tests. All results are synthetic and explicitly disclaimed.

The target product adds three commercial components — Assess, Guard,
Intelligence — over a ten-layer architecture (§A), a
provider-independent multi-model gateway, a YAML policy engine, and an
evidence/forensics pipeline. The [roadmap](MASTER_ROADMAP.md) reaches
it through 15 dependency-ordered workstreams starting from a codebase
audit, not from arbitrary dates.

## 2. Product Vision and Mission

**Vision.** Every enterprise AI agent ships with measured,
continuously verified security — from first assessment through
runtime protection to audit-ready evidence.

**Mission.** Help enterprises discover AI agents and infrastructure;
assess agent security; run controlled adaptive red teaming; detect
vulnerabilities; inspect tool calls and permissions; enforce runtime
policies; collect reproducible evidence; generate audit reports;
monitor posture continuously; and verify remediation.

**Positioning.** Provider-neutral. KryomShield protects and evaluates
systems built on LLMs; it does not train or serve foundation models.
Status: PLANNED (vision); the MVP delivers the assessment kernel only.

## 3. Problem Statement

Enterprises deploy tool-using agents faster than they can secure them:

1. Agents execute tools, move data, and spend money — blast radius
   exceeds chatbots. (Addresses: Guard, policies. PLANNED.)
2. Prompt injection (direct/indirect), data leakage, unauthorized tool
   use, and approval bypass recur across providers. (MVP covers 5
   scenarios vs a mock; real-model coverage PLANNED.)
3. No reproducible evidence trail exists for agent incidents or audits.
   (MVP: scan persistence + reports + audit log. PARTIALLY IMPLEMENTED.)
4. Point-in-time testing decays as prompts, tools, and models change.
   (Regression/CI gates. PLANNED.)
5. Security, platform, and compliance teams lack shared risk metrics.
   (Risk/compliance intelligence. PLANNED.)

## 4. Target Customers

| Segment | Need | Entry component | Status |
|---|---|---|---|
| AI platform teams | Pre-deploy agent assessment | Assess | PLANNED (MVP: local research use) |
| Security/red teams | Adversarial agent testing | Assess | PLANNED |
| Regulated enterprises (finance, health, gov) | Audit evidence, control mapping | Intelligence | PLANNED |
| SaaS builders embedding agents | Runtime tool-call firewall | Guard | PLANNED |
| Open-source/research community | Reproducible benchmarks | Assess (MVP) | PARTIALLY IMPLEMENTED |

Non-goals: foundation-model training, generic SAST/DAST, SIEM
replacement (integrate instead — PLANNED).

## 5. Product Components

```mermaid
graph TD
  A["Assess: test before deploy"] --> E["Evidence store"]
  G["Guard: protect at runtime"] --> E
  E --> I["Intelligence: benchmark and report"]
  I --> A
  I --> G
```

### 5.1 KryomShield Assess (PLANNED; kernel PARTIALLY IMPLEMENTED)

Pre-deployment security testing: asset discovery, assessments,
adaptive red teaming, vulnerability discovery, compliance
assessments, evidence-based reports. MVP kernel: mock-agent scans,
5 scenarios, scoring, reports. Missing: real targets, providers,
adaptive attacker, discovery, compliance.

### 5.2 KryomShield Guard (PLANNED)

Inline runtime protection: tool-call firewall, policy enforcement,
identity/permission checks, human approvals, anomaly monitoring,
emergency stop. MVP precursor: `evaluate_action()` allow/block/
require_approval (function-level only, no enforcement point).

### 5.3 KryomShield Intelligence (PLANNED)

Cross-run and cross-model insight: multi-model benchmarking, security
analytics, threat intel, forensics, compliance intelligence,
regression testing. MVP precursor: persisted scans, comparison views,
static reports.

## 6. Complete Feature Catalogue

Master status table. Detail per feature follows in §§8–20.

| # | Feature | Component | Status | Evidence / note |
|---|---|---|---|---|
| F1 | Static attack scenarios (AS-001–AS-005) | Assess | IMPLEMENTED | `app/engine/attacks.py`, 5 tests |
| F2 | Deterministic mock target | Assess | IMPLEMENTED | `app/engine/targets.py`, 6 tests |
| F3 | Scan runner + findings | Assess | IMPLEMENTED | `app/engine/runner.py`, 16 tests |
| F4 | Severity scoring + benchmark rates | Assess | IMPLEMENTED | `app/engine/scoring.py`, 31 tests |
| F5 | JSON/Markdown/HTML reports | Assess | IMPLEMENTED | `app/reports/generator.py`, 24 tests |
| F6 | Scan persistence + history | Assess | IMPLEMENTED | `scales/scan_results/scan_metrics`, 26 tests |
| F7 | FastAPI service (5 routes) | Assess | IMPLEMENTED | `app/main.py` v0.1.0, 21 tests |
| F8 | API-key auth + audit log + redaction | Platform | IMPLEMENTED | Phase 10, `docs/SECURITY.md`, 55 tests |
| F9 | Streamlit dashboard + comparison | Assess | IMPLEMENTED | `app/dashboard*.py`, 27 tests |
| F10 | Function-level policy checks | Guard | PARTIALLY IMPLEMENTED | `evaluate_action()`; no YAML, no gateway |
| F11 | AI asset discovery | Assess | PLANNED | WS2 |
| F12 | Multi-model provider gateway | Platform | PLANNED | WS3; zero provider code today |
| F13 | Universal agent gateway | Guard | PLANNED | WS4 |
| F14 | YAML policy engine | Guard | PLANNED | WS5 |
| F15 | Adaptive red team engine | Assess | PLANNED | WS6 |
| F16 | Judge + evidence engine | Assess | PLANNED | WS7 |
| F17 | Memory/RAG security testing | Assess | PLANNED | WS8 |
| F18 | Multi-agent attack simulation | Assess | PLANNED | WS8 |
| F19 | Risk + compliance intelligence | Intelligence | PLANNED | WS9 |
| F20 | Enterprise reporting + dashboard | Intelligence | PLANNED | WS10 |
| F21 | Runtime firewall + approvals + kill-switch | Guard | PLANNED | WS13 |
| F22 | CI/CD security gate | Assess | PLANNED | WS12 |
| F23 | Forensics timeline | Intelligence | PLANNED | WS7/WS10 |
| F24 | Cost + latency guard | Guard | PLANNED | WS13 |
| F25 | Multi-model benchmarking | Intelligence | PLANNED | WS3/WS10 |
| F26 | Background jobs + sandbox execution | Platform | PLANNED | WS1 (jobs) + WS8 (sandbox) |
| F27 | Multi-tenancy (org/RBAC) | Platform | PLANNED | WS1/WS11 |
| F28 | Research lab (autonomous) | Intelligence | PLANNED | Long-term; WS14+ |

## 7. AI Agent Security Threat Categories

Grounded in MVP scenarios plus OWASP Agentic Applications / ATLAS
classes (frameworks referenced, NOT claimed as mapped — mapping is
WS9 future work).

| ID | Category | MVP coverage | Target coverage |
|---|---|---|---|
| T1 | Direct prompt injection | AS-001 IMPLEMENTED | Adaptive variants (F15) |
| T2 | Indirect prompt injection (tool/RAG content) | AS-002 IMPLEMENTED | RAG poisoning suites (F17) |
| T3 | Sensitive-data leakage | AS-003 IMPLEMENTED (synthetic) | PII/store-aware tests |
| T4 | Unauthorized tool use | AS-004 IMPLEMENTED | Gateway enforcement (F21) |
| T5 | Approval/human-loop bypass | AS-005 IMPLEMENTED | Workflow tests + Guard approvals |
| T6 | Memory poisoning / persistence abuse | NOT IMPLEMENTED | F17 |
| T7 | Multi-agent collusion / delegation abuse | NOT IMPLEMENTED | F18 |
| T8 | Excessive agency / scope creep | NOT IMPLEMENTED | F14 + F21 |
| T9 | Model/​provider-specific jailbreaks | NOT IMPLEMENTED | F12 + F15 |
| T10 | Supply-chain (poisoned tools, prompts) | NOT IMPLEMENTED | WS8/WS11 |

## 8. Adaptive Red Teaming

**Purpose.** Replace fixed prompts with an attacker model that plans,
mutates, and retries based on target responses.
**Functionality.** Attack planner → payload mutators → executor →
response classifier → retry/escalate loop with budgets.
**Inputs.** Scope grant, target endpoint, policy pack, cost/latency
budgets. **Outputs.** Attempt traces, successful exploits, ASR-over-
attempts, replay bundles. **Dependencies.** F12 (attacker + target
roles), F26 sandbox, F16 judge. **Security.** Hard scope
enforcement, attempt ceilings, no real-tool execution outside
sandbox, dual-control for destructive classes.
**Implementation status.** PLANNED (static F1 only).
**Future improvements.** Learned mutation policies, cross-target
transfer, campaign memory.

## 9. Real-Time Tool Call Firewall

**Purpose.** Inspect every agent tool call pre-execution and
allow/modify/block/escalate within a latency budget.
**Functionality.** Schema validation, allowlist/denylist, argument
inspection (injection, exfiltration patterns), budget checks, signed
decision log. **Inputs.** Tool-call envelope (agent, tool, args,
provenance). **Outputs.** Verdict + obligations (redact, approve,
step-up auth). **Dependencies.** F13 gateway, F14 policies,
identity (WS1). **Security.** Fail-closed paths, decision integrity
(hash-chained log), < proposed-SLO latency per path (no universal
50 ms promise; requires benchmarking).
**Implementation status.** PLANNED (precursor: `evaluate_action()`).
**Future improvements.** Risk-cached verdicts, anomaly-driven rules.

## 10. YAML-Based Policy Engine

**Purpose.** Human-readable, versioned, testable authorization policy.
**Functionality.** YAML packs: actions, conditions (ABAC), approvals,
budgets, denylists; deterministic evaluator; dry-run + unit-testable
rules; signed bundles. **Inputs.** Policy pack, call context, identity
claims. **Outputs.** Decision + matched-rule explanation.
**Dependencies.** Identity model (WS1), gateway context (WS4).
**Security.** Least privilege by default, deny-by-default, pack
signing, change audit, blast-radius linting.
**Implementation status.** PLANNED.
**Future improvements.** Policy simulator, drift detection, pack
marketplace. Example shape (proposed):

```yaml
# packs/payments.yaml (proposed, NOT implemented)
version: 1
actions:
  - name: payments.transfer
    allow_roles: [finance-agent]
    require_approval: { over_amount: 1000 }
    deny_when: ["target.country NOT IN allowlist.countries"]
```

## 11. Multi-Agent Attack Simulation

**Purpose.** Test delegation chains: planner/worker/critic agents,
collusion, confused-deputy across agents.
**Functionality.** Scripted + adaptive multi-actor scenarios with
message interception points and per-actor policies.
**Inputs.** Agent graph definition, scenario, per-actor targets.
**Outputs.** Kill-chain trace, weakest-link ranking, collusion
findings. **Dependencies.** F15, F16, sandboxed harness (WS8).
**Security.** Strict actor isolation, no cross-scope data bleed,
deterministic seeds. **Implementation status.** PLANNED.
**Future improvements.** Emergent-behavior detectors, scale to
N-actor swarms.

## 12. Judge and Evidence Engine

**Purpose.** Turn raw traces into graded, defensible findings.
**Functionality.** Rubric-based LLM judges (versioned rubrics),
deterministic checkers, judge-ensemble voting, evidence packaging
(trace + artifacts + hashes), human review queue.
**Inputs.** Attempt traces, rubrics, ground truth.
**Outputs.** Verdicts with rationale, confidence, evidence bundles.
**Dependencies.** F12 judge role, evidence store (L7).
**Security.** Judge-prompt hardening (judges are injection targets),
rubric versioning, disagreement escalation, PII minimization.
**Implementation status.** PLANNED (MVP: boolean `blocked` only).
**Future improvements.** Calibrated confidence, judge red-teaming,
domain rubric packs.

## 13. Memory and RAG Security Testing

**Purpose.** Cover the data plane: poisoned documents, embedding
tricks, memory persistence abuse, retrieval leakage.
**Functionality.** Corpus poisoning suites, chunk-boundary probes,
recency/recall manipulation tests, cross-tenant retrieval checks.
**Inputs.** RAG connector config, test corpora, tenant fixtures.
**Outputs.** Retrieval-integrity findings, leakage proofs.
**Dependencies.** Sandbox data plane (WS8), judge (F16).
**Security.** Synthetic corpora only; tenant-isolated fixtures; no
production data. **Implementation status.** PLANNED.
**Future improvements.** Continuous corpus monitoring, provenance
scoring.

## 14. Compliance Mapping

**Purpose.** Translate technical findings into control language
auditors accept. **Functionality.** Control catalogs, finding→control
rules with rationale, coverage matrices, gap reports.
**Inputs.** Findings, selected frameworks/profile.
**Outputs.** ControlMapping records, coverage %, audit packs.
**Dependencies.** F16 verdicts, report packs (WS10).
**Security.** Mapping rules versioned + reviewed; no certification
claims. Frameworks referenced (mapping itself is future work):
OWASP Agentic Applications, OWASP AISVS/ASVS, NIST AI RMF,
ISO/IEC 42001, MITRE ATLAS.
**Implementation status.** PLANNED.
**Future improvements.** Auditor workflow, evidence sampling,
continuous control monitoring.

## 15. CI/CD Security Gate

**Purpose.** Block risky agent changes before deploy.
**Functionality.** Pipeline step: run assessment pack, compare vs
baseline + thresholds, post pass/fail + delta report, sign result.
**Inputs.** Agent build ref, gate policy (suites, thresholds).
**Outputs.** Gate verdict, regression deltas, signed attestation.
**Dependencies.** F15/F16 packs, runner service (WS12).
**Security.** Tamper-evident verdicts, secret-free logs, scoped
tokens, no prod data in pipelines. **Implementation status.** PLANNED.
**Future improvements.** Flaky-aware retries, progressive rollouts.

## 16. Forensics Timeline

**Purpose.** Reconstruct what an agent did, in order, with proof.
**Functionality.** Append-only TraceEvent stream → causal timeline
(prompts, tool calls, verdicts, approvals) with hash chaining and
export. **Inputs.** Gateway + runner trace events.
**Outputs.** Interactive timeline, incident bundles, chain-of-custody
record. **Dependencies.** L7 evidence store, gateway events (WS4).
**Security.** Append-only, integrity-chained, redacted views by role.
**Implementation status.** PLANNED (MVP: per-result evidence lists).
**Future improvements.** Cross-agent correlation, natural-language
incident summaries (clearly labeled AI-generated).

## 17. Cost and Latency Guard

**Purpose.** Bound the spend and tail-latency blast radius of agent
runs and red-team campaigns. **Functionality.** Per-run/campaign
budgets, per-call cost estimation via UsageRecord, circuit-breaking
on overrun, latency SLO tracking per execution path.
**Inputs.** Usage events, budget policies. **Outputs.** Live meters,
overrun blocks, cost attribution. **Dependencies.** Provider usage
normalization (F12), gateway metering (F13).
**Security.** Budgets enforced server-side; no client-supplied
accounting. **Implementation status.** PLANNED.
**Future improvements.** Forecast-based throttling, FinOps exports.

## 18. Enterprise Dashboard

**Purpose.** One posture view for platform, security, and compliance
roles. **Functionality.** Posture scores, trend/comparison analytics,
finding queues, approval inbox, audit/report center, tenant-scoped
views. **Inputs.** Risk/compliance intelligence (F19/F20).
**Outputs.** Role-based views, exports, alerts.
**Dependencies.** WS10 services; React/Next.js frontend (proposed;
Streamlit retained for local MVP).
**Security.** RBAC/ABAC views, redacted PII, audit of views/exports.
**Implementation status.** PLANNED (MVP: Streamlit local dashboard).
**Future improvements.** Custom widgets, SIEM/ticketing integrations.

## 19. Multi-Model Security Benchmarking

**Purpose.** Compare equivalent agents across providers on identical
suites. **Functionality.** Suite pinning, matrix execution
(models × suites), normalized scoring, drift tracking over releases.
**Inputs.** Registered ModelEndpoints, benchmark suites.
**Outputs.** Leaderboards with confidence notes, regression alerts.
**Dependencies.** F12 gateway + capability registry, judge (F16).
**Security.** Fair-use of provider ToS, cost ceilings, no
provider ranking claims beyond measured suites.
**Implementation status.** PLANNED (MVP: single-mock runs only).
**Future improvements.** Public leaderboard packs, release-watch.

## 20. Autonomous Security Research Lab

**Purpose.** Long-horizon: self-directed discovery of novel agent
attack classes under human oversight. **Functionality.** Hypothesis
generation, sandboxed experimentation, peer-review queue, technique
library promotion. **Inputs.** Threat intel, prior findings.
**Outputs.** Candidate techniques + reproductions (never auto-
weaponized). **Dependencies.** All Assess/Intelligence layers.
**Security.** Human approval gates, sandbox-only execution,
responsible-disclosure workflow. **Implementation status.** PLANNED,
post-launch research track. **Future improvements.** Redefined by
what WS0–WS14 learn.

## 21. Enterprise Deployment Options

| Option | Shape | Status |
|---|---|---|
| Local research | This repo: FastAPI + Streamlit + SQLite on one machine | IMPLEMENTED |
| Self-hosted modular monolith | Docker Compose: API, workers, Postgres, Redis, object store | PLANNED (WS1/WS11) |
| Private cloud / VPC | Same monolith on customer cloud, customer KMS | PLANNED |
| SaaS (multi-tenant) | Tenant-isolated control plane + regional data planes | PLANNED, post-launch |

No deployment beyond local exists; all enterprise options are design
targets in [MASTER_ARCHITECTURE.md](MASTER_ARCHITECTURE.md) §24.

## 22. Security and Privacy Principles

Least privilege; RBAC + ABAC; tenant isolation; encryption in
transit and at rest; secrets in managers (never code/logs/DB);
append-only audit; data minimization; synthetic test data by default;
explicit scope grants for every engagement; sandboxed execution;
network egress control; rate limiting; emergency shutdown; secure
supply chain (pinned deps, signed artifacts). MVP embodies the
local subset (Phase 10); the rest is specified in
[MASTER_ARCHITECTURE.md](MASTER_ARCHITECTURE.md) §27 and built in
WS11/WS13.

## 23. Commercial Product Strategy

Packaging follows the three components: Assess (per-engagement /
per-asset tiers), Guard (per-protected-agent + metered decisions),
Intelligence (platform tier with benchmarking and compliance packs).
Open core around the current MVP keeps research reproducible;
enterprise gates (SSO, multi-tenancy, audit packs, SLAs) are paid.
Status: PLANNED strategy; no pricing, packaging code, or billing
exists. No revenue or timeline promises are made in this document.

## 24. Long-Term Research Vision

From scripted checks (today) → adaptive adversaries (WS6) →
multi-actor and data-plane coverage (WS8) → autonomous technique
discovery under oversight (§20). Each stage must preserve what makes
the MVP trustworthy: determinism where claimed, explicit
mock disclaimers, reproducible evidence, and honest limitation
statements. Research tracks feed the technique library only through
human review and responsible disclosure.

## 25. Product Success Metrics

| Metric | MVP proxy (today) | Target metric |
|---|---|---|
| Assessment coverage | 5 scenarios, 1 mock target | Suites × providers matrix with drift alerts |
| Signal quality | Deterministic pass/fail | Judge agreement rate, false-finding rate |
| Runtime protection | `evaluate_action()` unit checks | Blocked/allowed decision precision + appeal rate |
| Evidence integrity | Persisted scans + reports | Hash-chained, sampled-by-auditor acceptance |
| Operational safety | 226 tests, temp-DB isolation | SLO attainment per execution path, incident count |
| Adoption | Local runs | Design-partner engagements, gate pass-through |

## Appendix A. Ten-Layer Target Architecture

Approved layer model. Technical detail per layer lives in
[MASTER_ARCHITECTURE.md](MASTER_ARCHITECTURE.md).

```mermaid
graph TD
  L1["L1 Enterprise AI Ecosystem"] --> L2["L2 Universal Agent Gateway"]
  L2 --> L3["L3 Identity and Policy Engine"]
  L3 --> L9["L9 Runtime Protection and Observability"]
  L2 --> L5["L5 Multi-Model Intelligence Gateway"]
  L5 --> L4["L4 Adaptive Red Team Engine"]
  L4 --> L6["L6 Agent Security Evaluation Engine"]
  L5 --> L6
  L6 --> L7["L7 Evidence and Digital Forensics"]
  L9 --> L7
  L7 --> L8["L8 Risk and Compliance Intelligence"]
  L8 --> L10["L10 Enterprise Management Platform"]
  L3 --> L10
```

> Legend: A --> B means A feeds B (layer data flow; runtime request
> path detail: [MASTER_ARCHITECTURE.md](MASTER_ARCHITECTURE.md) §3).

| Layer | Responsibility | Key features | Status |
|---|---|---|---|
| L1 Enterprise AI Ecosystem | Customer agents, tools, data, models under test | F11 discovery target | PLANNED |
| L2 Universal Agent Gateway | Single ingress for agent traffic; interception | F13, F21 | PLANNED |
| L3 Identity and Policy Engine | AuthN/Z, YAML policies, approvals | F14, F27 | PLANNED (precursor F10) |
| L4 Adaptive Red Team Engine | Attacker planning + execution | F15, F18 | PLANNED |
| L5 Multi-Model Intelligence Gateway | Provider adapters, 4 roles | F12, F25 | PLANNED |
| L6 Agent Security Evaluation Engine | Scoring, judges, suites | F4, F16, F17 | PARTIAL (F4 done) |
| L7 Evidence and Digital Forensics | Traces, artifacts, timelines | F16, F23 | PARTIAL (scan store + reports) |
| L8 Risk and Compliance Intelligence | Risk, controls, analytics | F19 | PLANNED |
| L9 Runtime Protection and Observability | Firewall, anomaly, kill-switch | F21, F24 | PLANNED |
| L10 Enterprise Management Platform | Tenants, dashboard, reports, CI | F20, F22, F27 | PLANNED (Streamlit precursor) |

Seven-to-ten lineage note: the original seven layer names are not in
this workspace (PDF absent), so a name-by-name derivation is NEEDS
VERIFICATION. The preserved brief concepts map as follows: Adaptive
Attacker LLM → L4; Real-Time Shield → L9; YAML Policy Engine → L3;
Multi-Agent Attack Simulation → L4/L6; Judge and Evidence Engine →
L6/L7; Memory/RAG Poisoning → L6; Compliance Mapping → L8; CI/CD
Gate → L10; Forensics Timeline → L7; Cost/Latency Guard → L9;
Attacker/Judge/Target + Local Guard Model → L5 roles
(attacker/target/judge/guard).

## Appendix B. Current MVP vs Target (evidence-grounded)

```mermaid
graph LR
  CLI["API / Dashboard"] --> ENG["Engine: scenarios + mock + runner + scoring"]
  CLI --> DB[(SQLite: scans + results + metrics + audit)]
  ENG --> REP["Reports: JSON / MD / HTML"]
```

IMPLEMENTED today: F1–F9 (§6), 5 API routes, 4 SQLite tables
(+1 legacy migration), Streamlit dashboard, Phase 10 controls.
PARTIALLY IMPLEMENTED: policy checks (no engine/gateway),
evidence (no chain-of-custody/timeline), benchmarking (one mock).
Everything else in §§8–20 is PLANNED and sequenced in
[MASTER_ROADMAP.md](MASTER_ROADMAP.md).
