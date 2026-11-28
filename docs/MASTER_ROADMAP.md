# KryomShield — Master Development Roadmap

> Official execution plan. Vision: [MASTER_BLUEPRINT.md](MASTER_BLUEPRINT.md).
> Technical design: [MASTER_ARCHITECTURE.md](MASTER_ARCHITECTURE.md).
> Phase 10 is the verified baseline; everything after it is PROPOSED.
> No dates are promised; milestones follow technical dependencies.
> No code was changed for this document.

## 0. How to read this document

- §1 reconstructs Phases 1–10 from repository evidence. The
  phase boundaries are RECONSTRUCTED from code archaeology (module
  maturity, test layout, migration code) and are NEEDS
  VERIFICATION against any phase records held outside this repo.
  The underlying code facts are all IMPLEMENTED and cited.
- §§WS0–WS14 are proposed workstreams, each with: objective,
  features, dependencies, required modules, proposed file
  structure, database changes, API changes, security
  considerations, testing strategy, acceptance criteria,
  definition of done, known risks.
- Status labels match the Blueprint (§0.1).

## 1. Baseline: Phases 1–10 (evidence reconstruction)

| Phase | Reconstructed scope | Evidence | Status |
|---|---|---|---|
| P1 | Pydantic schemas + 5 attack scenarios | `app/schemas.py` (5 models), `app/engine/attacks.py` (AS-001–AS-005); `test_schemas` (3), `test_attacks` (5) | IMPLEMENTED |
| P2 | Deterministic mock target | `app/engine/targets.py` (`MockAgent`, 4 rules + default); `test_targets` (6) | IMPLEMENTED |
| P3 | Policy checks | `app/engine/policies.py` (`evaluate_action` allow/block/require_approval); `test_policies` (5) | IMPLEMENTED |
| P4 | Scan runner + findings | `app/engine/runner.py` (`run_scenario(s)`, `run_scan`, severity scores); `test_runner` (16) | IMPLEMENTED |
| P5 | Risk scoring + benchmark rates | `app/engine/scoring.py` (bands, ASR/leakage/policy/benign/FPR); `test_scoring` (31 defs, 38 cases) | IMPLEMENTED |
| P6 | Report engine + samples | `app/reports/generator.py` (JSON/MD/HTML, sanitize, safe write); `reports/demo-001.*`; `test_reports` (24) | IMPLEMENTED |
| P7 | FastAPI service | `app/main.py` v0.1.0, 5 routes; `test_api` (21) | IMPLEMENTED |
| P8 | SQLite persistence | `app/database.py` (`scans`, `scan_results` composite PK, `scan_metrics`); legacy-PK migration; `test_database` (26) | IMPLEMENTED |
| P9 | Streamlit dashboard | `app/dashboard.py`, `app/dashboard_data.py` (frames, figures, history); `test_dashboard` (27) | IMPLEMENTED |
| P10 | Security hardening + audit + redaction | `app/security.py`, `app/redaction.py`, `audit_log`, `BodySizeLimitMiddleware`, `docs/SECURITY.md`; `test_auth` (11), `test_audit` (10), `test_redaction` (10), `test_request_protection` (13), `test_body_limit` (11 incl. live-server) | IMPLEMENTED |
| P10-fix | Content-Length bypass fix (actual-byte ASGI enforcement) | `BodySizeLimitMiddleware` + boundary tests + live chunked tests | IMPLEMENTED |

Totals: 13 app modules, 15 test files, 226 test cases (218 plain +
1 parametrized ×8). Last observed run (prior session): 226 passed.
No run was possible in this session (no shell) — NEEDS VERIFICATION.

## WS0. Existing Codebase Audit and Architecture Gap Analysis

- **Objective.** Freeze a verified baseline; close doc/config debt.
- **Features.** Dependency pinning + hash lock; remove `httpx2`;
  drop/justify `python-multipart`; add `__init__.py`; pytest/ruff/
  mypy config; fix stale README status; decide demo-report policy;
  verify `data/agentshield.db` git status; confirm Blueprint-PDF
  lineage gaps.
- **Dependencies.** None (first).
- **Required modules.** None (docs/config only).
- **Proposed file structure.** `pyproject.toml`, `requirements.lock`,
  `.pre-commit-config.yaml`, updated `README.md`.
- **Database changes.** None.
- **API changes.** None.
- **Security.** SBOM start; secret-scan baseline; confirm no tracked DB.
- **Testing.** Full suite must stay 226/226 green; add config lint.
- **Acceptance.** Reproducible `pip install` from lock; all Phase
  1–10 evidence re-confirmed; gap register published.
- **Definition of Done.** CI runs tests on every change; debt list
  in §1 either fixed or ticketed.
- **Known risks.** Windows/CI path differences; lock churn.

## WS1. Core Platform Foundation

- **Objective.** Tenancy, identity model, jobs, observability base.
- **Features.** Organization/Workspace/Project/User; API-key
  identities (prefix+hash+expiry+scopes); OIDC-ready seams; SQLite
  job queue + worker loop; structured logging + trace IDs;
  SQLAlchemy models beside raw SQL (dual-run, no flag day).
- **Dependencies.** WS0.
- **Required modules.** `app/core`, `app/tenancy`, `app/workers`.
- **Proposed file structure.** `app/core/{config,logging,ids}.py`,
  `app/tenancy/{models,scopes,keys}.py`, `app/workers/{queue,runner}.py`.
- **Database changes.** `organizations`, `users`, `workspaces`,
  `projects`, `api_keys`, `jobs`; default single tenant backfill.
- **API changes.** `/v1` prefix introduced (old routes shimmed);
  pagination + filters; OpenAPI `apiKey` scheme.
- **Security.** Tenant predicates on every query; key peppering;
  isolation tests mandatory.
- **Testing.** Unit + isolation attack tests + migration round-trip.
- **Acceptance.** All MVP flows work tenant-scoped; old clients
  unbroken via shim.
- **Definition of Done.** Alembic chain starts; dashboard reads via
  API (direct-DB path removed).
- **Known risks.** Dual data-access layer during transition.

## WS2. AI Asset Discovery

- **Objective.** Find the agents before testing them.
- **Features.** Connector framework (repo scan, IaC scan, gateway
  tap-preview); Asset/Agent/Tool/DataSource inventory; ownership +
  criticality; change feed.
- **Dependencies.** WS1 (tenancy, jobs).
- **Required modules.** `app/discovery`.
- **Proposed file structure.** `app/discovery/{base,repo_scan,iac_scan,inventory}.py`.
- **Database changes.** `assets`, `agents`, `tools`, `data_sources`.
- **API changes.** `/v1/assets` CRUD + scans; discovery job control.
- **Security.** Connectors are read-only; credentials via
  `CredentialReference`; discovered secrets redacted immediately.
- **Testing.** Fixture repos/IaC; connector contract tests; no-net
  unit runs.
- **Acceptance.** Demo corpus yields correct inventory + owners.
- **Definition of Done.** Inventory feeds engagement scoping (WS6).
- **Known risks.** Connector sprawl; cap at 3 in this WS.

## WS3. Multi-Model Provider Gateway

- **Objective.** Provider-neutral model access for all 4 roles.
- **Features.** `ProviderAdapter` protocol (generate/stream/
  health_check/get_capabilities/normalize_response/
  normalize_tool_calls/get_usage); capability registry; mock +
  record/replay providers; contract-test suite; usage/cost
  normalization; retry/timeout/circuit-breaker policy; initial
  adapters: OpenAI, Anthropic, Gemini, DeepSeek, Grok, Llama.
- **Dependencies.** WS1 (tenancy, secrets).
- **Required modules.** `app/providers`.
- **Proposed file structure.** `app/providers/{base,registry,mock,replay,openai,anthropic,gemini,deepseek,grok,llama,contract_tests}.py`.
- **Database changes.** `model_endpoints`, `credential_references`, `usage_records`.
- **API changes.** `/v1/providers` (register/health/capabilities); admin-only key binding.
- **Security.** Keys never in traces/logs (§10 Architecture);
  per-tenant budgets; ToS review per provider before live tests.
- **Testing.** Contract suite per adapter; key-free default; live
  tests separately tagged + opt-in.
- **Acceptance.** All initial adapters pass contracts; suite green
  with zero keys.
- **Definition of Done.** Attacker/target/judge/guard roles all
  resolvable through the gateway.
- **Known risks.** Vendor API drift; cost overruns (mitigate: caps).

## WS4. Universal Agent Gateway

- **Objective.** Single interception point for agent traffic.
- **Features.** Ingress SDK/shim, call envelope schema, routing to
  policy/firewall, metering, trace emission.
- **Dependencies.** WS1, WS5 (policy API shape — co-design).
- **Required modules.** `app/agents_gateway`.
- **Proposed file structure.** `app/agents_gateway/{envelope,router,shims,metering}.py`.
- **Database changes.** `tool_calls` (or TraceEvent subtype), gateway config per project.
- **API changes.** Ingest + admin endpoints; versioned envelope.
- **Security.** Authenticated agents; fail-closed on gateway error;
  PII minimization at capture.
- **Testing.** Shim conformance tests; fault-injection (drop/slow);
  replay determinism.
- **Acceptance.** Reference agent integrated end-to-end via gateway.
- **Definition of Done.** All Guard verdicts flow through L2 events.
- **Known risks.** Integration-pattern fragmentation; keep 2 Max.

## WS5. YAML Policy Engine

- **Objective.** Deterministic, reviewable authorization policy.
- **Features.** YAML schema + validator; `decide()` pure evaluator;
  ABAC predicates; approvals/budgets/denylists; pack signing;
  `policy test` CLI; `evaluate_action()` compatibility shim.
- **Dependencies.** WS1 (identity model).
- **Required modules.** `app/policies`.
- **Proposed file structure.** `app/policies/{schema,loader,evaluator,signing,cli}.py`, `packs/*.yaml`.
- **Database changes.** `policy_packs` (versions, signatures).
- **API changes.** Pack CRUD + dry-run evaluate endpoint.
- **Security.** Deny-by-default; blast-radius lint; change audit.
- **Testing.** Golden decision vectors; fuzz predicates; P1 latency
  micro-bench (informational until SLO set).
- **Acceptance.** Reference packs + 100% golden vectors green.
- **Definition of Done.** Gateway P1 path calls `decide()`.
- **Known risks.** Expressiveness vs latency tension; keep P1 I/O-free.

## WS6. Adaptive Red Team Engine

- **Objective.** Attacker LLM that plans, mutates, retries in scope.
- **Features.** Planner, mutator library, executor, fast classifier,
  campaign state machine, budgets, deterministic replay, dual
  control for destructive classes, minimal process sandbox
  (per Architecture §13 MVP-era: cwd jail, env scrub, timeouts,
  no network).
- **Dependencies.** WS2 (targets), WS3 (attacker/target), WS5
  (scope policy), WS1 (jobs), WS7 (judging — co-design).
- **Required modules.** `app/redteam`.
- **Proposed file structure.** `app/redteam/{planner,mutators,executor,campaign,budgets}.py`.
- **Database changes.** `engagements`, `scope_grants`, `test_cases`,
  `test_runs` (+attempt tables).
- **API changes.** Engagement lifecycle; campaign control
  (start/pause/halt); attempt streams.
- **Security.** Scope hash pinned; ceilings outside attacker model;
  sandbox-only execution; attempt audit.
- **Testing.** Mock-provider campaigns golden; budget-enforcement
  attack tests; replay determinism.
- **Acceptance.** Campaign vs mock target reproduces + extends MVP
  scenario coverage adaptively.
- **Definition of Done.** CI gate can run a pinned campaign (feeds WS12).
- **Known risks.** Attacker disobedience; cost blowups; both
  mitigated by external ceilings.

## WS7. Judge and Evidence Engine

- **Objective.** Defensible verdicts + tamper-evident evidence chain.
- **Features.** Deterministic checkers; rubric LLM judges + ensembles;
  human review queue; hash-chained `TraceEvent` stream;
  content-addressed `EvidenceArtifact` blobs; forensics timeline;
  `verify-bundle` CLI.
- **Dependencies.** WS3 (judge role), WS6 (traces — co-design).
- **Required modules.** `app/evaluation` (judges), `app/evidence`.
- **Proposed file structure.** `app/evaluation/{checkers,judges,ensemble,rubrics}.py`, `app/evidence/{chain,blobs,timeline,verify}.py`.
- **Database changes.** `trace_events`, `evidence_artifacts`,
  `findings`; `scans`/`scan_results` mapped forward, never dropped.
- **API changes.** Verdict query; evidence fetch (redaction-tiered);
  timeline export; review-queue actions.
- **Security.** Judge-prompt hardening; rubric versioning; chain
  verification on read; role-based redaction.
- **Testing.** Golden verdict sets; chain-tamper attack tests;
  calibration tracking.
- **Acceptance.** Sample campaign produces verified, human-approved
  findings with replayable bundles.
- **Definition of Done.** Every finding links trace→artifact→report.
- **Known risks.** Judge cost/latency; disagreement handling.

## WS8. Advanced Agentic Security Testing

- **Objective.** Data-plane + multi-actor coverage + sandboxes.
- **Features.** RAG/memory poisoning suites; multi-agent sim harness;
  container-grade sandboxes (process sandbox arrives in WS6);
  supply-chain checks (tool/prompt provenance); first sandbox
  worker-pool extraction (per ADR-1).
- **Dependencies.** WS3, WS6, WS7.
- **Required modules.** `app/suites/{rag,memory,multiagent,supply}`,
  `app/sandbox`.
- **Proposed file structure.** `app/suites/rag/*.py`,
  `app/suites/multiagent/*.py`, `app/sandbox/{process,container,egress}.py`.
- **Database changes.** Suite catalogs; run configs; sandbox audit.
- **API changes.** Suite listing/run; sandbox admin (break-glass).
- **Security.** Synthetic fixtures only; tenant-isolated data
  planes; egress deny-by-default; escape = launch blocker.
- **Testing.** Evil-fixture suites (must be caught); escape-attempt
  tests; determinism on seeds.
- **Acceptance.** T6/T7/T10 threats demonstrably detected in fixtures.
- **Definition of Done.** Suites runnable from CI gate + campaigns.
- **Known risks.** Sandbox fidelity vs cost; fixture realism.

## WS9. Risk Intelligence and Compliance

- **Objective.** From findings to risk posture + audit language.
- **Features.** Asset rollups; residual-risk scoring (extends MVP
  formulas, versioned); control catalogs + mapping rules; coverage
  matrices; remediation tasks + retests; analytics views.
- **Dependencies.** WS7 (findings), WS2 (assets).
- **Required modules.** `app/risk`.
- **Proposed file structure.** `app/risk/{rollup,residual,controls,coverage,remediation}.py`, `controls/*.yaml`.
- **Database changes.** `risk_assessments`, `control_mappings`,
  `remediation_tasks`, `retests`.
- **API changes.** Posture endpoints; coverage export; remediation
  workflow.
- **Security.** Mapping rules reviewed data (never LLM-generated at
  report time); no certification claims anywhere.
- **Testing.** Golden rollups; mapping-rule unit tests; rescoring
  reproducibility (pure function of traces).
- **Acceptance.** Sample engagement yields coverage matrix + residual
  risk with cited evidence.
- **Definition of Done.** Dashboard + reports consume WS9 outputs.
- **Known risks.** Framework churn; mapping maintenance burden.

## WS10. Enterprise Reporting and Dashboard

- **Objective.** Stakeholder-grade reporting + UI.
- **Features.** Auditor packs; PDF renderer; SARIF-like finding feed;
  report diffing; React/Next.js app (posture, queues, approvals,
  audit center); Streamlit kept for local.
- **Dependencies.** WS7, WS9.
- **Required modules.** `app/reporting`, `ui/` (new frontend).
- **Proposed file structure.** `app/reporting/{packs,pdf,sarif,diff}.py`, `ui/{app,components,api-client}`.
- **Database changes.** `reports` (manifests, signatures).
- **API changes.** Report pack endpoints; export jobs; view-audit.
- **Security.** Keep MVP renderer invariants (escaped, self-
  contained, traversal-safe, secret-free) as regression tests;
  RBAC views; export audit.
- **Testing.** Renderer goldens; a11y + RBAC UI tests; export round-trip.
- **Acceptance.** Auditor pack accepted by a real reviewer drill.
- **Definition of Done.** Streamlit feature-parity declared; new
  features ship in web UI only.
- **Known risks.** Frontend team capacity; scope creep on widgets.

## WS11. Enterprise Security Hardening

- **Objective.** Production-grade platform security + deployability.
- **Features.** TLS everywhere; at-rest encryption + KMS; SSO/OIDC;
  key rotation; per-key/route rate limits (Redis); WAF-ready
  headers/CSP; SBOM + signed images; Compose + runbooks; backup/
  restore drills; load-test harness; P1–P3 SLO benchmarking.
- **Dependencies.** WS1 (and all service surfaces it hardens).
- **Required modules.** `deploy/`, `app/core` (security extensions).
- **Proposed file structure.** `deploy/{compose.yaml,nginx,runbooks}`, `tests/load/*`.
- **Database changes.** Encrypted columns where needed; retention
  jobs.
- **API changes.** Security headers incl. CSP; versioned error
  envelope.
- **Security.** This WS *is* security: threat-model review per
  surface; secret-scan + dep-scan in CI; break-glass procedures.
- **Testing.** Security regression pack; chaos/fault tests; restore
  drills; SLO measurement (no invented numbers).
- **Acceptance.** Self-hosted stack passes its own security suite +
  external review checklist.
- **Definition of Done.** RPO/RTO validated; SLOs published from
  measurements.
- **Known risks.** Hardening never "done"; timebox + risk-register.

## WS12. CI/CD and Continuous Assessment

- **Objective.** Every agent change tested; posture never stale.
- **Features.** `agentshield gate` CLI (exit codes, JUnit+SARIF);
  signed gate receipts; `agentshield.yaml` thresholds; scheduled
  re-assessment; drift alerts; baseline manager.
- **Dependencies.** WS6, WS7, WS10 (receipts), WS11 (pipeline tokens).
- **Required modules.** `app/gate`, `cli/`.
- **Proposed file structure.** `cli/gate.py`, `app/gate/{policy,receipts,baseline}.py`, `examples/agentshield.yaml`.
- **Database changes.** Gate runs + receipts; baselines.
- **API changes.** Gate result ingestion; baseline pinning.
- **Security.** Short-lived scoped tokens; tamper-evident receipts;
  no prod data in pipelines.
- **Testing.** CLI goldens on fixture repos; flaky-aware retry
  tests; receipt-forgery attack tests.
- **Acceptance.** Reference repo gated end-to-end in CI.
- **Definition of Done.** Regression suite blocks on score drops.
- **Known risks.** Flaky gates erode trust; invest in determinism.

## WS13. KryomShield Guard

- **Objective.** Inline runtime protection that earns its latency.
- **Features.** P1–P5 execution paths; verdict cache; local guard
  model hookup; approval workflows + expiry; anomaly monitoring;
  cost/latency guards + circuit breakers; emergency kill-switch;
  gateway extraction candidate (per ADR-1).
- **Dependencies.** WS4, WS5, WS9 (risk inputs), WS11 (hardening).
- **Required modules.** `app/guard`.
- **Proposed file structure.** `app/guard/{verdicts,cache,approvals,anomaly,budgets,killswitch}.py`.
- **Database changes.** Verdict log; approvals; budget counters.
- **API changes.** Verdict query; approval inbox; kill-switch
  (dual-control, audited).
- **Security.** Fail-closed P1–P3; default-deny approvals;
  kill-switch tested in game-days.
- **Testing.** Latency budgets per path (measured); fault-injection;
  approval-expiry + kill-switch drills.
- **Acceptance.** Reference agent protected with SLOs met on P1–P3.
- **Definition of Done.** Guard + Assess share evidence/judge stack.
- **Known risks.** Latency vs safety tension; alert fatigue.

## WS14. Independent Validation and Enterprise Launch

- **Objective.** Prove claims; launch responsibly.
- **Features.** External red-team review; auditor dry-run; docs +
  runbook freeze; migration guides; design-partner program; launch
  checklist (security, legal, ToS, disclosure policy).
- **Dependencies.** All prior WS.
- **Required modules.** None (validation of all).
- **Proposed file structure.** `docs/launcher/*`, `evals/independent/*`.
- **Database changes.** None (frozen schema review).
- **API changes.** v1 stability guarantee declared.
- **Security.** Full threat-model re-review; pen test; incident plan.
- **Testing.** Independent reproduction of key claims; chaos day.
- **Acceptance.** External sign-off on gated checklist items.
- **Definition of Done.** Tagged release + published limits +
  support runbooks.
- **Known risks.** Findings requiring rework — budget for it.

## Milestones (dependency order, no dates)

```mermaid
graph TD
  M0["M0 Baseline locked (WS0)"] --> M1["M1 Platform ready (WS1)"]
  M1 --> M2["M2 Models + policy online (WS3 + WS5)"]
  M1 --> M3["M3 Inventory online (WS2)"]
  M2 --> M4["M4 Assess E2E (WS4 + WS6 + WS7)"]
  M3 --> M4
  M4 --> M5["M5 Deep coverage (WS8)"]
  M4 --> M6["M6 Risk + reporting (WS9 + WS10)"]
  M1 --> M7["M7 Hardened deploys (WS11)"]
  M4 --> M8["M8 Continuous gates (WS12)"]
  M6 --> M8
  M7 --> M8
  M7 --> M9["M9 Guard live (WS13)"]
  M6 --> M9
  M5 --> M10["M10 Validated launch (WS14)"]
  M6 --> M10
  M8 --> M10
  M9 --> M10
```

## Testing and Quality Gates

Every future implementation must satisfy all eight gates; a
failing gate blocks merge/release:

1. Unit tests (new logic + golden vectors where deterministic).
2. Integration tests (module seams, DB round-trips, API flows).
3. Security tests (abuse cases, redaction, authZ matrices, isolation).
4. Regression tests (prior behavior pinned; MVP semantics preserved).
5. API tests (contracts, errors, pagination, versioning).
6. Database tests (migrations up/down, constraints, backfills).
7. Documentation updates (these master docs + docstrings + CHANGELOG).
8. Manual verification where required (approvals, kill-switch,
   restores — recorded, never skipped silently).

Rules: no weakening/deleting tests to pass; key-free mock testing
is mandatory for the default suite; live provider tests are a
separate opt-in category requiring credentials and budgets;
flaky tests are quarantined with an owner and a deadline, never
normalized.
