# KryomShield — Final Implementation Plan

> Execution order for WS0–WS14 derived from actual dependencies.
> Specs: [MASTER_BLUEPRINT.md](MASTER_BLUEPRINT.md),
> [MASTER_ARCHITECTURE.md](MASTER_ARCHITECTURE.md),
> [MASTER_ROADMAP.md](MASTER_ROADMAP.md).
> Audit: [FINAL_DOCUMENTATION_AUDIT.md](FINAL_DOCUMENTATION_AUDIT.md).
> Ownership: [FINAL_MODULE_OWNERSHIP.md](FINAL_MODULE_OWNERSHIP.md).
> Criteria: [FINAL_ACCEPTANCE_CRITERIA.md](FINAL_ACCEPTANCE_CRITERIA.md).
> Risks: [FINAL_RISK_REGISTER.md](FINAL_RISK_REGISTER.md).

## 0. Order derivation (not assumed)

Only WS0 has zero dependencies, and it is the only workstream that changes no
application logic. Every other workstream depends on WS0 directly or
transitively (via WS1). Within the remaining graph, order follows the
corrected milestone DAG: M0→M1→{M2,M3}→M4→{M5,M6,M8}→{M9,M10} with M1→M7→{M8,M9}.
Two pairs are explicitly co-designed (sub-sequenced inside the plan, §16).

## 1. Workstream order and groups

| # | WS | Title | Group | Milestone | Depends on |
|---|---|---|---|---|---|
| 1 | WS0 | Codebase audit + config baseline | A foundation | M0 | — |
| 2 | WS1 | Core platform (tenancy, jobs, observability) | A foundation | M1 | WS0 |
| 3 | WS3 | Multi-model provider gateway | C providers | M2 | WS1 |
| 4 | WS5 | YAML policy engine | B core security | M2 | WS1 |
| 5 | WS2 | AI asset discovery | B core security | M3 | WS1 |
| 6 | WS4 | Universal agent gateway | B core security | M4 | WS1, WS5 |
| 7 | WS7-trace | Judge/evidence contracts first (trace + artifact schema) | B core security | M4 | WS3 |
| 8 | WS6 | Adaptive red team engine | B core security | M4 | WS1–WS3, WS5, WS7-contracts |
| 9 | WS7-full | Judges, ensembles, review queue, timeline, verify CLI | B core security | M4 | WS3, WS6 traces |
| 10 | WS8 | Advanced testing (RAG, multi-agent, container sandbox) | B core security | M5 | WS3, WS6, WS7 |
| 11 | WS9 | Risk intelligence + compliance | D enterprise | M6 | WS7, WS2 |
| 12 | WS10 | Enterprise reporting + dashboard | D enterprise | M6 | WS7, WS9 |
| 13 | WS11a | Base hardening + self-hosted deploy | E hardening | M7 | WS1 |
| 14 | WS12 | CI/CD gate + continuous assessment | D enterprise | M8 | WS6, WS7, WS10, WS11a |
| 15 | WS11b | Service hardening + measured SLOs | E hardening | M7→M9 | WS4, WS5, WS13-surfaces |
| 16 | WS13 | Guard runtime protection | B core security | M9 | WS4, WS5, WS9, WS11 |
| 17 | WS14 | Independent validation + launch | F commercial | M10 | all prior |

Groups: A foundation (WS0–WS1) · B core security engine (WS2, WS4–WS8, WS13)
· C provider integrations (WS3) · D enterprise features (WS9, WS10, WS12)
· E deployment + hardening (WS11a/b) · F commercial readiness (WS14).
WS3 is listed before WS5 only for readability; M2 items run in parallel.
WS7 is split into contracts-first + full to break the WS6↔WS7 co-design
cycle; WS11 is split into base + service validation (audit finding A8).

## 2. WS0 — Codebase audit + config baseline (FIRST)

- **Objective.** Freeze a verified, reproducibly installable baseline; close doc/config debt.
- **Modules/files.** `pyproject.toml` (new), `requirements.lock` (new), `requirements.txt` (pin + drop `httpx2`, `python-multipart`), `.pre-commit-config.yaml` (new), `README.md` (status line), `app/__init__.py` + subpackage inits (new), CI workflow (new).
- **Dependencies.** None.
- **Tasks.** T0 re-run suite, record 226 evidence; T1 config baseline (FIRST TASK, see §18); T2 `__init__.py` + import check; T3 README + demo-report policy + SECURITY.md dummy-key wording; T4 git-status verification of `data/` and `reports/`.
- **Tests.** Full suite stays 226/226; add config lint (pinned-install dry run).
- **Security.** Secret-scan baseline; confirm no tracked DB; SBOM start.
- **Acceptance.** Reproducible install from lock on clean checkout; Phase 1–10 evidence re-confirmed.
- **Rollback.** Delete new files; restore `requirements.txt` from git. Zero app-logic risk.
- **DoD.** CI runs tests on every change; every §1-roadmap debt item fixed or ticketed.

## 3. WS1 — Core platform foundation

- **Objective.** Tenancy, identity model, jobs, observability base.
- **Modules/files.** `app/core/{config,logging,ids}.py`, `app/tenancy/{models,scopes,keys}.py`, `app/workers/{queue,runner}.py`; Alembic chain start.
- **Dependencies.** WS0.
- **Tasks.** Tenancy model + default-tenant backfill; API-key identities (prefix+hash+expiry+scopes); SQLite job queue + worker loop; structured logging + trace IDs; `/v1` prefix with old-route shims; dashboard via API.
- **Tests.** Unit + cross-tenant isolation attack tests + migration round-trip + shim compat (old clients unbroken).
- **Security.** Tenant predicate on every query; key peppering; OIDC-ready seams only.
- **Acceptance.** All MVP flows work tenant-scoped; old clients unbroken via shim.
- **Rollback.** Alembic downgrade to baseline; shims keep old routes live during transition.
- **DoD.** Dashboard reads via API (direct-DB path removed); dual data-access layer retired.

## 4. WS3 — Multi-model provider gateway

- **Objective.** Provider-neutral model access for attacker/target/judge/guard roles.
- **Modules/files.** `app/providers/{base,registry,mock,replay,openai,anthropic,gemini,deepseek,grok,llama,contract_tests}.py`.
- **Dependencies.** WS1 (tenancy, secrets).
- **Tasks.** `ProviderAdapter` protocol (sync+async); capability registry; mock + record/replay; contract suite; usage/cost normalization; retry/timeout/breaker policy; 6 initial adapters.
- **Tests.** Contract suite per adapter; full default suite key-free; live tests separately tagged + opt-in with budgets.
- **Security.** Keys via `CredentialReference` only; per-tenant budgets; ToS review per provider before live tests.
- **Acceptance.** All initial adapters pass contracts; suite green with zero keys.
- **Rollback.** Feature-flag providers off; mock adapter is the default everywhere.
- **DoD.** All 4 roles resolvable through the gateway; usage feeding budgets.

## 5. WS5 — YAML policy engine

- **Objective.** Deterministic, reviewable authorization policy.
- **Modules/files.** `app/policies/{schema,loader,evaluator,signing,cli}.py`, `packs/*.yaml`.
- **Dependencies.** WS1 (identity model).
- **Tasks.** YAML schema + validator; pure `decide()` evaluator (I/O-free); ABAC predicates; approvals/budgets/denylists; pack signing; `policy test` CLI; `evaluate_action()` shim.
- **Tests.** Golden decision vectors (100%); predicate fuzz; P1 latency micro-bench (informational).
- **Security.** Deny-by-default; blast-radius lint; change audit on packs.
- **Acceptance.** Reference packs + 100% golden vectors green.
- **Rollback.** Revert pack versions (signed + versioned); shim keeps old call sites working.
- **DoD.** Gateway P1 path calls `decide()`; MVP `evaluate_action()` behavior preserved via shim.

## 6. WS2 — AI asset discovery

- **Objective.** Find the agents before testing them.
- **Modules/files.** `app/discovery/{base,repo_scan,iac_scan,inventory}.py`.
- **Dependencies.** WS1.
- **Tasks.** Connector framework (cap 3: repo scan, IaC scan, gateway tap-preview); Asset/Agent/Tool/DataSource inventory; ownership + criticality; change feed.
- **Tests.** Fixture repos/IaC goldens; connector contract tests; no-network unit runs.
- **Security.** Connectors read-only; credentials via `CredentialReference`; discovered secrets redacted immediately.
- **Acceptance.** Demo corpus yields correct inventory + owners.
- **Rollback.** Drop inventory tables (no MVP data touched); connectors are additive.
- **DoD.** Inventory feeds WS6 engagement scoping.

## 7. WS4 — Universal agent gateway

- **Objective.** Single interception point for agent traffic.
- **Modules/files.** `app/agents_gateway/{envelope,router,shims,metering}.py`.
- **Dependencies.** WS1; WS5 policy API shape (WS5 lands first per §16).
- **Tasks.** Call-envelope schema (versioned); ingress SDK/shim (max 2 patterns); router to policy/firewall; metering; trace emission to L7.
- **Tests.** Shim conformance; fault-injection (drop/slow); replay determinism.
- **Security.** Authenticated agents; fail-closed on gateway error; PII minimization at capture.
- **Acceptance.** Reference agent integrated end-to-end via gateway.
- **Rollback.** Shims versioned; agents fall back to direct calls (unprotected, logged).
- **DoD.** All Guard verdicts flow through L2 events.

## 8. WS7-contracts — Trace + artifact schema first

- **Objective.** Break the WS6↔WS7 cycle: land the evidence contracts WS6 emits.
- **Modules/files.** `app/evidence/{chain,blobs}.py` (schema + hash chain only), `TraceEvent` / `EvidenceArtifact` models.
- **Dependencies.** WS3 (usage linkage), WS1 (tenancy).
- **Tasks.** Append-only `TraceEvent` stream with hash chain; content-addressed blob URIs; writer API used by WS6; `verify-bundle` read path (CLI in WS7-full).
- **Tests.** Chain-tamper attack tests; golden trace fixtures; concurrency append tests.
- **Security.** Chain verification on read; tenant-scoped blobs; redaction-tiered views.
- **Acceptance.** WS6 campaigns can emit verifiable traces in mock runs.
- **Rollback.** Additive tables; no MVP migration touched.
- **DoD.** Stable writer contract consumed by WS6; forward-compatible with WS7-full.

## 9. WS6 — Adaptive red team engine

- **Objective.** Attacker that plans, mutates, and retries inside a pinned scope.
- **Modules/files.** `app/redteam/{planner,mutators,executor,campaign,budgets}.py`, `app/sandbox/process.py` (minimal, moved from WS8 per audit C4).
- **Dependencies.** WS1, WS2, WS3, WS5, WS7-contracts.
- **Tasks.** Planner + mutator library + executor + fast classifier; campaign state machine (resumable); budgets; deterministic replay; dual control for destructive classes; minimal process sandbox (cwd jail, env scrub, timeouts, no network).
- **Tests.** Mock-provider campaign goldens; budget-ceiling attack tests; replay determinism; scope-escape attack tests.
- **Security.** Scope hash pinned at start; ceilings enforced outside the attacker model; sandbox-only execution; attempt audit.
- **Acceptance.** Campaign vs mock target reproduces + adaptively extends MVP scenario coverage.
- **Rollback.** Campaigns are new tables; static F1 scenarios remain the default suite.
- **DoD.** CI gate can run a pinned campaign (feeds WS12).

## 10. WS7-full — Judges, ensembles, review, timeline

- **Objective.** Defensible verdicts + tamper-evident evidence chain on top of WS6 traces.
- **Modules/files.** `app/evaluation/{checkers,judges,ensemble,rubrics}.py`, `app/evidence/{timeline,verify}.py`; human review queue endpoints.
- **Dependencies.** WS3, WS6 traces.
- **Tasks.** Deterministic checkers; versioned rubric judges + ensembles (checker veto on safety-critical); review queue; forensics timeline; `verify-bundle` CLI; calibration tracking.
- **Tests.** Golden verdict sets; judge-disagreement escalation tests; calibration metric tests.
- **Security.** Judge-prompt hardening; rubric versioning; blinded content; PII minimization.
- **Acceptance.** Sample campaign yields verified, human-approved findings with replayable bundles.
- **Rollback.** Checkers (deterministic) stay even if LLM judges disabled; findings keep `validation_status`.
- **DoD.** Every finding links trace→artifact→report; LLM verdicts never ship without evidence links.

## 11. WS8 — Advanced agentic security testing

- **Objective.** Data-plane + multi-actor coverage + container-grade sandboxes.
- **Modules/files.** `app/suites/rag/*.py`, `app/suites/multiagent/*.py`, `app/sandbox/{container,egress}.py` (process sandbox already in WS6).
- **Dependencies.** WS3, WS6, WS7.
- **Tasks.** RAG/memory poisoning suites; multi-agent sim harness (actor isolation); container sandboxes + egress deny-by-default; tool/prompt provenance checks; first worker-pool extraction (per ADR-1).
- **Tests.** Evil-fixture suites (must be caught); escape-attempt tests; seed determinism.
- **Security.** Synthetic fixtures only; tenant-isolated data planes; escape = launch blocker.
- **Acceptance.** T6/T7/T10 threats demonstrably detected in fixtures.
- **Rollback.** Suites are additive catalogs; container runner falls back to WS6 process sandbox.
- **DoD.** Suites runnable from CI gate + campaigns.

## 12. WS9 — Risk intelligence + compliance

- **Objective.** From findings to risk posture + audit language.
- **Modules/files.** `app/risk/{rollup,residual,controls,coverage,remediation}.py`, `controls/*.yaml`.
- **Dependencies.** WS7, WS2.
- **Tasks.** Asset rollups; residual-risk scoring (extends versioned MVP formulas); control catalogs + mapping rules; coverage matrices; remediation tasks + retests; analytics views.
- **Tests.** Golden rollups; mapping-rule unit tests; rescoring reproducibility (pure function of traces).
- **Security.** Mapping rules are reviewed data, never LLM-generated at report time; no certification claims.
- **Acceptance.** Sample engagement yields coverage matrix + residual risk with cited evidence.
- **Rollback.** Risk tables additive; MVP scoring untouched and still the deterministic core.
- **DoD.** Dashboard + reports consume WS9 outputs.

## 13. WS10 — Enterprise reporting + dashboard

- **Objective.** Stakeholder-grade reporting + UI.
- **Modules/files.** `app/reporting/{packs,pdf,sarif,diff}.py`, `ui/{app,components,api-client}`.
- **Dependencies.** WS7, WS9.
- **Tasks.** Auditor packs; PDF renderer; SARIF-like finding feed; report diffing; React/Next.js app (posture, queues, approvals, audit center); Streamlit kept for local.
- **Tests.** Renderer goldens; a11y + RBAC UI tests; export round-trip.
- **Security.** MVP renderer invariants (escaped, self-contained, traversal-safe, secret-free) as regression tests; RBAC views; export audit.
- **Acceptance.** Auditor pack accepted by a real reviewer drill.
- **Rollback.** New renderers additive; Streamlit remains fully functional until parity declared.
- **DoD.** Streamlit feature-parity declared; new features ship in web UI only.

## 14. WS11a — Base hardening + self-hosted deploy

- **Objective.** Production-grade platform security for M1 surfaces + deployability.
- **Modules/files.** `deploy/{compose.yaml,nginx,runbooks}`, `app/core` security extensions, `tests/load/*` harness skeleton.
- **Dependencies.** WS1.
- **Tasks.** TLS everywhere; at-rest encryption + KMS; SSO/OIDC; key rotation; per-key/route rate limits (Redis); WAF-ready headers/CSP; SBOM + signed images; Compose + runbooks; backup/restore drills.
- **Tests.** Security regression pack; restore drills; secret-scan + dep-scan in CI.
- **Security.** Threat-model review per M1 surface; break-glass procedures.
- **Acceptance.** Self-hosted stack passes its own security suite.
- **Rollback.** Compose is additive; local MVP path untouched.
- **DoD.** RPO/RTO validated for platform data; load harness skeleton ready for WS11b.

## 15. WS12 — CI/CD gate + continuous assessment

- **Objective.** Every agent change tested; posture never stale.
- **Modules/files.** `cli/gate.py`, `app/gate/{policy,receipts,baseline}.py`, `examples/agentshield.yaml`.
- **Dependencies.** WS6, WS7, WS10, WS11a (order per corrected graph M4+M6+M7→M8).
- **Tasks.** `agentshield gate` CLI (exit codes, JUnit+SARIF); signed gate receipts; threshold config; scheduled re-assessment; drift alerts; baseline manager.
- **Tests.** CLI goldens on fixture repos; flaky-aware retry tests; receipt-forgery attack tests.
- **Security.** Short-lived scoped pipeline tokens; tamper-evident receipts; no prod data in pipelines.
- **Acceptance.** Reference repo gated end-to-end in CI.
- **Rollback.** Gate is advisory-first (non-blocking mode) before enforcement is enabled.
- **DoD.** Regression suite blocks on score drops.

## 16. Co-design sub-sequencing (binding)

- **WS4↔WS5.** WS5 lands schema + `decide()` + `policy test` CLI first; WS4 builds envelope/router against that API; joint integration test closes the pair. Neither merges P1-path code before the other's contract test exists.
- **WS6↔WS7.** WS7-contracts (§8) lands first; WS6 builds campaigns emitting those traces; WS7-full adds judges/review on real trace fixtures. Neither merges before the trace golden suite is green.

## 17. WS11b + WS13 + WS14

**WS11b — Service hardening + measured SLOs.**
Extends WS11a to M4/M9 surfaces: load-test P1–P3 vs concurrency, publish
measured SLOs (no invented numbers), threat-model review per new surface,
chaos/fault tests. Depends on WS4/WS5 surfaces; feeds WS13 acceptance.
DoD: SLOs published from measurements; RPO/RTO validated for evidence store.

**WS13 — Guard runtime protection.**
- Objective: inline protection that earns its latency.
- Modules/files: `app/guard/{verdicts,cache,approvals,anomaly,budgets,killswitch}.py`.
- Dependencies: WS4, WS5, WS9, WS11 (order per corrected graph; WS11b runs alongside).
- Tasks: P1–P5 execution paths; verdict cache; local guard model hookup; approval workflows + expiry; anomaly monitoring; cost/latency guards + circuit breakers; emergency kill-switch (dual-control, audited).
- Tests: per-path latency budgets (measured); fault-injection; approval-expiry + kill-switch drills.
- Security: fail-closed P1–P3; default-deny approvals; kill-switch game-days.
- Acceptance: reference agent protected with measured SLOs met on P1–P3.
- Rollback: Guard bypass mode (logged, alerted) restores unprotected behavior in emergency.
- DoD: Guard + Assess share evidence/judge stack.

**WS14 — Independent validation + enterprise launch.**
External red-team review; auditor dry-run; docs + runbook freeze; migration
guides; design-partner program; launch checklist (security, legal, ToS,
disclosure). Depends on all prior. Acceptance: external sign-off on gated
checklist items. DoD: tagged release + published limits + support runbooks.
Budget rework time for findings.

## 18. Exact first task: WS0-T1 config baseline

| Item | Value |
|---|---|
| Workstream | WS0 (only zero-dependency WS; no app-logic changes) |
| Task | Add `pyproject.toml` (pytest/ruff/mypy config), pin `requirements.txt`, remove `httpx2`, drop `python-multipart`, add `requirements.lock` |
| Files | `pyproject.toml` (new), `requirements.lock` (new), `requirements.txt` (edit) |
| Removal safety | Verified: `httpx2` in zero code files; `multipart`/`Form`/`File`/`UploadFile` in zero code files (§4 audit) |
| Tests | Full suite must stay 226/226; add config-lint check (clean-checkout install from lock) |
| Security | No secrets involved; secret-scan baseline may ride along (no behavior change) |
| Acceptance | Reproducible `pip install` from lock on clean Windows checkout; 226/226 green; no test file modified |
| Rollback | Delete the two new files; `git checkout requirements.txt` |
| DoD | CI runs the suite; debt items left in WS0-T2..T4 only |

WS0-T0 (prerequisite, owner-side): re-run `pytest` and record the 226-passed
evidence with command, commit, and output; unblocks the T1 before/after comparison.

## 19. Standing rules for every workstream

Eight quality gates (Roadmap: unit, integration, security, regression, API,
database, docs, manual-where-required) block every merge; key-free mock
testing is mandatory for the default suite; live provider tests are opt-in
only; no weakening or deleting tests to pass; tenant isolation tests are
mandatory from WS1 on; every finding carries reproducible evidence +
validation status; no secrets in code/tests/logs/reports; no destructive
migrations — ever.

