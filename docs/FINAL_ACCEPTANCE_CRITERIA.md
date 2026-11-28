# KryomShield — Final Acceptance Criteria

> Testable done-conditions per milestone plus global gates and the release
> checklist. Each criterion names its evidence: what command, artifact, or
> review proves it. Plan: [FINAL_IMPLEMENTATION_PLAN.md](FINAL_IMPLEMENTATION_PLAN.md).
> Audit: [FINAL_DOCUMENTATION_AUDIT.md](FINAL_DOCUMENTATION_AUDIT.md).

## 1. Global gates (every merge; any failure blocks)

| Gate | Criterion | Evidence |
|---|---|---|
| G1 unit | New logic covered; golden vectors where deterministic | `pytest tests/` green, incl. 226 MVP cases unmodified in intent |
| G2 integration | Module seams, DB round-trips, API flows exercised | Integration tests green on SQLite; Postgres path from WS11a |
| G3 security | Abuse cases, redaction, authZ matrices, isolation (from WS1) | Security test pack green; no secret in diff (scan) |
| G4 regression | Prior behavior pinned; MVP semantics preserved (scoring bands, mock disclaimers) | 226/226 + renderer/contract goldens green |
| G5 API | Contracts, errors, pagination, versioning honored | API + contract tests green; OpenAPI diff reviewed |
| G6 database | Migrations up/down, constraints, backfills verified | Alembic upgrade/downgrade round-trip green (from WS1) |
| G7 docs | Master docs, docstrings, CHANGELOG updated for behavior changes | Diff includes doc updates; IDs (F/L/WS/M/T) consistent |
| G8 manual | Approvals, kill-switch, restores exercised and recorded where applicable | Signed runbook record, never skipped silently |

Standing rules: key-free default suite; live tests opt-in only; flaky tests
quarantined with owner + deadline, never normalized; no test weakened or
deleted to pass.

## 2. Per-milestone acceptance

**M0 baseline locked (WS0).**
Reproducible `pip install` from lock on a clean Windows checkout; 226/226
green with recorded command/commit/output; CI runs the suite per change; every
Roadmap §1 debt item fixed or ticketed. Evidence: lockfile, CI log, debt tickets.

**M1 platform ready (WS1).**
All MVP flows tenant-scoped with default-tenant backfill; old clients unbroken
via shims; cross-tenant read/write attacks fail closed; dashboard reads via
API. Evidence: isolation attack tests, shim compat tests, API audit of dashboard.

**M2 models + policy online (WS3 + WS5).**
All 6 initial adapters pass contract tests with zero keys in default suite;
attacker/target/judge/guard roles resolvable; reference packs + 100% golden
decision vectors green. Evidence: contract suite report, golden-vector run.

**M3 inventory online (WS2).**
Demo corpus yields correct asset/agent/tool inventory with owners; connectors
proven read-only; discovered secrets redacted. Evidence: fixture inventory
diff, redaction tests.

**M4 Assess end-to-end (WS4 + WS6 + WS7).**
Reference agent integrated via gateway; mock-target campaign reproduces and
extends the 5 static scenarios adaptively; sample campaign yields verified,
human-approved findings with replayable bundles; every finding links
trace→artifact→report. Evidence: campaign replay bundle + `verify-bundle` output.

**M5 deep coverage (WS8).**
T6/T7/T10 threats detected in evil fixtures; sandbox escape attempts blocked
and logged; suites runnable from gate + campaigns with seed determinism.
Evidence: evil-fixture report, escape-test log.

**M6 risk + reporting (WS9 + WS10).**
Sample engagement yields coverage matrix + residual risk with cited evidence;
rescoring reproduces from stored traces; auditor pack accepted by a real
reviewer drill. Evidence: coverage matrix, rescore diff, reviewer sign-off.

**M7 hardened deploys (WS11a).**
Self-hosted Compose stack passes its own security suite; RPO/RTO validated by
restore drill; SBOM + signed images produced. Evidence: security-suite report,
drill record, SBOM artifact.

**M8 continuous gates (WS12).**
Reference repo gated end-to-end in CI with signed receipts; regression suite
blocks on score drops; receipt forgery fails. Evidence: CI log, receipt,
forgery-test report.

**M9 Guard live (WS13).**
Reference agent protected; measured P1–P3 SLOs met under load; approval-expiry
and kill-switch drills pass; Guard + Assess share the evidence/judge stack.
Evidence: load-test measurements, drill records, shared-stack integration test.

**M10 validated launch (WS14).**
External red-team + auditor sign-off on gated checklist; tagged release with
published limits and runbooks; rework findings closed. Evidence: sign-offs,
release tag, published limits page.

## 3. Release checklist (M10 gate)

Security re-review + pen test + incident plan; threat model current;
no P1–P3 path without measured SLO; no finding without evidence link;
no compliance claim beyond mapped controls; license/ToS/disclosure current;
migration guides + runbooks frozen; support ownership assigned.

## 4. Non-criteria (explicitly not required)

No Kubernetes; no microservice splits beyond the two ADR-1 candidates;
no SaaS multi-tenancy; no React rewrite of local Streamlit flows; no pricing
or billing code; no live-provider testing in the default suite; no invented
latency numbers anywhere. Anything in this list appearing as a launch
requirement is scope creep — reject it.
