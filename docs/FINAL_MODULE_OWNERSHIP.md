# KryomShield — Final Module Ownership

> Who owns what: current modules, evolutions, and new modules per
> workstream. Boundaries follow Architecture §5 (owns / must-not);
> layer IDs L1–L10 per Blueprint App A (corrected).
> Plan: [FINAL_IMPLEMENTATION_PLAN.md](FINAL_IMPLEMENTATION_PLAN.md).
> Audit: [FINAL_DOCUMENTATION_AUDIT.md](FINAL_DOCUMENTATION_AUDIT.md).

## 1. Current modules (all RETAINED)

| Module | Owns today | Disposition | Future home |
|---|---|---|---|
| `app/main.py` | 5 routes, auth deps, error shape, middleware wiring | RETAIN; routes shimmed under `/v1` in WS1 | `app/api/*` (WS1), old routes as shims |
| `app/schemas.py` | Pydantic models (5 core) | RETAIN; extend per WS | stays, grows |
| `app/database.py` | SQLite DDL, CRUD, `configure_database`, audit append | RETAIN; SQLAlchemy models added beside raw SQL in WS1 (dual-run, no flag day) | `app/evidence/*` + shared model layer |
| `app/security.py` | API-key auth, body limit, rate limit | RETAIN; extended by tenancy/RBAC in WS1/WS11 | `app/core` + `app/tenancy` |
| `app/redaction.py` | Pattern redaction (pure, non-mutating) | RETAIN as-is; defense-in-depth forever | stays |
| `app/engine/attacks.py` | AS-001–AS-005 static scenarios | RETAIN; static suite stays the default | `app/evaluation` suites beside it |
| `app/engine/targets.py` | `MockAgent` (4 rules + default) | RETAIN; mock stays the key-free default target | `app/providers/mock.py` sibling |
| `app/engine/runner.py` | `run_scenario(s)`, `run_scan`, severity scores | RETAIN; campaign runner added beside, not over | `app/redteam/executor.py` for adaptive |
| `app/engine/scoring.py` | Bands, ASR/leakage/policy/benign/FPR (pure) | RETAIN; deterministic core forever (Arch §19) | `app/risk/*` extends, never replaces |
| `app/engine/policies.py` | `evaluate_action()` allow/block/require_approval | RETAIN as P1-compat shim (Arch §16) | `app/policies/evaluator.py` is the engine |
| `app/reports/generator.py` | JSON/MD/HTML renderers + safe writer | RETAIN; invariants become regression tests (WS10) | `app/reporting/*` adds packs/PDF/SARIF |
| `app/dashboard.py` | Streamlit entry (local UI) | RETAIN for local; new features go to web UI after WS10 parity | `ui/*` (WS10) |
| `app/dashboard_data.py` | Pure data helpers (frames, figures, history) | REFACTOR in WS1: direct-DB path → API client (closes auth bypass) | stays, API-backed |

No current module is deleted or rewritten. `engine/*`, `database.py`, and
`reports/generator.py` evolve into `evaluation`, `evidence`, and `reporting`
without rewrites (Architecture §3).

## 2. New modules by workstream

| WS | New modules | Layer | Notes |
|---|---|---|---|
| WS1 | `app/core/{config,logging,ids}`, `app/tenancy/{models,scopes,keys}`, `app/workers/{queue,runner}` | L10/L3 | Tenant predicates mandatory from here on |
| WS2 | `app/discovery/{base,repo_scan,iac_scan,inventory}` | L1→L10 | Read-only connectors, cap 3 |
| WS3 | `app/providers/{base,registry,mock,replay,openai,anthropic,gemini,deepseek,grok,llama,contract_tests}` | L5 | Only place vendor I/O may live |
| WS4 | `app/agents_gateway/{envelope,router,shims,metering}` | L2 | No business-record storage |
| WS5 | `app/policies/{schema,loader,evaluator,signing,cli}`, `packs/*.yaml` | L3 | `decide()` pure, I/O-free |
| WS6 | `app/redteam/{planner,mutators,executor,campaign,budgets}`, `app/sandbox/process.py` | L4 | Process sandbox moved here (audit C4) |
| WS7 | `app/evaluation/{checkers,judges,ensemble,rubrics}`, `app/evidence/{chain,blobs,timeline,verify}` | L6/L7 | Evidence never grades; judges never store |
| WS8 | `app/suites/rag/*`, `app/suites/multiagent/*`, `app/sandbox/{container,egress}` | L6 | Container-grade; worker-pool extraction per ADR-1 |
| WS9 | `app/risk/{rollup,residual,controls,coverage,remediation}`, `controls/*.yaml` | L8 | Risk never mutates evidence |
| WS10 | `app/reporting/{packs,pdf,sarif,diff}`, `ui/{app,components,api-client}` | L10 | Reporting never reads secrets/env |
| WS11 | `deploy/{compose.yaml,nginx,runbooks}`, `tests/load/*`, `app/core` security ext | all | Hardening only; no feature logic |
| WS12 | `cli/gate.py`, `app/gate/{policy,receipts,baseline}`, `examples/agentshield.yaml` | L10 | CLI is thin; logic in `app/gate` |
| WS13 | `app/guard/{verdicts,cache,approvals,anomaly,budgets,killswitch}` | L9 | Fail-closed P1–P3; extraction candidate per ADR-1 |
| WS14 | `docs/launcher/*`, `evals/independent/*` | — | Validation artifacts, no product code |

## 3. Import / dependency boundaries (binding)

- `providers/*` is the only module that may import vendor SDKs or touch the
  network for model I/O. No provider types leak outward (Architecture §5).
- `policies/evaluator.py` performs no I/O; context is pre-fetched by callers
  (protects P1 latency).
- `evaluation/*` touches neither HTTP nor SQL directly; `evidence/*` grades
  nothing; `risk/*` mutates no evidence; `reporting/*` reads no secrets/env.
- `agents_gateway/*` stores no business records; every verdict is emitted as
  an L7 event.
- `workers/*` and `sandbox/*` enforce the same tenant/scope/audit rules as
  interactive calls; a run outside a sandbox is a launch-blocking bug.
- Dashboard (Streamlit) consumes the API from WS1 on; direct-DB imports in
  UI code are forbidden after the WS1 cutover.

## 4. Database ownership

- Owner today: `app/database.py` (raw `sqlite3`, hand DDL, code-driven
  migration). Tables: `scans`, `scan_results` (composite PK), `scan_metrics`,
  `audit_log` (append-only). Verified in code.
- WS1 introduces SQLAlchemy models + Alembic beside raw SQL (dual-run); the
  Alembic chain owns all future schema. `scans`/`scan_results` map forward,
  never dropped (Roadmap WS7).
- Every future table carries `tenant_id` (except tenant roots), `created_at`,
  and soft-delete or append-only semantics where the domain demands it.
- `DEFAULT_DB_PATH` (`data/agentshield.db`) stays the local default; tests
  must use `configure_database()` temp paths (existing rule, keep enforcing).

## 5. Test ownership

- The 15 existing test files own MVP behavior and must stay green and
  unmodified in intent; new workstream tests live in matching new files
  (`tests/test_<module>.py`, contract suites in-module for providers).
- Key-free mock testing is mandatory for the default suite; live provider
  tests are separately tagged + opt-in with budgets (ADR-12).
- Fixture policy: synthetic data only; tenant-isolated fixtures; no
  production data in any test (Architecture §7 principles).

## 6. Resolved ownership questions

- Policy decisions: `app/policies` decides, gateway enforces, `engine/policies.py`
  remains the shim — no duplication.
- Scan vs campaign: static scans stay in `engine/runner.py`; adaptive
  campaigns live in `app/redteam/*`; both emit `TraceEvent`s after WS7.
- Findings vs risk: `Finding` (WS7, evidence-linked) feeds `RiskAssessment`
  (WS9, aggregated) — one direction, no cycle.
- Audit continuity: `audit_log` evolves into `AuditEvent` (WS1/WS7); the
  append-only, no-mutation-path invariant is preserved across the migration.
