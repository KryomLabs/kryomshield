# KryomShield — Master Technical Architecture

> How the product in [MASTER_BLUEPRINT.md](MASTER_BLUEPRINT.md) is
> (and will be) built. Execution order: [MASTER_ROADMAP.md](MASTER_ROADMAP.md).
> Current-system statements are grounded in the inspected workspace;
> everything else is labeled PLANNED/PROPOSED. No code was changed
> for this document. Status labels: IMPLEMENTED, PARTIALLY
> IMPLEMENTED, PLANNED, NOT IMPLEMENTED, NEEDS VERIFICATION (§0.1
> of the Blueprint).

## 1. Architecture Principles

1. Evidence over claims: every verdict links to reproducible traces.
2. Determinism where promised; explicit uncertainty elsewhere.
3. Local-first MVP, enterprise-capable target — no rewrites, only
   modular growth (see §4).
4. Deny by default; fail closed on security errors.
5. Provider neutrality via adapters; no provider logic outside them.
6. Append-only, integrity-chained security records.
7. Synthetic data by default; real data only inside explicit grants.
8. Honest limits: disclaimers, proposed SLOs, no universal latency
   promises.

## 2. Current Architecture Assessment

Single-machine modular codebase, no network dependencies at runtime.

| Area | Finding | Status |
|---|---|---|
| Modules | 13 app files: `main`, `schemas`, `database`, `security`, `redaction`, `dashboard`, `dashboard_data`, `engine/{attacks,runner,scoring,targets,policies}`, `reports/generator`. No `__init__.py` (namespace packages) | IMPLEMENTED |
| API | 5 routes, app v0.1.0: `GET /health`, `POST/GET /scans`, `GET /scans/{id}`, `GET /scans/{id}/reports/{fmt}` | IMPLEMENTED |
| DB | SQLite `data/agentshield.db`, 4 tables + legacy PK migration, parameterized, transactional | IMPLEMENTED |
| Auth | Single shared API key (`X-API-Key`), fail-closed prod mode | IMPLEMENTED |
| Middleware | Pure-ASGI body limit (actual bytes) + rate limit + 3 security headers | IMPLEMENTED |
| Audit | Append-only `audit_log`, redacted details, no mutation path | IMPLEMENTED |
| Tests | 15 files, 226 cases (219 definitions; 1 parametrized ×8) | IMPLEMENTED (run: NEEDS VERIFICATION — no shell this session; prior: 226 passed) |
| Config | `requirements.txt` (unpinned; contains unused `httpx2`), no pyproject/pytest/lint/CI config | PARTIALLY IMPLEMENTED |
| Providers | Zero provider code; `MockAgent` only | NOT IMPLEMENTED |
| Tenancy/RBAC/jobs/sandbox/gateway | Absent | NOT IMPLEMENTED |
| Docs | `README.md` (status line stale: "Day 1"), `docs/SECURITY.md`, sample `reports/demo-001.*` | PARTIALLY IMPLEMENTED |

Gaps/debt: `httpx2` bogus requirement; `python-multipart` unused;
unpinned deps; `benchmarks/` empty; demo reports present despite `reports/*` ignore
(tracked status NEEDS VERIFICATION); stale README status; no API versioning; no
OpenAPI security scheme for `X-API-Key`; dashboard bypasses API auth
(direct DB); no migration framework.

## 3. Proposed Target Architecture

Modular monolith (§4) implementing layers L1–L10:

```mermaid
graph TD
  UI["L10 Web UI + API"] --> GW["L2 Agent Gateway"]
  GW --> POL["L3 Identity + Policy"]
  POL --> FW["L9 Firewall + Guards"]
  FW --> PROV["L5 Provider Gateway"]
  PROV --> RED["L4 Red Team"]
  PROV --> EVL["L6 Evaluation + Judges"]
  EVL --> EVD["L7 Evidence Store"]
  FW --> EVD
  EVD --> RISK["L8 Risk + Compliance"]
  RISK --> UI
  JOBS["Workers + Sandbox"] --> EVD
  RED --> JOBS
```

> Legend: A --> B means A feeds requests/data to B (runtime request flow).

Module map (proposed, see roadmap WS1): `app/{api,core,tenancy,
providers,agents_gateway,policies,redteam,evaluation,evidence,
risk,reporting,workers,sandbox}`. Current `engine/*`, `database.py`,
`reports/generator.py` evolve into `evaluation`, `evidence`, and
`reporting` without rewrites.

## 4. Modular Monolith Strategy

One deployable with hard module boundaries (each: public interface,
own tests, no cross-imports except via interfaces). Rationale:
team-of-one throughput, single-transaction consistency for evidence,
trivial local runs. Microservices only when justified by isolation
(sandbox runners), independent scaling (gateway), or blast radius —
each split needs an ADR (§31). Start extracting only: sandbox worker
pool first (WS8), gateway second (WS13).

## 5. Component Responsibilities

| Component | Owns | Must not |
|---|---|---|
| API layer | Routes, validation, auth deps, error shape | Contain scoring/policy logic |
| Evaluation | Scenarios, runner, scoring, judges | Touch HTTP or SQL directly |
| Evidence | Scans/results/metrics/audit/traces/artifacts | Grade or judge |
| Providers | All vendor I/O, normalization, usage | Leak vendor types outward |
| Gateway | Interception, firewall verdicts, metering | Store business records |
| Policies | YAML packs, decisions + explanations | Enforce (gateway does) |
| Risk | Aggregation, controls, analytics | Mutate evidence |
| Reporting | Renderers, packs, exports | Read secrets/env |
| Workers/sandbox | Async execution, isolation | Bypass scope grants |

## 6. API Architecture

REST + Pydantic v2. Current: unversioned 5 routes (§2). Target:
`/v1/...` versioning, cursor pagination + filters on collections,
`DELETE /v1/scans/{id}` (audit survives), OpenAPI `apiKey` security
scheme, problem-shaped errors stable across versions, idempotency
keys on run-creation. Dashboard migrates from direct-DB to API
consumption (closes auth bypass). Rate limits per key + per route in
WS11 (Redis-backed).

## 7. Database Architecture

Today: raw `sqlite3`, hand-written DDL, 4 tables, code-driven
migrations. Target: SQLAlchemy 2.x models + Alembic migrations;
Postgres for shared deployments, SQLite retained for local/dev via
the same model layer. Every future table carries `tenant_id`
(except the tenant table), `created_at`, and soft-delete or
append-only semantics where the domain demands it (§11). JSON
columns stay for flexible evidence payloads; queryable facts get
real columns + indexes.

## 8. Multi-Tenant Architecture

Hierarchy: Organization → Workspace → Project. Enforcement:
tenant-scoped sessions (every query predicates `tenant_id`),
per-tenant crypto keys (envelope), per-tenant storage prefixes,
per-tenant rate/budget quotas, tenant ID in every audit row.
Isolation tests mandatory: cross-tenant read/write attempts must
fail closed. MVP has no tenancy; WS1 introduces the model with a
single default tenant so current behavior is preserved.

## 9. Authentication and Authorization

Current: shared API key, `compare_digest`, 401s, fail-closed prod,
three actors (`api_client`, `local_dev`, `anonymous`) — IMPLEMENTED.
Target: users + service accounts; RBAC roles (owner/admin/operator/
auditor/viewer) with ABAC conditions (workspace, asset tags, time,
budgets); API keys per identity with prefix + hash + expiry + scopes;
SSO (OIDC) for UI; every request resolves identity → scopes →
tenant before touching data. Passwords never stored (SSO or
delegated); keys shown once, hashed with a pepper.

## 10. Secrets Management

Rules: no secret in code, logs, DB plaintext, reports, or chat;
provider keys live in a manager (local: OS keyring/env files
git-ignored; server: Vault/cloud KMS) referenced by
`CredentialReference{id, provider, scope, fingerprint}`;
adapters receive short-lived handles, never raw keys in traces
(redaction stays as defense-in-depth). Rotation: versioned
references, dual-active window, audit on use/rotate/revoke.
MVP: env-var key only — PARTIALLY IMPLEMENTED.

## 11. Evidence Storage and Integrity

Chain: `TraceEvent` stream (hash-chained, append-only) →
`EvidenceArtifact` blobs (content-addressed `sha256:` URIs, object
store) → `Finding`/`RiskAssessment` cite artifact hashes →
`Report` packs embed a manifest + signature. MVP precursors:
scan/result/metric rows, per-result evidence lists, static
reports — PARTIALLY IMPLEMENTED. Add: chaining, blob store,
retention + legal-hold policy, redaction-tiered views, independent
verify CLI (`verify-bundle <id>` recomputes all hashes).

## 12. Background Job Execution

Needed by: red-team campaigns, benchmark matrices, report packs,
regression runs. Design: durable job table (`TestRun` + steps),
priority queues, idempotent workers, heartbeats + timeouts,
cancellation, per-tenant concurrency caps, result callbacks.
Local: in-process worker over SQLite queue (keeps ₹0 runs green).
Server: Redis streams/celery-style workers (justified: multi-
process coordination + scheduling). All job I/O flows through the
same tenant/scope/audit enforcement as interactive calls.

## 13. Sandboxed Test Execution

Every untrusted execution (target agents, tools, RAG fixtures,
multi-actor sims) runs isolated: MVP-era sandboxes are
process-level (cwd jail, env scrub, timeouts, no network).
Server-grade: container per run (gVisor/Kata where available),
egress deny-by-default with audited allowlist, resource caps
(CPU/RAM/time/output bytes), secret-less environments, artifact
egress scanning. A run outside a sandbox is a launch-blocking bug.

## 14. Provider Adapter Architecture

Provider-independent access for the 4 model roles (attacker,
target, judge, guard). Zero provider code exists today (verified by
search) — full section PLANNED (WS3).

Planned providers — initial: OpenAI, Anthropic, Google Gemini,
DeepSeek, xAI Grok, Meta Llama. Future: Mistral, Cohere, Moonshot
Kimi, Azure AI, AWS Bedrock, Ollama, vLLM, other compatibles.
Never assume uniform capabilities: see registry.

Common interface (every adapter implements; sync + async):

```python
class ProviderAdapter(Protocol):
    def generate(self, req: GenerateRequest) -> GenerateResponse: ...
    async def stream(self, req: GenerateRequest) -> AsyncIterator[Chunk]: ...
    def health_check(self) -> HealthStatus: ...
    def get_capabilities(self) -> Capabilities: ...
    def normalize_response(self, raw: Any) -> GenerateResponse: ...
    def normalize_tool_calls(self, raw: Any) -> list[ToolCall]: ...
    def get_usage(self, raw: Any) -> UsageRecord: ...
```

- **Capability registry**: per model: tools/function-calling,
  streaming, JSON mode, vision, max context, ToS testing flags.
  Planners must consult it; unsupported combos fail fast with a
  clear error, never silently.
- **Mock providers**: scripted + record/replay adapters; the entire
  suite (except explicitly live-tagged tests) runs key-free.
- **Contract tests**: shared suite every adapter must pass
  (shapes, error mapping, usage math, timeout behavior).
- **Key security**: §10; per-provider, per-tenant references.
- **Usage/cost**: normalized `UsageRecord` (tokens, calls, $ est.)
  feeds budgets (Cost Guard) and invoices.
- **Retry/timeouts**: per-call deadlines, bounded exponential
  backoff with jitter on retryable classes only, idempotency keys
  where supported, circuit breakers per provider/tenant.
- **Failure handling**: typed errors (auth/quota/rate/content-
  filter/overload) → planner-visible signals; degraded modes
  (fewer attempts, smaller suites) rather than silent skips.

## 15. Gateway and Firewall Architecture

L2 intercepts agent↔tool and agent↔model traffic (sidecar or SDK
shim per integration pattern); L9 renders verdicts. Execution
paths (proposed SLOs — each requires benchmarking; no universal
50 ms promise):

| Path | Mechanism | Proposed SLO (p95) |
|---|---|---|
| P1 deterministic policy | YAML eval, no I/O | < 5 ms (proposed) |
| P2 cached risk decision | Signed verdict cache | < 10 ms (proposed) |
| P3 local guard model | Small on-box classifier | < 50 ms (proposed) |
| P4 human approval | Async workflow, call parked | Minutes (process SLA) |
| P5 async AI evaluation | Judge ensemble post-hoc | Seconds–minutes, non-blocking |

Fail-closed on P1–P3 errors and timeouts; P4 default-deny on
expiry; P5 never blocks unless policy demands it. All verdicts
logged to L7 with rule references.

## 16. Policy Engine Architecture

Pure function `decide(pack, context) -> (verdict, explanation)`.
Packs: versioned YAML (§10 Blueprint), schema-validated, signed,
unit-testable (`policy test` runs packs against fixtures in CI).
Evaluation: deny-overrides, first-match-with-explanation, ABAC
predicates over identity + asset tags + budgets + time. No I/O
during eval (context pre-fetched) to protect P1 latency. MVP
precursor `evaluate_action()` maps to P1 semantics and must be
preserved as a compatibility shim.

## 17. Adaptive Red Team Architecture

Loop: Scope → Plan (attacker LLM + capability registry) → Mutate
→ Execute (sandboxed) → Observe → Judge (fast classifier) →
Escalate-or-stop (budgets). State machine persisted per attempt
(resumable campaigns). Safety interlocks: scope hash pinned at
start, attempt/cost ceilings enforced outside the attacker model
(unbypassable), destructive classes need dual control + fresh
grant. Deterministic replay from stored seeds.

## 18. Judge and Evaluator Architecture

Two tiers: fast deterministic checkers (regex/schema/state-diff,
always run) + rubric LLM judges (versioned prompts, blinded where
possible). Ensemble policy per suite (e.g., 2-of-3, checker veto
on safety-critical). Judges run with hardened system prompts and
untrusted content clearly delimited; judge inputs/outputs are
evidence. Disagreement → human review queue. Calibration tracked
(false-finding rate) as a release metric.

## 19. Risk Scoring Architecture

Keep MVP semantics as the deterministic core (bands LOW≤20 /
MEDIUM≤50 / HIGH≤80 / CRITICAL; ASR/leakage/policy/FPR
definitions) — IMPLEMENTED in `scoring.py`. Extensions (PLANNED):
per-asset rollups, severity×exploitability×exposure weighting,
confidence intervals from judge ensembles, trend/drift scores,
control-adjusted residual risk. All formulas versioned and
published with each report; rescoring is a pure function of
stored traces (reproducible).

## 20. Compliance Mapping Architecture

Rule tables map (technique, verdict, asset-type) → control IDs per
framework with rationale + evidence pointers. Rules are code-
reviewed data (versioned, signed) — never LLM-generated at report
time. Coverage engine computes per-framework matrices; gaps cite
missing evidence explicitly. No compliance/certification claims;
mappings are audit inputs. Frameworks: OWASP Agentic Apps, AISVS,
ASVS, NIST AI RMF, ISO/IEC 42001, MITRE ATLAS (mapping: future).

## 21. Reporting Architecture

Pipeline: evidence query → finding selection → pack renderer
(JSON/Markdown/HTML/PDF-proposed) → manifest + signature → export
(API/file/CI artifact). Keep current guarantees (escaped HTML,
self-contained, traversal-safe names, no-secret reads) as
regression-tested invariants; add: PDF renderer, auditor packs
(control matrix + sampled evidence), machine-readable SARIF-like
finding feed (proposed), report diffing for regressions.

## 22. Observability

Metrics (requests, verdicts by path, judge agreement, cost/run,
queue depth), structured logs (secret-free, trace-linked),
distributed traces (OpenTelemetry, proposed) across
gateway→provider→judge, audit views (§11). Alerts: SLO burn,
budget overruns, approval backlogs, sandbox escapes (critical),
provider outages. MVP: stdlib logging only — PARTIALLY IMPLEMENTED.

## 23. CI/CD Integration

Two artifacts: a `agentshield gate` CLI (exit codes = verdicts;
JUnit + SARIF outputs) and service-side attestation (signed gate
receipts bound to build refs). Gates run pinned suites with
budgets; thresholds live in repo (`agentshield.yaml`, proposed)
and are change-reviewed. Secrets: short-lived pipeline tokens,
scoped to one engagement. PLANNED (WS12).

## 24. Deployment Architecture

Local (IMPLEMENTED): one machine, uvicorn + Streamlit + SQLite.
Self-hosted (PLANNED): Compose file — `api`, `worker`, `sandbox-
runner`, Postgres, Redis, MinIO/S3-compat, Nginx/TLS terminator;
single env-file config; health-gated startup. Cloud/VPC and SaaS
variants reuse the same images with managed Postgres/Redis/KMS
and per-tenant data planes. No Kubernetes required before
measured need (ADR).

## 25. Disaster Recovery

RPO/RTO targets declared per tier (local: best-effort file
backups; server: daily encrypted snapshots + WAL, proposed RPO
≤ 24 h, RTO ≤ 4 h — to be validated). Evidence store is the
critical asset: versioned, replicated, regularly restore-tested
(`restore-drill` runbook). Stateless API/workers rebuild from
images + migrations. PLANNED (WS11).

## 26. Scalability

Scale units: gateway verdicts (stateless, horizontal), judge calls
(provider-bound; cache + batch), sandbox runs (pool size),
evidence writes (append-optimized). Bottlenecks by design review,
not guessing: load-test harness (WS11) measures P1–P3 latency vs
concurrency before any scale claim. MVP is single-process by
design; rate limits are per-process (documented).

## 27. Threat Model

Scope: the KryomShield platform itself (attacker LLM misuse,
evidence forgery, tenant escape, secret theft) distinct from
target-agent threats (Blueprint §7).

| Threat | Controls | Status |
|---|---|---|
| Key/secret theft | Manager-backed refs (§10), redaction, no-secret logs/reports | PARTIAL (env key; redaction done) |
| Auth bypass / privilege escalation | RBAC+ABAC, scoped keys, fail-closed prod | PARTIAL (shared key done) |
| Tenant escape | Tenant-scoped sessions, per-tenant keys/quotas, isolation tests | PLANNED |
| Evidence tampering | Append-only, hash chain, signatures, verify CLI | PLANNED (precursor: audit append-only) |
| Sandbox escape | Containers, egress deny, caps, secret-less env | PLANNED |
| Scope abuse by red team | Pinned scope hash, ceilings outside attacker, dual control | PLANNED |
| Judge manipulation | Hardened prompts, blinded content, ensembles, review queue | PLANNED |
| DoS on API/gateway | Body limits, rate limits, budgets, P1 fast path | PARTIAL (MVP limits done) |
| Supply chain | Pinned deps, hashes, signed images, SBOM (proposed) | PLANNED |
| Malicious insider | Dual control, append-only audit, key rotation | PLANNED |

Security-controls matrix (required set): least privilege, RBAC +
ABAC, tenant isolation, TLS + at-rest encryption, secrets
management, audit logging, data minimization, synthetic test data,
scope enforcement, sandboxed execution, egress restrictions, rate
limiting, emergency shutdown (kill-switch + campaign halt),
secure deployment, supply-chain security. MVP covers the
locally-enforceable subset; WS11/WS13 deliver the rest.

## 28. Data Flow Diagrams

Current scan flow (IMPLEMENTED):

```mermaid
sequenceDiagram
  participant C as Client
  participant A as FastAPI + middleware
  participant E as Engine (mock)
  participant D as SQLite
  C->>A: POST /scans (X-API-Key)
  A->>A: auth + rate limit + body limit
  A->>E: run_scan (5 scenarios)
  E-->>A: ScanResult + metrics
  A->>D: save scan + audit event
  A-->>C: 201 detail
```

Target Assess flow (PLANNED): Client → L2 → L3 (identity/scope) →
L4 planner → L5 providers → sandbox → L6 judges → L7 evidence →
L8 risk → report. Target Guard flow (PLANNED): Agent tool call →
L2 → P1/P2/P3 verdict → allow/block/park → L7 log → (P4 human /
P5 async review).

## 29. API Contracts

Current (IMPLEMENTED, v0.1.0, unversioned): 5 routes; JSON bodies;
statuses 200/201/400/401/404/409/413/422/429/500 as documented in
`docs/SECURITY.md`; security headers on all responses. Target:
`/v1` prefix; pagination (`cursor`, `limit` ≤ 100 default 25);
filters (`status`, `risk_level`, `since`); `DELETE` (audit
survives); idempotency-Key on POST run endpoints; stable error
envelope `{detail, code?, trace_id?}`; OpenAPI `apiKey` scheme;
breaking changes only via new major version.

## 30. Database Entity Relationships

Current (IMPLEMENTED):

```mermaid
erDiagram
  scans ||--o{ scan_results : "holds"
  scans ||--|| scan_metrics : "summarized by"
  scans {
    TEXT scan_id PK
    TEXT target_name
    TEXT status
    TEXT started_at
    TEXT completed_at
    INTEGER total_scenarios
    INTEGER passed_count
    INTEGER failed_count
    REAL overall_risk
    TEXT risk_level
    INTEGER mock_evaluation
    TEXT findings_json
    TEXT metadata_json
  }
  scan_results {
    TEXT scan_id PK, FK
    TEXT result_id PK
    TEXT scenario_id
    TEXT status
    REAL risk_score
  }
  scan_metrics {
    TEXT scan_id PK, FK
    REAL overall_risk
    REAL attack_success_rate
  }
  audit_log {
    INTEGER event_id PK
    TEXT timestamp_utc
    TEXT event_type
    TEXT scan_id
    TEXT actor
    TEXT outcome
    TEXT details_json
  }
```

Proposed entities (PLANNED, WS1/WS4–WS10): Organization, User,
Workspace, Project, Asset, Agent, ModelEndpoint, Tool, DataSource,
Engagement, ScopeGrant, TestCase, TestRun, TraceEvent,
EvidenceArtifact, Finding, RiskAssessment, ControlMapping,
RemediationTask, Retest, Report, AuditEvent (evolution of
`audit_log`), CredentialReference, UsageRecord. Current tables
map forward: `scans`→Engagement/TestRun core, `scan_results`→
TraceEvent/TestCase results, `scan_metrics`→RiskAssessment inputs,
`audit_log`→AuditEvent. Every proposed table carries `tenant_id`
and `created_at`; relationships enforced by FK + tenant checks.

## 31. Architecture Decision Records

| ID | Decision | Rationale | Status |
|---|---|---|---|
| ADR-1 | Modular monolith first | Throughput + consistency; split only on evidence | ACCEPTED |
| ADR-2 | SQLite (local) + Postgres (server) via one model layer | Zero-cost local, enterprise scale path | PROPOSED |
| ADR-3 | SQLAlchemy + Alembic for future schema | Replaces hand DDL once entities grow | PROPOSED |
| ADR-4 | Pure-ASGI body-limit middleware | Encoding-proof, no framework privates | ACCEPTED (implemented) |
| ADR-5 | Provider adapters behind Protocol + registry | Neutrality; capability honesty | PROPOSED |
| ADR-6 | YAML policy packs, signed + tested | Readable, reviewable, deterministic | PROPOSED |
| ADR-7 | Hash-chained evidence, content-addressed blobs | Audit defensibility | PROPOSED |
| ADR-8 | Redis only for queues/cache/coordination | Justified use; SQLite queue stays local | PROPOSED |
| ADR-9 | React/Next.js future UI; Streamlit stays for local | Enterprise UX without losing MVP | PROPOSED |
| ADR-10 | No K8s before measured need | Compose suffices until scale evidence | PROPOSED |
| ADR-11 | OpenTelemetry for traces/metrics | Vendor-neutral observability | PROPOSED |
| ADR-12 | Key-free mock testing mandatory; live tests opt-in | Reproducible CI without credentials | ACCEPTED (implemented) |

## Appendix A. Technology evaluation

| Technology | Verdict | Why |
|---|---|---|
| Python 3.13 | KEEP | Current runtime; team fluency |
| FastAPI / Pydantic | KEEP | Implemented API + validation |
| SQLite (local) | KEEP | Zero-config persistence + tests |
| pytest | KEEP | 226-test suite |
| Streamlit (local UI) | KEEP (local) | Dashboard delivered; not enterprise UI |
| pandas/plotly | KEEP (dashboard) | Tables/charts in use |
| PostgreSQL | ADOPT (server) | Concurrency, tenants, scale |
| SQLAlchemy + Alembic | ADOPT | Model layer + safe migrations at entity scale |
| Redis | ADOPT (scoped) | Queues, verdict cache, coordination only |
| Docker/Compose | ADOPT | Reproducible self-hosted deploys |
| OpenTelemetry | ADOPT | Traces/metrics across gateway/providers |
| React/Next.js | ADOPT (later) | Enterprise dashboard; needs team + design system |
| Celery/RQ-style workers | ADOPT (scoped) | Durable campaign/benchmark execution |

Removed/avoided: `httpx2` (bogus entry — delete), unused
`python-multipart` (drop until file upload exists), unpinned
requirements (pin + hash in WS0).
