# KryomShield Docs Index

Every guide in one place. Tone everywhere: honest, no guarantee claims,
no fake client names.

## Start Here

- [SECURITY.md](SECURITY.md) — threat model, auth, rate limits, redaction.
- [VULNERABILITY_MANAGEMENT.md](VULNERABILITY_MANAGEMENT.md) — Patch
  SLA (Critical 7d / High 14d / Medium 30d / Low 90d), CI dependency
  scanning, Accepted Risk rules.
- [kryomshield.md](kryomshield.md) — platform overview and endpoints.
- [deployment.md](deployment.md) — run it locally or with Docker.
- [connect.md](connect.md) — Connect App: link a client agent.

## Sell + Demo

- [client_proposal_10L.md](client_proposal_10L.md) — 10L audit scope,
  deliverables, pricing table.
- [client_proposal_8L.md](client_proposal_8L.md) — earlier 8L proposal
  (kept for history).
- [demo_script_5min.md](demo_script_5min.md) — 5-minute dashboard demo,
  clicks + Hinglish lines.
- [audit_checklist.md](audit_checklist.md) — pre-audit: consent, access,
  key, allowlist, no-touch list.

## Audit + Roadmap

- [AUDIT_problems.md](AUDIT_problems.md) — 7 P0 + 18 P1 + 10 P2 gaps,
  brutally honest.
- [ROADMAP_world_best.md](ROADMAP_world_best.md) — Phase A/B/C to
  world's best.

## Modules

- [providers.md](providers.md) — 5 LLM provider integrations.
- [gateway.md](gateway.md) — policy gateway verdicts + decision log.
- [judge.md](judge.md) — attack judging rubric + evidence.
- [redteam.md](redteam.md) — adaptive attacker + mutators.
- [policies.md](policies.md) — YAML policy packs.
- [compliance.md](compliance.md) — OWASP/NIST mapping method.

## Planning History (Reference)

- [MASTER_BLUEPRINT.md](MASTER_BLUEPRINT.md) — original build blueprint.
- [MASTER_ARCHITECTURE.md](MASTER_ARCHITECTURE.md) — architecture record.
- [MASTER_ROADMAP.md](MASTER_ROADMAP.md) — earlier phase plan.
- [FINAL_IMPLEMENTATION_PLAN.md](FINAL_IMPLEMENTATION_PLAN.md) — module
  build plan.
- [FINAL_MODULE_OWNERSHIP.md](FINAL_MODULE_OWNERSHIP.md) — who owns what.
- [FINAL_ACCEPTANCE_CRITERIA.md](FINAL_ACCEPTANCE_CRITERIA.md) — done
  definitions.
- [FINAL_RISK_REGISTER.md](FINAL_RISK_REGISTER.md) — risks + mitigations.
- [FINAL_DOCUMENTATION_AUDIT.md](FINAL_DOCUMENTATION_AUDIT.md) — docs
  coverage audit.

## TODO

- Add dashboard screenshots: `docs/screenshots/dashboard.png`,
  `docs/screenshots/threat-map.png`, `docs/screenshots/enterprise-panel.png`.
- Record the 5-minute demo video referenced by the sales flow.

## Phase 4 + Recovery (New)

- [PHASE_4_IMPLEMENTATION_REPORT.md](PHASE_4_IMPLEMENTATION_REPORT.md) —
  Phase 4 milestone status and verification blockers.
- [PHASE_4_ARCHITECTURE.md](PHASE_4_ARCHITECTURE.md) — enterprise
  foundation architecture and extension points.
- [PHASE_4_SECURITY_REVIEW.md](PHASE_4_SECURITY_REVIEW.md) — implemented
  controls and remaining risks.
- [PHASE_4_DEPLOYMENT_GUIDE.md](PHASE_4_DEPLOYMENT_GUIDE.md) — local and
  production deployment requirements.
- [PHASE_4_DATABASE_MIGRATIONS.md](PHASE_4_DATABASE_MIGRATIONS.md) —
  versioned migrations, PostgreSQL notes, backup/restore.
- [PHASE_4_TEST_REPORT.md](PHASE_4_TEST_REPORT.md) — test status and
  verification sequence.
- [PHASE_4_KNOWN_LIMITATIONS.md](PHASE_4_KNOWN_LIMITATIONS.md) — honest
  limitation list.
- [PHASE_5_READINESS.md](PHASE_5_READINESS.md) — Phase 5 entry criteria.
- [DOCKER_BUILD_RECOVERY_REPORT.md](DOCKER_BUILD_RECOVERY_REPORT.md) —
  Python 3.13 dependency root cause and fix.
- [FINAL_TEST_RECOVERY_REPORT.md](FINAL_TEST_RECOVERY_REPORT.md) — final
  3-failure recovery record.
- [PHASE_4_P0_SECURITY_CLOSURE_REPORT.md](PHASE_4_P0_SECURITY_CLOSURE_REPORT.md) —
  P0 blocker closure: crypto, tenancy, RBAC, deployment defaults.
- [SECURE_KEY_MANAGEMENT.md](SECURE_KEY_MANAGEMENT.md) — AEAD agent-key
  design, rotation, legacy migration.
- [TENANT_DATA_MIGRATION.md](TENANT_DATA_MIGRATION.md) — unassigned-legacy
  ownership strategy and audited assignment.
- [LEGACY_API_AUTHORIZATION_MATRIX.md](LEGACY_API_AUTHORIZATION_MATRIX.md) —
  production permission mapping for legacy routes.
- [ORGANIZATION_ARCHITECTURE.md](ORGANIZATION_ARCHITECTURE.md), [COMPANY_ONBOARDING.md](COMPANY_ONBOARDING.md), [SUBSCRIPTION_PLANS.md](SUBSCRIPTION_PLANS.md), [PLAN_ENTITLEMENTS.md](PLAN_ENTITLEMENTS.md), [INTEGRATION_CENTER.md](INTEGRATION_CENTER.md), [ORGANIZATION_SECURITY.md](ORGANIZATION_SECURITY.md), [ORGANIZATION_TEST_REPORT.md](ORGANIZATION_TEST_REPORT.md) — Organization Cloud foundation.
- [PHASE_7_ARCHITECTURE.md](PHASE_7_ARCHITECTURE.md), [PHASE_7_IMPLEMENTATION_REPORT.md](PHASE_7_IMPLEMENTATION_REPORT.md), [ENTERPRISE_DESIGN_SYSTEM.md](ENTERPRISE_DESIGN_SYSTEM.md), [DASHBOARD_SCREEN_MAP.md](DASHBOARD_SCREEN_MAP.md), [FRONTEND_API_MAPPING.md](FRONTEND_API_MAPPING.md), [ENTERPRISE_ONBOARDING.md](ENTERPRISE_ONBOARDING.md), [BILLING_ARCHITECTURE.md](BILLING_ARCHITECTURE.md), [ENTERPRISE_ADMINISTRATION.md](ENTERPRISE_ADMINISTRATION.md), [ACCESSIBILITY_AND_RESPONSIVE_QA.md](ACCESSIBILITY_AND_RESPONSIVE_QA.md), [PHASE_7_TEST_REPORT.md](PHASE_7_TEST_REPORT.md) — Phase 7 Enterprise Platform.
- [PHASE_6_ARCHITECTURE.md](PHASE_6_ARCHITECTURE.md), [PHASE_6_IMPLEMENTATION_REPORT.md](PHASE_6_IMPLEMENTATION_REPORT.md), [DEFENSE_EVENT_MODEL.md](DEFENSE_EVENT_MODEL.md), [CONNECTOR_SECURITY.md](CONNECTOR_SECURITY.md), [CONTINUOUS_MONITORING.md](CONTINUOUS_MONITORING.md), [THREAT_CORRELATION.md](THREAT_CORRELATION.md), [RUNTIME_AI_GATEWAY.md](RUNTIME_AI_GATEWAY.md), [AUTONOMOUS_POLICY_ENGINE.md](AUTONOMOUS_POLICY_ENGINE.md), [INCIDENT_RESPONSE.md](INCIDENT_RESPONSE.md), [CONTROLLED_REMEDIATION.md](CONTROLLED_REMEDIATION.md), [APPROVAL_AND_ROLLBACK.md](APPROVAL_AND_ROLLBACK.md), [SIEM_SOAR_INTEGRATIONS.md](SIEM_SOAR_INTEGRATIONS.md), [PHASE_6_API_REFERENCE.md](PHASE_6_API_REFERENCE.md), [PHASE_6_TEST_REPORT.md](PHASE_6_TEST_REPORT.md) — Phase 6 Autonomous Defense.
- [PHASE_5_ARCHITECTURE.md](PHASE_5_ARCHITECTURE.md), [PHASE_5_IMPLEMENTATION_REPORT.md](PHASE_5_IMPLEMENTATION_REPORT.md), [DIGITAL_TWIN_DATA_MODEL.md](DIGITAL_TWIN_DATA_MODEL.md), [AI_AGENT_DISCOVERY.md](AI_AGENT_DISCOVERY.md), [FRAMEWORK_ADAPTERS.md](FRAMEWORK_ADAPTERS.md), [MCP_RAG_SECURITY_MODEL.md](MCP_RAG_SECURITY_MODEL.md), [ATTACK_PATH_INTELLIGENCE.md](ATTACK_PATH_INTELLIGENCE.md), [BLAST_RADIUS_MODEL.md](BLAST_RADIUS_MODEL.md), [SAFE_RED_TEAM_SIMULATION.md](SAFE_RED_TEAM_SIMULATION.md), [PHASE_5_API_REFERENCE.md](PHASE_5_API_REFERENCE.md), [PHASE_5_TEST_REPORT.md](PHASE_5_TEST_REPORT.md) — Phase 5 Digital Twin.
- [PRODUCTION_DEPLOYMENT_SECURITY.md](PRODUCTION_DEPLOYMENT_SECURITY.md) —
  fail-closed production profile and secret handling.

## Runtime + Evidence (New)

- [client_proposal_10L.md](client_proposal_10L.md) — now includes the
  Evidence manifest ZIP + board report PDF deliverable.
- [demo_script_5min.md](demo_script_5min.md) — runtime bonus: MCP gate,
  kill-switch, manifest, air-gapped verify.
- [ROADMAP_world_best.md](ROADMAP_world_best.md) — shipped status for
  Runtime Core through Final Packaging.
- [demo/summary.md](demo/summary.md) — real numbers from the last
  `python scripts/generate_demo_evidence.py` run (manifest, board
  report, bundle file list).
