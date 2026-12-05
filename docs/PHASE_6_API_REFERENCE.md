# Phase 6 API Reference (`/api/defense/*`)

Auth: `X-Session-Token` + `X-Tenant-Id` (verified membership).
Reads `findings:read`; ingest/incidents/actions `incidents:manage`;
policy writes `policies:manage`; approval decisions
`remediation:approve`; execution/rollback `twins:operate`; audit
`evidence:read`.

| Route | Description |
|---|---|
| GET /overview, GET /metrics, GET /audit | counts, verification rate, audit |
| POST/GET /events | ingest (dedupe) + detections |
| POST/GET /connectors, POST /connectors/{id}/collect | registry, health, collect |
| POST /correlate | asset correlation groups |
| POST /gateway/check | ALLOW/DENY/REQUIRE_APPROVAL/MONITOR |
| GET/PUT /policy, POST /policy/evaluate | versioned policy, dry-run |
| POST/GET /incidents, POST /incidents/{id}/transition | lifecycle |
| POST /actions, POST /actions/{id}/request-approval | remediation |
| POST /approvals/{id}/decide | approve/reject (SoD enforced) |
| POST /actions/{id}/execute, POST /actions/{id}/rollback | verified execution |

Dashboard views (Defense Command, Monitoring, Correlation, Policy,
Incidents, Remediation, Approval Queue, Integrations, Analytics)
consume these endpoints from the Autonomous Defense panel.
