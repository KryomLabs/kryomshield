# Runtime AI Gateway

Phase 6 gateway wraps the existing `app.gateway.checker.check_call`
(YAML policy + tool risk, persisted trace/audit). Mapping:
allow -> ALLOW (MONITOR when risk < 20), block -> DENY,
require_approval -> REQUIRE_APPROVAL; sensitive/restricted data
classification upgrades ALLOW to REQUIRE_APPROVAL. QUARANTINE exists
only as a twin-state remediation (disable agent), not an inline
decision. Fail mode is **closed**: any checker error returns DENY.
Deployment modes: (a) API check `POST /api/defense/gateway/check`
(advisory, no inline disruption), (b) existing gateway routes.
No new inline production enforcement path was introduced; latency is
the checker's measured `latency_ms` on the trace record.
