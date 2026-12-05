# Continuous Monitoring

The monitoring path is: connector `collect` -> `POST /api/defense/events`
(or `POST /api/defense/connectors/{id}/collect`) -> dedupe -> detection
-> correlation. It covers identity changes, tool invocations,
privilege changes, new MCP tools, network destinations, RAG access,
sensitive data, model config changes, credential events, policy
violations, and agent-to-agent behavior — when a source emits them.

Honesty rule: an environment is "continuously monitored" only when a
connected connector is actively collecting. Today that is the
`local_twin` connector over Phase 5 findings; all external sources
report `not_configured`. Baselines/drift build on Phase 5 snapshots;
detection latency is measured on gateway traces.
