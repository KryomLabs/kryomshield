# Defense Event Model

`DefenseEvent`: event_id, tenant_id, source (connector kind),
external_id (dedupe/replay key), kind (agent_identity_change,
tool_invocation, privilege_change, new_mcp_tool, network_destination,
rag_access, sensitive_data_access, model_config_change,
credential_event, policy_violation, agent_to_agent, gateway_decision),
asset_id, actor, severity, confidence 0..1, observed flag
(observed fact vs inferred/simulated), secret-rejecting payload,
occurred_at. Ingestion dedupes on (tenant, source, external_id):
replays return the stored event with `created=false`. Detection is a
deterministic severity/confidence score with a written explanation.
