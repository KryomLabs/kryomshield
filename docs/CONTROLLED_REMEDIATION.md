# Controlled Remediation

Actions execute **only against the local Phase 5 twin** in Phase 6:
`disable_agent` (status -> inactive), `apply_policy_restriction`
(new policy version), `create_ticket` / `recommend_restriction`
(recorded recommendations). Kinds requiring external systems
(revoke_tool_permission on a live platform, credential rotation,
disable_integration) are modeled with scope/approval fields but the
local engine reports them failed-unsupported rather than pretending
to execute them. Every action records scope, authorization, tenant,
prior_state, result, verification, and a rollback plan (or the
reason rollback is unavailable). Nothing auto-deletes production
resources, rotates real credentials, or blocks real services.
