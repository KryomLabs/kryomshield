# Autonomous Policy Engine

Deterministic, versioned (`PUT /api/defense/policy`, every save is a
new version with audit entry; rollback = save a prior version's rules
again). Inputs: risk score (from detection/correlation/attack-path
risk), with asset criticality, identity, capability and classification
carried on events/actions. Output: decision (ALLOW / DENY /
REQUIRE_APPROVAL / MONITOR), risk score, explanation, policy
reference + version, required approval level. `POST
/api/defense/policy/evaluate?dry_run=true` evaluates without audit
side effects beyond the explicit dry-run flag. Default rules:
risk >= 90 DENY, risk >= 70 human approval. No LLM participates in
authorization.
