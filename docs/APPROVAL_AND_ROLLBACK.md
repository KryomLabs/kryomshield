# Approval and Rollback

High-impact actions (`disable_agent`, `revoke_tool_permission`,
`disable_integration`, `request_credential_rotation`) cannot execute
from `planned` — they require an approval record: requester, approver
identity, 24 h expiry, rejection reason, and **separation of duties**
(requester cannot approve their own high-impact action; enforced in
`decide_approval`). Execution is a persisted state machine
(planned -> awaiting_approval -> approved -> executed -> verified /
rolled_back / failed / cancelled), so cancellation, timeout and
worker restarts are state reads, not lost work. Verification re-reads
the intended security state (e.g. asset actually inactive) — an API
200 alone never marks remediation successful. Rollback restores the
recorded prior_state and is audit-logged; actions without a rollback
plan are rejected at rollback time with the reason recorded.
