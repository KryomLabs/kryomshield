# Incident Response

Lifecycle: detected -> triaged -> investigating -> contained ->
responded -> verified -> closed (closed also reachable early from
detected/triaged/investigating). Invalid transitions are rejected.
Records carry incident/tenant ids, affected assets, severity,
timeline (every transition with actor + timestamp, audit-logged),
detection source, evidence refs, attack-path ref, business impact
(customer-supplied only), owner, response actions and closure via
status history. Operational handling: triage from the Incident
Response Center, contain via an approved remediation action, verify,
then close; failed verifications keep the incident open.
