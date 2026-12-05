# Blast Radius Model

`analysis.blast_radius`: directed reachability (depth <= 6) from the
compromised asset; reports affected assets, connected agents,
accessible sensitive data, privilege-escalation potential, maximum
criticality and downtime risk. Scenarios: compromised agent / MCP
tool, RAG poisoning, excessive permissions, compromised identity
(the graph traversal is scenario-agnostic; the label is recorded).

Financials: only customer-supplied downtime hours, cost/hour,
recovery cost and currency are used (Threat Lab `ImpactConfig`
contract). With no inputs, `financial_estimate` is null and the
assumption list says so explicitly. No revenue, asset value or loss
figure is ever invented. Every response carries `assumptions` and
`confidence`.
