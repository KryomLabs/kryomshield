# Threat Correlation

`engine.correlate` groups a tenant's events by correlated asset,
deduplicates by ingestion key, and escalates risk (+15) when >= 3
event kinds hit one asset (attack-chain signal). Groups persist with
tenant scope, event ids, kinds, observed vs inferred counts, risk
score, and a plain-language explanation. Correlation can join Phase 5
findings/attack paths (via asset ids and simulation/finding-sourced
events from the local twin connector). Inferred or simulated inputs
keep their classification; they are never presented as observed facts.
