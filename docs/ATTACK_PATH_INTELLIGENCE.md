# Attack Path Intelligence

Engine: `analysis.build_attack_paths` over the tenant security graph.
Multi-stage simple paths (depth <= 5, cycle-safe) from AI agents to
sensitive targets across tools, MCP, APIs, RAG and identities. Each
path records entry point, ordered nodes, target, required permissions,
trust-boundary crossings, sensitive exposure, per-hop provenance /
confidence (explainable traversal), severity, risk score and a plain
explanation.

Classification is strict: OBSERVED only when every hop is verified;
INFERRED otherwise; SIMULATED only from simulation runs; CONFIRMED is
never emitted by this engine (requires linked verified evidence).
A theoretical path is never reported as a verified vulnerability.
