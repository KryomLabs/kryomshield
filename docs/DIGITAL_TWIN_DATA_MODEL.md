# Digital Twin Data Model

Entities (`AssetKind`): organization, tenant, environment, asset,
ai_agent, ai_model, llm_endpoint, rag_pipeline, vector_database,
mcp_server, mcp_tool, api_endpoint, identity, permission,
secret_reference (reference only, never a value), data_source,
trust_boundary, dependency. Findings, attack paths, simulations,
evidence records are first-class persisted records.

Each asset: stable `asset_id`, `tenant_id`, lifecycle `status`
(active/inactive/deprecated/deleted-soft), `metadata` (secret keys
rejected), provenance, source attribution, confidence 0..1,
verification status, `discovered_at`/`last_seen_at`/`last_verified_at`,
monotonic `version`. Relationships carry type, provenance, discovery
source, confidence, verification, permissions, trust-boundary flag.
Snapshots: immutable, sha256 `content_hash`; drift = added/removed/
changed assets + relationships between two tenant snapshots.
Deletion is soft (tombstone); snapshots exclude tombstones.
