# MCP, LLM and RAG Security Model

MCP servers/tools, LLM endpoints/models and RAG pipelines/vector DBs
are twin asset kinds linked by relationships (CALLS, CAN_INVOKE,
RETRIEVES_FROM, USES_MODEL, AUTHENTICATES_WITH, TRUSTS). Transport and
auth are metadata only; no external connection is made without
explicit authorization and configured credentials (none in Phase 5).

Rule analysis (`analyze_security`): excessive/unverified privileged
permissions, unverified MCP tool exposure, agent/RAG -> sensitive data
paths, missing authentication metadata, unverified external
dependencies. Cross-tenant dependencies are impossible by
construction: relationships require both endpoints owned by the same
tenant (store rejects otherwise) and all queries are tenant-filtered.
Risky permission combinations surface as findings with remediation.
