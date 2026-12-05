# AI Agent Discovery

Modes, honestly labeled: (1) manual registration `POST /api/twin/agents`
(REAL tenant data); (2) structured JSON import `POST /api/twin/import`
(FIXTURE); (3) framework fixture adapters (FIXTURE); (4) authenticated
integration / live endpoint discovery: NOT_IMPLEMENTED — no connector
claims it. Discovery is read-only by default.

Captured: identity, framework, provider/model, system-prompt sha256
fingerprint only (raw prompts rejected), tools, permissions, memory
config (secret keys rejected), RAG/MCP connections, API dependencies,
auth-method metadata, network exposure, data classification, trust
boundaries (via relationships), owner, environment, discovery source,
last verification time.
