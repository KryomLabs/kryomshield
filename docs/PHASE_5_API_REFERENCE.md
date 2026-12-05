# Phase 5 API Reference (`/api/twin/*`)

Auth on every route: `X-Session-Token` + `X-Tenant-Id`; tenant from
verified membership. Reads need `findings:read`; asset/snapshot writes
`assets:manage`; simulations + kill switch `redteam:execute`.
401 = no/expired session, 403 = permission/tenant mismatch.

| Route | Description |
|---|---|
| GET /overview | counts by kind, findings, simulations, snapshots |
| GET/POST /assets, DELETE /assets/{id} | inventory, soft delete |
| GET/POST /agents | normalized agent registry |
| POST /relationships | tenant-owned endpoints enforced (400) |
| POST /import | structured JSON inventory (FIXTURE) |
| GET /frameworks | adapter capabilities, live_discovery=false |
| GET /mcp, GET /rag | MCP / RAG inventories |
| GET /graph | nodes, edges, cycles |
| POST /attack-paths/analyze | paths + findings (INFERRED/OBSERVED) |
| POST /blast-radius | reachability + explicit assumptions |
| POST /simulations, POST /simulations/kill-switch | scoped sims |
| GET /findings, GET/POST /snapshots, GET /drift | intelligence/drift |

Dashboard views (Overview, Asset/Agent Inventory, Graph, Attack Paths,
Exposure, Blast Radius, Simulations, Evidence/Findings) consume these
endpoints; no disconnected frontend data is introduced.
