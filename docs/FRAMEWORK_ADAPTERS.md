# Framework Adapters

Adapters: LangGraph, CrewAI, AutoGen (`app/twin/adapters.py`), one
shared fixture-parsing contract. Capabilities endpoint
`GET /api/twin/frameworks` reports `live_discovery: false`,
`mode: fixture_parsing`, supported (agent inventory, tool
relationships, model/memory metadata) and unsupported (live runtime
discovery, prompt extraction, credential collection).

Safety: 256 KB fixture cap, raw-secret and raw-prompt rejection,
malformed input raises and the API returns 400. Missing frameworks
never break the core app (no framework package is imported).
Live discovery is NOT claimed anywhere; future connectors implement
the same `parse_fixture`/inventory contract behind authorization.
