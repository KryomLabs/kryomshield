# Phase 5 Architecture — AI Security Digital Twin

Additive package `app/twin/`; no existing module replaced. Layers:
domain (`models.py`, pydantic, tenant-owned, secret-rejecting),
persistence (`store.py`, additive SQLite tables in the existing DB,
tenant-filtered, soft delete, hashed evidence refs), graph
(`graph.py`, SQLite-backed abstraction, `GraphBackend` protocol as the
graph-DB adapter extension point — no new dependency), adapters
(`adapters.py`), analysis (`analysis.py`), simulation (`simulation.py`,
twin-only), API (`api.py`, `/api/twin/*`, session + RBAC).

Reuse: `EnterpriseStore` RBAC/sessions, `database.get_db_path()`,
`redact_dict`, Threat Lab categories/`ImpactConfig` contract (not its
runner — Phase 5 simulation is graph-based and labeled SIMULATED),
existing evidence hash-integrity pattern.

Honesty: REAL = tenant-persisted data; FIXTURE = parsed caller
fixtures; SIMULATED = twin graph results; NOT_IMPLEMENTED = live
framework discovery, external connectors, graph DB.
Blocker note: reported `app/database.py:684` SyntaxError is not present
in the current tree (line is a tenant UPDATE inside the scan-insert
transaction); shell execution was unavailable to run a compile check.
