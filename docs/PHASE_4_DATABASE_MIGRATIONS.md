# Phase 4 Database Migrations

## Versioned migrations

- `migrations/001_phase4_enterprise.sql` — additive Phase 4 tables:
  `tenants`, `users`, `tenant_memberships`, `sessions`,
  `recovery_codes`, `jobs` (with tenant/kind/idempotency unique
  index), `schedules`, `integrations`. No existing table is altered.
- Applied idempotently by `EnterpriseStore.initialize()` and safe to
  run against an existing supported database.

## Backends

- **SQLite** (development/tests): existing `app/database.py` file,
  `AGENTSHIELD_DB_PATH` override, WAL-friendly short connections.
- **PostgreSQL** (production target): set `DATABASE_URL` to
  `postgresql://...`. `app/enterprise/dbconfig.py` validates and
  reports the backend. The SQL above translates directly except:
  `INTEGER` booleans stay integers, `TEXT` timestamps stay ISO-8601
  text, and the partial idempotency index is supported as written.
  A PostgreSQL driver (psycopg) is not yet in `requirements.txt`;
  adopting it is the remaining cutover step — until then the runtime
  store is SQLite and PostgreSQL is schema-ready, not claimed live.

## Backup and restore

- SQLite: stop writers (or use `sqlite3 .backup`), copy the DB file
  plus `data/`; restore by placing the file back and restarting.
  The `.secret` agent-key file beside the DB must be backed up with
  it or stored agent keys cannot be decrypted.
- PostgreSQL: `pg_dump`/`pg_restore` once cut over.
- Backup/restore was **not executed** in this environment (no shell);
  procedure is documented, verification is pending.

## Integrity

Foreign keys on, composite keys preserved, `PRAGMA foreign_key_check`
cleanliness is the migration acceptance check (see existing
`app/database.py` migration helpers for the scans tables).

## Tracked runner (2026-12-01)

- `app/enterprise/dbconfig.apply_migrations(path)` applies
  `migrations/*.sql` in filename order and records each in a
  `schema_migrations` table; re-runs are no-ops. `002` is guarded:
  files already converged by `_ensure_tenant_columns` are recorded
  without re-running the bare ALTERs.
- Ops order for a fresh file: `initialize_database(path)` (core
  schema) first, then `apply_migrations(path)` (enterprise/tenant
  track). Covered by `tests/test_managed_db.py`.
- SQLite hardening: every connection sets `busy_timeout = 5000` and
  `journal_mode = WAL` (`app/database.py` `_connect`).
- `DATABASE_URL`: `sqlite:///<file>` configures the file backend
  (`configure_database_url`); `postgresql://...` is parsed and then
  refused with `UnsupportedDatabaseError` because no driver is
  adopted and no live PostgreSQL has ever been verified. The
  PostgreSQL cutover (psycopg + live-server verification) is still
  the remaining step — this doc does not claim it.
