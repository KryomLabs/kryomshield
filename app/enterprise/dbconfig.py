"""Database configuration (Phase 4, Module 2).

Production targets PostgreSQL via ``DATABASE_URL``
(``postgresql://...``); local development and tests keep the existing
SQLite file (``AGENTSHIELD_DB_PATH`` / default). The existing scan
database layer stays SQLite in this phase; this module is the single
validated configuration surface and migration entry point, and it
never fabricates a PostgreSQL connection it cannot make.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DATABASE_URL_VAR = "DATABASE_URL"


@dataclass(frozen=True)
class DatabaseConfig:
    backend: str  # "sqlite" | "postgresql"
    path: Path | None
    url: str


def resolve_database_config() -> DatabaseConfig:
    """Resolve the configured backend (SQLite default, PostgreSQL opt-in)."""
    url = os.environ.get(DATABASE_URL_VAR, "").strip()
    if url.startswith(("postgresql://", "postgres://")):
        return DatabaseConfig("postgresql", None, url)
    if url.startswith("sqlite:///"):
        return DatabaseConfig("sqlite", Path(url.removeprefix("sqlite:///")), url)
    if url:
        raise ValueError(
            f"{DATABASE_URL_VAR} must start with postgresql:// or sqlite:///"
        )
    from app import database

    return DatabaseConfig("sqlite", database.get_db_path(), "")


def database_health() -> dict[str, Any]:
    """Report the configured backend and SQLite reachability."""
    config = resolve_database_config()
    if config.backend == "postgresql":
        return {
            "backend": "postgresql",
            "status": "configured-not-checked",
            "note": "driver check requires psycopg; schema in migrations/",
        }
    path = config.path
    return {
        "backend": "sqlite",
        "status": "ok" if path is not None and path.parent.exists() else "unavailable",
        "path": str(path) if path else "",
    }


def migration_files() -> list[Path]:
    """Return versioned migration files in apply order."""
    root = Path(__file__).resolve().parent.parent.parent / "migrations"
    if not root.exists():
        return []
    return sorted(root.glob("*.sql"))


class MigrationError(RuntimeError):
    """Raised when a migration cannot be applied cleanly."""


def _tenant_columns_present(conn: Any) -> bool:
    """Return True when 002's columns already exist on every table."""
    for table in ("scans", "agents", "evidence"):
        try:
            # PRAGMA table_info rows are (cid, name, type, ...): name is [1].
            names = {
                row[1] for row in conn.execute(f"PRAGMA table_info({table})")
            }
        except Exception:
            return False
        if "tenant_id" not in names:
            return False
    return True


def _core_tables_present(conn: Any) -> bool:
    """Return True when the core scans/agents/evidence tables exist."""
    try:
        names = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
    except Exception:
        return False
    return {"scans", "agents", "evidence"} <= names


def apply_migrations(db_path: str | Path) -> list[str]:
    """Apply pending ``migrations/*.sql`` to a SQLite file, tracked.

    Ops order for a fresh file: ``initialize_database(path)`` first
    (core schema), then this runner (enterprise/tenant track).
    Applied filenames land in ``schema_migrations``; re-runs are
    no-ops. ``002`` is guarded: DBs already converged by
    ``_ensure_tenant_columns`` record it without re-running the bare
    ALTERs. PostgreSQL configs are refused — no live executor exists.
    """
    import sqlite3
    from datetime import datetime, timezone

    config = resolve_database_config()
    if config.backend == "postgresql":
        raise MigrationError(
            "migrations target a file-backed SQLite database; no live "
            "PostgreSQL executor exists in this build."
        )
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    applied: list[str] = []
    conn = sqlite3.connect(str(path))
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations ("
            "filename TEXT PRIMARY KEY, applied_at TEXT NOT NULL)"
        )
        recorded = {
            row[0]
            for row in conn.execute("SELECT filename FROM schema_migrations")
        }
        for migration in migration_files():
            name = migration.name
            if name in recorded:
                continue
            if name == "002_core_tenant_scope.sql":
                if not _core_tables_present(conn):
                    raise MigrationError(
                        "002 needs the core scans/agents/evidence tables: "
                        "run initialize_database() first."
                    )
                if _tenant_columns_present(conn):
                    pass  # already converged: record without re-running
                else:
                    conn.executescript(
                        migration.read_text(encoding="utf-8")
                    )
            else:
                conn.executescript(migration.read_text(encoding="utf-8"))
            conn.execute(
                "INSERT INTO schema_migrations(filename, applied_at)"
                " VALUES (?, ?)",
                (name, datetime.now(timezone.utc).isoformat()),
            )
            conn.commit()
            applied.append(name)
    finally:
        conn.close()
    return applied


__all__ = [
    "DatabaseConfig",
    "MigrationError",
    "apply_migrations",
    "database_health",
    "migration_files",
    "resolve_database_config",
]
