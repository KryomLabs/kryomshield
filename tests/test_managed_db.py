"""Managed-DB seam tests (Gap 2b).

Proves: sqlite:/// URL configuration round-trips real data, WAL +
busy_timeout are active, the migration runner converges fresh and
legacy files idempotently, and PostgreSQL is refused with an honest
error (no driver, no live verification — never faked).
"""

import sqlite3

import pytest

from app import database
from app.enterprise import dbconfig


def test_database_url_sqlite_file_roundtrip(tmp_path):
    target = tmp_path / "url.db"
    database.configure_database_url(f"sqlite:///{target}")
    try:
        assert database.get_db_path() == target
        database.initialize_database()
        assert target.exists()
    finally:
        database.configure_database(None)


def test_database_url_none_clears_override(tmp_path):
    database.configure_database(tmp_path / "x.db")
    database.configure_database_url(None)
    assert database.get_db_path() == database.DEFAULT_DB_PATH


def test_database_url_memory_refused():
    with pytest.raises(ValueError, match=":memory:"):
        database.configure_database_url("sqlite:///:memory:")


def test_database_url_garbage_refused():
    with pytest.raises(ValueError, match="must start with"):
        database.configure_database_url("mysql://host/db")


def test_database_url_postgres_refused_honestly():
    with pytest.raises(
        database.UnsupportedDatabaseError, match="not adopted"
    ):
        database.configure_database_url("postgresql://db:5432/kryom")


def test_wal_and_busy_timeout_active(tmp_path):
    target = tmp_path / "wal.db"
    database.configure_database(target)
    try:
        database.initialize_database()
        conn = sqlite3.connect(str(target))
        try:
            journal = conn.execute("PRAGMA journal_mode").fetchone()[0]
            timeout = conn.execute("PRAGMA busy_timeout").fetchone()[0]
        finally:
            conn.close()
        assert journal.lower() == "wal"
        assert timeout == 5000
    finally:
        database.configure_database(None)


def test_apply_migrations_fresh_file(tmp_path):
    target = tmp_path / "mig.db"
    database.configure_database(target)
    try:
        database.initialize_database()
        applied = dbconfig.apply_migrations(target)
        assert applied == [
            "001_phase4_enterprise.sql",
            "002_core_tenant_scope.sql",
            "003_phase5_org.sql",
            "004_phase6_org_extra.sql",
        ]
        conn = sqlite3.connect(str(target))
        try:
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
            tracked = {
                row[0]
                for row in conn.execute("SELECT filename FROM schema_migrations")
            }
        finally:
            conn.close()
        assert {"tenants", "users", "sessions", "jobs"} <= tables
        assert {"tenant_invites", "tenant_api_keys", "agent_heartbeats",
                "org_upgrade_requests", "tenant_key_usage",
                "tenant_webhooks"} <= tables
        assert tracked == set(applied)
    finally:
        database.configure_database(None)


def test_apply_migrations_rerun_is_noop(tmp_path):
    target = tmp_path / "mig2.db"
    database.configure_database(target)
    try:
        database.initialize_database()
        assert dbconfig.apply_migrations(target) != []
        assert dbconfig.apply_migrations(target) == []
    finally:
        database.configure_database(None)


def test_apply_migrations_legacy_preapplied_001(tmp_path):
    """A DB converged by EnterpriseStore (no tracking) still converges."""
    from app.enterprise.store import EnterpriseStore

    target = tmp_path / "legacy.db"
    database.configure_database(target)
    try:
        database.initialize_database()
        EnterpriseStore(target).initialize()  # applies 001+003+004, untracked
        applied = dbconfig.apply_migrations(target)
        assert applied == [
            "001_phase4_enterprise.sql",
            "002_core_tenant_scope.sql",
            "003_phase5_org.sql",
            "004_phase6_org_extra.sql",
        ]
        assert dbconfig.apply_migrations(target) == []
    finally:
        database.configure_database(None)


def test_apply_migrations_needs_core_schema_first(tmp_path):
    target = tmp_path / "empty.db"
    target.touch()
    with pytest.raises(dbconfig.MigrationError, match="initialize_database"):
        dbconfig.apply_migrations(target)


def test_apply_migrations_refuses_postgres(monkeypatch, tmp_path):
    monkeypatch.setenv("DATABASE_URL", "postgresql://db:5432/kryom")
    with pytest.raises(dbconfig.MigrationError, match="no live"):
        dbconfig.apply_migrations(tmp_path / "x.db")


def test_dbconfig_branches(monkeypatch, tmp_path):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    assert dbconfig.resolve_database_config().backend == "sqlite"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path}/a.db")
    config = dbconfig.resolve_database_config()
    assert config.backend == "sqlite"
    assert str(config.path).endswith("a.db")
    monkeypatch.setenv("DATABASE_URL", "postgresql://db:5432/kryom")
    assert dbconfig.resolve_database_config().backend == "postgresql"
    health = dbconfig.database_health()
    assert health["status"] == "configured-not-checked"
    monkeypatch.setenv("DATABASE_URL", "nonsense")
    with pytest.raises(ValueError, match="must start with"):
        dbconfig.resolve_database_config()
