"""Migrate legacy XOR-encrypted agent keys to v1 AEAD envelopes.

Usage:
    python scripts/migrate_agent_keys.py --dry-run
    python scripts/migrate_agent_keys.py

Safety: backs up the machine secret file before touching the
database, fails closed when the legacy secret is unavailable, and
never discards a record it cannot decrypt (failures are reported
and left untouched for manual handling).
"""

from __future__ import annotations

import argparse
import shutil
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import database  # noqa: E402
from app.agents import registry as agents_registry  # noqa: E402
from app.agents.key_crypto import is_legacy  # noqa: E402


def migrate(dry_run: bool = False) -> int:
    """Migrate legacy rows; returns the number migrated (or would)."""
    db_path = database.get_db_path()
    secret_path = db_path.parent / agents_registry.SECRET_FILENAME
    if not secret_path.exists():
        print("ERROR: legacy agent key secret unavailable; failing closed.")
        return -1
    if not dry_run:
        backup = secret_path.with_suffix(".secret.bak")
        shutil.copy2(secret_path, backup)
        print(f"Backed up key material to {backup.name}")
    migrated = 0
    failed: list[int] = []
    with sqlite3.connect(str(db_path)) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT id, endpoint_url, api_key_encrypted FROM agents"
            " WHERE api_key_encrypted != ''"
        ).fetchall()
        for row in rows:
            ciphertext = str(row["api_key_encrypted"])
            if not is_legacy(ciphertext):
                continue
            try:
                plain = agents_registry.decrypt_legacy_api_key(
                    ciphertext, str(row["endpoint_url"])
                )
            except Exception:
                failed.append(int(row["id"]))
                continue
            if not dry_run:
                conn.execute(
                    "UPDATE agents SET api_key_encrypted = ? WHERE id = ?",
                    (
                        agents_registry.encrypt_api_key(
                            plain, str(row["endpoint_url"])
                        ),
                        row["id"],
                    ),
                )
            migrated += 1
    mode = "would migrate" if dry_run else "migrated"
    print(f"{mode}: {migrated} record(s); failed (left untouched): {failed}")
    return migrated


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    result = migrate(dry_run=args.dry_run)
    return 0 if result >= 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
