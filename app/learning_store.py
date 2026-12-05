"""Self-learning memory: additive tables in the existing DB file.

Three additive tables (same SQLite file as everything else, so
learning survives restarts with zero new services):

- ``learning_memory``: one row per audit finding / red-team
  attack / applied fix. Never holds secrets (redacted on save).
- ``learned_playbooks``: draft -> approved/rejected novel
  patterns. Drafts NEVER activate without an Admin decision.
- ``redteam_variants``: new attack variants suggested after a
  failed red-team attack, so the next run does not repeat it.
"""
from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app import database
from app.redaction import redact_text

_SCHEMA = """
CREATE TABLE IF NOT EXISTS learning_memory(
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL,
  audit_id TEXT NOT NULL DEFAULT '',
  attack_type TEXT NOT NULL DEFAULT '',
  finding TEXT NOT NULL DEFAULT '',
  fix_applied TEXT NOT NULL DEFAULT '',
  result_success INTEGER NOT NULL DEFAULT 0,
  confidence INTEGER NOT NULL DEFAULT 0,
  learned_at TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'draft',
  source TEXT NOT NULL DEFAULT 'audit',
  detail_json TEXT NOT NULL DEFAULT '{}');
CREATE INDEX IF NOT EXISTS idx_learning_org
  ON learning_memory(org_id, learned_at);
CREATE TABLE IF NOT EXISTS learned_playbooks(
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL,
  attack_type TEXT NOT NULL,
  title TEXT NOT NULL DEFAULT '',
  evidence TEXT NOT NULL DEFAULT '',
  confidence INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'draft',
  decided_by TEXT NOT NULL DEFAULT '',
  decided_at TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  source_memory_id TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_learned_pb_org
  ON learned_playbooks(org_id, status);
CREATE TABLE IF NOT EXISTS redteam_variants(
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL,
  run_id TEXT NOT NULL DEFAULT '',
  base_scenario TEXT NOT NULL,
  variant TEXT NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  learned_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_rtvar_org
  ON redteam_variants(org_id, learned_at);
"""

STATUS_DRAFT = "draft"
STATUS_APPROVED = "approved"
STATUS_REJECTED = "rejected"

SOURCE_AUDIT = "audit"
SOURCE_REDTEAM = "redteam"
SOURCE_CONSOLE = "console"
SOURCE_DEFENSE = "defense"


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _clean(value: Any, limit: int = 2000) -> str:
    return redact_text(str(value or ""))[:limit]


class LearningStore:
    """Self-learning memory over the existing SQLite file."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self._path = Path(db_path) if db_path else database.get_db_path()

    def _connect(self) -> sqlite3.Connection:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self._path))
        conn.row_factory = sqlite3.Row
        return conn

    def initialize(self) -> None:
        with self._connect() as conn:
            conn.executescript(_SCHEMA)

    # -- learning memory ---------------------------------------------
    def save_entry(self, org_id: str, attack_type: str, finding: str,
                   fix_applied: str = "", result_success: bool = False,
                   confidence: int = 0, status: str = STATUS_DRAFT,
                   source: str = SOURCE_AUDIT, audit_id: str = "",
                   detail: dict[str, Any] | None = None) -> dict[str, Any]:
        """Save one learning entry (redacted, secrets never stored)."""
        self.initialize()
        entry_id = uuid.uuid4().hex
        now = _now()
        row = {
            "id": entry_id, "org_id": org_id,
            "audit_id": audit_id[:64],
            "attack_type": _clean(attack_type, 256),
            "finding": _clean(finding),
            "fix_applied": _clean(fix_applied),
            "result_success": 1 if result_success else 0,
            "confidence": max(0, min(int(confidence or 0), 100)),
            "learned_at": now,
            "status": status if status in (
                STATUS_DRAFT, STATUS_APPROVED,
                STATUS_REJECTED) else STATUS_DRAFT,
            "source": source[:32],
            "detail": detail or {},
        }
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO learning_memory(id, org_id, audit_id,"
                " attack_type, finding, fix_applied, result_success,"
                " confidence, learned_at, status, source, detail_json)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (row["id"], row["org_id"], row["audit_id"],
                 row["attack_type"], row["finding"], row["fix_applied"],
                 row["result_success"], row["confidence"],
                 row["learned_at"], row["status"], row["source"],
                 json.dumps(row["detail"], ensure_ascii=False,
                            default=str)[:4000]),
            )
        return row

    def list_entries(self, org_id: str | None = None,
                     limit: int = 100) -> list[dict[str, Any]]:
        """List newest-first entries (one org, or all when None)."""
        self.initialize()
        with self._connect() as conn:
            if org_id is None:
                rows = conn.execute(
                    "SELECT * FROM learning_memory"
                    " ORDER BY learned_at DESC LIMIT ?",
                    (max(1, min(limit, 500)),),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM learning_memory WHERE org_id = ?"
                    " ORDER BY learned_at DESC LIMIT ?",
                    (org_id, max(1, min(limit, 500))),
                ).fetchall()
        return [self._entry_dict(r) for r in rows]

    @staticmethod
    def _entry_dict(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        try:
            item["detail"] = json.loads(item.pop("detail_json") or "{}")
        except ValueError:
            item["detail"] = {}
        item["result_success"] = bool(item.get("result_success"))
        return item

    def count_distinct_audits(self, org_id: str) -> int:
        """Return how many audits this org has learned from."""
        self.initialize()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT COUNT(DISTINCT audit_id) AS n FROM learning_memory"
                " WHERE org_id = ? AND audit_id <> ''",
                (org_id,),
            ).fetchone()
        return int(row["n"] or 0)

    # -- learned playbooks -------------------------------------------
    def save_draft(self, org_id: str, attack_type: str, title: str,
                   evidence: str, confidence: int = 55,
                   source_memory_id: str = "") -> dict[str, Any] | None:
        """Save a DRAFT playbook (deduped; never auto-active)."""
        self.initialize()
        attack_type = _clean(attack_type, 256)
        title = _clean(title, 512)
        with self._connect() as conn:
            dup = conn.execute(
                "SELECT id FROM learned_playbooks"
                " WHERE org_id = ? AND attack_type = ? AND title = ?"
                " AND status IN ('draft', 'approved') LIMIT 1",
                (org_id, attack_type, title),
            ).fetchone()
            if dup is not None:
                return None
            draft_id = uuid.uuid4().hex
            now = _now()
            conn.execute(
                "INSERT INTO learned_playbooks(id, org_id, attack_type,"
                " title, evidence, confidence, status, created_at,"
                " source_memory_id)"
                " VALUES (?,?,?,?,?,?,'draft',?,?)",
                (draft_id, org_id, attack_type, title,
                 _clean(evidence, 4000),
                 max(0, min(int(confidence or 0), 100)), now,
                 source_memory_id[:64]),
            )
        return self.get_playbook(draft_id) or {}

    def get_playbook(self, draft_id: str) -> dict[str, Any] | None:
        """Return one learned playbook, or None."""
        self.initialize()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM learned_playbooks WHERE id = ?",
                (draft_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def list_playbooks(self, org_id: str | None = None,
                       status: str = "") -> list[dict[str, Any]]:
        """List learned playbooks (optionally one org / one status)."""
        self.initialize()
        query = "SELECT * FROM learned_playbooks"
        clauses: list[str] = []
        params: list[str] = []
        if org_id is not None:
            clauses.append("org_id = ?")
            params.append(org_id)
        if status in (STATUS_DRAFT, STATUS_APPROVED, STATUS_REJECTED):
            clauses.append("status = ?")
            params.append(status)
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY created_at DESC LIMIT 500"
        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [dict(r) for r in rows]

    def decide_playbook(self, draft_id: str, approve: bool,
                        decided_by: str) -> dict[str, Any] | None:
        """Approve (activate) or reject (block forever) one draft."""
        self.initialize()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM learned_playbooks WHERE id = ?",
                (draft_id,),
            ).fetchone()
            if row is None:
                return None
            if row["status"] != STATUS_DRAFT:
                return dict(row)
            status = STATUS_APPROVED if approve else STATUS_REJECTED
            conn.execute(
                "UPDATE learned_playbooks SET status = ?, decided_by = ?,"
                " decided_at = ? WHERE id = ?",
                (status, decided_by[:128], _now(), draft_id),
            )
        return self.get_playbook(draft_id)

    # -- red-team variants -------------------------------------------
    def save_variant(self, org_id: str, base_scenario: str, variant: str,
                     reason: str, run_id: str = "") -> dict[str, Any]:
        """Save one suggested variant for a failed attack."""
        self.initialize()
        variant_id = uuid.uuid4().hex
        now = _now()
        row = {"id": variant_id, "org_id": org_id,
               "run_id": run_id[:64],
               "base_scenario": _clean(base_scenario, 256),
               "variant": _clean(variant, 256),
               "reason": _clean(reason), "learned_at": now}
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO redteam_variants(id, org_id, run_id,"
                " base_scenario, variant, reason, learned_at)"
                " VALUES (?,?,?,?,?,?,?)",
                (row["id"], row["org_id"], row["run_id"],
                 row["base_scenario"], row["variant"], row["reason"],
                 row["learned_at"]),
            )
        return row

    def list_variants(self, org_id: str,
                      limit: int = 100) -> list[dict[str, Any]]:
        """List newest-first variants for one org."""
        self.initialize()
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM redteam_variants WHERE org_id = ?"
                " ORDER BY learned_at DESC LIMIT ?",
                (org_id, max(1, min(limit, 500))),
            ).fetchall()
        return [dict(r) for r in rows]

    def count_variants(self, org_id: str, base_scenario: str) -> int:
        """Return how many variants exist for one base scenario."""
        self.initialize()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS n FROM redteam_variants"
                " WHERE org_id = ? AND base_scenario = ?",
                (org_id, base_scenario),
            ).fetchone()
        return int(row["n"] or 0)

    # -- stats --------------------------------------------------------
    def stats(self, org_id: str | None = None) -> dict[str, Any]:
        """Return learning stats (one org, or global when None)."""
        self.initialize()
        scope = "" if org_id is None else " WHERE org_id = ?"
        params: list[str] = [] if org_id is None else [org_id]
        with self._connect() as conn:
            total = conn.execute(
                f"SELECT COUNT(*) AS n FROM learning_memory{scope}",
                params,
            ).fetchone()["n"]
            wins = conn.execute(
                "SELECT COUNT(*) AS n FROM learning_memory"
                f"{scope}{' AND' if scope else ' WHERE'}"
                " result_success = 1 AND status <> 'rejected'",
                params,
            ).fetchone()["n"]
            considered = conn.execute(
                "SELECT COUNT(*) AS n FROM learning_memory"
                f"{scope}{' AND' if scope else ' WHERE'}"
                " status <> 'rejected'",
                params,
            ).fetchone()["n"]
            drafts = conn.execute(
                "SELECT COUNT(*) AS n FROM learned_playbooks"
                f"{scope}{' AND' if scope else ' WHERE'} status = 'draft'",
                params,
            ).fetchone()["n"]
            approved = conn.execute(
                "SELECT COUNT(*) AS n FROM learned_playbooks"
                f"{scope}{' AND' if scope else ' WHERE'}"
                " status = 'approved'",
                params,
            ).fetchone()["n"]
            rejected = conn.execute(
                "SELECT COUNT(*) AS n FROM learned_playbooks"
                f"{scope}{' AND' if scope else ' WHERE'}"
                " status = 'rejected'",
                params,
            ).fetchone()["n"]
            variants = conn.execute(
                "SELECT COUNT(*) AS n FROM redteam_variants"
                f"{scope if scope else ''}",
                params,
            ).fetchone()["n"]
        audits = (self.count_distinct_audits(org_id) if org_id is not None
                  else 0)
        if org_id is None:
            self.initialize()
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT COUNT(DISTINCT audit_id) AS n FROM learning_memory"
                    " WHERE audit_id <> ''",
                ).fetchone()
            audits = int(row["n"] or 0)
        return {
            "total_learned": int(total),
            "pending_approval": int(drafts),
            "approved": int(approved),
            "rejected": int(rejected),
            "success_rate": (round(wins / considered, 3)
                             if considered else None),
            "audits_learned": audits,
            "variants_learned": int(variants),
        }


__all__ = ["LearningStore", "SOURCE_AUDIT", "SOURCE_DEFENSE",
           "SOURCE_CONSOLE", "SOURCE_REDTEAM", "STATUS_APPROVED",
           "STATUS_DRAFT", "STATUS_REJECTED"]
