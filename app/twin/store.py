"""Tenant-scoped SQLite persistence for the Digital Twin (Phase 5.1).

Additive tables in the existing database file (same pattern as
``app.enterprise.store``). Every query is tenant-filtered; cross-tenant
ids are invisible (get returns None), never leaked. Soft delete only.
Snapshots are immutable versioned copies with a content hash; drift is
a diff between two snapshots. Evidence refs store hashes, not payloads.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app import database
from app.redaction import redact_dict
from app.twin.models import (AgentRecord, AssetStatus, AttackPath,
                              FindingRecord, Relationship, SimulationRecord,
                              TwinAsset)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS twin_assets(
  asset_id TEXT NOT NULL, tenant_id TEXT NOT NULL, kind TEXT NOT NULL,
  name TEXT NOT NULL, environment TEXT NOT NULL, status TEXT NOT NULL,
  payload_json TEXT NOT NULL, version INTEGER NOT NULL,
  updated_at TEXT NOT NULL, PRIMARY KEY(tenant_id, asset_id));
CREATE INDEX IF NOT EXISTS idx_twin_assets_kind
  ON twin_assets(tenant_id, kind);
CREATE TABLE IF NOT EXISTS twin_relationships(
  relationship_id TEXT NOT NULL, tenant_id TEXT NOT NULL,
  source_id TEXT NOT NULL, target_id TEXT NOT NULL, rel_type TEXT NOT NULL,
  payload_json TEXT NOT NULL, PRIMARY KEY(tenant_id, relationship_id));
CREATE INDEX IF NOT EXISTS idx_twin_rel_src
  ON twin_relationships(tenant_id, source_id);
CREATE INDEX IF NOT EXISTS idx_twin_rel_dst
  ON twin_relationships(tenant_id, target_id);
CREATE TABLE IF NOT EXISTS twin_snapshots(
  snapshot_id TEXT NOT NULL, tenant_id TEXT NOT NULL,
  label TEXT NOT NULL, content_hash TEXT NOT NULL,
  payload_json TEXT NOT NULL, created_at TEXT NOT NULL,
  PRIMARY KEY(tenant_id, snapshot_id));
CREATE TABLE IF NOT EXISTS twin_findings(
  finding_id TEXT NOT NULL, tenant_id TEXT NOT NULL,
  payload_json TEXT NOT NULL, PRIMARY KEY(tenant_id, finding_id));
CREATE TABLE IF NOT EXISTS twin_attack_paths(
  path_id TEXT NOT NULL, tenant_id TEXT NOT NULL,
  payload_json TEXT NOT NULL, PRIMARY KEY(tenant_id, path_id));
CREATE TABLE IF NOT EXISTS twin_simulations(
  simulation_id TEXT NOT NULL, tenant_id TEXT NOT NULL,
  payload_json TEXT NOT NULL, PRIMARY KEY(tenant_id, simulation_id));
CREATE TABLE IF NOT EXISTS twin_evidence_refs(
  evidence_ref TEXT NOT NULL, tenant_id TEXT NOT NULL,
  finding_id TEXT NOT NULL, content_hash TEXT NOT NULL,
  created_at TEXT NOT NULL, PRIMARY KEY(tenant_id, evidence_ref));
"""


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _hash(payload: str) -> str:
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class TwinStore:
    """Tenant-scoped twin persistence over one SQLite file."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self._path = Path(db_path) if db_path else database.get_db_path()

    def _connect(self) -> sqlite3.Connection:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self._path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def initialize(self) -> None:
        with self._connect() as conn:
            conn.executescript(_SCHEMA)

    # -- assets ---------------------------------------------------------
    def upsert_asset(self, asset: TwinAsset) -> TwinAsset:
        self.initialize()
        existing = self.get_asset(asset.tenant_id, asset.asset_id)
        version = (existing.version + 1) if existing else asset.version
        stored = asset.model_copy(update={
            "version": version, "last_seen_at": datetime.now(UTC)})
        payload = stored.model_dump_json()
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO twin_assets VALUES (?,?,?,?,?,?,?,?,?)",
                (stored.asset_id, stored.tenant_id, stored.kind.value,
                 stored.name, stored.environment, stored.status.value,
                 payload, stored.version, _now()))
        return stored

    def get_asset(self, tenant_id: str, asset_id: str) -> TwinAsset | None:
        self.initialize()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM twin_assets"
                " WHERE tenant_id=? AND asset_id=?",
                (tenant_id, asset_id)).fetchone()
        return TwinAsset.model_validate_json(row[0]) if row else None

    def list_assets(self, tenant_id: str, kind: str | None = None,
                    environment: str | None = None) -> list[TwinAsset]:
        self.initialize()
        sql = "SELECT payload_json FROM twin_assets WHERE tenant_id=?"
        params: list[Any] = [tenant_id]
        if kind:
            sql += " AND kind=?"; params.append(kind)
        if environment:
            sql += " AND environment=?"; params.append(environment)
        sql += " ORDER BY asset_id"
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [TwinAsset.model_validate_json(r[0]) for r in rows]

    def list_agents(self, tenant_id: str) -> list[AgentRecord]:
        self.initialize()
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT payload_json FROM twin_assets"
                " WHERE tenant_id=? AND kind='ai_agent' ORDER BY asset_id",
                (tenant_id,)).fetchall()
        return [AgentRecord.model_validate_json(r[0]) for r in rows]

    def soft_delete_asset(self, tenant_id: str, asset_id: str) -> bool:
        asset = self.get_asset(tenant_id, asset_id)
        if asset is None:
            return False
        self.upsert_asset(asset.model_copy(
            update={"status": AssetStatus.DELETED}))
        return True

    # -- relationships ----------------------------------------------------
    def upsert_relationship(self, rel: Relationship) -> Relationship:
        self.initialize()
        for endpoint in (rel.source_id, rel.target_id):
            if self.get_asset(rel.tenant_id, endpoint) is None:
                raise ValueError(
                    f"relationship endpoint not owned by tenant: {endpoint}")
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO twin_relationships VALUES (?,?,?,?,?,?)",
                (rel.relationship_id, rel.tenant_id, rel.source_id,
                 rel.target_id, rel.rel_type.value, rel.model_dump_json()))
        return rel

    def list_relationships(self, tenant_id: str) -> list[Relationship]:
        self.initialize()
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT payload_json FROM twin_relationships"
                " WHERE tenant_id=? ORDER BY relationship_id",
                (tenant_id,)).fetchall()
        return [Relationship.model_validate_json(r[0]) for r in rows]

    # -- findings / paths / simulations ----------------------------------
    def _put(self, table: str, tenant_id: str, key: str, payload: str) -> None:
        self.initialize()
        with self._connect() as conn:
            conn.execute(f"INSERT OR REPLACE INTO {table} VALUES (?,?,?)",
                         (key, tenant_id, payload))

    def _list(self, table: str, tenant_id: str) -> list[str]:
        self.initialize()
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT payload_json FROM {table} WHERE tenant_id=?",
                (tenant_id,)).fetchall()
        return [r[0] for r in rows]

    def save_finding(self, finding: FindingRecord) -> FindingRecord:
        self._put("twin_findings", finding.tenant_id, finding.finding_id,
                  finding.model_dump_json())
        return finding

    def list_findings(self, tenant_id: str) -> list[FindingRecord]:
        return [FindingRecord.model_validate_json(p)
                for p in self._list("twin_findings", tenant_id)]

    def save_attack_path(self, path: AttackPath) -> AttackPath:
        self._put("twin_attack_paths", path.tenant_id, path.path_id,
                  path.model_dump_json())
        return path

    def list_attack_paths(self, tenant_id: str) -> list[AttackPath]:
        return [AttackPath.model_validate_json(p)
                for p in self._list("twin_attack_paths", tenant_id)]

    def save_simulation(self, sim: SimulationRecord) -> SimulationRecord:
        self._put("twin_simulations", sim.tenant_id, sim.simulation_id,
                  sim.model_dump_json())
        return sim

    def list_simulations(self, tenant_id: str) -> list[SimulationRecord]:
        return [SimulationRecord.model_validate_json(p)
                for p in self._list("twin_simulations", tenant_id)]

    def add_evidence_ref(self, tenant_id: str, finding_id: str,
                         content: dict[str, Any]) -> str:
        """Store a hash-only evidence reference (integrity, no payload)."""
        self.initialize()
        ref = f"ev-{uuid.uuid4().hex[:16]}"
        digest = _hash(json.dumps(redact_dict(content), sort_keys=True))
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO twin_evidence_refs VALUES (?,?,?,?,?)",
                (ref, tenant_id, finding_id, digest, _now()))
        return ref

    def verify_evidence_ref(self, tenant_id: str, ref: str,
                            content: dict[str, Any]) -> bool:
        self.initialize()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT content_hash FROM twin_evidence_refs"
                " WHERE tenant_id=? AND evidence_ref=?",
                (tenant_id, ref)).fetchone()
        if row is None:
            return False
        digest = _hash(json.dumps(redact_dict(content), sort_keys=True))
        return digest == row[0]

    # -- snapshots / drift -------------------------------------------------
    def create_snapshot(self, tenant_id: str, label: str) -> dict[str, Any]:
        assets = [a.model_dump(mode="json") for a in self.list_assets(tenant_id)
                  if a.status.value != "deleted"]
        rels = [r.model_dump(mode="json")
                for r in self.list_relationships(tenant_id)]
        payload = json.dumps({"assets": assets, "relationships": rels},
                             sort_keys=True)
        snapshot_id = f"snap-{uuid.uuid4().hex[:16]}"
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO twin_snapshots VALUES (?,?,?,?,?,?)",
                (snapshot_id, tenant_id, label, _hash(payload), payload,
                 _now()))
        return {"snapshot_id": snapshot_id, "tenant_id": tenant_id,
                "label": label, "content_hash": _hash(payload),
                "asset_count": len(assets),
                "relationship_count": len(rels), "created_at": _now()}

    def get_snapshot(self, tenant_id: str,
                     snapshot_id: str) -> dict[str, Any] | None:
        self.initialize()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM twin_snapshots"
                " WHERE tenant_id=? AND snapshot_id=?",
                (tenant_id, snapshot_id)).fetchone()
        return json.loads(row[0]) if row else None

    def list_snapshots(self, tenant_id: str) -> list[dict[str, Any]]:
        self.initialize()
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT snapshot_id,label,content_hash,created_at"
                " FROM twin_snapshots WHERE tenant_id=? ORDER BY created_at",
                (tenant_id,)).fetchall()
        return [dict(r) for r in rows]

    def drift(self, tenant_id: str, before_id: str,
              after_id: str) -> dict[str, Any]:
        before, after = (self.get_snapshot(tenant_id, before_id),
                         self.get_snapshot(tenant_id, after_id))
        if before is None or after is None:
            raise ValueError("snapshot not found for tenant")
        b = {a["asset_id"]: a for a in before["assets"]}
        a = {x["asset_id"]: x for x in after["assets"]}
        return {
            "added_assets": sorted(set(a) - set(b)),
            "removed_assets": sorted(set(b) - set(a)),
            "changed_assets": sorted(
                k for k in set(a) & set(b) if a[k] != b[k]),
            "added_relationships": _rel_diff(before, after, True),
            "removed_relationships": _rel_diff(before, after, False),
        }


def _rel_diff(before: dict, after: dict, added: bool) -> list[str]:
    b = {r["relationship_id"] for r in before["relationships"]}
    a = {r["relationship_id"] for r in after["relationships"]}
    return sorted(a - b) if added else sorted(b - a)


__all__ = ["TwinStore"]
