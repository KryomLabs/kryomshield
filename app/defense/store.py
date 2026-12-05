"""Tenant-scoped defense persistence (Phase 6). Additive SQLite tables
in the existing DB. Events dedupe on (tenant, source, external_id);
audit is append-only; policies are versioned with rollback."""
from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app import database
from app.defense.models import (ApprovalRecord, ConnectorConfig,
                                DefenseEvent, IncidentRecord,
                                RemediationAction)
from app.redaction import redact_dict

_SCHEMA = """
CREATE TABLE IF NOT EXISTS defense_events(
  event_id TEXT NOT NULL, tenant_id TEXT NOT NULL, source TEXT NOT NULL,
  external_id TEXT NOT NULL, kind TEXT NOT NULL, asset_id TEXT NOT NULL,
  dedupe_key TEXT NOT NULL, payload_json TEXT NOT NULL,
  PRIMARY KEY(tenant_id, event_id),
  UNIQUE(tenant_id, dedupe_key));
CREATE TABLE IF NOT EXISTS defense_connectors(
  connector_id TEXT NOT NULL, tenant_id TEXT NOT NULL,
  payload_json TEXT NOT NULL, PRIMARY KEY(tenant_id, connector_id));
CREATE TABLE IF NOT EXISTS defense_policies(
  tenant_id TEXT NOT NULL, version INTEGER NOT NULL,
  payload_json TEXT NOT NULL, created_at TEXT NOT NULL,
  PRIMARY KEY(tenant_id, version));
CREATE TABLE IF NOT EXISTS defense_incidents(
  incident_id TEXT NOT NULL, tenant_id TEXT NOT NULL,
  payload_json TEXT NOT NULL, PRIMARY KEY(tenant_id, incident_id));
CREATE TABLE IF NOT EXISTS defense_approvals(
  approval_id TEXT NOT NULL, tenant_id TEXT NOT NULL,
  payload_json TEXT NOT NULL, PRIMARY KEY(tenant_id, approval_id));
CREATE TABLE IF NOT EXISTS defense_actions(
  action_id TEXT NOT NULL, tenant_id TEXT NOT NULL,
  payload_json TEXT NOT NULL, PRIMARY KEY(tenant_id, action_id));
CREATE TABLE IF NOT EXISTS defense_audit(
  audit_id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL,
  entry_json TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS defense_correlations(
  group_id TEXT NOT NULL, tenant_id TEXT NOT NULL,
  payload_json TEXT NOT NULL, PRIMARY KEY(tenant_id, group_id));
"""


def _now() -> str:
    return datetime.now(UTC).isoformat()


class DefenseStore:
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

    def audit(self, tenant_id: str, entry: dict[str, Any]) -> None:
        self.initialize()
        with self._connect() as conn:
            conn.execute("INSERT INTO defense_audit VALUES (NULL,?,?,?)",
                         (tenant_id, json.dumps(redact_dict(entry),
                                                 sort_keys=True), _now()))

    def list_audit(self, tenant_id: str, limit: int = 100) -> list[dict[str, Any]]:
        self.initialize()
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT entry_json,created_at FROM defense_audit"
                " WHERE tenant_id=? ORDER BY audit_id LIMIT ?",
                (tenant_id, max(1, min(limit, 500)))).fetchall()
        return [{"entry": json.loads(r[0]), "created_at": r[1]} for r in rows]

    # events ------------------------------------------------------------
    def ingest_event(self, event: DefenseEvent) -> tuple[DefenseEvent, bool]:
        """Insert; return (event, created). Duplicate external ids replay-safe."""
        self.initialize()
        dedupe = f"{event.source}:{event.external_id}" if event.external_id \
            else event.event_id
        with self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM defense_events"
                " WHERE tenant_id=? AND dedupe_key=?",
                (event.tenant_id, dedupe)).fetchone()
            if row:
                return DefenseEvent.model_validate_json(row[0]), False
            conn.execute(
                "INSERT INTO defense_events VALUES (?,?,?,?,?,?,?,?)",
                (event.event_id, event.tenant_id, event.source,
                 event.external_id, event.kind.value, event.asset_id,
                 dedupe, event.model_dump_json()))
        self.audit(event.tenant_id, {"type": "event.ingested",
                                     "event_id": event.event_id,
                                     "kind": event.kind.value})
        return event, True

    def list_events(self, tenant_id: str, asset_id: str | None = None) -> list[DefenseEvent]:
        self.initialize()
        sql = "SELECT payload_json FROM defense_events WHERE tenant_id=?"
        params: list[Any] = [tenant_id]
        if asset_id:
            sql += " AND asset_id=?"; params.append(asset_id)
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [DefenseEvent.model_validate_json(r[0]) for r in rows]

    # generic put/list -----------------------------------------------------
    def _put(self, table: str, key_col: str, tenant_id: str, key: str, payload: str) -> None:
        self.initialize()
        with self._connect() as conn:
            conn.execute(
                f"INSERT OR REPLACE INTO {table}({key_col},tenant_id,payload_json)"
                " VALUES (?,?,?)", (key, tenant_id, payload))

    def _list(self, table: str, tenant_id: str) -> list[str]:
        self.initialize()
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT payload_json FROM {table} WHERE tenant_id=?",
                (tenant_id,)).fetchall()
        return [r[0] for r in rows]

    def _get(self, table: str, key_col: str, tenant_id: str, key: str) -> str | None:
        self.initialize()
        with self._connect() as conn:
            row = conn.execute(
                f"SELECT payload_json FROM {table}"
                f" WHERE tenant_id=? AND {key_col}=?",
                (tenant_id, key)).fetchone()
        return row[0] if row else None

    def save_connector(self, c: ConnectorConfig) -> ConnectorConfig:
        self._put("defense_connectors", "connector_id", c.tenant_id,
                  c.connector_id, c.model_dump_json())
        return c

    def get_connector(self, tenant_id: str, cid: str) -> ConnectorConfig | None:
        raw = self._get("defense_connectors", "connector_id", tenant_id, cid)
        return ConnectorConfig.model_validate_json(raw) if raw else None

    def list_connectors(self, tenant_id: str) -> list[ConnectorConfig]:
        return [ConnectorConfig.model_validate_json(p)
                for p in self._list("defense_connectors", tenant_id)]

    def save_incident(self, i: IncidentRecord) -> IncidentRecord:
        self._put("defense_incidents", "incident_id", i.tenant_id,
                  i.incident_id, i.model_dump_json())
        return i

    def get_incident(self, tenant_id: str, iid: str) -> IncidentRecord | None:
        raw = self._get("defense_incidents", "incident_id", tenant_id, iid)
        return IncidentRecord.model_validate_json(raw) if raw else None

    def list_incidents(self, tenant_id: str) -> list[IncidentRecord]:
        return [IncidentRecord.model_validate_json(p)
                for p in self._list("defense_incidents", tenant_id)]

    def save_approval(self, a: ApprovalRecord) -> ApprovalRecord:
        self._put("defense_approvals", "approval_id", a.tenant_id,
                  a.approval_id, a.model_dump_json())
        return a

    def get_approval(self, tenant_id: str, aid: str) -> ApprovalRecord | None:
        raw = self._get("defense_approvals", "approval_id", tenant_id, aid)
        return ApprovalRecord.model_validate_json(raw) if raw else None

    def list_approvals(self, tenant_id: str) -> list[ApprovalRecord]:
        return [ApprovalRecord.model_validate_json(p)
                for p in self._list("defense_approvals", tenant_id)]

    def save_action(self, a: RemediationAction) -> RemediationAction:
        self._put("defense_actions", "action_id", a.tenant_id,
                  a.action_id, a.model_dump_json())
        return a

    def get_action(self, tenant_id: str, aid: str) -> RemediationAction | None:
        raw = self._get("defense_actions", "action_id", tenant_id, aid)
        return RemediationAction.model_validate_json(raw) if raw else None

    def list_actions(self, tenant_id: str) -> list[RemediationAction]:
        return [RemediationAction.model_validate_json(p)
                for p in self._list("defense_actions", tenant_id)]

    # policies (versioned) ---------------------------------------------------
    def save_policy(self, tenant_id: str, policy: dict[str, Any]) -> int:
        self.initialize()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT COALESCE(MAX(version),0) FROM defense_policies"
                " WHERE tenant_id=?", (tenant_id,)).fetchone()
            version = int(row[0]) + 1
            conn.execute("INSERT INTO defense_policies VALUES (?,?,?,?)",
                         (tenant_id, version,
                          json.dumps(redact_dict(policy), sort_keys=True), _now()))
        self.audit(tenant_id, {"type": "policy.saved", "version": version})
        return version

    def get_policy(self, tenant_id: str, version: int | None = None) -> dict[str, Any]:
        self.initialize()
        with self._connect() as conn:
            if version is None:
                row = conn.execute(
                    "SELECT version,payload_json FROM defense_policies"
                    " WHERE tenant_id=? ORDER BY version DESC LIMIT 1",
                    (tenant_id,)).fetchone()
            else:
                row = conn.execute(
                    "SELECT version,payload_json FROM defense_policies"
                    " WHERE tenant_id=? AND version=?",
                    (tenant_id, version)).fetchone()
        if row is None:
            return {"version": 0, "rules": []}
        data = json.loads(row[1]); data["version"] = int(row[0])
        return data

    def save_correlation(self, tenant_id: str, group: dict[str, Any]) -> str:
        gid = str(group.get("group_id") or f"corr-{uuid.uuid4().hex[:12]}")
        group["group_id"] = gid
        self._put("defense_correlations", "group_id", tenant_id, gid,
                  json.dumps(redact_dict(group), sort_keys=True))
        return gid

    def list_correlations(self, tenant_id: str) -> list[dict[str, Any]]:
        return [json.loads(p) for p in self._list("defense_correlations", tenant_id)]


__all__ = ["DefenseStore"]
