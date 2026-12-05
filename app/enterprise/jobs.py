"""Durable jobs, worker execution, and scheduling (Phase 4.4/Module 7-8).

Jobs persist in the Phase 4 SQLite tables, so they survive process
restarts. Enqueue is idempotent per (tenant, kind, idempotency_key).
Workers claim one due job at a time, run a registered handler, and
record success or failure with exponential-backoff retries. Tenant
context travels inside the job row and is handed to handlers — it is
never re-derived from client input at execution time.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Callable

logger = logging.getLogger("kryomshield.jobs")

Handler = Callable[[dict[str, Any]], Any]


def _now() -> datetime:
    return datetime.now(UTC)


def _iso(value: datetime) -> str:
    return value.isoformat()


class JobStore:
    """Persistent job queue + schedules over one SQLite file."""

    def __init__(self, db_path: str | Path) -> None:
        self._path = Path(db_path)

    def _connect(self) -> sqlite3.Connection:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self._path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    # -- jobs -------------------------------------------------------------
    def enqueue(
        self,
        tenant_id: str,
        kind: str,
        payload: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
        max_attempts: int = 3,
        run_after: datetime | None = None,
    ) -> str:
        """Enqueue a job and return its id (existing id on duplicate)."""
        if not tenant_id.strip() or not kind.strip():
            raise ValueError("tenant_id and kind are required")
        payload_json = json.dumps(payload or {}, sort_keys=True)
        due = _iso(run_after or _now())
        with self._connect() as conn:
            if idempotency_key:
                existing = conn.execute(
                    "SELECT job_id FROM jobs WHERE tenant_id = ? AND kind = ?"
                    " AND idempotency_key = ?",
                    (tenant_id, kind, idempotency_key),
                ).fetchone()
                if existing:
                    return str(existing["job_id"])
            job_id = uuid.uuid4().hex
            now = _iso(_now())
            conn.execute(
                "INSERT INTO jobs(job_id, tenant_id, kind, payload_json,"
                " status, max_attempts, idempotency_key, run_after,"
                " created_at, updated_at) VALUES (?, ?, ?, ?, 'queued', ?, ?, ?, ?, ?)",
                (job_id, tenant_id, kind, payload_json, max_attempts,
                 idempotency_key, due, now, now),
            )
        return job_id

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jobs WHERE job_id = ?", (job_id,)
            ).fetchone()
        return dict(row) if row else None

    def list_jobs(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jobs WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?",
                (tenant_id, max(1, min(limit, 200))),
            ).fetchall()
        return [dict(r) for r in rows]

    def claim_next(self) -> dict[str, Any] | None:
        """Atomically claim the oldest due queued job, or return None."""
        now = _iso(_now())
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jobs WHERE status = 'queued' AND run_after <= ?"
                " ORDER BY created_at LIMIT 1",
                (now,),
            ).fetchone()
            if row is None:
                return None
            conn.execute(
                "UPDATE jobs SET status = 'running', updated_at = ? WHERE job_id = ? AND status = 'queued'",
                (now, row["job_id"]),
            )
            if conn.total_changes == 0:
                return None
            claimed = conn.execute(
                "SELECT * FROM jobs WHERE job_id = ?", (row["job_id"],)
            ).fetchone()
        return dict(claimed) if claimed else None

    def _finish(self, job_id: str, status: str, error: str | None) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE jobs SET status = ?, last_error = ?, updated_at = ? WHERE job_id = ?",
                (status, error, _iso(_now()), job_id),
            )

    def run_once(self, handlers: dict[str, Handler]) -> dict[str, Any] | None:
        """Run one claimed job. Returns its outcome record, or None."""
        job = self.claim_next()
        if job is None:
            return None
        handler = handlers.get(str(job["kind"]))
        payload = json.loads(str(job["payload_json"] or "{}"))
        context = {"tenant_id": job["tenant_id"], "job_id": job["job_id"]}
        try:
            if handler is None:
                raise ValueError(f"no handler registered for kind {job['kind']!r}")
            handler({**payload, "_context": context})
        except Exception as exc:  # failure is recorded, never swallowed
            attempts = int(job["attempts"]) + 1
            max_attempts = int(job["max_attempts"])
            with self._connect() as conn:
                if attempts >= max_attempts:
                    conn.execute(
                        "UPDATE jobs SET status = 'failed', attempts = ?, last_error = ?, updated_at = ? WHERE job_id = ?",
                        (attempts, str(exc)[:500], _iso(_now()), job["job_id"]),
                    )
                    status = "failed"
                else:
                    backoff = timedelta(seconds=30 * (2 ** (attempts - 1)))
                    conn.execute(
                        "UPDATE jobs SET status = 'queued', attempts = ?, last_error = ?, run_after = ?, updated_at = ? WHERE job_id = ?",
                        (attempts, str(exc)[:500], _iso(_now() + backoff), _iso(_now()), job["job_id"]),
                    )
                    status = "retry"
            logger.warning("Job %s %s: %s", job["job_id"], status, type(exc).__name__)
            return {"job_id": job["job_id"], "status": status, "tenant_id": job["tenant_id"]}
        self._finish(str(job["job_id"]), "succeeded", None)
        return {"job_id": job["job_id"], "status": "succeeded", "tenant_id": job["tenant_id"]}

    # -- schedules ----------------------------------------------------------
    def create_schedule(
        self, tenant_id: str, kind: str, interval_seconds: int,
        payload: dict[str, Any] | None = None,
    ) -> str:
        if interval_seconds < 60:
            raise ValueError("interval_seconds must be >= 60")
        schedule_id = uuid.uuid4().hex
        now = _now()
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO schedules(schedule_id, tenant_id, kind, payload_json,"
                " interval_seconds, next_run_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (schedule_id, tenant_id, kind, json.dumps(payload or {}, sort_keys=True),
                 interval_seconds, _iso(now + timedelta(seconds=interval_seconds)), _iso(now)),
            )
        return schedule_id

    def enqueue_due_schedules(self) -> list[str]:
        """Enqueue one job per due schedule and advance its next run."""
        now = _now()
        created: list[str] = []
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM schedules WHERE enabled = 1 AND next_run_at <= ?",
                (_iso(now),),
            ).fetchall()
        for row in rows:
            job_id = self.enqueue(
                tenant_id=str(row["tenant_id"]),
                kind=str(row["kind"]),
                payload=json.loads(str(row["payload_json"] or "{}")),
                idempotency_key=f"schedule:{row['schedule_id']}:{row['next_run_at']}",
            )
            created.append(job_id)
            with self._connect() as conn:
                conn.execute(
                    "UPDATE schedules SET next_run_at = ? WHERE schedule_id = ?",
                    (_iso(now + timedelta(seconds=int(row["interval_seconds"]))), row["schedule_id"]),
                )
        return created


def scan_history_retention(history: list[Any], keep: int = 10) -> list[Any]:
    """Return the newest ``keep`` entries (configurable retention)."""
    if keep < 1:
        raise ValueError("keep must be >= 1")
    return list(history)[-keep:]


__all__ = ["JobStore", "scan_history_retention"]
