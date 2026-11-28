"""Gateway decision storage (SQLite) and TTL cache (Redis/memory).

Decisions persist in the ``gateway_logs`` table; reads are paginated
and the log has no delete or update path except the approval
transition (pending -> approved/denied). Secrets must already be
redacted by callers; this module redacts again defensively so raw
values can never be stored.

Caching: when ``REDIS_URL`` is set and reachable, Redis backs the
cache; otherwise (or on any Redis failure) an in-memory dict is
used. Entries expire after ``CACHE_TTL_SECONDS``. The gateway never
crashes because of cache problems.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import time
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Iterator

try:
    import redis as _redis_lib
except ImportError:  # pragma: no cover - redis is installed per requirements
    _redis_lib = None

from app.redaction import redact_dict

logger = logging.getLogger("agentshield.gateway.store")

#: Environment variable selecting the Redis server for the cache.
REDIS_URL_VAR: str = "REDIS_URL"

#: Cache entry lifetime in seconds.
CACHE_TTL_SECONDS: int = 60

#: Redis socket timeouts in seconds (fail fast to memory).
REDIS_SOCKET_TIMEOUT: float = 0.5

#: Default page size for decision listings.
DEFAULT_LOG_LIMIT: int = 50

#: Maximum page size for decision listings.
MAX_LOG_LIMIT: int = 200


#: Database paths already initialized by this process.
_INITIALIZED_PATHS: set[Path] = set()


@contextmanager
def _connect(db_path: Path) -> Iterator[sqlite3.Connection]:
    """Open a short-lived connection, committing on success.

    Schema initialization runs once per path per process; the
    gateway latency budget cannot afford re-running migrations on
    every tool-call check.
    """
    from app import database

    if db_path not in _INITIALIZED_PATHS:
        database.initialize_database(db_path)
        _INITIALIZED_PATHS.add(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(str(db_path))
    try:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def _resolve_db_path(db_path: str | Path | None) -> Path:
    from app import database

    if db_path is not None:
        return Path(db_path)
    return database.get_db_path()


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _record_from_row(row: sqlite3.Row) -> dict[str, Any]:
    try:
        args = json.loads(row["args_json"] or "{}")
    except (json.JSONDecodeError, TypeError):
        args = {}
    if not isinstance(args, dict):
        args = {}
    return {
        "trace_id": row["trace_id"],
        "agent_id": row["agent_id"],
        "session_id": row["session_id"],
        "user_id": row["user_id"] or "",
        "tool_call": row["tool_call"],
        "args": args,
        "decision": row["decision"],
        "policy_id": row["policy_id"],
        "reason": row["reason"] or "",
        "risk_score": float(row["risk_score"]),
        "latency_ms": float(row["latency_ms"]),
        "created_at": row["created_at"],
        "approver_id": row["approver_id"],
        "approval_status": row["approval_status"],
        "approval_reason": row["approval_reason"],
        "decided_at": row["decided_at"],
    }


def save_decision(
    agent_id: str,
    session_id: str,
    user_id: str,
    tool_call: str,
    args: dict[str, Any],
    decision: str,
    policy_id: str | None,
    reason: str,
    risk_score: float,
    latency_ms: float,
    db_path: str | Path | None = None,
    audit: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Persist one gateway decision and return the stored record.

    Args are redacted before storage. ``require_approval`` decisions
    start as ``pending``; immediate verdicts are ``auto``. When
    ``audit`` carries ``event_type``/``outcome``/``details``, the
    audit row commits in the same transaction (one fsync), using
    the shared :func:`prepare_audit_event` semantics.
    """
    from app import database

    resolved = _resolve_db_path(db_path)
    trace_id = uuid.uuid4().hex
    created_at = _utc_now_iso()
    status = "pending" if decision == "require_approval" else "auto"
    payload = json.dumps(redact_dict(dict(args or {})), ensure_ascii=False)
    prepared_audit = None
    if audit:
        audit_details = dict(audit.get("details") or {})
        audit_details["trace_id"] = trace_id
        prepared_audit = database.prepare_audit_event(
            event_type=audit.get("event_type", ""),
            outcome=audit.get("outcome", ""),
            actor=audit.get("actor", "gateway_client"),
            scan_id=audit.get("scan_id"),
            details=audit_details,
        )
    with _connect(resolved) as connection:
        connection.execute(
            """
            INSERT INTO gateway_logs (
                trace_id, agent_id, session_id, user_id, tool_call,
                args_json, decision, policy_id, reason, risk_score,
                latency_ms, created_at, approver_id, approval_status,
                approval_reason, decided_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                trace_id,
                agent_id,
                session_id,
                user_id,
                tool_call,
                payload,
                decision,
                policy_id,
                reason,
                float(risk_score),
                float(latency_ms),
                created_at,
                None,
                status,
                None,
                None,
            ),
        )
        if prepared_audit is not None:
            connection.execute(
                """
                INSERT INTO audit_log (
                    timestamp_utc, event_type, scan_id,
                    actor, outcome, details_json
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                prepared_audit,
            )
        row = connection.execute(
            "SELECT * FROM gateway_logs WHERE trace_id = ?", (trace_id,)
        ).fetchone()
    assert row is not None  # just inserted
    return _record_from_row(row)


def get_decision(
    trace_id: str, db_path: str | Path | None = None
) -> dict[str, Any] | None:
    """Return one stored decision by trace id, or None when unknown."""
    resolved = _resolve_db_path(db_path)
    with _connect(resolved) as connection:
        row = connection.execute(
            "SELECT * FROM gateway_logs WHERE trace_id = ?", (trace_id or "",)
        ).fetchone()
    if row is None:
        return None
    return _record_from_row(row)


def update_approval(
    trace_id: str,
    approved: bool,
    approver_id: str,
    reason: str,
    db_path: str | Path | None = None,
) -> dict[str, Any] | None:
    """Apply a human verdict to a pending decision.

    Returns the updated record, or None when the trace is unknown
    or no longer pending (the update is atomic: only pending rows
    change).
    """
    resolved = _resolve_db_path(db_path)
    decided_at = _utc_now_iso()
    new_decision = "allow" if approved else "block"
    new_status = "approved" if approved else "denied"
    with _connect(resolved) as connection:
        cursor = connection.execute(
            """
            UPDATE gateway_logs
            SET decision = ?, approver_id = ?, approval_status = ?,
                approval_reason = ?, decided_at = ?
            WHERE trace_id = ? AND approval_status = 'pending'
            """,
            (
                new_decision,
                approver_id,
                new_status,
                reason or "",
                decided_at,
                trace_id or "",
            ),
        )
        if cursor.rowcount == 0:
            return None
        row = connection.execute(
            "SELECT * FROM gateway_logs WHERE trace_id = ?", (trace_id,)
        ).fetchone()
    if row is None:  # pragma: no cover - defensive; just updated
        return None
    return _record_from_row(row)


def list_decisions(
    decision: str | None = None,
    agent_id: str | None = None,
    limit: int = DEFAULT_LOG_LIMIT,
    offset: int = 0,
    db_path: str | Path | None = None,
) -> tuple[list[dict[str, Any]], int]:
    """List decisions newest-first with filters and pagination.

    Returns (page rows, total matching rows). The limit is clamped
    to 1..MAX_LOG_LIMIT so callers can never dump the table.
    """
    resolved = _resolve_db_path(db_path)
    safe_limit = min(max(int(limit), 1), MAX_LOG_LIMIT)
    safe_offset = max(int(offset), 0)
    clauses: list[str] = []
    params: list[Any] = []
    if decision:
        clauses.append("decision = ?")
        params.append(decision)
    if agent_id:
        clauses.append("agent_id = ?")
        params.append(agent_id)
    where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
    with _connect(resolved) as connection:
        total_row = connection.execute(
            f"SELECT COUNT(*) AS total FROM gateway_logs{where}", tuple(params)
        ).fetchone()
        total = int(total_row["total"]) if total_row else 0
        rows = connection.execute(
            f"SELECT * FROM gateway_logs{where} "
            "ORDER BY rowid DESC LIMIT ? OFFSET ?",
            tuple(params) + (safe_limit, safe_offset),
        ).fetchall()
    return [_record_from_row(row) for row in rows], total


class DecisionCache:
    """TTL cache backed by Redis when available, else memory.

    All Redis failures degrade to the in-memory dict; cache methods
    never raise.
    """

    def __init__(self, redis_url: str | None = None) -> None:
        """Connect to Redis when configured, else stay in-memory."""
        self._memory: dict[str, tuple[str, float]] = {}
        self._redis = None
        url = (redis_url or "").strip()
        if url and _redis_lib is not None:
            try:
                client = _redis_lib.Redis.from_url(
                    url,
                    socket_connect_timeout=REDIS_SOCKET_TIMEOUT,
                    socket_timeout=REDIS_SOCKET_TIMEOUT,
                )
                client.ping()
                self._redis = client
            except Exception as exc:
                logger.warning("Redis unavailable, using in-memory cache: %s", exc)
                self._redis = None

    @property
    def backend(self) -> str:
        """Return 'redis' or 'memory' for observability."""
        return "redis" if self._redis is not None else "memory"

    def get(self, key: str) -> str | None:
        """Return the cached string, or None on miss/expiry/error."""
        if self._redis is not None:
            try:
                raw = self._redis.get(key)
                if raw is not None:
                    return raw.decode("utf-8") if isinstance(raw, bytes) else str(raw)
            except Exception as exc:
                logger.warning("Redis read failed, using memory: %s", exc)
                self._redis = None
        entry = self._memory.get(key)
        if entry is None:
            return None
        value, expires = entry
        if time.monotonic() >= expires:
            self._memory.pop(key, None)
            return None
        return value

    def set(self, key: str, value: str, ttl: int = CACHE_TTL_SECONDS) -> None:
        """Store a string with TTL; never raises."""
        self._memory[key] = (value, time.monotonic() + max(int(ttl), 1))
        if self._redis is not None:
            try:
                self._redis.set(key, value, ex=max(int(ttl), 1))
            except Exception as exc:
                logger.warning("Redis write failed, using memory: %s", exc)
                self._redis = None

    def clear(self) -> None:
        """Drop all in-memory entries (tests only)."""
        self._memory.clear()


_CACHE: DecisionCache | None = None


def get_cache() -> DecisionCache:
    """Return the process cache, building it from the environment."""
    global _CACHE
    if _CACHE is None:
        _CACHE = DecisionCache(os.environ.get(REDIS_URL_VAR, ""))
    return _CACHE


def reset_cache() -> None:
    """Drop the process cache so tests rebuild it (tests only)."""
    global _CACHE
    _CACHE = None
