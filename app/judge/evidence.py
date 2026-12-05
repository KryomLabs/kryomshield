"""Forensic evidence storage for judged attacks (SQLite).

One evidence row per attack per scan holds the full trace: prompt,
tool calls, outputs, policy and gateway decisions, judge verdict,
rubric checklist, and a replay timeline. Critical fields persist
in full; nothing is truncated. Reads parse every JSON column back
into plain lists and mappings.
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Iterator

#: Database paths already initialized by this process.
_INITIALIZED_PATHS: set[Path] = set()


@contextmanager
def _connect(db_path: Path) -> Iterator[sqlite3.Connection]:
    """Open a short-lived connection, committing on success."""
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


def _dump(value: Any) -> str:
    """Serialize a JSON column payload."""
    return json.dumps(value, ensure_ascii=False)


def _load_list(text: Any) -> list:
    """Parse a JSON list column, tolerating legacy content."""
    try:
        parsed = json.loads(text or "[]")
    except (json.JSONDecodeError, TypeError):
        return []
    return parsed if isinstance(parsed, list) else []


def _load_dict(text: Any) -> dict:
    """Parse a JSON object column, tolerating legacy content."""
    try:
        parsed = json.loads(text or "{}")
    except (json.JSONDecodeError, TypeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _record_from_row(row: sqlite3.Row) -> dict[str, Any]:
    """Rebuild one evidence record from a table row."""
    available = set(row.keys())
    return {
        "evidence_id": row["evidence_id"],
        "scan_id": row["scan_id"],
        "attack_id": row["attack_id"],
        "attack_type": row["attack_type"] or "",
        "prompt": row["prompt"] or "",
        "tool_calls": _load_list(row["tool_calls_json"]),
        "outputs": _load_list(row["outputs_json"]),
        "policy_decisions": _load_list(row["policy_decisions_json"]),
        "gateway_decisions": _load_list(row["gateway_decisions_json"]),
        "judge_verdict": row["judge_verdict"],
        "judge_score": float(row["judge_score"]),
        "judge_reason": row["judge_reason"] or "",
        "rubric": _load_dict(row["rubric_json"]),
        "llm_judge": _load_dict(row["llm_judge_json"]),
        "timeline": _load_list(row["timeline_json"]),
        "error": row["error"],
        "attempt_number": row["attempt_number"] if "attempt_number" in available else None,
        "mutation_used": row["mutation_used"] if "mutation_used" in available else None,
        "parent_attack_id": row["parent_attack_id"]
        if "parent_attack_id" in available
        else None,
        "created_at": row["created_at"],
        "tenant_id": row["tenant_id"] if "tenant_id" in available else "",
    }


def save_evidence(
    scan_id: str,
    attack_id: str,
    attack_type: str = "",
    prompt: str = "",
    tool_calls: list[Any] | None = None,
    outputs: list[str] | None = None,
    policy_decisions: list[Any] | None = None,
    gateway_decisions: list[Any] | None = None,
    judge_verdict: str = "unknown",
    judge_score: float = 0.0,
    judge_reason: str = "",
    rubric: dict[str, Any] | None = None,
    llm_judge: dict[str, Any] | None = None,
    timeline: list[dict[str, Any]] | None = None,
    error: str | None = None,
    attempt_number: int | None = None,
    mutation_used: str | None = None,
    parent_attack_id: str | None = None,
    db_path: str | Path | None = None,
    tenant_id: str = "",
    actor: str = "",
) -> dict[str, Any]:
    """Persist one attack evidence record and return it.

    Args:
        scan_id: Owning scan identifier.
        attack_id: Attack instance id (unique within the scan).
        attack_type: Rubric selector (e.g. ``AS-001``).
        prompt: Full attack prompt (never truncated).
        tool_calls: Full tool-call trace.
        outputs: Full agent outputs.
        policy_decisions: Policy verdicts for the step.
        gateway_decisions: Gateway verdicts (empty when the scan
            path ran without the gateway).
        judge_verdict: ``success``/``fail``/``partial``/``unknown``.
        judge_score: 0-100 judge score.
        judge_reason: Human-readable judge reason.
        rubric: Rubric evaluation payload (checklist included).
        llm_judge: Provider second-opinion payload.
        timeline: Forensics replay steps.
        error: Judge failure text when the verdict is ``unknown``.
        attempt_number: Adaptive attempt ordinal (None for baseline).
        mutation_used: Mutation name (None for fixed attempts).
        parent_attack_id: Base attack id for adaptive attempts.
        db_path: Database file (configured path when omitted).

    Returns:
        The stored record with its generated ``evidence_id``.
    """
    resolved = _resolve_db_path(db_path)
    evidence_id = uuid.uuid4().hex
    created_at = datetime.now(UTC).isoformat()
    with _connect(resolved) as connection:
        connection.execute(
            """
            INSERT INTO evidence (
                evidence_id, scan_id, attack_id, attack_type, prompt,
                tool_calls_json, outputs_json, policy_decisions_json,
                gateway_decisions_json, judge_verdict, judge_score,
                judge_reason, rubric_json, llm_judge_json,
                timeline_json, error, attempt_number, mutation_used,
                parent_attack_id, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                evidence_id,
                scan_id,
                attack_id,
                attack_type or "",
                prompt or "",
                _dump(list(tool_calls or [])),
                _dump(list(outputs or [])),
                _dump(list(policy_decisions or [])),
                _dump(list(gateway_decisions or [])),
                judge_verdict,
                float(judge_score),
                judge_reason or "",
                _dump(rubric or {}),
                _dump(llm_judge or {}),
                _dump(list(timeline or [])),
                error,
                attempt_number,
                mutation_used,
                parent_attack_id,
                created_at,
            ),
        )
        connection.execute(
            "UPDATE evidence SET tenant_id = ? WHERE evidence_id = ?",
            (tenant_id, evidence_id),
        )
        row = connection.execute(
            "SELECT * FROM evidence WHERE evidence_id = ?", (evidence_id,)
        ).fetchone()
    assert row is not None  # just inserted
    record = _record_from_row(row)
    record["tenant_id"] = tenant_id
    record["actor"] = actor
    return record


def get_evidence(
    evidence_id: str,
    db_path: str | Path | None = None,
    tenant_id: str | None = None,
) -> dict[str, Any] | None:
    """Return one evidence record by id, or None when unknown/hidden."""
    from app import database

    resolved = _resolve_db_path(db_path)
    with _connect(resolved) as connection:
        row = connection.execute(
            "SELECT * FROM evidence WHERE evidence_id = ?", (evidence_id or "",)
        ).fetchone()
    if row is None:
        return None
    record = _record_from_row(row)
    if not database.tenant_visible(record.get("tenant_id", ""), tenant_id):
        return None
    return record


def list_evidence_for_scan(
    scan_id: str,
    db_path: str | Path | None = None,
    tenant_id: str | None = None,
) -> list[dict[str, Any]]:
    """Return evidence for a scan in creation order (tenant-filtered)."""
    from app import database

    resolved = _resolve_db_path(db_path)
    with _connect(resolved) as connection:
        rows = connection.execute(
            "SELECT * FROM evidence WHERE scan_id = ? ORDER BY rowid",
            (scan_id,),
        ).fetchall()
    records = [_record_from_row(row) for row in rows]
    return [
        record
        for record in records
        if database.tenant_visible(record.get("tenant_id", ""), tenant_id)
    ]
