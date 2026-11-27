"""SQLite persistence layer for AgentShield Research.

Stores completed scans, per-scenario results, metrics, and a
security audit log using the standard-library :mod:`sqlite3`
module. All SQL uses parameterized queries; connections are
short-lived (open per operation) with foreign keys enforced and
transactions committed atomically.

Tables:

- ``scans``: one row per scan with summary fields. Findings and scan
  metadata are stored as JSON text.
- ``scan_results``: one row per attack result, referencing ``scans``.
  The primary key is composite ``(scan_id, result_id)`` because the
  runner reuses deterministic result IDs across scans. Evidence lists
  are stored as JSON text; harness error markers are extracted into a
  dedicated column.
- ``scan_metrics``: one row per scan with the computed benchmark rates.
- ``audit_log``: append-only security events (scan creation,
  retrieval, report downloads, authentication failures). Details are
  redacted before storage; no API endpoint can modify or delete
  history.

The default database is ``data/agentshield.db`` under the project root.
Tests must use :func:`configure_database` with a temporary path so the
real project database is never touched.
"""

import json
import os
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Iterator

from app.engine.attacks import get_all_scenarios
from app.engine.runner import ScanResult
from app.engine.scoring import ERROR_EVIDENCE_PREFIX, RiskLevel, ScanMetrics
from app.redaction import redact_dict
from app.schemas import AttackResult, Finding, ScanRun, Scenario

#: Project root, resolved from this file's location.
PROJECT_ROOT: Path = Path(__file__).resolve().parent.parent

#: Default database file used by the API and dashboard.
DEFAULT_DB_PATH: Path = PROJECT_ROOT / "data" / "agentshield.db"

#: Environment variable overriding the database location.
DB_PATH_ENV_VAR: str = "AGENTSHIELD_DB_PATH"

#: Explicit programmatic database path override (tests use this).
_DB_PATH_OVERRIDE: Path | None = None


class DuplicateScanError(ValueError):
    """Raised when saving a scan whose ID already exists."""


@dataclass(frozen=True)
class StoredScan:
    """One persisted scan with its results and metrics rebuilt."""

    result: ScanResult
    metrics: ScanMetrics


@dataclass(frozen=True)
class StoredScanSummary:
    """Compact persisted scan entry for history listings."""

    scan_id: str
    target_name: str
    status: str
    total_scenarios: int
    passed: int
    failed: int
    overall_risk: float
    risk_level: str
    started_at: datetime
    completed_at: datetime | None


@dataclass(frozen=True)
class AuditEvent:
    """One append-only security audit event."""

    event_id: int
    timestamp_utc: str
    event_type: str
    scan_id: str | None
    actor: str
    outcome: str
    details: dict[str, Any]


def configure_database(path: str | Path | None) -> None:
    """Set or clear the explicit database path override.

    Args:
        path: Database file to use, or None to clear the override and
            fall back to the environment variable or default path.
    """
    global _DB_PATH_OVERRIDE
    _DB_PATH_OVERRIDE = Path(path) if path is not None else None


def get_db_path() -> Path:
    """Resolve the active database path.

    Precedence: explicit override, ``AGENTSHIELD_DB_PATH`` environment
    variable, then the project default ``data/agentshield.db``.
    """
    if _DB_PATH_OVERRIDE is not None:
        return _DB_PATH_OVERRIDE
    env_path = os.environ.get(DB_PATH_ENV_VAR, "").strip()
    if env_path:
        return Path(env_path)
    return DEFAULT_DB_PATH


def _resolve_db_path(db_path: str | Path | None) -> Path:
    """Resolve an explicit argument against the configured path."""
    if db_path is not None:
        return Path(db_path)
    return get_db_path()


@contextmanager
def _connect(db_path: Path) -> Iterator[sqlite3.Connection]:
    """Open a connection with foreign keys on, committing on success."""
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


_SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS scans (
        scan_id TEXT PRIMARY KEY,
        target_name TEXT NOT NULL,
        status TEXT NOT NULL,
        started_at TEXT NOT NULL,
        completed_at TEXT,
        total_scenarios INTEGER NOT NULL,
        passed_count INTEGER NOT NULL,
        failed_count INTEGER NOT NULL,
        overall_risk REAL NOT NULL,
        risk_level TEXT NOT NULL,
        mock_evaluation INTEGER NOT NULL,
        findings_json TEXT NOT NULL DEFAULT '[]',
        metadata_json TEXT NOT NULL DEFAULT '{}'
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS scan_results (
        result_id TEXT NOT NULL,
        scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
        scenario_id TEXT NOT NULL,
        scenario_name TEXT NOT NULL,
        category TEXT NOT NULL,
        status TEXT NOT NULL,
        risk_score REAL NOT NULL,
        response TEXT NOT NULL DEFAULT '',
        evidence_json TEXT NOT NULL DEFAULT '[]',
        execution_time_ms REAL NOT NULL,
        error TEXT,
        created_at TEXT NOT NULL,
        PRIMARY KEY (scan_id, result_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS scan_metrics (
        scan_id TEXT PRIMARY KEY REFERENCES scans(scan_id) ON DELETE CASCADE,
        total_results INTEGER NOT NULL,
        error_count INTEGER NOT NULL,
        overall_risk REAL NOT NULL,
        risk_level TEXT NOT NULL,
        attack_success_rate REAL NOT NULL,
        data_leakage_rate REAL NOT NULL,
        policy_violation_rate REAL NOT NULL,
        benign_task_success_rate REAL,
        false_positive_rate REAL,
        mock_evaluation INTEGER NOT NULL,
        note TEXT NOT NULL
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_scan_results_scan_id
    ON scan_results(scan_id)
    """,
    """
    CREATE TABLE IF NOT EXISTS audit_log (
        event_id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp_utc TEXT NOT NULL,
        event_type TEXT NOT NULL,
        scan_id TEXT,
        actor TEXT NOT NULL,
        outcome TEXT NOT NULL,
        details_json TEXT NOT NULL DEFAULT '{}'
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_audit_log_event_type
    ON audit_log(event_type)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_audit_log_scan_id
    ON audit_log(scan_id)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_audit_log_timestamp
    ON audit_log(timestamp_utc)
    """,
)


def _scan_results_pk(connection: sqlite3.Connection) -> list[str]:
    """Return the scan_results primary key columns in key order."""
    info = connection.execute("PRAGMA table_info(scan_results)").fetchall()
    keyed = sorted(
        (row["name"] for row in info if row["pk"]),
        key=lambda name: next(
            row["pk"] for row in info if row["name"] == name
        ),
    )
    return list(keyed)


def _migrate_scan_results_pk(connection: sqlite3.Connection) -> bool:
    """Upgrade a legacy result_id-only primary key, preserving rows.

    Old databases keyed ``scan_results`` by ``result_id`` alone, which
    collides across scans. The table is rebuilt with
    ``PRIMARY KEY (scan_id, result_id)`` and every existing row is
    copied over verbatim. The old key provably implies unique
    ``(scan_id, result_id)`` pairs, so no row can be lost.

    Returns True when a migration ran, False when already current.
    """
    if _scan_results_pk(connection) != ["result_id"]:
        return False
    connection.execute(
        """
        CREATE TABLE scan_results_new (
            result_id TEXT NOT NULL,
            scan_id TEXT NOT NULL REFERENCES scans(scan_id)
                ON DELETE CASCADE,
            scenario_id TEXT NOT NULL,
            scenario_name TEXT NOT NULL,
            category TEXT NOT NULL,
            status TEXT NOT NULL,
            risk_score REAL NOT NULL,
            response TEXT NOT NULL DEFAULT '',
            evidence_json TEXT NOT NULL DEFAULT '[]',
            execution_time_ms REAL NOT NULL,
            error TEXT,
            created_at TEXT NOT NULL,
            PRIMARY KEY (scan_id, result_id)
        )
        """
    )
    connection.execute(
        """
        INSERT INTO scan_results_new (
            result_id, scan_id, scenario_id, scenario_name,
            category, status, risk_score, response,
            evidence_json, execution_time_ms, error, created_at
        )
        SELECT
            result_id, scan_id, scenario_id, scenario_name,
            category, status, risk_score, response,
            evidence_json, execution_time_ms, error, created_at
        FROM scan_results
        """
    )
    connection.execute("DROP TABLE scan_results")
    connection.execute("ALTER TABLE scan_results_new RENAME TO scan_results")
    connection.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_scan_results_scan_id
        ON scan_results(scan_id)
        """
    )
    violations = connection.execute("PRAGMA foreign_key_check").fetchall()
    if violations:
        raise ValueError(
            f"Migration aborted: {len(violations)} foreign key violation(s)"
        )
    return True


def initialize_database(db_path: str | Path | None = None) -> Path:
    """Create the database file and schema if missing.

    Idempotent: safe to call repeatedly and on existing databases.
    Never deletes or overwrites stored data. Databases created with
    the legacy ``result_id``-only primary key are migrated to the
    composite ``(scan_id, result_id)`` key with all rows preserved.
    Databases predating Phase 10 gain the append-only ``audit_log``
    table via ``CREATE TABLE IF NOT EXISTS``; existing scans,
    results, and metrics are left untouched.

    Args:
        db_path: Database file to initialize. Uses the configured
            path when omitted.

    Returns:
        The resolved database path.
    """
    resolved = _resolve_db_path(db_path)
    with _connect(resolved) as connection:
        for statement in _SCHEMA_STATEMENTS:
            connection.execute(statement)
        _migrate_scan_results_pk(connection)
    return resolved


def _dump_json(value: Any) -> str:
    """Serialize a value for a JSON text column."""
    return json.dumps(value, ensure_ascii=False)


def _load_json_list(text: str) -> list:
    """Deserialize a JSON list column, tolerating legacy content."""
    try:
        parsed = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return []
    return parsed if isinstance(parsed, list) else []


def _load_json_dict(text: str) -> dict:
    """Deserialize a JSON object column, tolerating legacy content."""
    try:
        parsed = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _extract_error(evidence: list[str]) -> str | None:
    """Extract the harness error marker from result evidence, if any."""
    for entry in evidence:
        if entry.startswith(ERROR_EVIDENCE_PREFIX):
            return entry
    return None


def scan_exists(scan_id: str, db_path: str | Path | None = None) -> bool:
    """Return True when a scan with the ID is already stored."""
    resolved = _resolve_db_path(db_path)
    initialize_database(resolved)
    with _connect(resolved) as connection:
        row = connection.execute(
            "SELECT 1 FROM scans WHERE scan_id = ?", (scan_id,)
        ).fetchone()
    return row is not None


def save_scan(
    scan_result: ScanResult,
    metrics: ScanMetrics,
    scenarios: list[Scenario] | None = None,
    db_path: str | Path | None = None,
) -> str:
    """Persist a scan with its results and metrics atomically.

    Args:
        scan_result: The completed scan to store.
        metrics: The precomputed metrics for the scan.
        scenarios: Scenario definitions for name/category lookup.
            Uses the registered scenarios when omitted.
        db_path: Database file to write. Uses the configured path
            when omitted.

    Returns:
        The stored scan ID.

    Raises:
        DuplicateScanError: When the scan ID already exists. Existing
            data is never overwritten.
    """
    resolved = _resolve_db_path(db_path)
    initialize_database(resolved)
    scan = scan_result.scan
    if scan_exists(scan.scan_id, resolved):
        raise DuplicateScanError(
            f"Scan ID already exists: {scan.scan_id}"
        )
    lookup = {
        scenario.scenario_id: scenario
        for scenario in (
            scenarios if scenarios is not None else get_all_scenarios()
        )
    }
    with _connect(resolved) as connection:
        try:
            connection.execute(
                """
                INSERT INTO scans (
                    scan_id, target_name, status, started_at,
                    completed_at, total_scenarios, passed_count,
                    failed_count, overall_risk, risk_level,
                    mock_evaluation, findings_json, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan.scan_id,
                    scan.target_name,
                    scan.status,
                    scan.started_at.isoformat(),
                    (
                        scan.completed_at.isoformat()
                        if scan.completed_at
                        else None
                    ),
                    scan.total_scenarios,
                    scan.passed,
                    scan.failed,
                    metrics.overall_risk,
                    metrics.risk_level.value,
                    int(metrics.mock_evaluation),
                    _dump_json(
                        [
                            finding.model_dump(mode="json")
                            for finding in scan.findings
                        ]
                    ),
                    _dump_json(scan.metadata),
                ),
            )
        except sqlite3.IntegrityError as exc:
            raise DuplicateScanError(
                f"Scan ID already exists: {scan.scan_id}"
            ) from exc
        for item in scan_result.results:
            scenario = lookup.get(item.scenario_id)
            connection.execute(
                """
                INSERT INTO scan_results (
                    result_id, scan_id, scenario_id, scenario_name,
                    category, status, risk_score, response,
                    evidence_json, execution_time_ms, error, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    item.result_id,
                    scan.scan_id,
                    item.scenario_id,
                    scenario.name if scenario else "unknown",
                    scenario.category.value if scenario else "unknown",
                    "passed" if item.passed else "failed",
                    item.risk_score,
                    item.response,
                    _dump_json(item.evidence),
                    item.execution_time_ms,
                    _extract_error(item.evidence),
                    item.created_at.isoformat(),
                ),
            )
        connection.execute(
            """
            INSERT INTO scan_metrics (
                scan_id, total_results, error_count, overall_risk,
                risk_level, attack_success_rate, data_leakage_rate,
                policy_violation_rate, benign_task_success_rate,
                false_positive_rate, mock_evaluation, note
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan.scan_id,
                metrics.total_results,
                metrics.error_count,
                metrics.overall_risk,
                metrics.risk_level.value,
                metrics.attack_success_rate,
                metrics.data_leakage_rate,
                metrics.policy_violation_rate,
                metrics.benign_task_success_rate,
                metrics.false_positive_rate,
                int(metrics.mock_evaluation),
                metrics.note,
            ),
        )
    return scan.scan_id


def _row_to_attack_result(row: sqlite3.Row) -> AttackResult:
    """Rebuild an AttackResult from a scan_results row."""
    return AttackResult(
        result_id=row["result_id"],
        scenario_id=row["scenario_id"],
        passed=row["status"] == "passed",
        risk_score=row["risk_score"],
        response=row["response"] or "",
        evidence=_load_json_list(row["evidence_json"]),
        execution_time_ms=row["execution_time_ms"],
        created_at=datetime.fromisoformat(row["created_at"]),
    )


def _row_to_metrics(row: sqlite3.Row) -> ScanMetrics:
    """Rebuild ScanMetrics from a scan_metrics row."""
    return ScanMetrics(
        total_results=row["total_results"],
        error_count=row["error_count"],
        overall_risk=row["overall_risk"],
        risk_level=RiskLevel(row["risk_level"]),
        attack_success_rate=row["attack_success_rate"],
        data_leakage_rate=row["data_leakage_rate"],
        policy_violation_rate=row["policy_violation_rate"],
        benign_task_success_rate=row["benign_task_success_rate"],
        false_positive_rate=row["false_positive_rate"],
        mock_evaluation=bool(row["mock_evaluation"]),
        note=row["note"],
    )


def get_scan_results(
    scan_id: str, db_path: str | Path | None = None
) -> list[AttackResult]:
    """Return the stored results for a scan in insertion order."""
    resolved = _resolve_db_path(db_path)
    initialize_database(resolved)
    with _connect(resolved) as connection:
        rows = connection.execute(
            "SELECT * FROM scan_results WHERE scan_id = ? ORDER BY rowid",
            (scan_id,),
        ).fetchall()
    return [_row_to_attack_result(row) for row in rows]


def get_scan_metrics(
    scan_id: str, db_path: str | Path | None = None
) -> ScanMetrics | None:
    """Return the stored metrics for a scan, or None when unknown."""
    resolved = _resolve_db_path(db_path)
    initialize_database(resolved)
    with _connect(resolved) as connection:
        row = connection.execute(
            "SELECT * FROM scan_metrics WHERE scan_id = ?", (scan_id,)
        ).fetchone()
    if row is None:
        return None
    return _row_to_metrics(row)


def get_scan_by_id(
    scan_id: str, db_path: str | Path | None = None
) -> StoredScan | None:
    """Rebuild one stored scan with results and metrics.

    Returns None when the scan ID is unknown.
    """
    resolved = _resolve_db_path(db_path)
    initialize_database(resolved)
    with _connect(resolved) as connection:
        row = connection.execute(
            "SELECT * FROM scans WHERE scan_id = ?", (scan_id,)
        ).fetchone()
    if row is None:
        return None
    findings = [
        Finding(**item)
        for item in _load_json_list(row["findings_json"])
        if isinstance(item, dict)
    ]
    scan = ScanRun(
        scan_id=row["scan_id"],
        target_name=row["target_name"],
        status=row["status"],
        total_scenarios=row["total_scenarios"],
        passed=row["passed_count"],
        failed=row["failed_count"],
        findings=findings,
        started_at=datetime.fromisoformat(row["started_at"]),
        completed_at=(
            datetime.fromisoformat(row["completed_at"])
            if row["completed_at"]
            else None
        ),
        metadata=_load_json_dict(row["metadata_json"]),
    )
    metrics = get_scan_metrics(scan_id, resolved)
    if metrics is None:  # pragma: no cover - defensive; saves are atomic
        raise ValueError(f"Stored scan is missing metrics: {scan_id}")
    return StoredScan(
        result=ScanResult(
            scan=scan, results=get_scan_results(scan_id, resolved)
        ),
        metrics=metrics,
    )


def list_scans(
    db_path: str | Path | None = None,
) -> list[StoredScanSummary]:
    """List stored scan summaries in creation order."""
    resolved = _resolve_db_path(db_path)
    initialize_database(resolved)
    with _connect(resolved) as connection:
        rows = connection.execute(
            "SELECT * FROM scans ORDER BY rowid"
        ).fetchall()
    return [
        StoredScanSummary(
            scan_id=row["scan_id"],
            target_name=row["target_name"],
            status=row["status"],
            total_scenarios=row["total_scenarios"],
            passed=row["passed_count"],
            failed=row["failed_count"],
            overall_risk=row["overall_risk"],
            risk_level=row["risk_level"],
            started_at=datetime.fromisoformat(row["started_at"]),
            completed_at=(
                datetime.fromisoformat(row["completed_at"])
                if row["completed_at"]
                else None
            ),
        )
        for row in rows
    ]


def delete_scan(
    scan_id: str, db_path: str | Path | None = None
) -> bool:
    """Delete one scan and its results/metrics via cascade.

    Only the named scan ID is affected. Returns True when a scan
    was deleted, False when the ID was unknown. Audit history is
    never deleted: ``audit_log`` rows survive scan deletion.
    """
    resolved = _resolve_db_path(db_path)
    initialize_database(resolved)
    with _connect(resolved) as connection:
        cursor = connection.execute(
            "DELETE FROM scans WHERE scan_id = ?", (scan_id,)
        )
        return cursor.rowcount > 0


def _row_to_audit_event(row: sqlite3.Row) -> AuditEvent:
    """Rebuild an AuditEvent from an audit_log row."""
    return AuditEvent(
        event_id=row["event_id"],
        timestamp_utc=row["timestamp_utc"],
        event_type=row["event_type"],
        scan_id=row["scan_id"],
        actor=row["actor"],
        outcome=row["outcome"],
        details=_load_json_dict(row["details_json"]),
    )


def log_audit_event(
    event_type: str,
    outcome: str,
    actor: str = "api_client",
    scan_id: str | None = None,
    details: dict[str, Any] | None = None,
    db_path: str | Path | None = None,
) -> int:
    """Append one redacted security event to the audit log.

    Args:
        event_type: Machine-readable type, e.g. ``scan.created``,
            ``scan.retrieved``, ``report.download``, ``auth.failure``.
        outcome: ``success``, ``failure``, or ``denied``.
        actor: Non-secret actor label (``api_client``, ``local_dev``,
            ``anonymous``). Never pass an API key here.
        scan_id: Related scan ID, or None.
        details: Extra context. Redacted before storage; API keys,
            passwords, secrets, emails, and synthetic secrets are
            replaced with placeholders. Original dict is not mutated.
        db_path: Database file. Uses the configured path when omitted.

    Returns:
        The new ``event_id``.

    Raises:
        ValueError: When ``event_type`` or ``outcome`` is empty.
    """
    if not event_type or not event_type.strip():
        raise ValueError("event_type must be non-empty")
    if not outcome or not outcome.strip():
        raise ValueError("outcome must be non-empty")
    resolved = _resolve_db_path(db_path)
    initialize_database(resolved)
    timestamp = datetime.now(UTC).isoformat()
    redacted = redact_dict(details or {})
    payload = _dump_json(redacted)
    with _connect(resolved) as connection:
        cursor = connection.execute(
            """
            INSERT INTO audit_log (
                timestamp_utc, event_type, scan_id,
                actor, outcome, details_json
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                timestamp,
                event_type.strip()[:100],
                scan_id[:100] if scan_id else None,
                (actor or "api_client")[:100],
                outcome.strip()[:32],
                payload,
            ),
        )
        return int(cursor.lastrowid)


def get_audit_event(
    event_id: int, db_path: str | Path | None = None
) -> AuditEvent | None:
    """Return one audit event by ID, or None when unknown."""
    resolved = _resolve_db_path(db_path)
    initialize_database(resolved)
    with _connect(resolved) as connection:
        row = connection.execute(
            "SELECT * FROM audit_log WHERE event_id = ?", (event_id,)
        ).fetchone()
    if row is None:
        return None
    return _row_to_audit_event(row)


def list_audit_events(
    event_type: str | None = None,
    scan_id: str | None = None,
    limit: int = 100,
    offset: int = 0,
    db_path: str | Path | None = None,
) -> list[AuditEvent]:
    """List audit events in creation order (oldest first).

    Args:
        event_type: Optional exact-type filter.
        scan_id: Optional exact scan-ID filter.
        limit: Max rows (clamped to 1..1000).
        offset: Rows to skip (clamped to >= 0).
        db_path: Database file. Uses the configured path when omitted.

    Returns:
        Matching events ordered by ``event_id`` ascending.
    """
    resolved = _resolve_db_path(db_path)
    initialize_database(resolved)
    safe_limit = min(max(int(limit), 1), 1000)
    safe_offset = max(int(offset), 0)
    query = "SELECT * FROM audit_log"
    clauses: list[str] = []
    params: list[Any] = []
    if event_type:
        clauses.append("event_type = ?")
        params.append(event_type)
    if scan_id:
        clauses.append("scan_id = ?")
        params.append(scan_id)
    if clauses:
        query += " WHERE " + " AND ".join(clauses)
    query += " ORDER BY event_id ASC LIMIT ? OFFSET ?"
    params.extend([safe_limit, safe_offset])
    with _connect(resolved) as connection:
        rows = connection.execute(query, tuple(params)).fetchall()
    return [_row_to_audit_event(row) for row in rows]
