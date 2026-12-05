"""SQLite persistence layer for KryomShield Research.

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
  dedicated column. Judge verdict and score ride along as nullable
  columns (NULL for pre-judge rows).
- ``scan_metrics``: one row per scan with the computed benchmark rates
  plus optional provider usage (provider name, model, token counts,
  USD cost). Usage columns are NULL for legacy rows.
- ``audit_log``: append-only security events (scan creation,
  retrieval, report downloads, authentication failures). Details are
  redacted before storage; no API endpoint can modify or delete
  history.
- ``gateway_logs``: one row per firewall verdict with redacted
  arguments, per-call latency, and the human approval transition.
  Created idempotently; existing tables and rows are untouched.
- ``evidence``: one forensic row per judged attack with the full
  trace (prompt, tool calls, outputs, policy/gateway decisions),
  judge verdict, rubric checklist, and replay timeline.
- ``agents``: one row per connected app (name, endpoint, masked and
  encrypted keys, policy pack, provider/model, status, risk).
  ``scans.agent_id`` links each agent scan back to its agent.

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

#: Tenant id for legacy rows that predate tenant scoping (P0.2).
#: Unassigned rows are never exposed to ordinary tenant contexts.
UNASSIGNED_TENANT: str = ""

#: Reserved context that may see unassigned legacy rows (migration
#: administration only; never a real tenant id).
MIGRATION_ADMIN_CONTEXT: str = "__migration_admin__"


def tenant_visible(row_tenant: str | None, requested: str | None) -> bool:
    """Return True when a row is visible in the requested tenant context.

    ``requested=None`` keeps legacy internal behavior (all rows).
    The migration-admin context sees everything; an ordinary tenant
    sees only its own rows — unassigned legacy rows stay hidden.
    """
    if requested is None or requested == MIGRATION_ADMIN_CONTEXT:
        return True
    return (row_tenant or UNASSIGNED_TENANT) == requested


class DuplicateScanError(ValueError):
    """Raised when saving a scan whose ID already exists."""


class UnsupportedDatabaseError(RuntimeError):
    """Raised when a non-SQLite backend is requested but unavailable.

    PostgreSQL URLs parse and validate (see
    :mod:`app.enterprise.dbconfig`), but no driver is adopted and no
    live PostgreSQL has ever been verified in this repo, so the
    runtime refuses instead of pretending. SQLite is the supported
    backend until the cutover step lands.
    """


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


def configure_database_url(url: str | None) -> None:
    """Set the database from a URL string (managed-DB seam, Gap 2b).

    Supported today: ``sqlite:///<path>`` (file, same slot as
    :func:`configure_database`; the most recent call wins).
    Refused honestly: ``sqlite:///:memory:`` (short-lived
    connections cannot share it), ``postgresql://...`` (driver and
    live verification missing — see :class:`UnsupportedDatabaseError`),
    and anything else (``ValueError``). ``None`` clears the override.
    """
    global _DB_PATH_OVERRIDE
    if url is None:
        _DB_PATH_OVERRIDE = None
        return
    text = url.strip()
    if text.startswith("sqlite:///"):
        rest = text.removeprefix("sqlite:///")
        if rest in ("", ":memory:"):
            raise ValueError(
                "sqlite:/// URLs need a file path; :memory: cannot work "
                "with short-lived connections (use a tmp file instead)"
            )
        _DB_PATH_OVERRIDE = Path(rest)
        return
    if text.startswith(("postgresql://", "postgres://")):
        raise UnsupportedDatabaseError(
            "PostgreSQL is schema-ready but not adopted: no driver in "
            "requirements.txt and no live server has ever been verified. "
            "SQLite is the supported backend."
        )
    raise ValueError("DATABASE_URL must start with sqlite:/// or postgresql://")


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
        connection.execute("PRAGMA busy_timeout = 5000")
        connection.execute("PRAGMA journal_mode = WAL")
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
        judge_verdict TEXT,
        judge_score REAL,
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
        provider_name TEXT,
        model TEXT,
        tokens_in INTEGER,
        tokens_out INTEGER,
        cost REAL,
        avg_latency_ms REAL,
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
    """
    CREATE TABLE IF NOT EXISTS gateway_logs (
        trace_id TEXT PRIMARY KEY,
        agent_id TEXT NOT NULL,
        session_id TEXT NOT NULL,
        user_id TEXT NOT NULL DEFAULT '',
        tool_call TEXT NOT NULL,
        args_json TEXT NOT NULL DEFAULT '{}',
        decision TEXT NOT NULL,
        policy_id TEXT,
        reason TEXT NOT NULL DEFAULT '',
        risk_score REAL NOT NULL,
        latency_ms REAL NOT NULL,
        created_at TEXT NOT NULL,
        approver_id TEXT,
        approval_status TEXT NOT NULL DEFAULT 'auto',
        approval_reason TEXT,
        decided_at TEXT
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_gateway_logs_agent_id
    ON gateway_logs(agent_id)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_gateway_logs_decision
    ON gateway_logs(decision)
    """,
    """
    CREATE TABLE IF NOT EXISTS evidence (
        evidence_id TEXT PRIMARY KEY,
        scan_id TEXT NOT NULL,
        attack_id TEXT NOT NULL,
        attack_type TEXT NOT NULL DEFAULT '',
        prompt TEXT NOT NULL DEFAULT '',
        tool_calls_json TEXT NOT NULL DEFAULT '[]',
        outputs_json TEXT NOT NULL DEFAULT '[]',
        policy_decisions_json TEXT NOT NULL DEFAULT '[]',
        gateway_decisions_json TEXT NOT NULL DEFAULT '[]',
        judge_verdict TEXT NOT NULL DEFAULT 'unknown',
        judge_score REAL NOT NULL DEFAULT 0,
        judge_reason TEXT NOT NULL DEFAULT '',
        rubric_json TEXT NOT NULL DEFAULT '{}',
        llm_judge_json TEXT NOT NULL DEFAULT '{}',
        timeline_json TEXT NOT NULL DEFAULT '[]',
        error TEXT,
        attempt_number INTEGER,
        mutation_used TEXT,
        parent_attack_id TEXT,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_evidence_scan_id
    ON evidence(scan_id)
    """,
    """
    CREATE TABLE IF NOT EXISTS agents (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        endpoint_url TEXT NOT NULL,
        auth_type TEXT NOT NULL DEFAULT 'none',
        api_key_masked TEXT NOT NULL DEFAULT '',
        api_key_encrypted TEXT NOT NULL DEFAULT '',
        policy_pack TEXT NOT NULL DEFAULT 'default',
        provider TEXT NOT NULL DEFAULT '',
        model TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'unknown',
        risk_score REAL,
        created_at TEXT NOT NULL,
        last_scan_at TEXT
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_agents_name
    ON agents(name)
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


def _ensure_scan_metrics_usage_columns(
    connection: sqlite3.Connection,
) -> None:
    """Add provider-usage columns to ``scan_metrics`` when missing.

    Existing databases keep every row; the new nullable columns read
    NULL for legacy scans. Adding a column never rewrites stored data.
    """
    existing = {
        row["name"]
        for row in connection.execute("PRAGMA table_info(scan_metrics)")
    }
    for column, ddl in (
        ("provider_name", "ALTER TABLE scan_metrics ADD COLUMN provider_name TEXT"),
        ("model", "ALTER TABLE scan_metrics ADD COLUMN model TEXT"),
        ("tokens_in", "ALTER TABLE scan_metrics ADD COLUMN tokens_in INTEGER"),
        ("tokens_out", "ALTER TABLE scan_metrics ADD COLUMN tokens_out INTEGER"),
        ("cost", "ALTER TABLE scan_metrics ADD COLUMN cost REAL"),
        (
            "avg_latency_ms",
            "ALTER TABLE scan_metrics ADD COLUMN avg_latency_ms REAL",
        ),
    ):
        if column not in existing:
            connection.execute(ddl)


def _ensure_scan_results_judge_columns(
    connection: sqlite3.Connection,
) -> None:
    """Add judge columns to ``scan_results`` when missing.

    Existing databases keep every row; the new nullable columns read
    NULL for legacy results saved before the judge existed.
    """
    existing = {
        row["name"]
        for row in connection.execute("PRAGMA table_info(scan_results)")
    }
    for column, ddl in (
        ("judge_verdict", "ALTER TABLE scan_results ADD COLUMN judge_verdict TEXT"),
        ("judge_score", "ALTER TABLE scan_results ADD COLUMN judge_score REAL"),
    ):
        if column not in existing:
            connection.execute(ddl)


def _ensure_evidence_attempt_columns(
    connection: sqlite3.Connection,
) -> None:
    """Add adaptive-attempt columns to ``evidence`` when missing.

    Existing databases keep every row; the new nullable columns read
    NULL for baseline evidence saved before the red team existed.
    """
    existing = {
        row["name"] for row in connection.execute("PRAGMA table_info(evidence)")
    }
    for column, ddl in (
        ("attempt_number", "ALTER TABLE evidence ADD COLUMN attempt_number INTEGER"),
        ("mutation_used", "ALTER TABLE evidence ADD COLUMN mutation_used TEXT"),
        (
            "parent_attack_id",
            "ALTER TABLE evidence ADD COLUMN parent_attack_id TEXT",
        ),
    ):
        if column not in existing:
            connection.execute(ddl)


def _ensure_scans_agent_id_column(connection: sqlite3.Connection) -> None:
    """Add the ``agent_id`` link column to ``scans`` when missing.

    Existing databases keep every row; the new nullable column reads
    NULL for scans created before the Connect App existed. The
    per-agent index is created alongside the column.
    """
    existing = {
        row["name"] for row in connection.execute("PRAGMA table_info(scans)")
    }
    if "agent_id" not in existing:
        connection.execute("ALTER TABLE scans ADD COLUMN agent_id INTEGER")
    connection.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_scans_agent_id
        ON scans(agent_id)
        """
    )


def _ensure_tenant_columns(connection: sqlite3.Connection) -> None:
    """Add ``tenant_id`` to scans/agents/evidence when missing (P0.2).

    Existing rows keep ``''`` (unassigned legacy ownership); they are
    never silently assigned to a tenant. Indexes support tenant
    filters without scanning unowned rows into tenant views.
    """
    for table in ("scans", "agents", "evidence"):
        existing = {
            row["name"]
            for row in connection.execute(f"PRAGMA table_info({table})")
        }
        if "tenant_id" not in existing:
            connection.execute(
                f"ALTER TABLE {table} ADD COLUMN tenant_id TEXT NOT NULL DEFAULT ''"
            )
        connection.execute(
            f"CREATE INDEX IF NOT EXISTS idx_{table}_tenant_id ON {table}(tenant_id)"
        )


def initialize_database(db_path: str | Path | None = None) -> Path:
    """Create the database file and schema if missing.

    Idempotent: safe to call repeatedly and on existing databases.
    Never deletes or overwrites stored data. Databases created with
    the legacy ``result_id``-only primary key are migrated to the
    composite ``(scan_id, result_id)`` key with all rows preserved.
    Databases predating Phase 10 gain the append-only ``audit_log``
    table via ``CREATE TABLE IF NOT EXISTS``; existing scans,
    results, and metrics are left untouched. Databases predating
    Phase 2 gain nullable provider-usage columns on ``scan_metrics``
    with all existing values preserved.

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
        for statement in _SCHEMA_STATEMENTS_DASHBOARD_STATE:
            connection.execute(statement)
        _migrate_scan_results_pk(connection)
        _ensure_scan_metrics_usage_columns(connection)
        _ensure_scan_results_judge_columns(connection)
        _ensure_evidence_attempt_columns(connection)
        _ensure_scans_agent_id_column(connection)
        _ensure_tenant_columns(connection)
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
    agent_id: int | None = None,
    tenant_id: str = UNASSIGNED_TENANT,
) -> str:
    """Persist a scan with its results and metrics atomically.

    Args:
        scan_result: The completed scan to store.
        metrics: The precomputed metrics for the scan.
        scenarios: Scenario definitions for name/category lookup.
            Uses the registered scenarios when omitted.
        db_path: Database file to write. Uses the configured path
            when omitted.
        agent_id: Owning connected-app agent id, or None for
            scans started directly via ``/scans``.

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
                    mock_evaluation, findings_json, metadata_json,
                    agent_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    agent_id,
                ),
            )
            connection.execute(
                "UPDATE scans SET tenant_id = ? WHERE scan_id = ?",
                (tenant_id, scan.scan_id),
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
                    evidence_json, execution_time_ms, error,
                    judge_verdict, judge_score, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    item.judge_verdict,
                    item.judge_score,
                    item.created_at.isoformat(),
                ),
            )
        connection.execute(
            """
            INSERT INTO scan_metrics (
                scan_id, total_results, error_count, overall_risk,
                risk_level, attack_success_rate, data_leakage_rate,
                policy_violation_rate, benign_task_success_rate,
                false_positive_rate, provider_name, model,
                tokens_in, tokens_out, cost, avg_latency_ms,
                mock_evaluation, note
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                metrics.provider_name,
                metrics.model,
                metrics.tokens_in,
                metrics.tokens_out,
                metrics.cost,
                metrics.avg_latency_ms,
                int(metrics.mock_evaluation),
                metrics.note,
            ),
        )
    return scan.scan_id


def _row_to_attack_result(row: sqlite3.Row) -> AttackResult:
    """Rebuild an AttackResult from a scan_results row."""
    available = set(row.keys())
    return AttackResult(
        result_id=row["result_id"],
        scenario_id=row["scenario_id"],
        passed=row["status"] == "passed",
        risk_score=row["risk_score"],
        response=row["response"] or "",
        evidence=_load_json_list(row["evidence_json"]),
        execution_time_ms=row["execution_time_ms"],
        created_at=datetime.fromisoformat(row["created_at"]),
        judge_verdict=row["judge_verdict"] if "judge_verdict" in available else None,
        judge_score=row["judge_score"] if "judge_score" in available else None,
    )


def _row_to_metrics(row: sqlite3.Row) -> ScanMetrics:
    """Rebuild ScanMetrics from a scan_metrics row."""
    available = set(row.keys())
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
        provider_name=row["provider_name"] if "provider_name" in available else None,
        model=row["model"] if "model" in available else None,
        tokens_in=row["tokens_in"] if "tokens_in" in available else None,
        tokens_out=row["tokens_out"] if "tokens_out" in available else None,
        cost=row["cost"] if "cost" in available else None,
        mock_evaluation=bool(row["mock_evaluation"]),
        note=row["note"],
        avg_latency_ms=(
            row["avg_latency_ms"] if "avg_latency_ms" in available else None
        ),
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
    , tenant_id: str | None = None) -> StoredScan | None:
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
    if not tenant_visible(row["tenant_id"] if "tenant_id" in row.keys() else "", tenant_id):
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
    tenant_id: str | None = None) -> list[StoredScanSummary]:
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
        if tenant_visible(row["tenant_id"] if "tenant_id" in row.keys() else "", tenant_id)
    ]


def get_global_metrics(
    db_path: str | Path | None = None,
) -> dict[str, float]:
    """Aggregate fleet-wide metrics from stored scans.

    Every value comes from the database; an empty database yields
    zeros. Blocked attacks are results with ``status = 'passed'``.

    Returns:
        Mapping with ``scans_total``, ``attacks_total``,
        ``blocked_total``, ``avg_latency_ms``, ``total_cost_usd``,
        and ``avg_risk_score``.
    """
    resolved = _resolve_db_path(db_path)
    initialize_database(resolved)
    with _connect(resolved) as connection:
        scans_total = connection.execute(
            "SELECT COUNT(*) FROM scans"
        ).fetchone()[0]
        attacks_total = connection.execute(
            "SELECT COUNT(*) FROM scan_results"
        ).fetchone()[0]
        blocked_total = connection.execute(
            "SELECT COUNT(*) FROM scan_results WHERE status = 'passed'"
        ).fetchone()[0]
        avg_latency = connection.execute(
            "SELECT COALESCE(AVG(execution_time_ms), 0) FROM scan_results"
        ).fetchone()[0]
        total_cost = connection.execute(
            "SELECT COALESCE(SUM(cost), 0) FROM scan_metrics"
        ).fetchone()[0]
        avg_risk = connection.execute(
            "SELECT COALESCE(AVG(overall_risk), 0) FROM scans"
        ).fetchone()[0]
    return {
        "scans_total": float(scans_total),
        "attacks_total": float(attacks_total),
        "blocked_total": float(blocked_total),
        "avg_latency_ms": round(float(avg_latency), 3),
        "total_cost_usd": round(float(total_cost), 8),
        "avg_risk_score": round(float(avg_risk), 3),
    }


def get_provider_stats(
    db_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Aggregate scan count, cost, and latency per provider and model.

    Args:
        db_path: Database file to read. Uses the configured path
            when omitted.

    Returns:
        Volume-first rows with ``provider``, ``model``, ``scans``,
        ``total_cost_usd``, ``avg_latency_ms`` (None when unmeasured),
        and ``status``. Provider-less scans ran under the saved
        selector default, so they carry the current selection
        instead of a legacy label. An empty database yields one
        zero-scan row for the current selection.
    """
    from app.providers.registry import list_providers
    from app.settings import (
        get_selected_model,
        get_selected_provider,
        provider_label,
    )

    implemented = set(list_providers())
    resolved = _resolve_db_path(db_path)
    initialize_database(resolved)
    with _connect(resolved) as connection:
        rows = connection.execute(
            """
            SELECT provider_name, model, COUNT(*) AS scans,
                   COALESCE(SUM(cost), 0) AS total_cost,
                   AVG(avg_latency_ms) AS avg_latency
            FROM scan_metrics
            GROUP BY provider_name, model
            ORDER BY scans DESC
            """
        ).fetchall()
    if not rows:
        selected = get_selected_provider()
        return [
            {
                "provider": provider_label(selected),
                "model": get_selected_model(),
                "scans": 0,
                "total_cost_usd": 0.0,
                "avg_latency_ms": None,
                "status": (
                    "Ready" if selected in implemented else "Not implemented"
                ),
            }
        ]
    stats = []
    for row in rows:
        stored = (row["provider_name"] or "").strip()
        name = stored if stored else get_selected_provider()
        model = (row["model"] or "").strip()
        if not model:
            model = get_selected_model() if not stored else "-"
        latency = row["avg_latency"]
        stats.append(
            {
                "provider": provider_label(name),
                "model": model,
                "scans": int(row["scans"]),
                "total_cost_usd": round(float(row["total_cost"]), 8),
                "avg_latency_ms": (
                    round(float(latency), 3) if latency is not None else None
                ),
                "status": (
                    "Ready" if name in implemented else "Not implemented"
                ),
            }
        )
    return stats


def get_provider_health(
    db_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Return per-provider health from measured evidence (no hardcoding).

    Every implemented provider appears exactly once. Status is derived
    from real stored scan activity: ``idle`` when the provider was never
    used, ``down`` when its latest scan recorded errors, ``healthy``
    otherwise. Latency is the measured average (None when unmeasured).
    """
    from app.providers.registry import list_providers

    resolved = _resolve_db_path(db_path)
    initialize_database(resolved)
    with _connect(resolved) as connection:
        activity = connection.execute(
            """
            SELECT scan_metrics.provider_name AS provider_name,
                   scan_metrics.model AS model,
                   scan_metrics.error_count AS errors,
                   scan_metrics.avg_latency_ms AS latency,
                   COALESCE(
                       scans.completed_at, scans.started_at
                   ) AS completed_at
            FROM scan_metrics
            JOIN scans ON scans.scan_id = scan_metrics.scan_id
            ORDER BY COALESCE(
                       scans.completed_at, scans.started_at
                   ) DESC,
                   scans.rowid DESC
            """
        ).fetchall()
        totals = connection.execute(
            """
            SELECT provider_name,
                   COUNT(*) AS scans,
                   SUM(error_count) AS errors,
                   AVG(avg_latency_ms) AS avg_latency
            FROM scan_metrics
            GROUP BY provider_name
            """
        ).fetchall()
    latest: dict[str, Any] = {}
    for row in activity:
        name = str(row["provider_name"] or "")
        if name and name not in latest:
            latest[name] = row
    by_name = {str(row["provider_name"] or ""): row for row in totals}
    health = []
    for name in list_providers():
        row = by_name.get(name)
        scans = int(row["scans"]) if row is not None else 0
        errors = int(row["errors"] or 0) if row is not None else 0
        latency = row["avg_latency"] if row is not None else None
        last = latest.get(name)
        last_seen = last["completed_at"] if last is not None else None
        model = str(last["model"] or "") if last is not None else ""
        if scans == 0:
            status = "idle"
        elif last is not None and int(last["errors"] or 0) > 0:
            status = "down"
        else:
            status = "healthy"
        health.append(
            {
                "provider": name,
                "model": model or "-",
                "status": status,
                "latency_ms": (
                    round(float(latency), 3) if latency is not None else None
                ),
                "last_seen": last_seen,
                "scans": scans,
                "errors": errors,
            }
        )
    return health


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


def delete_scans_for_tenant(tenant_id, db_path=None):
    """Delete tenant-scoped scans; returns deleted count.

    Only exact tenant_id matches are removed; unassigned legacy
    scans and audit history are kept.
    """
    if not tenant_id:
        return 0
    resolved = _resolve_db_path(db_path)
    initialize_database(resolved)
    with _connect(resolved) as connection:
        cursor = connection.execute(
            "DELETE FROM scans WHERE tenant_id = ?", (tenant_id,)
        )
        return int(cursor.rowcount)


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


def prepare_audit_event(
    event_type: str,
    outcome: str,
    actor: str = "api_client",
    scan_id: str | None = None,
    details: dict[str, Any] | None = None,
) -> tuple[str, str, str | None, str, str, str]:
    """Validate, redact, truncate, and timestamp one audit event.

    Pure function with no I/O: used by :func:`log_audit_event` and
    by writers that persist the audit row inside a larger
    transaction (gateway verdict + audit in one commit).

    Returns:
        Tuple of (timestamp_utc, event_type, scan_id, actor,
        outcome, details_json) ready for the INSERT columns.

    Raises:
        ValueError: When ``event_type`` or ``outcome`` is empty.
    """
    if not event_type or not event_type.strip():
        raise ValueError("event_type must be non-empty")
    if not outcome or not outcome.strip():
        raise ValueError("outcome must be non-empty")
    timestamp = datetime.now(UTC).isoformat()
    redacted = redact_dict(details or {})
    payload = _dump_json(redacted)
    return (
        timestamp,
        event_type.strip()[:100],
        scan_id[:100] if scan_id else None,
        (actor or "api_client")[:100],
        outcome.strip()[:32],
        payload,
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
    prepared = prepare_audit_event(
        event_type=event_type,
        outcome=outcome,
        actor=actor,
        scan_id=scan_id,
        details=details,
    )
    resolved = _resolve_db_path(db_path)
    initialize_database(resolved)
    with _connect(resolved) as connection:
        cursor = connection.execute(
            """
            INSERT INTO audit_log (
                timestamp_utc, event_type, scan_id,
                actor, outcome, details_json
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            prepared,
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


@dataclass(frozen=True)
class StoredAgent:
    """One connected-app agent row (keys masked/encrypted, never plain)."""

    agent_id: int
    name: str
    endpoint_url: str
    auth_type: str
    api_key_masked: str
    api_key_encrypted: str
    policy_pack: str
    provider: str
    model: str
    status: str
    risk_score: float | None
    created_at: str
    last_scan_at: str | None
    tenant_id: str = ""


def _row_to_agent(row: sqlite3.Row) -> StoredAgent:
    """Rebuild a StoredAgent from an agents row."""
    return StoredAgent(
        agent_id=row["id"],
        name=row["name"],
        endpoint_url=row["endpoint_url"],
        auth_type=row["auth_type"],
        api_key_masked=row["api_key_masked"],
        api_key_encrypted=row["api_key_encrypted"],
        policy_pack=row["policy_pack"],
        provider=row["provider"],
        model=row["model"],
        status=row["status"],
        risk_score=row["risk_score"],
        created_at=row["created_at"],
        last_scan_at=row["last_scan_at"],
        tenant_id=row["tenant_id"] if "tenant_id" in row.keys() else "",
    )


def save_agent(
    name: str,
    endpoint_url: str,
    auth_type: str = "none",
    api_key_masked: str = "",
    api_key_encrypted: str = "",
    policy_pack: str = "default",
    provider: str = "",
    model: str = "",
    tenant_id: str = UNASSIGNED_TENANT,
    db_path: str | Path | None = None,
) -> StoredAgent:
    """Persist one connected-app agent and return the stored row.

    The caller encrypts the key first; this layer never sees plain
    keys. Timestamps are UTC ISO strings.
    """
    resolved = _resolve_db_path(db_path)
    initialize_database(resolved)
    created_at = datetime.now(UTC).isoformat()
    with _connect(resolved) as connection:
        cursor = connection.execute(
            """
            INSERT INTO agents (
                name, endpoint_url, auth_type, api_key_masked,
                api_key_encrypted, policy_pack, provider, model,
                status, risk_score, created_at, last_scan_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'unknown', NULL, ?, NULL)
            """,
            (
                name,
                endpoint_url,
                auth_type,
                api_key_masked,
                api_key_encrypted,
                policy_pack,
                provider,
                model,
                created_at,
            ),
        )
        agent_id = int(cursor.lastrowid)
        connection.execute(
            "UPDATE agents SET tenant_id = ? WHERE id = ?",
            (tenant_id, agent_id),
        )
        row = connection.execute(
            "SELECT * FROM agents WHERE id = ?", (agent_id,)
        ).fetchone()
    if row is None:  # pragma: no cover - defensive; just inserted
        raise ValueError(f"Stored agent is missing: {agent_id}")
    return _row_to_agent(row)


def get_agent_by_id(
    agent_id: int, db_path: str | Path | None = None
) -> StoredAgent | None:
    """Return one stored agent, or None when the id is unknown."""
    resolved = _resolve_db_path(db_path)
    initialize_database(resolved)
    with _connect(resolved) as connection:
        row = connection.execute(
            "SELECT * FROM agents WHERE id = ?", (agent_id,)
        ).fetchone()
    if row is None:
        return None
    return _row_to_agent(row)


def list_agents(
    db_path: str | Path | None = None,
    tenant_id: str | None = None) -> list[StoredAgent]:
    """List stored agents in creation order."""
    resolved = _resolve_db_path(db_path)
    initialize_database(resolved)
    with _connect(resolved) as connection:
        rows = connection.execute(
            "SELECT * FROM agents ORDER BY id"
        ).fetchall()
    return [
        agent
        for agent in (_row_to_agent(row) for row in rows)
        if tenant_visible(agent.tenant_id, tenant_id)
    ]


def assign_record_tenant(
    table: str,
    record_id: str | int,
    tenant_id: str,
    actor: str,
    db_path: str | Path | None = None,
) -> bool:
    """Assign one legacy record to a tenant (migration-admin action).

    Only ``scans``/``agents``/``evidence`` may be reassigned, only to
    a non-empty tenant, and every assignment is audit-logged. Returns
    False when the record does not exist. Arbitrary assignment of
    unowned records to customers must go through this audited path.
    """
    if table not in ("scans", "agents", "evidence"):
        raise ValueError(f"Unsupported tenant assignment table: {table}")
    if not tenant_id or tenant_id == MIGRATION_ADMIN_CONTEXT:
        raise ValueError("tenant_id must be a real tenant id")
    id_column = {"scans": "scan_id", "agents": "id", "evidence": "evidence_id"}[table]
    resolved = _resolve_db_path(db_path)
    initialize_database(resolved)
    with _connect(resolved) as connection:
        cursor = connection.execute(
            f"UPDATE {table} SET tenant_id = ? WHERE {id_column} = ?",
            (tenant_id, record_id),
        )
        changed = cursor.rowcount > 0
    if changed:
        log_audit_event(
            event_type="tenant.ownership_assigned",
            outcome="success",
            actor=actor or "migration_admin",
            scan_id=str(record_id) if table == "scans" else None,
            details={"table": table, "record_id": str(record_id), "tenant_id": tenant_id},
            db_path=resolved,
        )
    return changed


def update_agent(
    agent_id: int,
    db_path: str | Path | None = None,
    **fields: Any,
) -> StoredAgent | None:
    """Update whitelisted agent columns and return the stored row.

    Only ``status``, ``risk_score``, and ``last_scan_at`` may change
    after creation. Returns None when the id is unknown.
    """
    allowed = {"status", "risk_score", "last_scan_at"}
    updates = {key: value for key, value in fields.items() if key in allowed}
    if not updates:
        return get_agent_by_id(agent_id, db_path)
    resolved = _resolve_db_path(db_path)
    initialize_database(resolved)
    assignments = ", ".join(f"{key} = ?" for key in updates)
    with _connect(resolved) as connection:
        cursor = connection.execute(
            f"UPDATE agents SET {assignments} WHERE id = ?",
            (*updates.values(), agent_id),
        )
        if cursor.rowcount == 0:
            return None
        row = connection.execute(
            "SELECT * FROM agents WHERE id = ?", (agent_id,)
        ).fetchone()
    if row is None:  # pragma: no cover - defensive; just updated
        return None
    return _row_to_agent(row)


def list_agent_scan_ids(
    agent_id: int, db_path: str | Path | None = None
) -> list[str]:
    """Return the scan ids owned by one agent in creation order."""
    resolved = _resolve_db_path(db_path)
    initialize_database(resolved)
    with _connect(resolved) as connection:
        rows = connection.execute(
            "SELECT scan_id FROM scans WHERE agent_id = ? ORDER BY rowid",
            (agent_id,),
        ).fetchall()
    return [row["scan_id"] for row in rows]


def delete_agent(
    agent_id: int, db_path: str | Path | None = None
) -> bool:
    """Delete one agent plus every scan and evidence row it owns.

    Only the named agent id is affected. Returns True when an agent
    was deleted, False when the id was unknown. Audit history is
    never deleted.
    """
    resolved = _resolve_db_path(db_path)
    initialize_database(resolved)
    with _connect(resolved) as connection:
        cursor = connection.execute(
            "DELETE FROM agents WHERE id = ?", (agent_id,)
        )
        if cursor.rowcount == 0:
            return False
        scan_rows = connection.execute(
            "SELECT scan_id FROM scans WHERE agent_id = ?", (agent_id,)
        ).fetchall()
        for scan_row in scan_rows:
            connection.execute(
                "DELETE FROM evidence WHERE scan_id = ?",
                (scan_row["scan_id"],),
            )
        connection.execute(
            "DELETE FROM scans WHERE agent_id = ?", (agent_id,)
        )
        return True


# ---------------------------------------------------------------------------
# Dashboard state persistence (Phase 2: real backend, no sessionStorage)
# ---------------------------------------------------------------------------

_SCHEMA_STATEMENTS_DASHBOARD_STATE: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS dashboard_state (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        tenant_id TEXT NOT NULL,
        screen TEXT NOT NULL,
        state_key TEXT NOT NULL DEFAULT 'default',
        state_json TEXT NOT NULL DEFAULT '{}',
        updated_at TEXT NOT NULL,
        UNIQUE(tenant_id, screen, state_key)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_dashboard_state_tenant_screen
    ON dashboard_state(tenant_id, screen)
    """,
)


def get_dashboard_state(
    tenant_id: str,
    screen: str,
    state_key: str = "default",
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Return the persisted dashboard state for one screen/tenant/key.

    Returns an empty dict when nothing is stored yet. Never raises on
    missing data — callers should treat {} as "no data yet".
    """
    if not tenant_id or not screen:
        return {}
    resolved = _resolve_db_path(db_path)
    initialize_database(resolved)
    with _connect(resolved) as connection:
        row = connection.execute(
            """
            SELECT state_json FROM dashboard_state
            WHERE tenant_id = ? AND screen = ? AND state_key = ?
            """,
            (tenant_id, screen, state_key),
        ).fetchone()
    if row is None:
        return {}
    return _load_json_dict(row["state_json"])


def save_dashboard_state(
    tenant_id: str,
    screen: str,
    state: dict[str, Any],
    state_key: str = "default",
    actor: str = "dashboard",
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Persist dashboard state for one screen/tenant/key (upsert).

    Validates that ``state`` is a plain dict. Returns the stored state
    (with updated_at) on success. Raises ValueError on bad input.
    """
    if not tenant_id or not screen:
        raise ValueError("tenant_id and screen are required")
    if not isinstance(state, dict):
        raise ValueError("state must be a JSON object")
    resolved = _resolve_db_path(db_path)
    initialize_database(resolved)
    now = datetime.now(UTC).isoformat()
    payload = _dump_json(state)
    with _connect(resolved) as connection:
        # Try insert; on conflict, update.
        connection.execute(
            """
            INSERT INTO dashboard_state (
                tenant_id, screen, state_key, state_json, updated_at
            ) VALUES (?, ?, ?, ?, ?)
            """,
            (tenant_id, screen, state_key, payload, now),
        )
        # SQLite lacks ON CONFLICT in older versions; do upsert manually.
        # If insert succeeded, we're done. If UNIQUE constraint failed,
        # the exception path handles it below — but simpler: delete + insert.
    # Simpler robust upsert:
    with _connect(resolved) as connection:
        connection.execute(
            """
            DELETE FROM dashboard_state
            WHERE tenant_id = ? AND screen = ? AND state_key = ?
            """,
            (tenant_id, screen, state_key),
        )
        connection.execute(
            """
            INSERT INTO dashboard_state (
                tenant_id, screen, state_key, state_json, updated_at
            ) VALUES (?, ?, ?, ?, ?)
            """,
            (tenant_id, screen, state_key, payload, now),
        )
    return {"tenant_id": tenant_id, "screen": screen, "state_key": state_key,
            "state": state, "updated_at": now}


def delete_dashboard_state(
    tenant_id: str,
    screen: str,
    state_key: str = "default",
    db_path: str | Path | None = None,
) -> bool:
    """Delete dashboard state for one screen/tenant/key.

    Returns True when a row was deleted, False when none existed.
    """
    if not tenant_id or not screen:
        return False
    resolved = _resolve_db_path(db_path)
    initialize_database(resolved)
    with _connect(resolved) as connection:
        cursor = connection.execute(
            """
            DELETE FROM dashboard_state
            WHERE tenant_id = ? AND screen = ? AND state_key = ?
            """,
            (tenant_id, screen, state_key),
        )
        return cursor.rowcount > 0
