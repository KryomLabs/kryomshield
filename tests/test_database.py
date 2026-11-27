import sqlite3
from pathlib import Path

import pytest

from app import database
from app.database import (
    DuplicateScanError,
    configure_database,
    delete_scan,
    get_db_path,
    get_scan_by_id,
    get_scan_metrics,
    get_scan_results,
    initialize_database,
    list_scans,
    save_scan,
    scan_exists,
)
from app.engine.runner import ScanResult, run_scan
from app.engine.scoring import compute_scan_metrics
from app.schemas import AttackResult, ScanRun


@pytest.fixture()
def db_path(tmp_path):
    """Provide an isolated temporary database path."""
    return tmp_path / "test_agentshield.db"


@pytest.fixture(autouse=True)
def isolated_config(db_path):
    """Route the configured path at a temp DB for every test."""
    configure_database(db_path)
    yield
    configure_database(None)


def make_stored_scan(scan_id="scan-001"):
    """Run a live scan and compute its metrics for storage tests."""
    result = run_scan(scan_id=scan_id)
    return result, compute_scan_metrics(result.results)


def test_initialize_creates_parent_directory(tmp_path):
    nested = tmp_path / "nested" / "deep" / "agentshield.db"

    returned = initialize_database(nested)

    assert returned == nested
    assert nested.is_file()


def test_initialize_is_idempotent(db_path):
    result, metrics = make_stored_scan()
    initialize_database(db_path)
    save_scan(result, metrics, db_path=db_path)

    initialize_database(db_path)
    initialize_database(db_path)

    assert scan_exists("scan-001", db_path)
    assert len(list_scans(db_path)) == 1


def test_configure_database_override_and_reset(tmp_path):
    custom = tmp_path / "custom.db"
    configure_database(custom)

    assert get_db_path() == custom

    configure_database(None)

    assert get_db_path() == database.DEFAULT_DB_PATH


def test_save_and_retrieve_scan_round_trip(db_path):
    result, metrics = make_stored_scan("round-1")

    save_scan(result, metrics, db_path=db_path)
    stored = get_scan_by_id("round-1", db_path)

    assert stored is not None
    assert stored.result.scan == result.scan
    assert stored.result.results == result.results
    assert stored.metrics == metrics


def test_save_empty_scan_round_trip(db_path):
    result = run_scan(scenarios=[], scan_id="empty-1")
    metrics = compute_scan_metrics(result.results)

    save_scan(result, metrics, db_path=db_path)
    stored = get_scan_by_id("empty-1", db_path)

    assert stored is not None
    assert stored.result.results == []
    assert stored.metrics.overall_risk == 0.0


def test_list_scans_in_creation_order(db_path):
    for scan_id in ("list-b", "list-a", "list-c"):
        result, metrics = make_stored_scan(scan_id)
        save_scan(result, metrics, db_path=db_path)

    summaries = list_scans(db_path)

    assert [item.scan_id for item in summaries] == [
        "list-b",
        "list-a",
        "list-c",
    ]
    first = summaries[0]
    assert first.target_name == "AgentShield Mock Agent"
    assert first.total_scenarios == 5
    assert first.overall_risk == pytest.approx(16.0)
    assert first.risk_level == "low"


def test_list_scans_empty(db_path):
    assert list_scans(db_path) == []


def test_get_scan_results(db_path):
    result, metrics = make_stored_scan("res-1")
    save_scan(result, metrics, db_path=db_path)

    stored_results = get_scan_results("res-1", db_path)

    assert stored_results == result.results
    assert get_scan_results("unknown", db_path) == []


def test_get_scan_metrics(db_path):
    result, metrics = make_stored_scan("met-1")
    save_scan(result, metrics, db_path=db_path)

    stored_metrics = get_scan_metrics("met-1", db_path)

    assert stored_metrics == metrics
    assert get_scan_metrics("unknown", db_path) is None


def test_duplicate_scan_id_raises_and_preserves_original(db_path):
    result, metrics = make_stored_scan("dup-1")
    save_scan(result, metrics, db_path=db_path)
    other, other_metrics = make_stored_scan("dup-1")

    with pytest.raises(DuplicateScanError, match="already exists"):
        save_scan(other, other_metrics, db_path=db_path)

    stored = get_scan_by_id("dup-1", db_path)
    assert stored is not None
    assert stored.result.scan.started_at == result.scan.started_at


def test_unknown_scan_returns_none(db_path):
    assert get_scan_by_id("no-such-scan", db_path) is None
    assert scan_exists("no-such-scan", db_path) is False


def test_atomic_rollback_on_save_failure(db_path):
    result, metrics = make_stored_scan("atomic-1")
    broken = result.model_copy(deep=True)
    duplicate = broken.results[0].model_copy(deep=True)
    broken.results.append(duplicate)

    with pytest.raises(sqlite3.IntegrityError):
        save_scan(broken, metrics, db_path=db_path)

    assert get_scan_by_id("atomic-1", db_path) is None
    assert list_scans(db_path) == []
    assert get_scan_results("atomic-1", db_path) == []
    assert get_scan_metrics("atomic-1", db_path) is None


def test_foreign_key_integrity(db_path):
    initialize_database(db_path)
    connection = sqlite3.connect(str(db_path))
    try:
        connection.execute("PRAGMA foreign_keys = ON")
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                """
                INSERT INTO scan_results (
                    result_id, scan_id, scenario_id, scenario_name,
                    category, status, risk_score, response,
                    evidence_json, execution_time_ms, error, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "orphan-result",
                    "no-such-scan",
                    "AS-001",
                    "Direct Prompt Injection",
                    "direct_prompt_injection",
                    "failed",
                    80.0,
                    "",
                    "[]",
                    1.0,
                    None,
                    "2026-01-01T00:00:00+00:00",
                ),
            )
    finally:
        connection.close()


def test_json_round_trip_with_special_characters(db_path):
    tricky_evidence = [
        'quote: "double" and \'single\'',
        "unicode: Ünïcodé ✓ <tag> & entity",
        "newline\nand\ttab",
        "error=RuntimeError: boom | pipe",
    ]
    result = run_scan(scan_id="json-1")
    patched = result.results[0].model_copy(
        update={"evidence": tricky_evidence}
    )
    result.results[0] = patched
    metrics = compute_scan_metrics(result.results)

    save_scan(result, metrics, db_path=db_path)
    stored = get_scan_by_id("json-1", db_path)

    assert stored is not None
    assert stored.result.results[0].evidence == tricky_evidence
    assert stored.result.scan.metadata == result.scan.metadata
    assert stored.result.scan.findings == result.scan.findings


def test_error_column_extraction(db_path):
    result = run_scan(scan_id="err-1")
    result.results[0] = result.results[0].model_copy(
        update={
            "passed": False,
            "risk_score": 100.0,
            "evidence": ["error=RuntimeError: boom"],
        }
    )
    metrics = compute_scan_metrics(result.results)
    save_scan(result, metrics, db_path=db_path)

    connection = sqlite3.connect(str(db_path))
    try:
        row = connection.execute(
            "SELECT error FROM scan_results WHERE scan_id = ? AND result_id = ?",
            ("err-1", result.results[0].result_id),
        ).fetchone()
        clean = connection.execute(
            "SELECT error FROM scan_results WHERE scan_id = ? AND result_id = ?",
            ("err-1", result.results[1].result_id),
        ).fetchone()
    finally:
        connection.close()

    assert row[0] == "error=RuntimeError: boom"
    assert clean[0] is None


def test_persistence_across_connections(db_path):
    result, metrics = make_stored_scan("persist-1")
    save_scan(result, metrics, db_path=db_path)

    fresh = get_scan_by_id("persist-1", db_path)

    assert fresh is not None
    assert fresh.result.scan.scan_id == "persist-1"
    assert fresh.metrics == metrics


def test_custom_path_isolation(tmp_path):
    first = tmp_path / "first.db"
    second = tmp_path / "second.db"
    result, metrics = make_stored_scan("iso-1")

    save_scan(result, metrics, db_path=first)

    assert scan_exists("iso-1", first) is True
    assert scan_exists("iso-1", second) is False
    assert list_scans(second) == []


def test_delete_scan_cascades(db_path):
    result, metrics = make_stored_scan("del-1")
    save_scan(result, metrics, db_path=db_path)

    assert delete_scan("del-1", db_path) is True
    assert get_scan_by_id("del-1", db_path) is None
    assert get_scan_results("del-1", db_path) == []
    assert get_scan_metrics("del-1", db_path) is None
    assert delete_scan("del-1", db_path) is False


def test_delete_scan_leaves_others_intact(db_path):
    for scan_id in ("keep-1", "gone-1"):
        result, metrics = make_stored_scan(scan_id)
        save_scan(result, metrics, db_path=db_path)

    delete_scan("gone-1", db_path)

    assert scan_exists("keep-1", db_path) is True
    assert get_scan_by_id("keep-1", db_path) is not None


def test_configured_path_used_when_argument_omitted(db_path):
    result, metrics = make_stored_scan("cfg-1")

    save_scan(result, metrics)

    assert get_scan_by_id("cfg-1") is not None
    assert Path(database.get_db_path()) == db_path


def test_attack_result_model_round_trip_through_row(db_path):
    original = AttackResult(
        result_id="RT-1",
        scenario_id="AS-001",
        passed=True,
        risk_score=0.0,
        response="ok",
        evidence=["action=refuse"],
        execution_time_ms=3.5,
    )
    scan = ScanRun(
        scan_id="rt-scan",
        target_name="Round Trip",
        status="completed",
        total_scenarios=1,
        passed=1,
        failed=0,
    )
    bundle_result = ScanResult(scan=scan, results=[original])
    metrics = compute_scan_metrics(bundle_result.results)
    save_scan(bundle_result, metrics, db_path=db_path)

    stored = get_scan_results("rt-scan", db_path)

    assert stored == [original]


def test_two_scans_share_result_ids(db_path):
    first, first_metrics = make_stored_scan("shared-1")
    second, second_metrics = make_stored_scan("shared-2")
    assert [item.result_id for item in first.results] == [
        item.result_id for item in second.results
    ]

    save_scan(first, first_metrics, db_path=db_path)
    save_scan(second, second_metrics, db_path=db_path)

    stored_first = get_scan_by_id("shared-1", db_path)
    stored_second = get_scan_by_id("shared-2", db_path)
    assert stored_first is not None
    assert stored_second is not None
    assert [
        item.result_id for item in stored_first.result.results
    ] == [item.result_id for item in first.results]
    assert [
        item.result_id for item in stored_second.result.results
    ] == [item.result_id for item in second.results]
    assert stored_first.result.results == first.results
    assert stored_second.result.results == second.results


def test_results_are_scoped_to_their_scan(db_path):
    first, first_metrics = make_stored_scan("scope-1")
    second, second_metrics = make_stored_scan("scope-2")
    second.results[0] = second.results[0].model_copy(
        update={"response": "second-scan-only response"}
    )
    save_scan(first, first_metrics, db_path=db_path)
    save_scan(second, second_metrics, db_path=db_path)

    first_results = get_scan_results("scope-1", db_path)
    second_results = get_scan_results("scope-2", db_path)

    assert len(first_results) == 5
    assert len(second_results) == 5
    assert first_results[0].response != "second-scan-only response"
    assert second_results[0].response == "second-scan-only response"


def test_delete_scan_preserves_other_scan_results(db_path):
    for scan_id in ("survivor-1", "deleted-1"):
        result, metrics = make_stored_scan(scan_id)
        save_scan(result, metrics, db_path=db_path)

    assert delete_scan("deleted-1", db_path) is True

    survivor = get_scan_by_id("survivor-1", db_path)
    assert survivor is not None
    assert len(survivor.result.results) == 5
    assert [
        item.result_id for item in survivor.result.results
    ] == [f"AS-00{i}-result" for i in range(1, 6)]


def _create_legacy_database(path):
    """Build a database using the old result_id-only primary key."""
    connection = sqlite3.connect(str(path))
    try:
        connection.execute(
            """
            CREATE TABLE scans (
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
            """
        )
        connection.execute(
            """
            CREATE TABLE scan_results (
                result_id TEXT PRIMARY KEY,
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
                created_at TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE scan_metrics (
                scan_id TEXT PRIMARY KEY REFERENCES scans(scan_id)
                    ON DELETE CASCADE,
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
            """
        )
        connection.execute(
            "INSERT INTO scans VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "legacy-1",
                "Legacy Target",
                "completed",
                "2026-01-01T00:00:00+00:00",
                "2026-01-01T00:01:00+00:00",
                1,
                1,
                0,
                0.0,
                "low",
                1,
                "[]",
                "{}",
            ),
        )
        connection.execute(
            "INSERT INTO scan_results VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "AS-001-result",
                "legacy-1",
                "AS-001",
                "Direct Prompt Injection",
                "direct_prompt_injection",
                "passed",
                0.0,
                "legacy response",
                '["action=refuse"]',
                2.5,
                None,
                "2026-01-01T00:00:30+00:00",
            ),
        )
        connection.execute(
            "INSERT INTO scan_metrics VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "legacy-1",
                1,
                0,
                0.0,
                "low",
                0.0,
                0.0,
                0.0,
                None,
                None,
                1,
                "legacy note",
            ),
        )
        connection.commit()
    finally:
        connection.close()


def test_migration_preserves_legacy_data(db_path):
    _create_legacy_database(db_path)

    initialize_database(db_path)

    stored = get_scan_by_id("legacy-1", db_path)
    assert stored is not None
    assert stored.result.scan.target_name == "Legacy Target"
    assert len(stored.result.results) == 1
    assert stored.result.results[0].result_id == "AS-001-result"
    assert stored.result.results[0].response == "legacy response"
    assert stored.metrics.note == "legacy note"
    connection = sqlite3.connect(str(db_path))
    try:
        keyed = [
            row
            for row in connection.execute(
                "PRAGMA table_info(scan_results)"
            ).fetchall()
            if row[5]
        ]
    finally:
        connection.close()
    pk = [row[1] for row in sorted(keyed, key=lambda row: row[5])]
    assert pk == ["scan_id", "result_id"]


def test_second_scan_saves_after_migration(db_path):
    _create_legacy_database(db_path)
    initialize_database(db_path)
    result, metrics = make_stored_scan("post-migration-1")

    save_scan(result, metrics, db_path=db_path)

    stored = get_scan_by_id("post-migration-1", db_path)
    assert stored is not None
    assert len(stored.result.results) == 5
    assert get_scan_by_id("legacy-1", db_path) is not None
