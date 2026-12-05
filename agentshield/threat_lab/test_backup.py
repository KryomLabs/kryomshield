"""Backup tests: secrets blocked, checksums, sandbox restore, isolation."""

from __future__ import annotations

import json

import pytest

from agentshield.threat_lab.alerts import (
    ALERT_BACKUP_FAILED,
    AlertManager,
)
from agentshield.threat_lab.backup import BackupEngine

T0 = 1_800_000_000.0


def _clean_provider(tenant: str):
    return {
        "audits": [{"id": "audit-1", "tenant": tenant}],
        "passports": [{"passport_id": "KRYOM-AAAA-BBBB"}],
        "tickets": [{"ticket_id": "SUP-AAAA-BBBB"}],
        "identities": [{"user_id": "USR-1", "email": "a@b.example"}],
        "settings": [],
    }


@pytest.fixture()
def engine(tmp_path):
    alerts = AlertManager(persist=False)
    eng = BackupEngine(clock=lambda: T0, store_dir=tmp_path / "bk",
                       alert_manager=alerts,
                       data_provider=_clean_provider)
    eng._test_alerts = alerts  # type: ignore[attr-defined]
    return eng


def test_backup_excludes_secrets_or_fails(engine, tmp_path) -> None:
    """Secret material in source data blocks the backup entirely."""
    def dirty(tenant):
        data = _clean_provider(tenant)
        data["tickets"] = [{"ticket_id": "SUP-1",
                            "note": "leaked sk-live-999"}]
        return data

    engine._provider = dirty
    with pytest.raises(ValueError, match="secrets would leak"):
        engine.create_backup("sandbox-a", "admin-1")
    assert not list((tmp_path / "bk" / "backups").rglob("*.json"))
    fired = [a for a in engine._test_alerts.list_alerts()
             if a["type"] == ALERT_BACKUP_FAILED]
    assert fired and fired[0]["severity"] == "critical"
    engine._provider = _clean_provider
    ok = engine.create_backup("sandbox-a", "admin-1")
    assert ok["status"] == "Success"
    assert ok["checksum_sha256"]
    assert ok["size_bytes"] > 0


def test_backup_checksum_verify_and_mismatch(engine) -> None:
    """Good backups verify; tampered files fail as Corrupted."""
    made = engine.create_backup("sandbox-a", "admin-1")
    assert engine.verify_backup(made["backup_id"], "admin-1") is True
    path = engine._backups[made["backup_id"]]["file"]
    stored = json.loads(open(path, encoding="utf-8").read())
    stored["snapshot"]["data"]["audits"].append({"id": "tampered"})
    open(path, "w", encoding="utf-8").write(json.dumps(stored))
    assert engine.verify_backup(made["backup_id"], "admin-1") is False
    rows = engine.list_backups("sandbox-a", "admin-1", is_admin=True)
    assert rows[0]["status"] == "Corrupted"


def test_restore_dry_run_does_not_overwrite(engine, tmp_path) -> None:
    """Dry-run validates only; no restore copy is written."""
    made = engine.create_backup("sandbox-a", "admin-1")
    dry = engine.restore_backup(
        made["backup_id"], "admin-1", "sandbox-b", dry_run=True)
    assert dry["dry_run"] is True
    assert dry["overwrote_live_data"] is False
    assert dry["would_restore"]["tickets"] == 1
    assert engine.restored_counts("sandbox-b") is None
    real = engine.restore_backup(
        made["backup_id"], "admin-1", "sandbox-b", dry_run=False)
    assert real["restored_counts"]["passports"] == 1
    assert engine.restored_counts("sandbox-b")["tickets"] == 1


def test_restore_to_live_requires_explicit_flag(engine) -> None:
    """Live restore without allow_live_restore is refused."""
    made = engine.create_backup("sandbox-a", "admin-1")
    with pytest.raises(PermissionError):
        engine.restore_backup(
            made["backup_id"], "admin-1", "acme-live", dry_run=False)
    allowed = engine.restore_backup(
        made["backup_id"], "admin-1", "acme-live", dry_run=False,
        allow_live_restore=True)
    assert allowed["dry_run"] is False
    audit = engine.get_audit_log()
    assert any(e["event"] == "restore_completed" for e in audit)
    blob = json.dumps(audit)
    assert "sk-" not in blob


def test_backup_tenant_isolation(engine) -> None:
    """Listing another tenant's backups needs admin rights."""
    engine.create_backup("sandbox-a", "admin-a")
    engine.create_backup("sandbox-b", "admin-b")
    mine = engine.list_backups("sandbox-a", "sandbox-a")
    assert len(mine) == 1
    assert mine[0]["tenant_id"] == "sandbox-a"
    with pytest.raises(PermissionError):
        engine.list_backups("sandbox-b", "sandbox-a")
    everything = engine.list_backups("sandbox-b", "root",
                                     is_admin=True)
    assert len(everything) == 1
    stats = engine.get_backup_stats("sandbox-a")
    assert stats["last_success_at"] is not None
    assert stats["total_backups"] == 1
    empty = engine.get_backup_stats("sandbox-never")
    assert empty["last_success_at"] is None
    assert empty["last_success_label"] == "No backup yet"


def test_board_backup_stale_line() -> None:
    """Board stale line appears only at 7+ days (240 epochs)."""
    from agentshield.threat_lab.board_report import (
        CEOBoardReportGenerator,
    )

    gen = CEOBoardReportGenerator(
        alert_manager=AlertManager(persist=False), persist=False)
    sources = {"history": [], "healing_actions": [], "passports": [],
               "invoices_pending": 0, "alerts": [],
               "backup_last_success_at": T0 - 9 * 86400.0}
    stale = gen.generate_board_report(
        "all_time", "admin-1", sources=sources, now=T0)
    assert stale["backup_line"] == "Backup is stale: last success 9 days ago"
    sources["backup_last_success_at"] = T0 - 2 * 86400.0
    fresh = gen.generate_board_report(
        "all_time", "admin-1", sources=sources, now=T0)
    assert fresh["backup_line"] == ""
