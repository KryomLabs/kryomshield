"""Deployment Proof tests: sandbox evidence, no fake PASS.

Health checks, a checksum-verified secret-free backup, and a
measured DR drill run in order on a sandbox tenant. Live tenants
are rejected outright, an empty store says "No deployment proof
yet", and a failed run fires a critical alert instead of hiding.
"""

from __future__ import annotations

import json

import pytest

from agentshield.threat_lab.alerts import (
    ALERT_DEPLOYMENT_PROOF_FAILED,
    AlertManager,
)
from agentshield.threat_lab.backup import BackupEngine
from agentshield.threat_lab.deployment_proof import (
    DISCLAIMER,
    NO_PROOF_LABEL,
    DeploymentProof,
)
from agentshield.threat_lab.reliability import ReliabilityEngine
from agentshield.threat_lab.status import StatusMonitor

T0 = 1_800_000_000.0
ADMIN = "admin-1"
SANDBOX = "sandbox-proof-tenant"


def _provider(tenant: str):
    return {
        "audits": [{"id": "a1"}], "passports": [{"id": "p1"}],
        "tickets": [{"id": "t1"}], "identities": [], "settings": [],
    }


@pytest.fixture()
def harness(tmp_path):
    clock = lambda: T0  # noqa: E731
    alerts = AlertManager(clock=clock, persist=False)
    status = StatusMonitor(clock=clock, persist=False)
    backups = BackupEngine(clock=clock, store_dir=tmp_path / "bk",
                           data_provider=_provider,
                           alert_manager=alerts)
    reliability = ReliabilityEngine(
        clock=clock, persist=False, status_monitor=status,
        backup_engine=backups, alert_manager=alerts)
    proof = DeploymentProof(
        clock=clock, reliability=reliability, backup_engine=backups,
        alert_manager=alerts, proof_dir=tmp_path / "proofs")
    return proof, alerts, tmp_path


def test_proof_passes_on_sandbox_with_real_evidence(harness) -> None:
    """Order matters: checks recorded, backup verified, drill ok."""
    proof, _alerts, _tmp = harness
    report = proof.run_first_deployment_proof(ADMIN, SANDBOX)
    assert report["overall_status"] == "PASS"
    assert report["health_checks"]["count"] == 5
    assert report["health_checks"]["services_ok"] == 5
    assert report["health_checks"]["uptime_pct"] == 100.0
    assert report["backup"]["backup_id"].startswith("BK-")
    assert report["backup"]["checksum"]
    assert report["backup"]["verify_ok"] is True
    assert report["backup"]["secret_scan_ok"] is True
    assert report["dr_drill"]["verify_ok"] is True
    assert report["dr_drill"]["restore_ok"] is True
    assert report["dr_drill"]["counts_match"] is True
    assert report["dr_drill"]["duration_seconds"] >= 0
    assert report["disclaimer"] == DISCLAIMER
    assert "sandbox tenant" in report["disclaimer"]


def test_proof_rejects_live_tenant(harness) -> None:
    """No override exists: live tenants are refused, always."""
    proof, _alerts, _tmp = harness
    for live in ("acme-prod", "tenant-42", "production"):
        with pytest.raises(ValueError, match="sandbox"):
            proof.run_first_deployment_proof(ADMIN, live)
    assert proof.get_latest_proof() is None


def test_proof_requires_admin(harness) -> None:
    """Non-admin callers cannot run or fabricate a proof."""
    proof, _alerts, _tmp = harness
    with pytest.raises(PermissionError):
        proof.run_first_deployment_proof(
            "client-1", SANDBOX, is_admin=False)


def test_empty_state_is_honest(harness) -> None:
    """No run yet: None + label, never a fabricated PASS."""
    proof, _alerts, _tmp = harness
    assert proof.get_latest_proof() is None
    status = proof.get_proof_status()
    assert status["status"] == NO_PROOF_LABEL


def test_reports_saved_newest_first_with_checksum(harness) -> None:
    """Reports land on disk once, never overwritten, checksummed."""
    proof, _alerts, tmp_path = harness
    first = proof.run_first_deployment_proof(ADMIN, SANDBOX)
    second = proof.run_first_deployment_proof(ADMIN, SANDBOX)
    assert first["deployment_id"] != second["deployment_id"]
    rows = proof.list_proof_reports()
    assert [r["deployment_id"] for r in rows[:2]] == [
        second["deployment_id"], first["deployment_id"]]
    files = sorted((tmp_path / "proofs").glob("proof-*.json"))
    assert len(files) == 2
    stored = json.loads(files[0].read_text(encoding="utf-8"))
    assert stored["checksum"]
    assert stored["disclaimer"] == DISCLAIMER
    assert proof.get_latest_proof()["deployment_id"] == \
        second["deployment_id"]


def test_proof_backup_contains_no_secrets(harness, tmp_path) -> None:
    """A tenant snapshot carrying a secret fails closed, not PASS."""
    def poisoned(tenant: str):
        data = _provider(tenant)
        data["settings"] = [{"api_key": "sk-test-12345"}]
        return data

    clock = lambda: T0  # noqa: E731
    alerts = AlertManager(clock=clock, persist=False)
    backups = BackupEngine(clock=clock, store_dir=tmp_path / "bk2",
                           data_provider=poisoned,
                           alert_manager=alerts)
    status = StatusMonitor(clock=clock, persist=False)
    reliability = ReliabilityEngine(
        clock=clock, persist=False, status_monitor=status,
        backup_engine=backups, alert_manager=alerts)
    proof = DeploymentProof(
        clock=clock, reliability=reliability, backup_engine=backups,
        alert_manager=alerts, proof_dir=tmp_path / "proofs2")
    report = proof.run_first_deployment_proof(ADMIN, SANDBOX)
    assert report["overall_status"] == "FAIL"
    assert "sk-test-12345" not in json.dumps(report)


def test_failed_proof_fires_critical_alert(harness, monkeypatch) -> None:
    """A broken step yields FAIL + deployment_proof_failed alert."""
    proof, alerts, _tmp = harness

    def _boom(*args, **kwargs):
        raise RuntimeError("simulated drill outage")

    monkeypatch.setattr(
        proof._reliability, "run_dr_drill", _boom)
    report = proof.run_first_deployment_proof(ADMIN, SANDBOX)
    assert report["overall_status"] == "FAIL"
    assert "simulated drill outage" in report["reason"]
    fired = [a for a in alerts.list_alerts(10)
             if a["type"] == ALERT_DEPLOYMENT_PROOF_FAILED]
    assert len(fired) == 1
    assert fired[0]["severity"] == "critical"
    # The failed run is still saved as evidence.
    assert proof.get_latest_proof()["overall_status"] == "FAIL"


def test_proof_audit_chain_records_run(harness) -> None:
    """Every run lands in the hash-chained audit log."""
    proof, _alerts, _tmp = harness
    report = proof.run_first_deployment_proof(ADMIN, SANDBOX)
    log = proof.get_audit_log()
    assert len(log) == 1
    assert log[0]["deployment_id"] == report["deployment_id"]
    assert log[0]["overall_status"] == "PASS"
    assert log[0]["prev_hash"] == "GENESIS"
    assert len(log[0]["hash"]) == 64


def test_no_network_in_proof(harness, monkeypatch) -> None:
    """The whole proof is local: sockets are never touched."""
    import socket

    def _blocked(*args, **kwargs):
        raise AssertionError("network call attempted")

    monkeypatch.setattr(socket.socket, "connect", _blocked)
    proof, _alerts, _tmp = harness
    assert proof.run_first_deployment_proof(
        ADMIN, SANDBOX)["overall_status"] == "PASS"
