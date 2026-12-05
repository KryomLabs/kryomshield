"""Compliance Evidence Pack tests: real evidence, honest statuses.

Every Implemented control must link to proof that exists in this
repo. Missing evidence can never be marked Implemented, status
changes need a reason and an admin, and no pack may ever claim
certification.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agentshield.threat_lab.alerts import (
    ALERT_COMPLIANCE_DOWNGRADED,
    AlertManager,
)
from agentshield.threat_lab.compliance import (
    DISCLAIMER,
    ComplianceManager,
)

T0 = 1_800_000_000.0
REPO_ROOT = Path(__file__).resolve().parents[2]
ADMIN = "admin-1"


@pytest.fixture()
def manager():
    alerts = AlertManager(clock=lambda: T0, persist=False)
    mgr = ComplianceManager(clock=lambda: T0, persist=False,
                            alert_manager=alerts)
    return mgr, alerts


def test_frameworks_counts_are_computed(manager) -> None:
    """Six frameworks, 48 seeded controls, counts match the records."""
    mgr, _alerts = manager
    rows = mgr.list_frameworks()
    assert [r["framework"] for r in rows] == [
        "SOC2", "ISO27001", "GDPR", "DPDP", "NIST", "EU_AI_ACT"]
    assert sum(r["total"] for r in rows) == 48
    for row in rows:
        controls = mgr.list_controls(row["framework"])
        assert row["total"] == len(controls) == 8
        assert row["implemented"] == sum(
            1 for c in controls if c["status"] == "Implemented")
        assert row["partial"] == sum(
            1 for c in controls if c["status"] == "Partial")
        assert row["missing"] == sum(
            1 for c in controls if c["status"] == "Missing")
        assert row["disclaimer"] == DISCLAIMER


def test_get_control_not_found_is_honest(manager) -> None:
    """A fake control returns Not Found, never an invented record."""
    mgr, _alerts = manager
    result = mgr.get_control("SOC2", "SOC2-XX9.9")
    assert result["found"] is False
    assert result["status"] == "Not Found"
    assert result["evidence"] == []
    with pytest.raises(ValueError):
        mgr.get_control("FAKEWORK", "SOC2-CC6.1")


def test_seeded_statuses_are_honest(manager) -> None:
    """Implemented implies implementation text plus real evidence."""
    mgr, _alerts = manager
    for row in mgr.list_frameworks():
        for control in mgr.list_controls(row["framework"]):
            assert control["kryomshield_implementation"].strip()
            if control["status"] == "Implemented":
                assert control["evidence"], control["control_id"]
                assert control["last_verified_at"]
            if control["status"] == "Missing":
                assert control["evidence"] == []
            if control["status"] == "Not_Applicable":
                assert "Not applicable" in (
                    control["kryomshield_implementation"])


def test_seeded_evidence_references_exist(manager) -> None:
    """Every seeded File/Test/Policy reference is a real repo path."""
    mgr, _alerts = manager
    checked = 0
    for row in mgr.list_frameworks():
        for control in mgr.list_controls(row["framework"]):
            for ev in control["evidence"]:
                if ev["type"] in ("File", "Test", "Policy"):
                    target = ev["reference"].split("::")[0]
                    assert (REPO_ROOT / target).exists(), (
                        f"{control['control_id']}: {target}")
                    checked += 1
    assert checked >= 40


def test_add_evidence_requires_admin(manager) -> None:
    """Clients cannot add evidence; blank refs and bad types fail."""
    mgr, _alerts = manager
    with pytest.raises(PermissionError):
        mgr.add_evidence("SOC2", "SOC2-CC9.2", "client-1", "File",
                         "PRIVACY.md", "note", is_admin=False)
    with pytest.raises(ValueError):
        mgr.add_evidence("SOC2", "SOC2-CC9.2", ADMIN, "File", "  ",
                         "note")
    with pytest.raises(ValueError):
        mgr.add_evidence("SOC2", "SOC2-CC9.2", ADMIN, "Guess",
                         "PRIVACY.md", "note")
    with pytest.raises(KeyError):
        mgr.add_evidence("SOC2", "SOC2-XX9.9", ADMIN, "File",
                         "PRIVACY.md", "note")


def test_add_evidence_never_auto_implements(manager) -> None:
    """Evidence on a Missing control promotes only to Partial."""
    mgr, _alerts = manager
    before = mgr.get_control("SOC2", "SOC2-CC9.2")
    assert before["status"] == "Missing"
    after = mgr.add_evidence("SOC2", "SOC2-CC9.2", ADMIN, "Policy",
                             "docs/THREAT_LAB.md",
                             "Vendor register draft reviewed")
    assert after["status"] == "Partial"
    assert after["last_verified_at"]
    upgraded = mgr.update_control_status(
        "SOC2", "SOC2-CC9.2", ADMIN, "Implemented",
        "Register live and reviewed by admin")
    assert upgraded["status"] == "Implemented"


def test_update_status_rejects_implemented_without_evidence(
        manager) -> None:
    """The core gate: no evidence, no Implemented, for any admin."""
    mgr, _alerts = manager
    with pytest.raises(ValueError, match="without evidence"):
        mgr.update_control_status("GDPR", "GDPR-Art35", ADMIN,
                                  "Implemented", "looks fine")
    assert mgr.get_control("GDPR", "GDPR-Art35")["status"] == "Missing"


def test_update_status_requires_reason_and_admin(manager) -> None:
    """Blank reason and non-admin writes are both rejected."""
    mgr, _alerts = manager
    with pytest.raises(ValueError, match="reason is required"):
        mgr.update_control_status("SOC2", "SOC2-CC6.1", ADMIN,
                                  "Partial", "  ")
    with pytest.raises(PermissionError):
        mgr.update_control_status("SOC2", "SOC2-CC6.1", "client-1",
                                  "Partial", "client edit",
                                  is_admin=False)
    with pytest.raises(ValueError):
        mgr.update_control_status("SOC2", "SOC2-CC6.1", ADMIN,
                                  "Passed", "invented status")


def test_status_change_writes_hash_chained_audit(manager) -> None:
    """Every status change lands in the tamper-evident audit log."""
    mgr, _alerts = manager
    mgr.update_control_status("NIST", "NIST-DE.AE", ADMIN, "Missing",
                              "SIEM correlation removed in review")
    log = mgr.get_audit_log()
    assert len(log) == 1
    entry = log[0]
    assert entry["control_id"] == "NIST-DE.AE"
    assert entry["old_status"] == "Partial"
    assert entry["new_status"] == "Missing"
    assert entry["admin_id"] == ADMIN
    assert entry["prev_hash"] == "GENESIS"
    assert len(entry["hash"]) == 64


def test_downgrade_fires_alert(manager) -> None:
    """Implemented -> Missing raises compliance_control_downgraded."""
    mgr, alerts = manager
    mgr.update_control_status("SOC2", "SOC2-CC6.1", ADMIN, "Missing",
                              "RBAC regression found in review")
    fired = [a for a in alerts.list_alerts(10)
             if a["type"] == ALERT_COMPLIANCE_DOWNGRADED]
    assert len(fired) == 1
    assert fired[0]["target"] == "SOC2-CC6.1"


def test_pack_disclaimer_and_export_completeness(manager) -> None:
    """Pack + JSON export carry all controls and the disclaimer."""
    mgr, _alerts = manager
    pack = mgr.get_evidence_pack("GDPR")
    assert pack["disclaimer"] == DISCLAIMER
    assert "not certification" in pack["disclaimer"]
    assert pack["evidence_mapping_only"] is True
    assert pack["summary"]["total"] == 8
    assert len(pack["controls"]) == 8
    exported = mgr.export_evidence_pack("GDPR", format="json")
    blob = json.dumps(exported)
    restored = json.loads(blob)
    assert restored["framework"] == "GDPR"
    for control in restored["controls"]:
        assert "evidence" in control
        assert "kryomshield_implementation" in control
    with pytest.raises(ValueError):
        mgr.export_evidence_pack("GDPR", format="pdf")


def test_no_certification_claims_anywhere(manager) -> None:
    """No pack, summary, or control ever claims certification."""
    mgr, _alerts = manager
    banned = ("SOC2 Certified", "ISO Certified", "GDPR Compliant",
              "Fully Compliant", "certified compliant")
    for framework in ("SOC2", "ISO27001", "GDPR", "DPDP", "NIST",
                      "EU_AI_ACT"):
        blob = json.dumps(mgr.export_evidence_pack(framework))
        for phrase in banned:
            assert phrase not in blob
    summary_blob = json.dumps(mgr.get_compliance_summary())
    for phrase in banned:
        assert phrase not in summary_blob


def test_summary_totals_match_frameworks(manager) -> None:
    """Trust/Board summary is the same computed numbers, stamped."""
    mgr, _alerts = manager
    summary = mgr.get_compliance_summary()
    assert summary["totals"]["frameworks"] == 6
    assert summary["totals"]["total"] == 48
    assert summary["totals"]["implemented"] > 0
    assert summary["totals"]["missing"] > 0
    assert summary["disclaimer"] == DISCLAIMER
    assert summary["label"] == ""  # seeded evidence was verified


def test_list_controls_filter_and_search(manager) -> None:
    """Status filter and ID/title search narrow the control table."""
    mgr, _alerts = manager
    missing = mgr.list_controls("DPDP", status_filter="Missing")
    assert missing and all(
        c["status"] == "Missing" for c in missing)
    found = mgr.list_controls("SOC2", search="encryption")
    assert [c["control_id"] for c in found] == ["SOC2-CC6.6"]


def test_evidence_and_reason_are_redacted(manager) -> None:
    """Secrets in evidence text / status reasons never persist."""
    mgr, _alerts = manager
    secret = "sk-test-12345"
    after = mgr.add_evidence(
        "SOC2", "SOC2-CC9.2", ADMIN, "Policy", "PRIVACY.md",
        f"Reviewed; reporter cited {secret} as an example")
    assert secret not in json.dumps(after)
    mgr.update_control_status(
        "SOC2", "SOC2-CC9.2", ADMIN, "Partial",
        f"Still partial; example key {secret} must not be stored")
    assert secret not in json.dumps(mgr.get_audit_log())


def test_no_network_in_compliance(manager, monkeypatch) -> None:
    """Evidence mapping is local: sockets are never touched."""
    import socket

    def _blocked(*args, **kwargs):
        raise AssertionError("network call attempted")

    monkeypatch.setattr(socket.socket, "connect", _blocked)
    mgr, _alerts = manager
    assert mgr.get_evidence_pack("NIST")["summary"]["total"] == 8
