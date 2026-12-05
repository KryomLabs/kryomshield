"""P0 fix tests: auth guard, feed honesty, expanded audits, signed certs."""

from __future__ import annotations

import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from agentshield.threat_lab import (
    RealConnector,
    RealConnectorDisabled,
    RealConnectorReadOnly,
    load_expanded_playbooks,
    load_full,
    load_full_registry,
    read_events,
    verify_chain,
)
from agentshield.threat_lab.real_connector import RealConnectorError
from agentshield.threat_lab.scoring import (
    CertificateGenerator,
    certificate_signature_hash,
    playbook_list_hash,
)
from app import database, security, threat_lab_wiring as wiring
from app.main import app
from app.threat_lab_page import (
    run_expanded_audit,
    run_quick_demo,
)

client = TestClient(app)

WEB = Path("app/dashboard_web")


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("AGENTSHIELD_RATE_LIMIT_REQUESTS", raising=False)
    monkeypatch.delenv(
        "AGENTSHIELD_RATE_LIMIT_WINDOW_SECONDS", raising=False
    )
    monkeypatch.delenv("AGENTSHIELD_API_KEY", raising=False)
    monkeypatch.delenv("KRYOMSHIELD_API_KEY", raising=False)
    monkeypatch.setenv("AGENTSHIELD_ENV", "test")
    security.reset_rate_limiter()
    database.configure_database(tmp_path / "test_p0.db")
    database.initialize_database()
    wiring.reset_last_audit()
    monkeypatch.setattr(
        wiring, "LAST_AUDIT_PATH", tmp_path / "audit_report.json"
    )
    yield
    wiring.reset_last_audit()
    database.configure_database(None)
    security.reset_rate_limiter()


def _stub_request(host: str, api_key: str = "") -> SimpleNamespace:
    headers = {"X-API-Key": api_key} if api_key else {}
    return SimpleNamespace(
        client=SimpleNamespace(host=host), headers=headers
    )


# --- P0-1: dashboard/audit API key guard ---


def test_guard_denies_remote_without_key() -> None:
    req = _stub_request("203.0.113.9")
    assert security.is_dashboard_authorized(req) is False
    with pytest.raises(security.DashboardAuthError):
        security.assert_dashboard_authorized(req)


def test_guard_allows_loopback_without_key() -> None:
    for host in ("127.0.0.1", "::1", "localhost"):
        req = _stub_request(host)
        assert security.is_dashboard_authorized(req) is True
        security.assert_dashboard_authorized(req)


def test_guard_requires_key_when_set(monkeypatch) -> None:
    monkeypatch.setenv("KRYOMSHIELD_API_KEY", "k-secret-1")
    assert security.get_dashboard_api_key() == "k-secret-1"
    remote = _stub_request("203.0.113.9")
    assert security.is_dashboard_authorized(remote) is False
    wrong = _stub_request("203.0.113.9", "nope")
    assert security.is_dashboard_authorized(wrong, "nope") is False
    good = _stub_request("203.0.113.9", "k-secret-1")
    assert security.is_dashboard_authorized(good, "k-secret-1") is True
    # Loopback without the header is denied once a key is configured.
    local = _stub_request("127.0.0.1")
    assert security.is_dashboard_authorized(local) is False


def test_guard_legacy_key_honored(monkeypatch) -> None:
    monkeypatch.setenv("AGENTSHIELD_API_KEY", "legacy-k")
    req = _stub_request("203.0.113.9", "legacy-k")
    assert security.is_dashboard_authorized(req, "legacy-k") is True


def test_guard_testclient_allowed(monkeypatch) -> None:
    monkeypatch.setenv("KRYOMSHIELD_API_KEY", "k-secret-1")
    req = _stub_request("testclient")
    assert security.is_dashboard_authorized(req) is True
    security.assert_dashboard_authorized(req)


def test_dashboard_routes_carry_auth_dependency() -> None:
    guarded = {
        "/dashboard/layers",
        "/dashboard/providers",
        "/dashboard/compliance",
        "/api/threat-map",
        "/dashboard/agent-risk",
        "/dashboard/threat-lab/api/run",
        "/dashboard/threat-lab/api/jobs/{job_id}",
        "/dashboard/threat-lab/api/jobs/{job_id}/result",
        "/dashboard/threat-lab/api/jobs/{job_id}/download",
    }
    found: dict[str, bool] = {path: False for path in guarded}
    for route in app.routes:
        path = getattr(route, "path", None)
        if path in found:
            found[path] = len(getattr(route, "dependencies", []) or []) > 0
    assert all(found.values()), found


# --- P0-2: simulated feed labeling + Live/Demo toggle ---


def test_simulated_label_present_in_console() -> None:
    """SIMULATED badges survive on the console (twin-only sims)."""
    redteam = (WEB / "console-views-redteam.js").read_text(encoding="utf-8")
    assert "SIMULATED" in redteam
    assert "TWIN-ONLY" in redteam


def test_old_dashboard_redirects_to_console() -> None:
    """Classic page (with its Live/Demo toggle) deleted: URL redirects."""
    response = client.get("/dashboard", follow_redirects=False)
    assert response.status_code == 302
    assert response.headers["location"] == "/dashboard/console"


# --- P0-3: expanded 432 wired to the runner ---


def test_expanded_registry_counts_no_dupes() -> None:
    assert len(load_full_registry()) == 73
    assert len(load_expanded_playbooks()) == 432
    full = load_full()
    assert len(full) >= 500
    ids = [playbook.id for playbook in full.list_all()]
    assert len(ids) == len(set(ids))


def test_expanded_audit_runs_100_playbooks(tmp_path: Path) -> None:
    ids = [playbook.id for playbook in load_full().list_all()][:100]
    assert any(item.startswith("TL-EXP-") for item in ids)
    audit = run_expanded_audit(
        output_dir=str(tmp_path / "expanded100"), playbook_ids=ids
    )
    assert audit["total_playbooks"] == 100
    assert audit["tested_on"] == "Twin (not production)"


def test_expanded_api_mode_runs_500(tmp_path: Path, monkeypatch) -> None:
    from app import threat_lab_page

    monkeypatch.setattr(
        threat_lab_page, "RUNS_BASE_DIR", tmp_path / "runs"
    )
    started = client.post(
        "/dashboard/threat-lab/api/run", json={"mode": "expanded"}
    )
    assert started.status_code == 202
    body = started.json()
    assert body["mode"] == "expanded"
    assert body["total"] >= 500
    status = client.get(
        f"/dashboard/threat-lab/api/jobs/{body['job_id']}"
    ).json()
    assert status["state"] == "done"
    assert status["done"] >= 500


# --- P0-4: signed certificate + honest labeling ---


def test_certificate_has_signature_hash(tmp_path: Path) -> None:
    audit = run_quick_demo(output_dir=str(tmp_path / "cert"))
    cert = audit["certificate"]
    assert re.fullmatch(r"[0-9a-f]{64}", cert["signature_hash"])
    assert re.fullmatch(r"[0-9a-f]{64}", cert["playbook_list_hash"])
    assert cert["issued_at"]
    assert cert["twin_id"] == audit["twin_id"]
    assert cert["playbook_list_hash"] == playbook_list_hash(
        cert["tested_playbooks"]
    )
    assert cert["signature_hash"] == certificate_signature_hash(
        cert["twin_id"],
        cert["issued_at"],
        cert["score"],
        cert["level"],
        cert["tested_playbooks"],
        cert["re_test_results"],
    )


def test_certificate_markdown_honest() -> None:
    text = CertificateGenerator().generate_markdown(
        {"score": 1000, "level": "Level 5 - Self-Assessed"},
        ["TL-MAC-011"],
        [],
        "twin-1",
    )
    assert "Self-issued, verify via hash" in text
    assert "Based on twin audit evidence, not external auditor" in text
    assert re.search(r"[0-9a-f]{64}", text)


def test_audit_markdown_honest_label(tmp_path: Path) -> None:
    audit = run_quick_demo(output_dir=str(tmp_path / "md"))
    text = Path(audit["output_files"]["markdown"]).read_text(
        encoding="utf-8"
    )
    assert "Based on twin audit evidence, not external auditor" in text


# --- P0-5: twin labels + safe real connector ---


def test_twin_label_everywhere(tmp_path: Path) -> None:
    audit = run_quick_demo(output_dir=str(tmp_path / "twin"))
    assert audit["tested_on"] == "Twin (not production)"
    payload = json.loads(
        Path(audit["output_files"]["json"]).read_text(encoding="utf-8")
    )
    assert payload["tested_on"] == "Twin (not production)"
    md = Path(audit["output_files"]["markdown"]).read_text(
        encoding="utf-8"
    )
    assert "Twin (not production)" in md
    html_text = Path(audit["output_files"]["html"]).read_text(
        encoding="utf-8"
    )
    assert "Twin (not production)" in html_text
    direct = TestClient(app, follow_redirects=False)
    moved = direct.get("/dashboard/threat-lab")
    assert moved.status_code == 302
    assert moved.headers["location"] == "/dashboard/console#/threat-lab"
    redteam = client.get("/dashboard/console-views-redteam.js").text
    assert "Full Audit Expanded (500+ playbooks)" in redteam
    assert "tenant digital twin" in redteam


def test_real_connector_disabled_by_default() -> None:
    connector = RealConnector()
    assert connector.enabled is False
    with pytest.raises(RealConnectorDisabled):
        connector.describe()
    with pytest.raises(RealConnectorDisabled):
        connector.execute_tool("search", {})
    with pytest.raises(RealConnectorDisabled):
        connector.send_prompt("hi")
    with pytest.raises(ValueError, match="consent"):
        connector.enable("", "k", ["search"])
    with pytest.raises(ValueError, match="api_key"):
        connector.enable("consent-1", "", ["search"])
    with pytest.raises(ValueError, match="allowlist"):
        connector.enable("consent-1", "k", [])
    assert issubclass(RealConnectorDisabled, RealConnectorError)
    assert issubclass(RealConnectorReadOnly, RealConnectorError)


def test_real_connector_read_only_when_enabled() -> None:
    connector = RealConnector().enable(
        "consent-1", "sk-live-123456", ["search"]
    )
    assert connector.enabled is True
    summary = connector.describe()
    assert summary["mode"] == "read-only"
    assert summary["consent_record_id"] == "consent-1"
    assert summary["allowed_tools"] == ["search"]
    assert "sk-live-123456" not in json.dumps(summary)
    with pytest.raises(RealConnectorReadOnly):
        connector.execute_tool("search", {})
    with pytest.raises(RealConnectorReadOnly):
        connector.send_prompt("hi")
    connector.disable()
    assert connector.enabled is False


# --- P0-6: append-only audit log ---


def test_audit_log_appends_and_verifies(tmp_path: Path) -> None:
    out = str(tmp_path / "logged")
    audit = run_quick_demo(output_dir=out)
    log_path = Path(audit["output_files"]["audit_log"])
    assert log_path.is_file()
    events = read_events(out)
    assert len(events) >= 2
    for event in events:
        assert set(event) >= {
            "seq",
            "ts",
            "actor",
            "action",
            "details",
            "prev_hash",
            "event_hash",
        }
    actions = [event["action"] for event in events]
    assert actions[0] == "audit.started"
    assert actions[-1] == "audit.finished"
    assert verify_chain(out) is True
    lines = log_path.read_text(encoding="utf-8").splitlines()
    tampered = json.loads(lines[0])
    tampered["details"] = {"forged": True}
    lines[0] = json.dumps(tampered)
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert verify_chain(out) is False


def test_audit_log_records_fixes_and_retests(tmp_path: Path) -> None:
    out = str(tmp_path / "fixes")
    audit = run_quick_demo(output_dir=out)
    actions = [event["action"] for event in read_events(out)]
    assert actions.count("fix.generated") == audit["fail_count"]
    assert actions.count("retest.completed") == len(audit["re_attacks"])


# --- P0-7: honest compliance endpoint ---


def test_compliance_not_audited_label() -> None:
    payload = client.get("/dashboard/compliance").json()
    assert payload["source"] == "not_audited"
    assert payload["label"] == "Not yet audited"
    assert payload["soc2_pct"] is None
    assert payload["iso_pct"] is None
    assert payload["gdpr_pct"] is None


def test_compliance_from_last_audit(tmp_path: Path) -> None:
    audit = run_quick_demo(output_dir=str(tmp_path / "audit"))
    wiring.record_last_audit(audit)
    payload = client.get("/dashboard/compliance").json()
    assert payload["source"] == "threat-lab-audit"
    assert (
        payload["label"]
        == "Based on twin audit evidence, not external auditor"
    )
    assert payload["total_scans"] == 5
    for key in ("soc2_pct", "iso_pct", "gdpr_pct"):
        assert 0.0 <= payload[key] <= 100.0
    assert payload["scans"][0]["playbook_id"].startswith("TL-")
    org = client.get("/dashboard/console-views-org.js").text
    assert "not yet audited" in org


def test_compliance_scan_evidence_unchanged() -> None:
    assert client.post("/scans", json={"scan_id": "p0-1"}).status_code == 201
    payload = client.get("/dashboard/compliance").json()
    assert payload["source"] == "scan-evidence"
    assert payload["soc2_pct"] == 100.0
    assert payload["iso_pct"] == 100.0
    assert payload["gdpr_pct"] == 100.0
