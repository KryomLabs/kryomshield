"""Self-learning tests: audits/attacks/fixes teach the next run.

Proves: audits auto-save learning entries; novel patterns become
DRAFT playbooks (never active) until Admin approves; reject blocks
forever; clients cannot approve; variants, redaction, and Learning
UI markers.

The old chat, feedback, and confidence test suite was removed with
the deleted assistant feature (owner decision).
"""
from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import database, security


@pytest.fixture()
def client(tmp_path: Path, monkeypatch) -> TestClient:
    monkeypatch.delenv("AGENTSHIELD_API_KEY", raising=False)
    monkeypatch.delenv("KRYOMSHIELD_API_KEY", raising=False)
    monkeypatch.setenv("AGENTSHIELD_ENV", "test")
    security.reset_rate_limiter()
    database.configure_database(tmp_path / "learning.db")
    database.initialize_database()
    from app.main import app
    yield TestClient(app)
    database.configure_database(None)
    security.reset_rate_limiter()


def _register(client: TestClient, email: str) -> str:
    r = client.post("/api/enterprise/auth/register", json={
        "email": email, "password": "correct horse battery"})
    assert r.status_code == 200, r.text
    return r.json()["user_id"]


def _login(client: TestClient, email: str) -> str:
    r = client.post("/api/enterprise/auth/login", json={
        "email": email, "password": "correct horse battery"})
    assert r.status_code == 200, r.text
    return r.json()["token"]


def _setup(client: TestClient):
    admin_uid = _register(client, "owner@gmail.com")
    user_uid = _register(client, "staff@company.com")
    atok = _login(client, "owner@gmail.com")
    ctok = _login(client, "staff@company.com")
    org = client.post("/api/enterprise/tenants", json={"name": "T"},
                      headers={"X-Session-Token": ctok}).json()["tenant_id"]
    from app.enterprise.store import EnterpriseStore
    EnterpriseStore(database.get_db_path()).add_membership(
        org, admin_uid, "org_admin")
    return {"admin_uid": admin_uid, "user_uid": user_uid, "org": org,
            "ahead": {"X-Session-Token": atok, "X-Tenant-Id": org},
            "chead": {"X-Session-Token": ctok, "X-Tenant-Id": org}}


def test_audit_creates_learning_memory_entry(client: TestClient) -> None:
    env = _setup(client)
    started = client.post("/api/threat-lab/run", headers=env["chead"],
                          json={"mode": "quick", "twin": "sample",
                                "impact": {}})
    assert started.status_code == 202, started.text
    job = started.json()["job_id"]
    result = client.get(f"/api/threat-lab/jobs/{job}/result",
                        headers=env["chead"])
    assert result.status_code == 200, result.text
    mem = client.get("/api/learning/memory",
                     headers=env["chead"]).json()
    assert mem["total"] >= 1
    entry = mem["entries"][0]
    assert entry["audit_id"], "audit linkage required"
    assert entry["attack_type"]
    assert entry["source"] == "audit"
    assert "TOPSECRET123" not in str(mem)
    stats = client.get("/api/learning/stats",
                       headers=env["chead"]).json()
    assert stats["total_learned"] >= 1
    assert stats["audits_learned"] >= 1


def test_new_pattern_creates_draft_not_active(
        client: TestClient) -> None:
    env = _setup(client)
    from app.organization import OrgStore

    audit = {"twin_id": "twin-synth", "score": 500, "level": "L2",
             "total_playbooks": 1, "pass_count": 0, "fail_count": 1,
             "blocked_count": 0, "certificate": {}, "output_files": {},
             "impacts": [{"playbook_id": "TL-NEW-999",
                          "estimated_loss_max": 10.0}],
             "fixes": [], "re_attacks": [],
             "results": [{"playbook_id": "TL-NEW-999", "status": "FAIL",
                          "category": "NOVEL_EXFIL",
                          "evidence": ["weird beacon seen"]}]}
    OrgStore().save_threatlab_audit(env["org"], "job-synth-1", "quick",
                                    audit, created_by=env["admin_uid"])
    drafts = client.get("/api/learning/playbooks?status=draft",
                        headers=env["ahead"]).json()
    novel = [p for p in drafts["playbooks"]
             if p["attack_type"] == "NOVEL_EXFIL"]
    assert novel, "novel pattern must become a draft"
    assert novel[0]["status"] == "draft"
    approved = client.get("/api/learning/playbooks?status=approved",
                          headers=env["ahead"]).json()
    assert all(p["id"] != novel[0]["id"]
               for p in approved["playbooks"])
    stats = client.get("/api/learning/stats", headers=env["ahead"]).json()
    assert stats["pending_approval"] >= 1


def test_admin_approve_activates_reject_blocks(
        client: TestClient) -> None:
    env = _setup(client)
    from app.learning_store import LearningStore

    store = LearningStore()
    first = store.save_draft(env["org"], "NOVEL_A", "Learned: A",
                             "evidence A", 60)
    second = store.save_draft(env["org"], "NOVEL_B", "Learned: B",
                              "evidence B", 60)
    assert first and second
    ok = client.post(
        f"/api/learning/playbooks/{first['id']}/approve",
        headers=env["ahead"]).json()
    assert ok["playbook"]["status"] == "approved"
    approved = client.get("/api/learning/playbooks?status=approved",
                          headers=env["ahead"]).json()
    assert any(p["id"] == first["id"]
               for p in approved["playbooks"])
    no = client.post(
        f"/api/learning/playbooks/{second['id']}/reject",
        headers=env["ahead"]).json()
    assert no["playbook"]["status"] == "rejected"
    approved = client.get("/api/learning/playbooks?status=approved",
                          headers=env["ahead"]).json()
    assert all(p["id"] != second["id"]
               for p in approved["playbooks"])
    again = client.post(
        f"/api/learning/playbooks/{second['id']}/approve",
        headers=env["ahead"]).json()
    assert again["playbook"]["status"] == "rejected"


def test_client_cannot_approve_learned_playbooks(
        client: TestClient) -> None:
    env = _setup(client)
    from app.learning_store import LearningStore

    draft = LearningStore().save_draft(env["org"], "NOVEL_C",
                                       "Learned: C", "evidence C", 60)
    assert draft
    assert client.post(
        f"/api/learning/playbooks/{draft['id']}/approve",
        headers=env["chead"]).status_code == 403
    assert client.post(
        f"/api/learning/playbooks/{draft['id']}/reject",
        headers=env["chead"]).status_code == 403
    visible = client.get("/api/learning/playbooks",
                         headers=env["chead"]).json()
    assert all(p["status"] == "approved"
               for p in visible["playbooks"])
    assert all(p["id"] != draft["id"]
               for p in visible["playbooks"])
    ok = client.post(f"/api/learning/playbooks/{draft['id']}/approve",
                     headers=env["ahead"])
    assert ok.status_code == 200


def test_redteam_failed_attack_learns_variant(
        client: TestClient) -> None:
    env = _setup(client)
    from app.twin.models import TwinAsset
    from app.twin.store import TwinStore

    TwinStore().upsert_asset(TwinAsset(
        asset_id="sim-a1", tenant_id=env["org"], kind="ai_agent",
        name="sim-a1", environment="prod", status="active",
        payload_json="{}"))
    sim = client.post("/api/twin/simulations", headers=env["chead"],
                      json={"scenario": "prompt_injection",
                            "target_allowlist": ["sim-a1"],
                            "environment": "default"})
    assert sim.status_code == 200, sim.text
    assert sim.json()["result"]["verdict"] == "PASS"
    variants = client.get("/api/learning/variants",
                          headers=env["chead"]).json()
    assert variants["total"] == 1
    variant = variants["variants"][0]
    assert variant["base_scenario"] == "prompt_injection"
    assert variant["variant"] != "prompt_injection"
    assert variant["variant"].startswith("prompt_injection:v")
    last = client.get("/api/learning/variants?last_run=true",
                      headers=env["chead"]).json()
    assert last["last_run"]["count"] == 1
    assert last["last_run"]["message"] == \
        "Red Team learned 1 new variants from last run"
    mem = client.get("/api/learning/memory",
                     headers=env["chead"]).json()
    assert any(e["source"] == "redteam" for e in mem["entries"])


def test_learning_redacts_secrets(client: TestClient) -> None:
    env = _setup(client)
    from app.learning_store import LearningStore

    saved = LearningStore().save_entry(
        env["org"], "TEST", "leaked api_key=TOPSECRET123 in trace",
        fix_applied="rotate token=ABCDEF123456", result_success=True,
        confidence=80, status="approved", source="audit")
    assert "TOPSECRET123" not in saved["finding"]
    assert "ABCDEF123456" not in saved["fix_applied"]
    assert "REDACTED" in saved["finding"]
    rows = LearningStore().list_entries(env["org"])
    assert "TOPSECRET123" not in str(rows)


def test_learning_ui_markers(client: TestClient) -> None:
    redteam = client.get("/dashboard/console-views-redteam.js").text
    for needle in (
        "tl-learning", "Total Playbooks: 73 + ", "LEARNED",
        "KryomShield learned ", "new protections for you",
        "/api/learning/stats", "/api/learning/playbooks?status=approved",
        "/api/learning/variants?last_run=true",
    ):
        assert needle in redteam, needle
    gov = client.get("/dashboard/console-views-gov.js").text
    for needle in (
        "Learning Pending", "Learning", "Learned Playbooks - Pending Approval",
        "success rate", "data-learn-approve", "data-learn-reject",
        "/api/learning/playbooks/", "/approve", "/reject",
        "/api/learning/stats?all_orgs=true",
    ):
        assert needle in gov, needle
def _approve(client: TestClient, env, draft_id: str) -> None:
    r = client.post(f"/api/learning/playbooks/{draft_id}/approve",
                    headers=env["ahead"])
    assert r.status_code == 200, r.text


def _quick_audit(client: TestClient, env) -> dict:
    started = client.post("/api/threat-lab/run", headers=env["chead"],
                          json={"mode": "quick", "twin": "sample",
                                "impact": {}})
    assert started.status_code == 202, started.text
    job = started.json()["job_id"]
    result = client.get(f"/api/threat-lab/jobs/{job}/result",
                        headers=env["chead"])
    assert result.status_code == 200, result.text
    return {"job": started.json(), "result": result.json()}


def test_approved_playbook_runs_in_next_audit(
        client: TestClient) -> None:
    env = _setup(client)
    from app.learning_store import LearningStore

    draft = LearningStore().save_draft(
        env["org"], "NOVEL_X", "Learned: X", "strange echo payload", 60)
    assert draft
    _approve(client, env, draft["id"])
    run = _quick_audit(client, env)
    assert run["job"]["total"] == 6
    result = run["result"]
    assert result["total_playbooks"] == 6
    learned = result["learned_playbooks"]
    assert len(learned) == 1
    assert learned[0]["title"] == "Learned: X"
    assert learned[0]["playbook_id"].startswith("TL-LEARNED-")
    assert learned[0]["status"] in ("PASS", "FAIL", "BLOCKED")


def test_rejected_and_draft_do_not_run(client: TestClient) -> None:
    env = _setup(client)
    from app.learning_store import LearningStore

    store = LearningStore()
    bad = store.save_draft(env["org"], "NOVEL_BAD", "Learned: bad",
                           "bad evidence", 60)
    pending = store.save_draft(env["org"], "NOVEL_PEND", "Learned: pend",
                               "pending evidence", 60)
    assert bad and pending
    r = client.post(f"/api/learning/playbooks/{bad['id']}/reject",
                    headers=env["ahead"])
    assert r.status_code == 200, r.text
    run = _quick_audit(client, env)
    assert run["job"]["total"] == 5
    assert run["result"]["total_playbooks"] == 5
    assert run["result"]["learned_playbooks"] == []


def test_audit_survives_learned_failure(client: TestClient,
                                        monkeypatch) -> None:
    env = _setup(client)
    from agentshield.threat_lab import audit_runner as ar
    from app.learning_store import LearningStore

    draft = LearningStore().save_draft(
        env["org"], "NOVEL_CRASH", "Learned: crash", "crash evidence", 60)
    assert draft
    _approve(client, env, draft["id"])
    real_run = ar.ThreatLabRunner.run

    def flaky(self, playbook, twin, context):
        if str(playbook.id).startswith("TL-LEARNED-"):
            raise RuntimeError("simulated twin crash")
        return real_run(self, playbook, twin, context)

    monkeypatch.setattr(ar.ThreatLabRunner, "run", flaky)
    run = _quick_audit(client, env)
    result = run["result"]
    assert result["total_playbooks"] == 6
    learned = result["learned_playbooks"]
    assert len(learned) == 1
    assert learned[0]["status"] == "BLOCKED"
    assert "RuntimeError" in learned[0].get("note", "")
    counted = (result["pass_count"] + result["fail_count"]
               + result["blocked_count"])
    assert counted == 6


def test_learning_loop_end_to_end(client: TestClient) -> None:
    env = _setup(client)
    from app.organization import OrgStore

    audit = {"twin_id": "twin-loop", "score": 500, "level": "L2",
             "total_playbooks": 1, "pass_count": 0, "fail_count": 1,
             "blocked_count": 0, "certificate": {}, "output_files": {},
             "impacts": [{"playbook_id": "TL-NEW-999",
                          "estimated_loss_max": 10.0}],
             "fixes": [], "re_attacks": [],
             "results": [{"playbook_id": "TL-NEW-999", "status": "FAIL",
                          "category": "NOVEL_LOOP",
                          "evidence": ["loop beacon seen"]}]}
    OrgStore().save_threatlab_audit(env["org"], "job-loop-1", "quick",
                                    audit, created_by=env["admin_uid"])
    drafts = client.get("/api/learning/playbooks?status=draft",
                        headers=env["ahead"]).json()
    novel = [p for p in drafts["playbooks"]
             if p["attack_type"] == "NOVEL_LOOP"]
    assert novel, "Audit 1 must create the draft"
    _approve(client, env, novel[0]["id"])
    run = _quick_audit(client, env)
    learned = run["result"]["learned_playbooks"]
    assert len(learned) == 1
    assert "TL-NEW-999" in learned[0]["title"]
    history = client.get("/api/threat-lab/audits",
                         headers=env["chead"]).json()
    assert history["total"] == 2
    assert history["audits"][0]["summary"]["learned_playbooks"]


def test_learned_result_ui_markers(client: TestClient) -> None:
    redteam = client.get("/dashboard/console-views-redteam.js").text
    for needle in ("Learned Playbooks Used: ", "learned_playbooks"):
        assert needle in redteam, needle
