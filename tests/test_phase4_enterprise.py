"""Phase 4 enterprise foundation tests (identity, tenancy, jobs, API).

Covers password hashing, session lifecycle, MFA, deny-by-default
RBAC, cross-tenant isolation, durable idempotent jobs with retry,
due schedules, the honest rate-limiter fallback, LangGraph inventory
introspection, and the session-token enterprise API end to end.
"""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import database, security
from app.enterprise.integrations import (
    LangGraphInventoryConnector,
    twin_input_from_inventory,
)
from app.enterprise.jobs import JobStore
from app.enterprise.ratelimit import DistributedRateLimiter
from app.enterprise.store import EnterpriseStore
from app.main import app


@pytest.fixture()
def store(tmp_path: Path) -> EnterpriseStore:
    enterprise = EnterpriseStore(tmp_path / "ent.db")
    enterprise.initialize()
    return enterprise


def _user_with_tenant(store: EnterpriseStore, email: str, role: str = "org_admin"):
    user_id = store.create_user(email, "correct horse battery")
    tenant_id = store.create_tenant("Acme")
    store.add_membership(tenant_id, user_id, role)
    return user_id, tenant_id


def test_password_hash_roundtrip(store: EnterpriseStore) -> None:
    user_id = store.create_user("a@example.com", "correct horse battery")
    assert store.authenticate("a@example.com", "correct horse battery") == user_id
    assert store.authenticate("a@example.com", "wrong password!!") is None
    with pytest.raises(ValueError):
        store.create_user("b@example.com", "short")


def test_tenant_isolation_and_rbac_deny_by_default(store: EnterpriseStore) -> None:
    user_id, tenant_a = _user_with_tenant(store, "a@example.com", "viewer")
    tenant_b = store.create_tenant("Other")
    assert store.has_permission(tenant_a, user_id, "reports:read") is True
    assert store.has_permission(tenant_a, user_id, "users:manage") is False
    assert store.has_permission(tenant_b, user_id, "reports:read") is False
    assert store.role_for(tenant_b, user_id) is None


def test_session_lifecycle_and_revocation(store: EnterpriseStore) -> None:
    user_id, _tenant = _user_with_tenant(store, "s@example.com")
    token = store.create_session(user_id)
    assert store.validate_session(token) == user_id
    store.revoke_session(token)
    assert store.validate_session(token) is None
    expired = store.create_session(user_id)
    with sqlite3.connect(store._path) as conn:
        conn.execute(
            "UPDATE sessions SET expires_at = '2000-01-01T00:00:00+00:00'"
            " WHERE user_id = ?",
            (user_id,),
        )
    assert store.validate_session(expired) is None


def test_mfa_totp_and_single_use_recovery_code(store: EnterpriseStore) -> None:
    user_id, _tenant = _user_with_tenant(store, "m@example.com")
    secret, codes = store.enroll_mfa(user_id)
    counter = int(time.time()) // 30
    assert store.verify_mfa(user_id, EnterpriseStore._totp_at(secret, counter))
    assert store.verify_mfa(user_id, codes[0]) is True
    assert store.verify_mfa(user_id, codes[0]) is False  # single use
    assert store.verify_mfa(user_id, "000000") is False


def test_jobs_idempotent_retry_and_tenant_context(tmp_path: Path) -> None:
    jobs = JobStore(tmp_path / "jobs.db")
    EnterpriseStore(tmp_path / "jobs.db").initialize()
    first = jobs.enqueue("tenant-a", "scan", {"x": 1}, idempotency_key="k1")
    again = jobs.enqueue("tenant-a", "scan", {"x": 1}, idempotency_key="k1")
    assert first == again
    seen: dict = {}

    def handler(payload: dict) -> None:
        seen.update(payload)

    outcome = jobs.run_once({"scan": handler})
    assert outcome == {"job_id": first, "status": "succeeded", "tenant_id": "tenant-a"}
    assert seen["_context"]["tenant_id"] == "tenant-a"
    failing = jobs.enqueue("tenant-a", "boom", {}, max_attempts=1)

    def boom(_payload: dict) -> None:
        raise RuntimeError("nope")

    outcome = jobs.run_once({"boom": boom})
    assert outcome["status"] == "failed"
    assert jobs.get_job(failing)["status"] == "failed"
    assert jobs.list_jobs("tenant-b") == []


def test_schedule_enqueues_due_job(tmp_path: Path) -> None:
    jobs = JobStore(tmp_path / "sched.db")
    EnterpriseStore(tmp_path / "sched.db").initialize()
    schedule_id = jobs.create_schedule("tenant-a", "scan", 60, {"mode": "quick"})
    with sqlite3.connect(tmp_path / "sched.db") as conn:
        conn.execute(
            "UPDATE schedules SET next_run_at = '2000-01-01T00:00:00+00:00'"
            " WHERE schedule_id = ?",
            (schedule_id,),
        )
    created = jobs.enqueue_due_schedules()
    assert len(created) == 1
    assert jobs.list_jobs("tenant-a")[0]["kind"] == "scan"


def test_rate_limiter_fallback_is_honest_dev_only() -> None:
    security.reset_rate_limiter()
    limiter = DistributedRateLimiter(None)
    assert limiter.mode == "memory-dev-only"
    assert limiter.check("client-1") is True
    security.reset_rate_limiter()


def test_langgraph_inventory_never_executes() -> None:
    class FakeGraph:
        nodes = {"planner": object(), "worker": object()}
        tools = ["search", "pay"]

        def invoke(self, *_args):  # must never be called
            raise AssertionError("executed")

    inventory = LangGraphInventoryConnector(FakeGraph()).inventory("tenant-a")
    assert inventory["nodes"] == ["planner", "worker"]
    assert inventory["tools"] == ["pay", "search"]
    assert twin_input_from_inventory(inventory)["source"] == "langgraph"
    empty = LangGraphInventoryConnector().inventory("tenant-a")
    assert empty["status"] == "not_configured"


@pytest.fixture()
def client(tmp_path: Path, monkeypatch) -> TestClient:
    monkeypatch.delenv("AGENTSHIELD_API_KEY", raising=False)
    monkeypatch.delenv("KRYOMSHIELD_API_KEY", raising=False)
    monkeypatch.setenv("AGENTSHIELD_ENV", "test")
    security.reset_rate_limiter()
    database.configure_database(tmp_path / "api.db")
    database.initialize_database()
    yield TestClient(app)
    database.configure_database(None)
    security.reset_rate_limiter()


def test_enterprise_api_tenant_isolation_flow(client: TestClient) -> None:
    alice = client.post(
        "/api/enterprise/auth/register",
        json={"email": "alice@example.com", "password": "correct horse battery"},
    )
    assert alice.status_code == 200
    token_a = client.post(
        "/api/enterprise/auth/login",
        json={"email": "alice@example.com", "password": "correct horse battery"},
    ).json()["token"]
    headers_a = {"X-Session-Token": token_a}
    tenant_a = client.post(
        "/api/enterprise/tenants", json={"name": "Alice Co"}, headers=headers_a
    ).json()["tenant_id"]
    job = client.post(
        "/api/enterprise/jobs",
        json={"tenant_id": tenant_a, "kind": "scan", "idempotency_key": "k1"},
        headers=headers_a,
    )
    assert job.status_code == 200

    bob = client.post(
        "/api/enterprise/auth/register",
        json={"email": "bob@example.com", "password": "correct horse battery"},
    ).json()
    token_b = client.post(
        "/api/enterprise/auth/login",
        json={"email": "bob@example.com", "password": "correct horse battery"},
    ).json()["token"]
    headers_b = {"X-Session-Token": token_b}
    denied = client.get(
        "/api/enterprise/jobs", params={"tenant_id": tenant_a}, headers=headers_b
    )
    assert denied.status_code == 403
    # Viewer membership is read-only on the backend too: even as a
    # tenant member, Bob (viewer) cannot enqueue write jobs.
    added = client.post(
        f"/api/enterprise/tenants/{tenant_a}/members",
        json={"user_id": bob["user_id"], "role": "viewer"},
        headers=headers_a,
    )
    assert added.status_code == 200
    viewer_write = client.post(
        "/api/enterprise/jobs",
        json={"tenant_id": tenant_a, "kind": "scan"},
        headers=headers_b,
    )
    assert viewer_write.status_code == 403
    viewer_read = client.get(
        "/api/enterprise/jobs", params={"tenant_id": tenant_a}, headers=headers_b
    )
    assert viewer_read.status_code == 200
    assert client.get("/api/enterprise/me").status_code == 401
    bad_login = client.post(
        "/api/enterprise/auth/login",
        json={"email": "alice@example.com", "password": "wrong wrong wrong"},
    )
    assert bad_login.status_code == 401
