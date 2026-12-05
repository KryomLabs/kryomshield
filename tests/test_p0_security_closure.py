"""Phase 4 P0 security closure tests.

Covers AEAD agent-key encryption (round-trip, tamper, wrong key,
rotation, legacy XOR migration), core tenant isolation for scans /
agents / evidence with unassigned-legacy protection, production
legacy-API RBAC gating, and fail-closed production configuration.
"""

from __future__ import annotations

import base64
import secrets
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import database, security
from app.agents import registry as agents_registry
from app.agents.key_crypto import (
    EnvKeyProvider,
    KeyCryptoError,
    decrypt,
    encrypt,
    is_legacy,
    rotate_ciphertext,
)
from app.engine.runner import run_scan
from app.engine.scoring import compute_scan_metrics
from app.enterprise import observability
from app.enterprise.store import EnterpriseStore
from app.judge.evidence import get_evidence, list_evidence_for_scan, save_evidence
from app.main import app


def _key_b64() -> str:
    return base64.b64encode(secrets.token_bytes(32)).decode("ascii")


@pytest.fixture()
def provider(monkeypatch) -> EnvKeyProvider:
    monkeypatch.setenv("KRYOMSHIELD_MASTER_KEY", _key_b64())
    monkeypatch.delenv("KRYOMSHIELD_MASTER_KEY_PREVIOUS", raising=False)
    return EnvKeyProvider(None)


# --- P0.1 AEAD ---------------------------------------------------------------


def test_aead_roundtrip_and_envelope(provider: EnvKeyProvider) -> None:
    sealed = encrypt("sk-live-1234567890", "https://agent.example.com", provider)
    assert sealed.startswith("v1:")
    assert "sk-live" not in sealed
    assert decrypt(sealed, "https://agent.example.com", provider) == "sk-live-1234567890"
    assert not is_legacy(sealed)


def test_aead_tamper_wrong_key_and_context(provider: EnvKeyProvider, monkeypatch) -> None:
    sealed = encrypt("sk-live-1234567890", "ctx-a", provider)
    tampered = sealed[:-2] + ("AA" if not sealed.endswith("AA") else "BB")
    with pytest.raises(KeyCryptoError):
        decrypt(tampered, "ctx-a", provider)
    with pytest.raises(KeyCryptoError):
        decrypt(sealed, "ctx-b", provider)  # AAD context mismatch
    monkeypatch.setenv("KRYOMSHIELD_MASTER_KEY", _key_b64())
    with pytest.raises(KeyCryptoError):
        decrypt(sealed, "ctx-a", EnvKeyProvider(None))  # wrong key


def test_aead_invalid_nonce_rejected(provider: EnvKeyProvider) -> None:
    sealed = encrypt("sk-live-1234567890", "ctx", provider)
    parts = sealed.split(":")
    parts[2] = base64.b64encode(b"short").decode("ascii")
    with pytest.raises(KeyCryptoError):
        decrypt(":".join(parts), "ctx", provider)


def test_key_rotation(provider: EnvKeyProvider, monkeypatch) -> None:
    old_key = base64.b64decode(
        # the fixture's current master key, re-decoded for the ring
        __import__("os").environ["KRYOMSHIELD_MASTER_KEY"]
    )
    sealed = encrypt("sk-rotate-me-1234", "ctx", provider)
    old_id = sealed.split(":")[1]
    monkeypatch.setenv(
        "KRYOMSHIELD_MASTER_KEY_PREVIOUS", base64.b64encode(old_key).decode("ascii")
    )
    monkeypatch.setenv("KRYOMSHIELD_MASTER_KEY", _key_b64())
    rotated_provider = EnvKeyProvider(None)
    assert decrypt(sealed, "ctx", rotated_provider) == "sk-rotate-me-1234"
    rotated = rotate_ciphertext(sealed, "ctx", rotated_provider)
    assert rotated.split(":")[1] != old_id
    assert decrypt(rotated, "ctx", rotated_provider) == "sk-rotate-me-1234"


def test_legacy_xor_detected_and_migrated(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("KRYOMSHIELD_MASTER_KEY", raising=False)
    database.configure_database(tmp_path / "legacy.db")
    database.initialize_database()
    try:
        secret = agents_registry._load_or_create_secret()
        plain = "sk-legacy-987654321"
        stream = agents_registry._keystream(len(plain.encode()), secret, "https://a.example.com")
        cipher = bytes(b ^ p for b, p in zip(plain.encode(), stream))
        legacy = base64.urlsafe_b64encode(cipher).decode("ascii")
        assert is_legacy(legacy)
        assert agents_registry.decrypt_api_key(legacy, "https://a.example.com") == plain
        migrated = agents_registry.encrypt_api_key(plain, "https://a.example.com")
        assert migrated.startswith("v1:")
        assert agents_registry.decrypt_api_key(migrated, "https://a.example.com") == plain
        agent = database.save_agent(
            name="legacy-bot", endpoint_url="mock",
            api_key_encrypted=migrated,
        )
        with sqlite3.connect(tmp_path / "legacy.db") as conn:
            row = conn.execute(
                "SELECT api_key_encrypted FROM agents WHERE id = ?", (agent.agent_id,)
            ).fetchone()
        assert plain not in row[0]
    finally:
        database.configure_database(None)


# --- P0.2 tenant isolation -----------------------------------------------------


def _stored_scan(scan_id: str):
    result = run_scan(scan_id=scan_id)
    return result, compute_scan_metrics(result.results)


def test_scan_and_evidence_tenant_isolation(tmp_path: Path) -> None:
    db_path = tmp_path / "tenant.db"
    database.configure_database(db_path)
    database.initialize_database()
    try:
        result, metrics = _stored_scan("scan-a")
        database.save_scan(result, metrics, tenant_id="tenant-a")
        assert database.list_scans(tenant_id="tenant-b") == []
        assert database.get_scan_by_id("scan-a", tenant_id="tenant-b") is None
        assert database.get_scan_by_id("scan-a", tenant_id="tenant-a") is not None
        # Unassigned legacy rows stay hidden from ordinary tenants.
        result2, metrics2 = _stored_scan("scan-legacy")
        database.save_scan(result2, metrics2)
        assert database.get_scan_by_id("scan-legacy", tenant_id="tenant-a") is None
        assert database.get_scan_by_id(
            "scan-legacy", tenant_id=database.MIGRATION_ADMIN_CONTEXT
        ) is not None
        # Audited ownership assignment exposes the row to its tenant.
        assert database.assign_record_tenant(
            "scans", "scan-legacy", "tenant-a", actor="admin-1"
        )
        assert database.get_scan_by_id("scan-legacy", tenant_id="tenant-a") is not None
        events = database.list_audit_events(limit=50)
        assert any(e.event_type == "tenant.ownership_assigned" for e in events)

        evidence = save_evidence(
            scan_id="scan-a", attack_id="atk-1", tenant_id="tenant-a", actor="alice"
        )
        assert evidence["tenant_id"] == "tenant-a"
        assert list_evidence_for_scan("scan-a", tenant_id="tenant-b") == []
        assert get_evidence(evidence["evidence_id"], tenant_id="tenant-b") is None
        assert get_evidence(evidence["evidence_id"], tenant_id="tenant-a") is not None
    finally:
        database.configure_database(None)


def test_agent_tenant_listing(tmp_path: Path) -> None:
    db_path = tmp_path / "agents.db"
    database.save_agent(name="a-bot", endpoint_url="mock", tenant_id="tenant-a", db_path=db_path)
    database.save_agent(name="legacy-bot", endpoint_url="mock", db_path=db_path)
    assert [a.name for a in database.list_agents(db_path=db_path, tenant_id="tenant-a")] == ["a-bot"]
    assert database.list_agents(db_path=db_path, tenant_id="tenant-b") == []


# --- P0.3 / P0.4 production gating ----------------------------------------------


@pytest.fixture()
def prod_client(tmp_path: Path, monkeypatch) -> TestClient:
    monkeypatch.setenv("AGENTSHIELD_ENV", "production")
    monkeypatch.setenv("AGENTSHIELD_API_KEY", "prod-test-key")
    monkeypatch.delenv("KRYOMSHIELD_API_KEY", raising=False)
    security.reset_rate_limiter()
    database.configure_database(tmp_path / "prod.db")
    database.initialize_database()
    yield TestClient(app)
    database.configure_database(None)
    security.reset_rate_limiter()


def _session(tenant_role: str = "org_admin") -> tuple[dict, str]:
    store = EnterpriseStore(database.get_db_path())
    store.initialize()
    user_id = store.create_user(f"{tenant_role}@example.com", "correct horse battery")
    tenant_id = store.create_tenant("Prod Co")
    store.add_membership(tenant_id, user_id, tenant_role)
    token = store.create_session(user_id)
    return {"X-Session-Token": token, "X-Tenant-Id": tenant_id}, tenant_id


def test_production_config_fails_closed_without_key(monkeypatch) -> None:
    monkeypatch.setenv("AGENTSHIELD_ENV", "production")
    monkeypatch.delenv("AGENTSHIELD_API_KEY", raising=False)
    monkeypatch.delenv("KRYOMSHIELD_API_KEY", raising=False)
    errors = observability.validate_config()
    assert any("AGENTSHIELD_API_KEY" in error for error in errors)


def test_production_legacy_key_alone_is_not_enough(prod_client: TestClient) -> None:
    denied = prod_client.get("/scans", headers={"X-API-Key": "prod-test-key"})
    assert denied.status_code == 403
    session_headers, _tenant = _session()
    allowed = prod_client.get(
        "/scans", headers={"X-API-Key": "prod-test-key", **session_headers}
    )
    assert allowed.status_code == 200


def test_production_viewer_cannot_mutate(prod_client: TestClient) -> None:
    session_headers, _tenant = _session("viewer")
    denied = prod_client.post(
        "/scans", json={}, headers={"X-API-Key": "prod-test-key", **session_headers}
    )
    assert denied.status_code == 403
    allowed = prod_client.get(
        "/scans", headers={"X-API-Key": "prod-test-key", **session_headers}
    )
    assert allowed.status_code == 200
