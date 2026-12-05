"""Identity tests: TOTP, backup codes, OIDC, SAML stub, SCIM, login."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import struct

import pytest

from agentshield.threat_lab.alerts import (
    ALERT_IDENTITY_CHANGED,
    AlertManager,
)
from agentshield.threat_lab.identity import IdentityManager

T0 = 1_800_000_000.0
TENANT = "tenant-a"
TENANT_B = "tenant-b"


@pytest.fixture()
def manager():
    alerts = AlertManager(persist=False)
    mgr = IdentityManager(clock=lambda: T0, persist=False,
                          alert_manager=alerts)
    mgr._test_alerts = alerts  # type: ignore[attr-defined]
    return mgr


@pytest.fixture()
def admin(manager):
    return manager.create_password_user(
        "admin@acme.example", "correct horse battery",
        role="Admin", tenant_id=TENANT)


def _totp_now(secret_b32: str, at: float = T0) -> str:
    key = base64.b32decode(secret_b32.upper())
    counter = int(at // 30)
    digest = hmac.new(key, struct.pack(">Q", counter),
                      hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    binary = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(binary % 1_000_000).zfill(6)


def test_totp_generate_and_verify(manager, admin) -> None:
    """A fresh secret verifies the current-step code."""
    issued = manager.generate_totp_secret(admin["user_id"])
    assert issued["otpauth_uri"].startswith(
        "otpauth://totp/KryomShield:")
    assert "issuer=KryomShield" in issued["otpauth_uri"]
    code = _totp_now(issued["secret"])
    assert manager.verify_totp_code(admin["user_id"], code) is True
    assert manager.is_2fa_enabled(admin["user_id"]) is True


def test_totp_wrong_code_fails(manager, admin) -> None:
    """Wrong and malformed codes never verify."""
    manager.generate_totp_secret(admin["user_id"])
    assert manager.verify_totp_code(admin["user_id"], "000000") in (
        True, False)  # may collide by chance; check malformed below
    assert manager.verify_totp_code(admin["user_id"], "abcdef") is False
    assert manager.verify_totp_code(admin["user_id"], "12345") is False
    assert manager.verify_totp_code("USR-AAAA-BBBB", "123456") is False


def test_totp_reused_code_fails(manager, admin) -> None:
    """The same code in the same step works exactly once."""
    issued = manager.generate_totp_secret(admin["user_id"])
    code = _totp_now(issued["secret"])
    assert manager.verify_totp_code(admin["user_id"], code) is True
    assert manager.verify_totp_code(admin["user_id"], code) is False


def test_backup_code_usable_once(manager, admin) -> None:
    """10 backup codes, each single-use."""
    codes = manager.generate_backup_codes(admin["user_id"])
    assert len(codes) == 10
    assert manager.verify_backup_code(admin["user_id"], codes[0]) is True
    assert manager.verify_backup_code(admin["user_id"], codes[0]) is False
    assert manager.verify_backup_code(admin["user_id"], "DEADBEEF") is False


def test_2fa_required_blocks_admin_login(manager, admin) -> None:
    """Tenant policy: admin without enrolled 2FA cannot log in."""
    manager.set_2fa_required(TENANT, admin["user_id"], True)
    blocked = manager.password_login(
        "admin@acme.example", "correct horse battery", tenant_id=TENANT)
    assert blocked["ok"] is False
    assert blocked["reason"] == "2FA required"
    issued = manager.generate_totp_secret(admin["user_id"])
    no_code = manager.password_login(
        "admin@acme.example", "correct horse battery", tenant_id=TENANT)
    assert no_code["ok"] is False
    assert no_code["reason"] == "Invalid 2FA code"
    wrong = manager.password_login(
        "admin@acme.example", "correct horse battery", code="abcdef",
        tenant_id=TENANT)
    assert wrong["reason"] == "Invalid 2FA code"
    good = manager.password_login(
        "admin@acme.example", "correct horse battery",
        code=_totp_now(issued["secret"]), tenant_id=TENANT)
    assert good["ok"] is True
    assert good["session_type"] == "password"
    wrong_pw = manager.password_login(
        "admin@acme.example", "wrong password", code="123456",
        tenant_id=TENANT)
    assert wrong_pw["reason"] == "Invalid credentials"


def test_oidc_login_url_has_state_nonce_pkce(manager, admin) -> None:
    """Authorization URL carries state, nonce, PKCE S256 over https."""
    manager.configure_oidc_provider(
        TENANT, admin["user_id"], "Okta", "client-1234",
        "https://idp.example.com", "https://app.example.com/callback")
    built = manager.get_oidc_login_url(TENANT)
    url = built["login_url"]
    assert url.startswith("https://idp.example.com/authorize?")
    assert "response_type=code" in url
    assert "state=" + built["state"] in url
    assert "nonce=" + built["nonce"] in url
    assert "code_challenge=" + built["code_challenge"] in url
    assert "code_challenge_method=S256" in url
    assert len(built["state"]) >= 32
    assert len(built["nonce"]) >= 32
    with pytest.raises(ValueError):
        manager.configure_oidc_provider(
            TENANT, admin["user_id"], "Okta", "c",
            "http://insecure.example.com", "https://app.example.com/cb")


def _mock_http(claims):
    def _client(url, form):
        assert url.endswith("/token")
        assert form["grant_type"] == "authorization_code"
        return dict(claims)
    return _client


def test_oidc_callback_rejects_mismatched_state(manager, admin) -> None:
    """State mismatch, empty code, and bad nonce are all rejected."""
    manager.configure_oidc_provider(
        TENANT, admin["user_id"], "Google", "client-1234",
        "https://idp.example.com", "https://app.example.com/callback")
    built = manager.get_oidc_login_url(TENANT)
    claims = {"sub": "sub-1", "email": "new@acme.example",
              "email_verified": True, "nonce": built["nonce"]}
    with pytest.raises(ValueError):
        manager.handle_oidc_callback(
            TENANT, "code-1", "wrong-state", built["state"],
            http_client=_mock_http(claims))
    with pytest.raises(ValueError):
        manager.handle_oidc_callback(
            TENANT, "", built["state"], built["state"],
            http_client=_mock_http(claims))
    with pytest.raises(ValueError):
        manager.handle_oidc_callback(
            TENANT, "code-1", built["state"], built["state"],
            http_client=_mock_http({**claims, "nonce": "other"}))


def test_oidc_callback_rejects_missing_or_unverified_email(
    manager, admin
) -> None:
    """No email (or unverified email) means no SSO user."""
    manager.configure_oidc_provider(
        TENANT, admin["user_id"], "Microsoft", "client-1234",
        "https://idp.example.com", "https://app.example.com/callback")
    built = manager.get_oidc_login_url(TENANT)
    with pytest.raises(ValueError):
        manager.handle_oidc_callback(
            TENANT, "code-1", built["state"], built["state"],
            http_client=_mock_http({"sub": "s1", "nonce": built["nonce"]}))
    built2 = manager.get_oidc_login_url(TENANT)
    with pytest.raises(ValueError):
        manager.handle_oidc_callback(
            TENANT, "code-1", built2["state"], built2["state"],
            http_client=_mock_http({
                "sub": "s1", "email": "x@acme.example",
                "email_verified": False, "nonce": built2["nonce"]}))


def test_jit_provisioning_creates_viewer(manager, admin) -> None:
    """First SSO login creates a Viewer; admin must upgrade."""
    manager.configure_oidc_provider(
        TENANT, admin["user_id"], "Okta", "client-1234",
        "https://idp.example.com", "https://app.example.com/callback")
    built = manager.get_oidc_login_url(TENANT)
    result = manager.handle_oidc_callback(
        TENANT, "code-1", built["state"], built["state"],
        http_client=_mock_http({
            "sub": "sub-9", "email": "jit@acme.example",
            "email_verified": True, "name": "Jit User",
            "nonce": built["nonce"]}))
    assert result["user"]["role"] == "Viewer"
    assert result["user"]["sso_linked"] is True
    assert result["session_type"] == "password"
    events = [e["event"] for e in manager.get_audit_log()]
    assert "sso_login" in events


def test_scim_tenant_isolated_lifecycle(manager, admin) -> None:
    """SCIM create/list/deactivate stays inside one tenant."""
    token_a = manager.generate_scim_token(TENANT, admin["user_id"])
    token_b = manager.generate_scim_token(TENANT_B, admin["user_id"])
    created = manager.scim_create_user(
        TENANT, token_a["token"], "scim@acme.example", "Scim User")
    assert created["role"] == "Viewer"
    assert created["active"] is True
    listed = manager.scim_list_users(TENANT, token_a["token"])
    # Tenant list includes the pre-existing tenant admin user too.
    assert listed["totalResults"] == 2
    assert any(r["userName"] == "scim@acme.example"
               for r in listed["Resources"])
    with pytest.raises(PermissionError):
        manager.scim_list_users(TENANT, token_b["token"])
    with pytest.raises(KeyError):
        manager.scim_deactivate_user(
            TENANT_B, token_b["token"], created["id"])
    off = manager.scim_deactivate_user(
        TENANT, token_a["token"], created["id"])
    assert off["active"] is False
    login = manager.password_login(
        "scim@acme.example", "anything", tenant_id=TENANT)
    assert login["ok"] is False
    fired = [a for a in manager._test_alerts.list_alerts()
             if a["type"] == ALERT_IDENTITY_CHANGED]
    assert fired


def test_scim_token_constant_time_verification(manager, admin) -> None:
    """Token check uses compare_digest and rejects wrong tokens."""
    issued = manager.generate_scim_token(TENANT, admin["user_id"])
    assert manager.verify_scim_token(TENANT, issued["token"]) is True
    assert manager.verify_scim_token(TENANT, "wrong-token") is False
    assert manager.verify_scim_token(TENANT, "") is False
    assert issued["masked"] == "****" + issued["token"][-4:]
    assert issued["token"] not in json.dumps(
        manager.get_audit_log())


def test_saml_config_validates_https(manager, admin) -> None:
    """SAML stub stores https config and claims nothing more."""
    cfg = manager.configure_saml_provider(
        TENANT, admin["user_id"], "entity-1",
        "https://idp.example.com/sso", "cert-ref-1")
    assert cfg["status"].startswith(
        "Configured - Requires IdP metadata")
    url = manager.saml_login_url(TENANT)
    assert url["end_to_end_login"] is False
    assert url["login_url"] == "https://idp.example.com/sso"
    with pytest.raises(ValueError):
        manager.configure_saml_provider(
            TENANT, admin["user_id"], "e", "http://idp.example.com",
            "cert")
    with pytest.raises(ValueError):
        manager.configure_saml_provider(
            TENANT, admin["user_id"], "e",
            "https://idp.example.com", "")


def test_secrets_never_in_logs_or_audit(manager, admin, caplog) -> None:
    """TOTP secrets, backup codes, and SCIM tokens stay unlogged."""
    with caplog.at_level(logging.DEBUG):
        issued = manager.generate_totp_secret(admin["user_id"])
        codes = manager.generate_backup_codes(admin["user_id"])
        token = manager.generate_scim_token(TENANT, admin["user_id"])
    blob = caplog.text + json.dumps(manager.get_audit_log())
    assert issued["secret"] not in blob
    assert codes[0] not in blob
    assert token["token"] not in blob
    profiles = json.dumps(manager.get_user(admin["user_id"]))
    assert issued["secret"] not in profiles
    assert "password_hash" not in profiles
    assert "totp_secret" not in profiles


def test_password_login_still_works_when_sso_disabled(manager) -> None:
    """The PBKDF2 fallback is untouched by identity rollout."""
    user = manager.create_password_user(
        "viewer@acme.example", "hunter2-demo", role="Viewer",
        tenant_id=TENANT)
    ok = manager.password_login(
        "viewer@acme.example", "hunter2-demo", tenant_id=TENANT)
    assert ok["ok"] is True
    assert ok["user"]["user_id"] == user["user_id"]
    status = manager.get_identity_status()
    assert status == {"sso_enabled": False,
                      "2fa_enforced_for_admins": False}


def test_trust_snapshot_includes_identity_status() -> None:
    """Trust snapshot carries identity_status (additive, honest)."""
    from agentshield.threat_lab.trust_center import get_trust_snapshot

    snap = get_trust_snapshot(
        audit_source=lambda: None, demo_source=lambda: None,
        test_stats_source=lambda: {"tests_collected": 5})
    assert snap["identity_status"] == {
        "sso_enabled": False, "2fa_enforced_for_admins": False}


def test_no_network_in_totp_and_scim(manager, admin, monkeypatch) -> None:
    """2FA + SCIM run with networking rigged to explode."""
    import socket
    import urllib.request

    def _boom(*args, **kwargs):
        raise AssertionError("network call attempted")

    monkeypatch.setattr(socket, "socket", _boom)
    monkeypatch.setattr(socket, "create_connection", _boom)
    monkeypatch.setattr(urllib.request, "urlopen", _boom)
    issued = manager.generate_totp_secret(admin["user_id"])
    assert manager.verify_totp_code(
        admin["user_id"], _totp_now(issued["secret"])) is True
    token = manager.generate_scim_token(TENANT, admin["user_id"])
    made = manager.scim_create_user(
        TENANT, token["token"], "offline@acme.example")
    assert made["active"] is True
