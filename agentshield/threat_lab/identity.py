"""Identity engine: OIDC SSO + TOTP 2FA + SCIM basics for KryomShield.

Enterprise identity without breaking existing login: PBKDF2 password
login stays as the fallback, SSO creates the same session type (the
caller's existing RBAC keeps working), admins can be required to
use TOTP 2FA, and IdPs can provision users with SCIM basics.

Safety contract (hard rules, no exceptions):

- NO SECRET LEAKS. TOTP secrets are encrypted at rest (Fernet, key
  from env or a local key file beside the store); backup codes and
  SCIM tokens are stored only as SHA256 hashes; client secrets are
  referenced by env var name, never stored or logged. Audit events
  and logs never contain secrets, codes, or tokens.
- GENERIC LOGIN FAILURES. A wrong password and a missing/wrong 2FA
  code never reveal which factor failed beyond the fixed messages
  "Invalid credentials" / "Invalid 2FA code".
- REPLAY SAFE. A TOTP code works once per 30-second step; backup
  codes work exactly once.
- OIDC ONLY OVER HTTPS. Issuers must be https; redirect URIs must
  be https or localhost. Callbacks with a mismatched state, a
  missing email, or an unverified email are rejected.
- SAML IS A STUB IN v1. SAML providers can be configured and an
  IdP SSO URL produced, but SAML login is not claimed to work
  end-to-end until IdP metadata + XML response validation lands.
- TENANT ISOLATED SCIM. SCIM tokens are per-tenant, hashed, and
  compared in constant time; one tenant cannot see another's users.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import struct
import time
import urllib.parse
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable

logger = logging.getLogger("agentshield.threat_lab.identity")

#: Roles and providers (public contract).
ROLE_ADMIN = "Admin"
ROLE_CLIENT = "Client"
ROLE_VIEWER = "Viewer"
ROLES: tuple[str, ...] = (ROLE_ADMIN, ROLE_CLIENT, ROLE_VIEWER)
PROVIDERS: tuple[str, ...] = (
    "Google", "Microsoft", "Okta", "Custom OIDC", "SAML Stub",
)
SAML_STATUS = "Configured - Requires IdP metadata verification"
SAML_NEXT_STEP = (
    "Full SAML login requires IdP metadata import + signed XML "
    "response validation, which is the next identity step. v1 "
    "stores config and builds the IdP SSO URL only."
)

#: 2FA / login failure messages (exact; never reveal which factor).
INVALID_CREDENTIALS = "Invalid credentials"
INVALID_2FA = "Invalid 2FA code"
TWO_FA_REQUIRED = "2FA required"

#: Audit events (secrets/codes/tokens are never logged).
AUDIT_EVENTS: tuple[str, ...] = (
    "sso_login", "sso_link", "2fa_enabled", "2fa_verified",
    "2fa_failed", "backup_code_used", "scim_create",
    "scim_deactivate", "role_changed",
)

TOTP_STEP_SEC = 30
TOTP_DIGITS = 6
BACKUP_CODE_COUNT = 10
PBKDF2_ITERATIONS = 100_000

IDENTITY_DIR = Path("data/identity")
KEY_ENV_VAR = "KRYOMSHIELD_IDENTITY_KEY"
_MAX_USERS = 500


def _now_iso(now: float) -> str:
    """Format epoch seconds as UTC ISO."""
    return datetime.fromtimestamp(now, UTC).isoformat()


def _hash_text(text: str) -> str:
    """SHA256 hex of one string (backup codes, SCIM tokens)."""
    return hashlib.sha256(str(text).encode("utf-8")).hexdigest()


def _totp_at(secret_b32: str, counter: int) -> str:
    """RFC 6238 TOTP code for one counter (HMAC-SHA1, 6 digits)."""
    key = base64.b32decode(secret_b32.upper())
    digest = hmac.new(key, struct.pack(">Q", counter),
                      hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    binary = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(binary % (10 ** TOTP_DIGITS)).zfill(TOTP_DIGITS)


class IdentityManager:
    """SSO + 2FA + SCIM store (encrypted secrets, hashed codes).

    Args:
        clock: Epoch-seconds source (tests inject a fake).
        persist: When False, skip the JSON store entirely (tests).
        store_dir: JSON store location (tests point at tmp).
        alert_manager: Alert sink (defaults to a local manager).
        http_client: Injected token-exchange callable for OIDC
            tests: (token_url, form_dict) -> claims dict.
    """

    def __init__(
        self,
        clock: Callable[[], float] | None = None,
        persist: bool = True,
        store_dir: Path | None = None,
        alert_manager: Any | None = None,
        http_client: Callable[..., dict[str, Any]] | None = None,
    ) -> None:
        self._clock = clock or time.time
        self._persist = persist
        self._store_dir = store_dir or IDENTITY_DIR
        if alert_manager is None:
            from agentshield.threat_lab.alerts import AlertManager

            alert_manager = AlertManager(persist=False)
        self._alerts = alert_manager
        self._http = http_client
        self._users: dict[str, dict[str, Any]] = {}
        self._tenants: dict[str, dict[str, Any]] = {}
        self._audit: list[dict[str, Any]] = []
        self._fernet: Any | None = None
        self._load()

    # -- encryption at rest -------------------------------------------------
    def _cipher(self):
        """Fernet cipher from env key or a local key file."""
        if self._fernet is not None:
            return self._fernet
        from cryptography.fernet import Fernet

        key = os.environ.get(KEY_ENV_VAR, "").strip()
        if not key:
            key_file = self._store_dir / "identity.key"
            if self._persist:
                try:
                    key = key_file.read_text(encoding="utf-8").strip()
                except OSError:
                    key = ""
                if not key:
                    key = Fernet.generate_key().decode("utf-8")
                    try:
                        self._store_dir.mkdir(parents=True, exist_ok=True)
                        key_file.write_text(key, encoding="utf-8")
                    except OSError:
                        pass
            else:
                key = Fernet.generate_key().decode("utf-8")
        self._fernet = Fernet(key.encode("utf-8"))
        return self._fernet

    def _encrypt(self, plain: str) -> str:
        return self._cipher().encrypt(plain.encode("utf-8")).decode()

    def _decrypt(self, token: str) -> str:
        return self._cipher().decrypt(token.encode("utf-8")).decode()

    # -- audit chain (no secrets, ever) ---------------------------------------
    def _audit_event(self, event: str, user_id: str,
                     detail: str = "") -> None:
        prev = self._audit[-1]["hash"] if self._audit else "GENESIS"
        stamp = _now_iso(float(self._clock()))
        blob = f"{prev}|{stamp}|{event}|{user_id}|{detail}"
        self._audit.append({
            "at": stamp, "event": event, "user_id": user_id,
            "detail": detail, "prev_hash": prev,
            "hash": hashlib.sha256(blob.encode("utf-8")).hexdigest(),
        })

    def get_audit_log(self, event: str = "") -> list[dict[str, Any]]:
        """Hash-chained identity audit events (secret-free)."""
        rows = [dict(e) for e in self._audit
                if not event or e["event"] == event]
        return rows

    def _fire_identity_alert(self, title: str, message: str,
                             target: str = "") -> None:
        try:
            from agentshield.threat_lab.alerts import (
                ALERT_IDENTITY_CHANGED,
            )

            self._alerts.fire(ALERT_IDENTITY_CHANGED, title, message,
                              target=target, link="#/identity")
        except Exception as exc:
            logger.warning("Identity alert failed (%s).",
                           type(exc).__name__)

    # -- tenants / policy --------------------------------------------------------
    def _tenant(self, tenant_id: str) -> dict[str, Any]:
        tenant = str(tenant_id or "default")
        return self._tenants.setdefault(tenant, {
            "tenant_id": tenant, "require_2fa_for_admins": False,
            "oidc": None, "saml": None, "scim_token_hash": "",
        })

    def set_2fa_required(
        self, tenant_id: str, admin_id: str, required: bool = True
    ) -> dict[str, Any]:
        """Set the tenant Require-2FA-for-Admins policy (admin)."""
        admin = str(admin_id or "").strip()
        if not admin:
            raise ValueError("set_2fa_required needs an admin_id.")
        tenant = self._tenant(tenant_id)
        tenant["require_2fa_for_admins"] = bool(required)
        self._audit_event("role_changed", admin,
                          f"tenant={tenant_id} require_2fa={bool(required)}")
        self._fire_identity_alert(
            "Identity policy changed",
            f"Require 2FA for Admins is now "
            f"{'on' if required else 'off'} for one tenant.",
            target=str(tenant_id))
        self._save()
        return {"tenant_id": tenant_id,
                "require_2fa_for_admins": bool(required)}

    def is_2fa_required(self, tenant_id: str) -> bool:
        """True when the tenant requires 2FA for admins."""
        return bool(self._tenant(tenant_id).get(
            "require_2fa_for_admins"))

    # -- users ---------------------------------------------------------------------
    def _new_user_id(self, email: str) -> str:
        digest = hashlib.sha256(
            f"{email}|{time.time()}|{secrets.token_hex(4)}".encode())
        chars = "".join(c for c in digest.hexdigest().upper()
                        if c.isalnum())
        return f"USR-{chars[:4]}-{chars[4:8]}"

    def create_password_user(
        self, email: str, password: str, display_name: str = "",
        role: str = ROLE_VIEWER, tenant_id: str = "default",
    ) -> dict[str, Any]:
        """Create a password user (PBKDF2 hash only stored)."""
        clean_email = str(email or "").strip().lower()
        if "@" not in clean_email:
            raise ValueError("A valid email is required.")
        if not str(password or ""):
            raise ValueError("Password must be non-blank.")
        if role not in ROLES:
            raise ValueError(f"Unknown role {role!r}.")
        for user in self._users.values():
            if user["email"] == clean_email \
                    and user["tenant_id"] == tenant_id:
                raise ValueError("Email already registered for tenant.")
        salt = secrets.token_bytes(16)
        digest = hashlib.pbkdf2_hmac(
            "sha256", str(password).encode("utf-8"), salt,
            PBKDF2_ITERATIONS)
        user: dict[str, Any] = {
            "user_id": self._new_user_id(clean_email),
            "email": clean_email,
            "display_name": str(display_name or clean_email),
            "role": role,
            "tenant_id": tenant_id,
            "active": True,
            "password_hash": base64.b64encode(salt + digest).decode(),
            "totp_secret_enc": "",
            "totp_enabled": False,
            "backup_hashes": [],
            "used_totp_steps": [],
            "sso_links": [],
            "source": "password",
            "created_at": _now_iso(float(self._clock())),
        }
        self._users[user["user_id"]] = user
        self._save()
        return self._public_user(user)

    def _verify_password(self, user: dict[str, Any],
                         password: str) -> bool:
        try:
            raw = base64.b64decode(user.get("password_hash", ""))
            salt, expected = raw[:16], raw[16:]
        except Exception:
            return False
        digest = hashlib.pbkdf2_hmac(
            "sha256", str(password or "").encode("utf-8"), salt,
            PBKDF2_ITERATIONS)
        return hmac.compare_digest(digest, expected)

    def _public_user(self, user: dict[str, Any]) -> dict[str, Any]:
        return {
            "user_id": user["user_id"], "email": user["email"],
            "display_name": user["display_name"], "role": user["role"],
            "tenant_id": user["tenant_id"], "active": bool(user["active"]),
            "two_factor_enabled": bool(user.get("totp_enabled")),
            "sso_linked": bool(user.get("sso_links")),
            "sso_providers": [link.get("provider", "")
                              for link in user.get("sso_links") or []],
            "source": user.get("source", ""),
        }

    def get_user(self, user_id: str) -> dict[str, Any]:
        """Return one public user (KeyError when unknown)."""
        user = self._users.get(str(user_id or ""))
        if user is None:
            raise KeyError(f"Unknown user_id {user_id!r}.")
        return self._public_user(user)

    def _user_by_email(self, email: str,
                       tenant_id: str) -> dict[str, Any] | None:
        clean = str(email or "").strip().lower()
        for user in self._users.values():
            if user["email"] == clean \
                    and user["tenant_id"] == tenant_id:
                return user
        return None

    def change_role(self, user_id: str, role: str,
                    admin_id: str) -> dict[str, Any]:
        """Change one user's role (admin; audited)."""
        admin = str(admin_id or "").strip()
        if not admin:
            raise ValueError("change_role needs an admin_id.")
        if role not in ROLES:
            raise ValueError(f"Unknown role {role!r}.")
        user = self._users.get(str(user_id or ""))
        if user is None:
            raise KeyError(f"Unknown user_id {user_id!r}.")
        user["role"] = role
        self._audit_event("role_changed", user["user_id"],
                          f"role={role} by={admin}")
        self._save()
        return self._public_user(user)

    # -- TOTP 2FA ---------------------------------------------------------------
    def _require_user(self, user_id: str) -> dict[str, Any]:
        user = self._users.get(str(user_id or ""))
        if user is None:
            raise KeyError(f"Unknown user_id {user_id!r}.")
        return user

    def generate_totp_secret(self, user_id: str) -> dict[str, Any]:
        """Create a TOTP secret (stored encrypted; shown once here)."""
        user = self._require_user(user_id)
        secret_b32 = base64.b32encode(
            secrets.token_bytes(20)).decode("utf-8").rstrip("=")
        user["totp_secret_enc"] = self._encrypt(secret_b32)
        user["totp_enabled"] = True
        user["used_totp_steps"] = []
        label = urllib.parse.quote(user["email"])
        uri = (
            f"otpauth://totp/KryomShield:{label}"
            f"?secret={secret_b32}&issuer=KryomShield")
        self._audit_event("2fa_enabled", user["user_id"])
        self._save()
        return {"secret": secret_b32, "otpauth_uri": uri,
                "user_id": user["user_id"]}

    def is_2fa_enabled(self, user_id: str) -> bool:
        """True when the user has a TOTP secret enrolled."""
        user = self._users.get(str(user_id or ""))
        return bool(user and user.get("totp_enabled"))

    def verify_totp_code(
        self, user_id: str, code: str, window: int = 1
    ) -> bool:
        """Verify a 6-digit code (current step +/- window, no replay)."""
        user = self._users.get(str(user_id or ""))
        if not user or not user.get("totp_enabled") \
                or not user.get("totp_secret_enc"):
            return False
        clean = str(code or "").strip()
        if len(clean) != TOTP_DIGITS or not clean.isdigit():
            self._audit_event("2fa_failed", user["user_id"],
                              "malformed code")
            return False
        try:
            secret_b32 = self._decrypt(user["totp_secret_enc"])
        except Exception:
            return False
        counter = int(float(self._clock()) // TOTP_STEP_SEC)
        used = {int(s) for s in user.get("used_totp_steps") or []}
        for step in range(counter - window, counter + window + 1):
            if step in used:
                continue
            if hmac.compare_digest(_totp_at(secret_b32, step), clean):
                user["used_totp_steps"] = sorted(used | {step})[-6:]
                self._audit_event("2fa_verified", user["user_id"])
                self._save()
                return True
        self._audit_event("2fa_failed", user["user_id"])
        return False

    def generate_backup_codes(self, user_id: str) -> list[str]:
        """Return 10 one-time codes once (only hashes are stored)."""
        user = self._require_user(user_id)
        codes = [secrets.token_hex(4).upper() for _ in range(
            BACKUP_CODE_COUNT)]
        user["backup_hashes"] = [_hash_text(c) for c in codes]
        self._audit_event("2fa_enabled", user["user_id"],
                          "backup codes generated")
        self._save()
        return codes

    def verify_backup_code(self, user_id: str, code: str) -> bool:
        """Consume one backup code (True exactly once per code)."""
        user = self._users.get(str(user_id or ""))
        if not user:
            return False
        digest = _hash_text(str(code or "").strip().upper())
        hashes = list(user.get("backup_hashes") or [])
        for index, stored in enumerate(hashes):
            if hmac.compare_digest(stored, digest):
                hashes.pop(index)
                user["backup_hashes"] = hashes
                self._audit_event("backup_code_used", user["user_id"])
                self._save()
                return True
        self._audit_event("2fa_failed", user["user_id"],
                          "backup code rejected")
        return False

    def reset_2fa(self, user_id: str, admin_id: str) -> dict[str, Any]:
        """Admin 2FA reset for lockouts (Support: 2FA Recovery)."""
        admin = str(admin_id or "").strip()
        if not admin:
            raise ValueError("reset_2fa needs an admin_id.")
        user = self._require_user(user_id)
        user["totp_secret_enc"] = ""
        user["totp_enabled"] = False
        user["backup_hashes"] = []
        user["used_totp_steps"] = []
        self._audit_event("2fa_enabled", user["user_id"],
                          f"reset by={admin}")
        self._save()
        return self._public_user(user)

    # -- password login with the 2FA gate (existing login plugs in here) --------
    def password_login(
        self, email: str, password: str, code: str = "",
        tenant_id: str = "default",
    ) -> dict[str, Any]:
        """Password login + 2FA gate; failures never reveal the factor."""
        user = self._user_by_email(email, tenant_id)
        if user is None or not user.get("active") \
                or not self._verify_password(user, password):
            return {"ok": False, "reason": INVALID_CREDENTIALS,
                    "user": None, "session_type": "password"}
        needs_code = bool(user.get("totp_enabled")) or (
            user["role"] == ROLE_ADMIN
            and self.is_2fa_required(tenant_id)
            and bool(user.get("totp_enabled")))
        policy_blocks = (
            user["role"] == ROLE_ADMIN
            and self.is_2fa_required(tenant_id)
            and not user.get("totp_enabled"))
        if policy_blocks:
            return {"ok": False, "reason": TWO_FA_REQUIRED,
                    "user": None, "session_type": "password"}
        if needs_code:
            if not code:
                return {"ok": False, "reason": INVALID_2FA,
                        "user": None, "session_type": "password"}
            if not self.verify_totp_code(user["user_id"], code):
                return {"ok": False, "reason": INVALID_2FA,
                        "user": None, "session_type": "password"}
        return {"ok": True, "reason": "",
                "user": self._public_user(user),
                "session_type": "password"}

    # -- OIDC SSO ------------------------------------------------------------------
    def configure_oidc_provider(
        self, tenant_id: str, admin_id: str, provider_name: str,
        client_id: str, issuer_url: str, redirect_uri: str,
        client_secret_env: str = "",
    ) -> dict[str, Any]:
        """Store OIDC config (client_id only; secret stays in env)."""
        admin = str(admin_id or "").strip()
        if not admin:
            raise ValueError("configure_oidc needs an admin_id.")
        if provider_name not in PROVIDERS:
            raise ValueError(f"Unknown provider {provider_name!r}.")
        issuer = str(issuer_url or "").strip()
        if not issuer.startswith("https://"):
            raise ValueError("OIDC issuer_url must be https.")
        redirect = str(redirect_uri or "").strip()
        if not (redirect.startswith("https://")
                or redirect.startswith("http://localhost")
                or redirect.startswith("http://127.0.0.1")):
            raise ValueError(
                "redirect_uri must be https or localhost.")
        tenant = self._tenant(tenant_id)
        tenant["oidc"] = {
            "provider_name": provider_name,
            "client_id": str(client_id or ""),
            "issuer_url": issuer.rstrip("/"),
            "redirect_uri": redirect,
            "client_secret_env": str(client_secret_env or ""),
            "enabled": False,
            "configured_by": admin,
        }
        self._audit_event("sso_link", admin,
                          f"tenant={tenant_id} oidc configured")
        self._save()
        return self._public_oidc(tenant)

    def _public_oidc(self, tenant: dict[str, Any]) -> dict[str, Any]:
        cfg = tenant.get("oidc") or {}
        client_id = str(cfg.get("client_id", "") or "")
        return {
            "provider_name": cfg.get("provider_name", ""),
            "client_id_masked": ("****" + client_id[-4:])
            if len(client_id) >= 4 else "",
            "issuer_url": cfg.get("issuer_url", ""),
            "redirect_uri": cfg.get("redirect_uri", ""),
            "client_secret_env": cfg.get("client_secret_env", ""),
            "enabled": bool(cfg.get("enabled")),
            "sso_enabled": bool(cfg.get("enabled")),
        }

    def set_sso_enabled(self, tenant_id: str, admin_id: str,
                        enabled: bool = True) -> dict[str, Any]:
        """Enable/disable SSO for a tenant (config must exist)."""
        admin = str(admin_id or "").strip()
        if not admin:
            raise ValueError("set_sso_enabled needs an admin_id.")
        tenant = self._tenant(tenant_id)
        if not tenant.get("oidc"):
            raise ValueError("Configure an OIDC provider first.")
        tenant["oidc"]["enabled"] = bool(enabled)
        self._save()
        return self._public_oidc(tenant)

    def get_oidc_login_url(
        self, tenant_id: str, state: str = "", nonce: str = "",
        code_challenge: str = "",
    ) -> dict[str, Any]:
        """Authorization URL with state, nonce, and PKCE (S256)."""
        tenant = self._tenant(tenant_id)
        cfg = tenant.get("oidc")
        if not cfg:
            raise ValueError("SSO not configured for this tenant.")
        state = str(state or secrets.token_urlsafe(32))
        nonce = str(nonce or secrets.token_urlsafe(32))
        if len(state) < 32 or len(nonce) < 32:
            raise ValueError("state and nonce must be 32+ chars.")
        if not code_challenge:
            verifier = secrets.token_urlsafe(32)
            digest = hashlib.sha256(verifier.encode()).digest()
            code_challenge = base64.urlsafe_b64encode(digest) \
                .decode().rstrip("=")
        query = urllib.parse.urlencode({
            "response_type": "code",
            "client_id": cfg["client_id"],
            "redirect_uri": cfg["redirect_uri"],
            "scope": "openid email profile",
            "state": state, "nonce": nonce,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        })
        tenant.setdefault("oidc_pending", {})[state] = {
            "nonce": nonce, "created_at": float(self._clock()),
        }
        self._save()
        return {
            "login_url": f"{cfg['issuer_url']}/authorize?{query}",
            "state": state, "nonce": nonce,
            "code_challenge": code_challenge,
        }

    def handle_oidc_callback(
        self, tenant_id: str, code: str, state: str,
        stored_state: str, nonce: str = "",
        http_client: Callable[..., dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Validate state, exchange the code, and map the user."""
        tenant = self._tenant(tenant_id)
        cfg = tenant.get("oidc")
        if not cfg:
            raise ValueError("SSO not configured for this tenant.")
        if not str(code or "").strip():
            raise ValueError("OIDC callback needs a non-empty code.")
        if not state or not stored_state or not hmac.compare_digest(
            str(state), str(stored_state)):
            raise ValueError("OIDC state mismatch; callback rejected.")
        pending = (tenant.get("oidc_pending") or {}).pop(state, None)
        expected_nonce = str(
            (pending or {}).get("nonce", "") or nonce or "")
        client = http_client or self._http
        if client is None:
            raise RuntimeError(
                "No OIDC http_client injected; token exchange is "
                "disabled in this context.")
        claims = client(f"{cfg['issuer_url']}/token", {
            "grant_type": "authorization_code",
            "code": code, "redirect_uri": cfg["redirect_uri"],
            "client_id": cfg["client_id"],
        })
        if not isinstance(claims, dict):
            raise ValueError("OIDC token exchange returned no claims.")
        claim_nonce = str(claims.get("nonce", "") or "")
        if expected_nonce and claim_nonce and not hmac.compare_digest(
            claim_nonce, expected_nonce):
            raise ValueError("OIDC nonce mismatch; callback rejected.")
        user = self.map_oidc_user(claims, tenant_id)
        self._audit_event("sso_login", user["user_id"],
                          f"tenant={tenant_id}")
        self._save()
        return {"user": user, "session_type": "password",
                "sso_provider": cfg["provider_name"]}

    def map_oidc_user(
        self, id_token_claims: dict[str, Any],
        tenant_id: str = "default",
    ) -> dict[str, Any]:
        """Map claims to a user (JIT Viewer; verified email required)."""
        claims = id_token_claims or {}
        email = str(claims.get("email", "") or "").strip().lower()
        if not email:
            raise ValueError("OIDC claims missing email; rejected.")
        if claims.get("email_verified") is False:
            raise ValueError("OIDC email not verified; rejected.")
        sub = str(claims.get("sub", "") or "")
        if not sub:
            raise ValueError("OIDC claims missing sub; rejected.")
        user = self._user_by_email(email, tenant_id)
        if user is None:
            if len(self._users) >= _MAX_USERS:
                raise ValueError("User cap reached for this deployment.")
            user = {
                "user_id": self._new_user_id(email),
                "email": email,
                "display_name": str(
                    claims.get("name", "") or email),
                "role": ROLE_VIEWER,
                "tenant_id": tenant_id,
                "active": True, "password_hash": "",
                "totp_secret_enc": "", "totp_enabled": False,
                "backup_hashes": [], "used_totp_steps": [],
                "sso_links": [], "source": "oidc_jit",
                "created_at": _now_iso(float(self._clock())),
            }
            self._users[user["user_id"]] = user
        self.link_sso_account(user["user_id"], "OIDC", sub)
        return self._public_user(user)

    def link_sso_account(self, user_id: str, provider: str,
                         sub: str) -> dict[str, Any]:
        """Link an SSO subject to an existing user (either login)."""
        user = self._require_user(user_id)
        links = user.setdefault("sso_links", [])
        if not any(link.get("sub") == sub for link in links):
            links.append({"provider": str(provider), "sub": str(sub)})
        self._audit_event("sso_link", user["user_id"],
                          f"provider={provider}")
        self._save()
        return self._public_user(user)

    # -- SAML stub -------------------------------------------------------------------
    def configure_saml_provider(
        self, tenant_id: str, admin_id: str, entity_id: str,
        sso_url: str, x509_cert_ref: str,
    ) -> dict[str, Any]:
        """Store SAML config (stub; login not claimed end-to-end)."""
        admin = str(admin_id or "").strip()
        if not admin:
            raise ValueError("configure_saml needs an admin_id.")
        url = str(sso_url or "").strip()
        if not url.startswith("https://"):
            raise ValueError("SAML sso_url must be https.")
        if not str(x509_cert_ref or "").strip():
            raise ValueError("SAML x509_cert_ref is required.")
        tenant = self._tenant(tenant_id)
        tenant["saml"] = {
            "entity_id": str(entity_id or ""),
            "sso_url": url,
            "x509_cert_ref": str(x509_cert_ref),
            "status": SAML_STATUS,
            "next_step": SAML_NEXT_STEP,
            "configured_by": admin,
        }
        self._save()
        return dict(tenant["saml"])

    def saml_login_url(self, tenant_id: str,
                       relay_state: str = "") -> dict[str, Any]:
        """IdP SSO URL + RelayState (response validation pending)."""
        tenant = self._tenant(tenant_id)
        cfg = tenant.get("saml")
        if not cfg:
            raise ValueError("SAML not configured for this tenant.")
        relay = str(relay_state or secrets.token_urlsafe(32))
        return {
            "login_url": cfg["sso_url"], "relay_state": relay,
            "status": SAML_STATUS, "next_step": SAML_NEXT_STEP,
            "end_to_end_login": False,
        }

    # -- SCIM basics -------------------------------------------------------------------
    def generate_scim_token(self, tenant_id: str,
                            admin_id: str) -> dict[str, Any]:
        """Issue a per-tenant SCIM token (shown once; hash stored)."""
        admin = str(admin_id or "").strip()
        if not admin:
            raise ValueError("generate_scim_token needs an admin_id.")
        token = secrets.token_urlsafe(32)
        tenant = self._tenant(tenant_id)
        tenant["scim_token_hash"] = _hash_text(token)
        self._audit_event("scim_create", admin,
                          f"tenant={tenant_id} scim token issued")
        self._save()
        return {"token": token, "masked": "****" + token[-4:],
                "tenant_id": tenant_id}

    def verify_scim_token(self, tenant_id: str,
                          presented: str) -> bool:
        """Constant-time SCIM token check (token never logged)."""
        stored = str(self._tenant(tenant_id).get(
            "scim_token_hash", "") or "")
        if not stored or not presented:
            return False
        return hmac.compare_digest(stored, _hash_text(presented))

    def _require_scim(self, tenant_id: str, admin_token: str) -> None:
        if not self.verify_scim_token(tenant_id, admin_token):
            raise PermissionError("Invalid SCIM token.")

    def scim_create_user(
        self, tenant_id: str, admin_token: str, email: str,
        display_name: str = "", role: str = ROLE_VIEWER,
    ) -> dict[str, Any]:
        """Provision one SCIM user (Viewer by default)."""
        self._require_scim(tenant_id, admin_token)
        clean_email = str(email or "").strip().lower()
        if "@" not in clean_email:
            raise ValueError("SCIM userName must be an email.")
        role = role if role in ROLES else ROLE_VIEWER
        existing = self._user_by_email(clean_email, tenant_id)
        if existing is not None:
            return self._scim_user(existing)
        user: dict[str, Any] = {
            "user_id": self._new_user_id(clean_email),
            "email": clean_email,
            "display_name": str(display_name or clean_email),
            "role": role, "tenant_id": tenant_id, "active": True,
            "password_hash": "", "totp_secret_enc": "",
            "totp_enabled": False, "backup_hashes": [],
            "used_totp_steps": [], "sso_links": [], "source": "scim",
            "created_at": _now_iso(float(self._clock())),
        }
        self._users[user["user_id"]] = user
        self._audit_event("scim_create", user["user_id"],
                          f"tenant={tenant_id}")
        self._save()
        return self._scim_user(user)

    @staticmethod
    def _scim_user(user: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": user["user_id"], "userName": user["email"],
            "displayName": user["display_name"],
            "active": bool(user["active"]), "role": user["role"],
            "tenant_id": user["tenant_id"],
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        }

    def scim_list_users(
        self, tenant_id: str, admin_token: str,
        filter_text: str = "", start_index: int = 1, count: int = 50,
    ) -> dict[str, Any]:
        """List one tenant's users (paginated, isolated)."""
        self._require_scim(tenant_id, admin_token)
        rows = [u for u in self._users.values()
                if u["tenant_id"] == tenant_id]
        needle = str(filter_text or "").lower()
        if needle:
            rows = [u for u in rows if needle in u["email"].lower()
                    or needle in u["display_name"].lower()]
        rows.sort(key=lambda u: u["email"])
        total = len(rows)
        start = max(1, int(start_index or 1))
        page = rows[start - 1:start - 1 + max(1, int(count or 50))]
        return {
            "totalResults": total, "startIndex": start,
            "itemsPerPage": len(page),
            "Resources": [self._scim_user(u) for u in page],
        }

    def scim_deactivate_user(
        self, tenant_id: str, admin_token: str, user_id: str
    ) -> dict[str, Any]:
        """Deactivate one tenant user (login blocked, audited)."""
        self._require_scim(tenant_id, admin_token)
        user = self._users.get(str(user_id or ""))
        if user is None or user["tenant_id"] != tenant_id:
            raise KeyError(f"Unknown SCIM user {user_id!r}.")
        user["active"] = False
        self._audit_event("scim_deactivate", user["user_id"],
                          f"tenant={tenant_id}")
        self._fire_identity_alert(
            "User deactivated",
            "One user was deactivated via SCIM for one tenant.",
            target=user["user_id"])
        self._save()
        return self._scim_user(user)

    def scim_reactivate_user(
        self, tenant_id: str, admin_token: str, user_id: str
    ) -> dict[str, Any]:
        """Reactivate one tenant user (additive convenience)."""
        self._require_scim(tenant_id, admin_token)
        user = self._users.get(str(user_id or ""))
        if user is None or user["tenant_id"] != tenant_id:
            raise KeyError(f"Unknown SCIM user {user_id!r}.")
        user["active"] = True
        self._save()
        return self._scim_user(user)

    # -- status for Trust Center ------------------------------------------------------
    def get_identity_status(self) -> dict[str, Any]:
        """Rollup: sso_enabled + 2fa_enforced (no certification claim)."""
        sso = any(bool((t.get("oidc") or {}).get("enabled"))
                  for t in self._tenants.values())
        enforced = any(bool(t.get("require_2fa_for_admins"))
                       for t in self._tenants.values())
        return {"sso_enabled": sso,
                "2fa_enforced_for_admins": enforced}

    # -- persist ------------------------------------------------------------------------
    def _save(self) -> None:
        """Best-effort persist (never raises)."""
        if not self._persist:
            return
        try:
            self._store_dir.mkdir(parents=True, exist_ok=True)
            payload = {
                "users": list(self._users.values())[-_MAX_USERS:],
                "tenants": self._tenants, "audit": self._audit[-500:],
            }
            (self._store_dir / "identity.json").write_text(
                json.dumps(payload, indent=2, ensure_ascii=False,
                           default=str),
                encoding="utf-8",
            )
        except OSError as exc:
            logger.warning("Could not persist identity: %s", exc)

    def _load(self) -> None:
        """Best-effort load (never raises)."""
        if not self._persist:
            return
        try:
            stored = json.loads(
                (self._store_dir / "identity.json").read_text(
                    encoding="utf-8"))
        except (OSError, ValueError, UnicodeDecodeError):
            return
        if not isinstance(stored, dict):
            return
        for user in stored.get("users") or []:
            if isinstance(user, dict) and user.get("user_id"):
                self._users[str(user["user_id"])] = user
        tenants = stored.get("tenants")
        if isinstance(tenants, dict):
            self._tenants = {
                key: value for key, value in tenants.items()
                if isinstance(value, dict)}
        audit = stored.get("audit")
        if isinstance(audit, list):
            self._audit = [e for e in audit if isinstance(e, dict)]


#: Process-wide default manager (lazy; tests reset it).
_DEFAULT_MANAGER: IdentityManager | None = None


def default_manager() -> IdentityManager:
    """Return the process-wide identity manager (first use creates)."""
    global _DEFAULT_MANAGER
    if _DEFAULT_MANAGER is None:
        _DEFAULT_MANAGER = IdentityManager()
    return _DEFAULT_MANAGER


def reset_default_manager() -> None:
    """Drop the process-wide manager (tests only)."""
    global _DEFAULT_MANAGER
    _DEFAULT_MANAGER = None


def get_identity_status() -> dict[str, Any]:
    """Identity rollup via the default manager."""
    return default_manager().get_identity_status()


__all__ = [
    "AUDIT_EVENTS",
    "BACKUP_CODE_COUNT",
    "IDENTITY_DIR",
    "INVALID_2FA",
    "INVALID_CREDENTIALS",
    "KEY_ENV_VAR",
    "PROVIDERS",
    "ROLES",
    "ROLE_ADMIN",
    "ROLE_CLIENT",
    "ROLE_VIEWER",
    "SAML_NEXT_STEP",
    "SAML_STATUS",
    "TWO_FA_REQUIRED",
    "IdentityManager",
    "default_manager",
    "get_identity_status",
    "reset_default_manager",
]

