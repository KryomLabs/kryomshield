"""Identity, tenancy, RBAC, sessions, and MFA store (Phase 4.3).

SQLite-backed via the standard library, in the same database file as
the existing KryomShield tables (additive tables from
``migrations/001_phase4_enterprise.sql``). Passwords use
PBKDF2-HMAC-SHA256; session and recovery-code values are stored only
as SHA-256 hashes; MFA is RFC 6238 TOTP with hashed one-time recovery
codes. Tenant context is always resolved from verified membership —
never from a client-supplied tenant id alone.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import struct
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

_PBKDF2_ITERATIONS = 600_000
_SESSION_TTL = timedelta(hours=12)

ROLES: tuple[str, ...] = (
    "super_admin", "org_admin", "security_admin", "analyst",
    "redteam_operator", "incident_responder", "auditor", "viewer",
)

_ALL_PERMISSIONS: frozenset[str] = frozenset({
    "users:manage", "tenants:manage", "assets:manage", "agents:manage",
    "twins:operate", "redteam:execute", "findings:read",
    "evidence:read", "incidents:manage", "remediation:approve",
    "policies:manage", "compliance:read", "reports:read", "admin",
})

ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "super_admin": _ALL_PERMISSIONS,
    "org_admin": _ALL_PERMISSIONS - {"tenants:manage"},
    "security_admin": frozenset({
        "assets:manage", "agents:manage", "twins:operate",
        "findings:read", "evidence:read", "incidents:manage",
        "policies:manage", "compliance:read", "reports:read",
    }),
    "analyst": frozenset({"findings:read", "evidence:read", "reports:read", "compliance:read"}),
    "redteam_operator": frozenset({"twins:operate", "redteam:execute", "findings:read"}),
    "incident_responder": frozenset({"incidents:manage", "findings:read", "evidence:read", "remediation:approve"}),
    "auditor": frozenset({"evidence:read", "compliance:read", "reports:read"}),
    "viewer": frozenset({"findings:read", "reports:read"}),
}

#: Global signup roles: personal Admin vs Client. Tenant roles above
#: stay unchanged; this is the cross-tenant account tier.
GLOBAL_ROLES: tuple[str, ...] = ("admin", "client")

#: Personal mailbox providers. Only these domains may auto-become
#: Admin on first signup; every other domain is a company email and
#: always signs up as Client.
PERSONAL_EMAIL_DOMAINS: frozenset[str] = frozenset({
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com",
    "live.com", "live.in", "yahoo.com", "yahoo.in", "icloud.com",
    "proton.me", "protonmail.com",
})


def is_personal_email(email: str) -> bool:
    """Return True when the email domain is a personal provider."""
    try:
        domain = email.strip().lower().rsplit("@", 1)[1]
    except IndexError:
        return False
    return domain in PERSONAL_EMAIL_DOMAINS

_SCHEMA_PATH = (
    Path(__file__).resolve().parent.parent.parent
    / "migrations" / "001_phase4_enterprise.sql"
)
_SCHEMA_PATH_ORG = (
    Path(__file__).resolve().parent.parent.parent
    / "migrations" / "003_phase5_org.sql"
)
_SCHEMA_PATH_ORG2 = (
    Path(__file__).resolve().parent.parent.parent
    / "migrations" / "004_phase6_org_extra.sql"
)


def _now() -> datetime:
    return datetime.now(UTC)


def _iso(value: datetime) -> str:
    return value.isoformat()


def _hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def hash_password(password: str) -> str:
    """Hash a password as ``pbkdf2$iterations$salt$digest`` (base64)."""
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, _PBKDF2_ITERATIONS
    )
    return "pbkdf2${}${}${}".format(
        _PBKDF2_ITERATIONS,
        base64.b64encode(salt).decode("ascii"),
        base64.b64encode(digest).decode("ascii"),
    )


def verify_password(password: str, stored: str) -> bool:
    """Verify a password against a stored PBKDF2 hash."""
    try:
        scheme, iterations, salt_b64, digest_b64 = stored.split("$")
        if scheme != "pbkdf2":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(digest_b64)
        candidate = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, int(iterations)
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(candidate, expected)


class EnterpriseStore:
    """Additive identity/tenancy store over one SQLite database file."""

    def __init__(self, db_path: str | Path) -> None:
        self._path = Path(db_path)

    def _connect(self) -> sqlite3.Connection:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self._path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def initialize(self) -> None:
        """Create the Phase 4/5/6 tables if missing (idempotent)."""
        with self._connect() as conn:
            conn.executescript(_SCHEMA_PATH.read_text(encoding="utf-8"))
            conn.executescript(_SCHEMA_PATH_ORG.read_text(encoding="utf-8"))
            conn.executescript(_SCHEMA_PATH_ORG2.read_text(encoding="utf-8"))
        self._ensure_user_profile_columns()

    def _ensure_user_profile_columns(self) -> None:
        """Add personal-Admin signup columns to users when missing.

        Existing databases keep every row; new columns default to
        empty profile + client tier. Never rewrites stored data.
        """
        with self._connect() as conn:
            existing = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(users)")
            }
            if "display_name" not in existing:
                conn.execute(
                    "ALTER TABLE users ADD COLUMN display_name TEXT"
                    " NOT NULL DEFAULT ''"
                )
            if "company" not in existing:
                conn.execute(
                    "ALTER TABLE users ADD COLUMN company TEXT"
                    " NOT NULL DEFAULT ''"
                )
            if "global_role" not in existing:
                conn.execute(
                    "ALTER TABLE users ADD COLUMN global_role TEXT"
                    " NOT NULL DEFAULT 'client'"
                )

    # -- tenants & users -------------------------------------------------
    def create_tenant(self, name: str, plan_tier: str = "startup") -> str:
        tenant_id = uuid.uuid4().hex
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO tenants(tenant_id, name, plan_tier, created_at)"
                " VALUES (?, ?, ?, ?)",
                (tenant_id, name.strip(), plan_tier, _iso(_now())),
            )
        return tenant_id

    def create_user(
        self,
        email: str,
        password: str,
        display_name: str = "",
        company: str = "",
    ) -> str:
        """Create a user; first personal signup becomes Admin.

        Only ONE Admin is ever created by signup: when no active
        Admin exists yet AND the email is personal, the new account
        gets global_role=admin. Every other signup (company email,
        or any signup after an Admin exists) gets client. Admins may
        later promote via set_global_role.
        """
        if len(password) < 12:
            raise ValueError("password must be at least 12 characters")
        self._ensure_user_profile_columns()
        clean = email.strip().lower()
        personal = is_personal_email(clean)
        role = "admin" if (personal and not self.admin_exists()) else "client"
        user_id = uuid.uuid4().hex
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO users(user_id, email, password_hash,"
                " display_name, company, global_role, created_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    user_id,
                    clean,
                    hash_password(password),
                    (display_name or "").strip()[:200],
                    (company or "").strip()[:200],
                    role,
                    _iso(_now()),
                ),
            )
        return user_id

    def admin_exists(self) -> bool:
        """Return True when any active global Admin exists."""
        self._ensure_user_profile_columns()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS n FROM users"
                " WHERE global_role = 'admin' AND is_active = 1",
            ).fetchone()
        return int(row["n"]) > 0

    def count_users_by_global_role(self, role: str) -> int:
        """Count active users in one global role (admin/client)."""
        self._ensure_user_profile_columns()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS n FROM users"
                " WHERE global_role = ? AND is_active = 1",
                (role,),
            ).fetchone()
        return int(row["n"])

    def count_admins(self) -> int:
        """Count active global Admins (for the one-Admin signup rule)."""
        self._ensure_user_profile_columns()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS n FROM users"
                " WHERE global_role = 'admin' AND is_active = 1",
            ).fetchone()
        return int(row["n"])

    def get_user_profile(self, user_id: str) -> dict[str, Any] | None:
        """Return user profile incl. global_role, or None when unknown."""
        self._ensure_user_profile_columns()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT user_id, email, display_name, company,"
                " global_role, is_active, created_at FROM users"
                " WHERE user_id = ?",
                (user_id,),
            ).fetchone()
        if row is None:
            return None
        out = dict(row)
        out["is_active"] = bool(out["is_active"])
        return out

    def set_global_role(self, user_id: str, role: str) -> dict[str, Any]:
        """Set a user's global role; refuses to strand adminless."""
        if role not in GLOBAL_ROLES:
            raise ValueError(f"unknown global role: {role}")
        profile = self.get_user_profile(user_id)
        if profile is None:
            raise ValueError("unknown user")
        if profile.get("global_role") == "admin" and role != "admin":
            if self.count_admins() <= 1:
                raise ValueError("cannot demote the last admin")
        with self._connect() as conn:
            conn.execute(
                "UPDATE users SET global_role = ? WHERE user_id = ?",
                (role, user_id),
            )
        updated = self.get_user_profile(user_id)
        assert updated is not None
        return updated

    def delete_user(self, user_id: str) -> bool:
        """Delete a user and its sessions/memberships/codes.

        Tenant rows owned by others are untouched; memberships for
        this user are removed. Returns True when a user was deleted.
        """
        with self._connect() as conn:
            conn.execute("PRAGMA foreign_keys = ON")
            for table in (
                "sessions",
                "recovery_codes",
                "tenant_memberships",
            ):
                conn.execute(
                    f"DELETE FROM {table} WHERE user_id = ?",
                    (user_id,),
                )
            cur = conn.execute(
                "DELETE FROM users WHERE user_id = ?", (user_id,)
            )
        return cur.rowcount == 1

    def find_tenant_by_name(self, name: str) -> dict[str, Any] | None:
        """Return the first tenant with an exact name match, else None."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT tenant_id, name, plan_tier, created_at FROM tenants"
                " WHERE name = ? ORDER BY created_at LIMIT 1",
                (name.strip(),),
            ).fetchone()
        return dict(row) if row else None

    def list_all_tenants(self) -> list[dict[str, Any]]:
        """List every tenant (admin-only callers must guard)."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT tenant_id, name, plan_tier, created_at FROM tenants"
                " ORDER BY created_at",
            ).fetchall()
        return [dict(r) for r in rows]

    def add_membership(self, tenant_id: str, user_id: str, role: str) -> None:
        if role not in ROLE_PERMISSIONS:
            raise ValueError(f"unknown role: {role}")
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO tenant_memberships"
                "(tenant_id, user_id, role, created_at) VALUES (?, ?, ?, ?)",
                (tenant_id, user_id, role, _iso(_now())),
            )

    def role_for(self, tenant_id: str, user_id: str) -> str | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT role FROM tenant_memberships"
                " WHERE tenant_id = ? AND user_id = ?",
                (tenant_id, user_id),
            ).fetchone()
        return str(row["role"]) if row else None

    def tenants_for_user(self, user_id: str) -> list[str]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT tenant_id FROM tenant_memberships WHERE user_id = ?",
                (user_id,),
            ).fetchall()
        return [str(r["tenant_id"]) for r in rows]

    def has_permission(self, tenant_id: str, user_id: str, permission: str) -> bool:
        """Deny-by-default tenant-scoped permission check."""
        role = self.role_for(tenant_id, user_id)
        if role is None:
            return False
        return permission in ROLE_PERMISSIONS.get(role, frozenset())

    # -- sessions ---------------------------------------------------------
    def authenticate(self, email: str, password: str) -> str | None:
        """Return user_id for valid credentials, else None."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT user_id, password_hash, is_active FROM users"
                " WHERE email = ?",
                (email.strip().lower(),),
            ).fetchone()
        if row is None or not row["is_active"]:
            return None
        if not verify_password(password, str(row["password_hash"])):
            return None
        return str(row["user_id"])

    def create_session(self, user_id: str) -> str:
        """Create a session; returns the raw token (stored hashed)."""
        raw = secrets.token_urlsafe(32)
        session_id = uuid.uuid4().hex
        now = _now()
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO sessions(session_id, user_id, token_hash,"
                " created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
                (session_id, user_id, _hash_token(raw), _iso(now), _iso(now + _SESSION_TTL)),
            )
        return raw

    def validate_session(self, raw_token: str) -> str | None:
        """Return user_id for a live session token, else None."""
        if not raw_token:
            return None
        with self._connect() as conn:
            row = conn.execute(
                "SELECT user_id, expires_at, revoked FROM sessions"
                " WHERE token_hash = ?",
                (_hash_token(raw_token),),
            ).fetchone()
        if row is None or row["revoked"]:
            return None
        if datetime.fromisoformat(str(row["expires_at"])) <= _now():
            return None
        return str(row["user_id"])

    def revoke_session(self, raw_token: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE sessions SET revoked = 1 WHERE token_hash = ?",
                (_hash_token(raw_token),),
            )
        return None

    # -- MFA (TOTP + recovery codes) --------------------------------------
    def enroll_mfa(self, user_id: str) -> tuple[str, list[str]]:
        """Enroll TOTP; returns (base32 secret, one-time recovery codes)."""
        secret = base64.b32encode(secrets.token_bytes(20)).decode("ascii")
        codes = [secrets.token_hex(5) for _ in range(8)]
        with self._connect() as conn:
            conn.execute(
                "UPDATE users SET mfa_secret = ? WHERE user_id = ?",
                (secret, user_id),
            )
            conn.execute("DELETE FROM recovery_codes WHERE user_id = ?", (user_id,))
            conn.executemany(
                "INSERT INTO recovery_codes(user_id, code_hash) VALUES (?, ?)",
                [(user_id, _hash_token(c)) for c in codes],
            )
        return secret, codes

    def _mfa_secret(self, user_id: str) -> str | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT mfa_secret FROM users WHERE user_id = ?", (user_id,)
            ).fetchone()
        return str(row["mfa_secret"]) if row and row["mfa_secret"] else None

    @staticmethod
    def _totp_at(secret_b32: str, counter: int) -> str:
        key = base64.b32decode(secret_b32)
        digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
        offset = digest[-1] & 0x0F
        code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
        return f"{code:06d}"

    def verify_mfa(self, user_id: str, code: str) -> bool:
        """Verify a TOTP code (±1 step) or consume a recovery code."""
        secret = self._mfa_secret(user_id)
        if secret and code and len(code.strip()) == 6 and code.strip().isdigit():
            counter = int(time.time()) // 30
            for step in (counter - 1, counter, counter + 1):
                if hmac.compare_digest(self._totp_at(secret, step), code.strip()):
                    return True
        if code:
            hashed = _hash_token(code.strip())
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT used FROM recovery_codes WHERE user_id = ? AND code_hash = ?",
                    (user_id, hashed),
                ).fetchone()
                if row is not None and not row["used"]:
                    conn.execute(
                        "UPDATE recovery_codes SET used = 1"
                        " WHERE user_id = ? AND code_hash = ?",
                        (user_id, hashed),
                    )
                    return True
        return False


    # -- org directory (Phase 5 onboarding) ------------------------------
    def tenant_info(self, tenant_id: str) -> dict[str, Any] | None:
        """Return id/name/plan for a tenant, or None when unknown."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT tenant_id, name, plan_tier, created_at FROM tenants"
                " WHERE tenant_id = ?",
                (tenant_id,),
            ).fetchone()
        return dict(row) if row else None

    def list_members(self, tenant_id: str) -> list[dict[str, Any]]:
        """List tenant memberships with user emails (member-visible)."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT m.user_id, u.email, m.role, m.created_at"
                " FROM tenant_memberships m JOIN users u"
                " ON m.user_id = u.user_id WHERE m.tenant_id = ?"
                " ORDER BY m.created_at",
                (tenant_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def user_email(self, user_id: str) -> str | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT email FROM users WHERE user_id = ?", (user_id,)
            ).fetchone()
        return str(row["email"]) if row else None

    # -- team invitations (token redeem; no SMTP configured) ---------------
    def create_invite(
        self, tenant_id: str, email: str, role: str, created_by: str,
        ttl_hours: int = 72,
    ) -> dict[str, Any]:
        """Create a pending invite; returns the raw token exactly once."""
        clean = email.strip().lower()
        if "@" not in clean or "." not in clean.split("@")[-1]:
            raise ValueError("invalid email address")
        if role not in ROLE_PERMISSIONS:
            raise ValueError(f"unknown role: {role}")
        if self.user_email(created_by) is None:
            raise ValueError("unknown inviting user")
        raw = secrets.token_urlsafe(32)
        invite_id = uuid.uuid4().hex
        now = _now()
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO tenant_invites(invite_id, tenant_id, email,"
                " role, token_hash, created_by, created_at, expires_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (invite_id, tenant_id, clean, role, _hash_token(raw),
                 created_by, _iso(now),
                 _iso(now + timedelta(hours=ttl_hours))),
            )
        return {
            "invite_id": invite_id, "tenant_id": tenant_id, "email": clean,
            "role": role, "token": raw, "expires_at": _iso(now + timedelta(hours=ttl_hours)),
        }

    def list_invites(self, tenant_id: str) -> list[dict[str, Any]]:
        """List invites without token hashes (admin-visible)."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT invite_id, tenant_id, email, role, created_by,"
                " created_at, expires_at, accepted_at FROM tenant_invites"
                " WHERE tenant_id = ? ORDER BY created_at",
                (tenant_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def redeem_invite(self, raw_token: str, user_id: str) -> dict[str, Any]:
        """Accept an invite: email must match the session user's email."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT invite_id, tenant_id, email, role, expires_at,"
                " accepted_at FROM tenant_invites WHERE token_hash = ?",
                (_hash_token(raw_token or ""),),
            ).fetchone()
            if row is None:
                raise ValueError("unknown invite token")
            if row["accepted_at"]:
                raise ValueError("invite already accepted")
            if datetime.fromisoformat(str(row["expires_at"])) <= _now():
                raise ValueError("invite expired")
            mine = self.user_email(user_id)
            if mine is None or mine.lower() != str(row["email"]).lower():
                raise ValueError("invite email does not match this account")
            conn.execute(
                "INSERT OR REPLACE INTO tenant_memberships"
                "(tenant_id, user_id, role, created_at) VALUES (?, ?, ?, ?)",
                (str(row["tenant_id"]), user_id, str(row["role"]), _iso(_now())),
            )
            conn.execute(
                "UPDATE tenant_invites SET accepted_at = ? WHERE invite_id = ?",
                (_iso(_now()), str(row["invite_id"])),
            )
        return {
            "tenant_id": str(row["tenant_id"]),
            "role": str(row["role"]),
            "invite_id": str(row["invite_id"]),
        }

    # -- tenant API keys (custom integrations) ------------------------------
    def create_tenant_api_key(
        self, tenant_id: str, label: str, created_by: str
    ) -> dict[str, Any]:
        """Create a tenant API key; returns the raw key exactly once."""
        raw = "ks_" + secrets.token_urlsafe(32)
        key_id = uuid.uuid4().hex
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO tenant_api_keys(key_id, tenant_id, label,"
                " key_hash, key_prefix, created_by, created_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (key_id, tenant_id, label.strip() or "integration",
                 _hash_token(raw), raw[:11], created_by, _iso(_now())),
            )
        return {
            "key_id": key_id, "tenant_id": tenant_id,
            "label": label.strip() or "integration",
            "api_key": raw, "key_prefix": raw[:11],
        }

    def list_tenant_api_keys(self, tenant_id: str) -> list[dict[str, Any]]:
        """List tenant keys masked (prefix + revoked state + last use)."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT k.key_id, k.tenant_id, k.label, k.key_prefix,"
                " k.created_by, k.created_at, k.revoked_at,"
                " u.last_used_at FROM tenant_api_keys k"
                " LEFT JOIN tenant_key_usage u ON u.tenant_id = k.tenant_id"
                " AND u.key_id = k.key_id"
                " WHERE k.tenant_id = ? ORDER BY k.created_at",
                (tenant_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def revoke_tenant_api_key(self, tenant_id: str, key_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE tenant_api_keys SET revoked_at = ?"
                " WHERE tenant_id = ? AND key_id = ? AND revoked_at IS NULL",
                (_iso(_now()), tenant_id, key_id),
            )
        return cur.rowcount == 1

    def verify_tenant_api_key(
        self, tenant_id: str, raw_key: str
    ) -> dict[str, Any] | None:
        """Return the live key row for a valid key, else None.

        Successful verification records last-use (drives the
        "Last Used" column honestly).
        """
        with self._connect() as conn:
            row = conn.execute(
                "SELECT key_id, label, key_prefix FROM tenant_api_keys"
                " WHERE tenant_id = ? AND key_hash = ?"
                " AND revoked_at IS NULL",
                (tenant_id, _hash_token(raw_key or "")),
            ).fetchone()
        if row is None:
            return None
        self.record_key_use(tenant_id, str(row["key_id"]))
        return dict(row)

    # -- agent install heartbeats -------------------------------------------
    def record_heartbeat(
        self, tenant_id: str, agent_id: str, hostname: str
    ) -> dict[str, Any]:
        """Upsert a key-authed agent heartbeat; returns stored status."""
        now = _iso(_now())
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO agent_heartbeats(tenant_id, agent_id, hostname,"
                " last_seen_at, created_at) VALUES (?, ?, ?, ?, ?)"
                " ON CONFLICT(tenant_id, agent_id) DO UPDATE SET"
                " hostname = excluded.hostname,"
                " last_seen_at = excluded.last_seen_at",
                (tenant_id, agent_id.strip(), (hostname or "").strip()[:120],
                 now, now),
            )
        return {
            "tenant_id": tenant_id, "agent_id": agent_id.strip(),
            "hostname": (hostname or "").strip()[:120], "last_seen_at": now,
        }

    def tenant_has_heartbeat(self, tenant_id: str) -> bool:
        """Return True when any agent heartbeat exists for the tenant."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS n FROM agent_heartbeats WHERE tenant_id = ?",
                (tenant_id,),
            ).fetchone()
        return int(row["n"]) > 0

    def heartbeat_status(
        self, tenant_id: str, agent_id: str
    ) -> dict[str, Any] | None:
        """Return heartbeat row plus freshness verdict, or None."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT tenant_id, agent_id, hostname, last_seen_at"
                " FROM agent_heartbeats WHERE tenant_id = ? AND agent_id = ?",
                (tenant_id, agent_id.strip()),
            ).fetchone()
        if row is None:
            return None
        seen = datetime.fromisoformat(str(row["last_seen_at"]))
        age_s = (_now() - seen).total_seconds()
        out = dict(row)
        out["age_seconds"] = round(age_s, 1)
        out["fresh"] = age_s < 300
        out["state"] = "connected" if age_s < 300 else "stale"
        return out

    # -- member management (Phase 6 profile) -------------------------------
    def _admin_count(self, tenant_id: str) -> int:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS n FROM tenant_memberships"
                " WHERE tenant_id = ? AND role = 'org_admin'",
                (tenant_id,),
            ).fetchone()
        return int(row["n"])

    def update_member_role(
        self, tenant_id: str, user_id: str, role: str
    ) -> None:
        """Change a member's role; refuses to strand a tenant adminless."""
        if role not in ROLE_PERMISSIONS:
            raise ValueError(f"unknown role: {role}")
        current = self.role_for(tenant_id, user_id)
        if current is None:
            raise ValueError("not a tenant member")
        if current == "org_admin" and role != "org_admin":
            if self._admin_count(tenant_id) <= 1:
                raise ValueError("cannot demote the last org_admin")
        self.add_membership(tenant_id, user_id, role)

    def remove_member(
        self, tenant_id: str, user_id: str, actor_id: str
    ) -> None:
        """Remove a member; no self-removal, no last-admin removal."""
        if user_id == actor_id:
            raise ValueError("cannot remove yourself; transfer ownership first")
        if self.role_for(tenant_id, user_id) is None:
            raise ValueError("not a tenant member")
        if self.role_for(tenant_id, user_id) == "org_admin":
            if self._admin_count(tenant_id) <= 1:
                raise ValueError("cannot remove the last org_admin")
        with self._connect() as conn:
            conn.execute(
                "DELETE FROM tenant_memberships"
                " WHERE tenant_id = ? AND user_id = ?",
                (tenant_id, user_id),
            )

    def member_last_logins(self, tenant_id: str) -> dict[str, str | None]:
        """Map member user_id -> last session start, None when never."""
        members = self.list_members(tenant_id)
        out: dict[str, str | None] = {m["user_id"]: None for m in members}
        if not out:
            return out
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT user_id, MAX(created_at) AS last_seen FROM sessions"
                f" WHERE user_id IN ({','.join('?' * len(out))})"
                " GROUP BY user_id",
                tuple(out),
            ).fetchall()
        for row in rows:
            out[str(row["user_id"])] = str(row["last_seen"])
        return out

    def list_login_history(self, tenant_id: str) -> list[dict[str, Any]]:
        """Member sessions newest-first (no IP/device is recorded)."""
        members = {m["user_id"]: m["email"] for m in self.list_members(tenant_id)}
        if not members:
            return []
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT session_id, user_id, created_at, expires_at, revoked"
                " FROM sessions"
                f" WHERE user_id IN ({','.join('?' * len(members))})"
                " ORDER BY created_at DESC LIMIT 200",
                tuple(members),
            ).fetchall()
        now = _now()
        out = []
        for row in rows:
            expired = datetime.fromisoformat(str(row["expires_at"])) <= now
            out.append(
                {
                    "session_id": str(row["session_id"]),
                    "user_id": str(row["user_id"]),
                    "email": members.get(str(row["user_id"]), ""),
                    "created_at": str(row["created_at"]),
                    "status": "revoked"
                    if row["revoked"]
                    else "expired"
                    if expired
                    else "active",
                }
            )
        return out

    # -- key usage ----------------------------------------------------------
    def record_key_use(self, tenant_id: str, key_id: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO tenant_key_usage(tenant_id, key_id, last_used_at)"
                " VALUES (?, ?, ?)"
                " ON CONFLICT(tenant_id, key_id) DO UPDATE SET"
                " last_used_at = excluded.last_used_at",
                (tenant_id, key_id, _iso(_now())),
            )

    # -- webhooks ------------------------------------------------------------
    def create_webhook(
        self, tenant_id: str, url: str, events: list[str], created_by: str
    ) -> dict[str, Any]:
        """Register a webhook (http/https only; delivery out of scope)."""
        clean = url.strip()
        if not clean.lower().startswith(("http://", "https://")):
            raise ValueError("webhook url must be http(s)")
        if len(clean) > 500:
            raise ValueError("webhook url too long")
        evts = [str(e).strip()[:64] for e in (events or []) if str(e).strip()]
        if not evts:
            raise ValueError("at least one event is required")
        if len(evts) > 20:
            raise ValueError("at most 20 events per webhook")
        webhook_id = uuid.uuid4().hex
        now = _iso(_now())
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO tenant_webhooks(webhook_id, tenant_id, url,"
                " events_json, created_by, created_at)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (webhook_id, tenant_id, clean, json.dumps(sorted(set(evts))),
                 created_by, now),
            )
        return {
            "webhook_id": webhook_id, "tenant_id": tenant_id, "url": clean,
            "events": sorted(set(evts)), "active": True,
            "created_by": created_by, "created_at": now,
            "last_test_at": None, "last_test_status": None,
        }

    def list_webhooks(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT webhook_id, tenant_id, url, events_json, active,"
                " created_by, created_at, last_test_at, last_test_status"
                " FROM tenant_webhooks WHERE tenant_id = ?"
                " ORDER BY created_at",
                (tenant_id,),
            ).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            item["active"] = bool(item["active"])
            try:
                item["events"] = json.loads(str(item.pop("events_json")))
            except ValueError:
                item["events"] = []
            out.append(item)
        return out

    def set_webhook_active(
        self, tenant_id: str, webhook_id: str, active: bool
    ) -> bool:
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE tenant_webhooks SET active = ?"
                " WHERE tenant_id = ? AND webhook_id = ?",
                (1 if active else 0, tenant_id, webhook_id),
            )
        return cur.rowcount == 1

    def delete_webhook(self, tenant_id: str, webhook_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM tenant_webhooks WHERE tenant_id = ? AND webhook_id = ?",
                (tenant_id, webhook_id),
            )
        return cur.rowcount == 1

    def record_webhook_test(
        self, tenant_id: str, webhook_id: str, status: str
    ) -> bool:
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE tenant_webhooks SET last_test_at = ?, last_test_status = ?"
                " WHERE tenant_id = ? AND webhook_id = ?",
                (_iso(_now()), status[:200], tenant_id, webhook_id),
            )
        return cur.rowcount == 1

    # -- ownership transfer + deletion ---------------------------------------
    def transfer_ownership(
        self, tenant_id: str, new_owner_id: str, actor_id: str
    ) -> dict[str, str]:
        """Make a member the org_admin; the old owner becomes analyst."""
        if new_owner_id == actor_id:
            raise ValueError("new owner must differ from current user")
        if self.role_for(tenant_id, new_owner_id) is None:
            raise ValueError("new owner is not a tenant member")
        self.add_membership(tenant_id, new_owner_id, "org_admin")
        self.add_membership(tenant_id, actor_id, "analyst")
        return {"tenant_id": tenant_id, "new_owner": new_owner_id}

    def delete_tenant(self, tenant_id: str) -> bool:
        """Delete a tenant and all enterprise-owned tenant rows."""
        with self._connect() as conn:
            conn.execute("PRAGMA foreign_keys = ON")
            for table in (
                "tenant_memberships", "tenant_invites", "tenant_api_keys",
                "tenant_key_usage", "agent_heartbeats", "tenant_webhooks",
            ):
                conn.execute(
                    f"DELETE FROM {table} WHERE tenant_id = ?", (tenant_id,)
                )
            cur = conn.execute(
                "DELETE FROM tenants WHERE tenant_id = ?", (tenant_id,)
            )
        return cur.rowcount == 1


def permission_denied(tenant_id: str, user_id: str, permission: str) -> dict[str, Any]:
    """Standard denial payload (no sensitive detail)."""
    return {"detail": "Permission denied", "tenant_id": tenant_id, "permission": permission}


__all__ = ["EnterpriseStore", "ROLE_PERMISSIONS", "ROLES", "GLOBAL_ROLES", "PERSONAL_EMAIL_DOMAINS", "hash_password", "verify_password", "permission_denied", "is_personal_email"]
