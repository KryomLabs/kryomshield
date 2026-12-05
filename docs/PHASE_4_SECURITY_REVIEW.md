# Phase 4 Security Review

## Implemented and code-verified (not yet executed)

- Passwords: PBKDF2-HMAC-SHA256 (600k iterations), never plaintext,
  never logged (`app/enterprise/store.py`).
- Sessions: random tokens stored SHA-256-hashed, 12h expiry,
  explicit revocation; expired/revoked sessions rejected.
- MFA: RFC 6238 TOTP (±1 step) with hashed single-use recovery codes.
- RBAC: 8 roles, deny-by-default, tenant-scoped `has_permission()`.
- Tenancy: membership-resolved context; cross-tenant reads denied in
  the enterprise API (tested in `tests/test_phase4_enterprise.py`).
- Tier gating: server-side `tier_has()` for export/audit features.
- Secrets: env or `*_FILE` resolution; config health never returns
  values; production without an API key fails closed.
- Rate limiting: Redis fixed-window when `REDIS_URL` is set; the
  in-memory fallback labels itself development-only.

## Remaining risks (open)

- Agent API keys still use the custom SHA-256-stream XOR scheme in
  `app/agents/registry.py` — replace with AEAD (Fernet/AES-GCM) and a
  KMS-held key before production secrets are entrusted.
- Provider keys persist in plaintext `.env` via `app/settings.py`
  (mode 600 attempted). Move to a secrets manager.
- SSRF: agent endpoint validation blocks literal private IPs and
  metadata hosts, but DNS names are not resolved/checked
  (`app/agents/registry.py`) — add resolution-time validation.
- Registration endpoint is open (bootstrap); gate it behind an
  invitation or admin flow before internet exposure.
- No CSRF token on session endpoints (token is header-carried, not
  cookie-based, which limits CSRF exposure); revisit if cookies are
  adopted. SSO/OIDC is an extension point, not implemented.
- PostgreSQL row-level security not yet applied (application-level
  authorization is the control today, per design).

## Not claimed

No penetration test, dependency scan, or Docker scan was run (no
shell in this environment). All items above are code-inspected.
