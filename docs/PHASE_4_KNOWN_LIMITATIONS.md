# Phase 4 Known Limitations

- **Nothing is execution-verified.** No shell existed in the build
  environment; tests, Docker, server, Redis, and PostgreSQL paths are
  code-inspected only.
- Runtime store is SQLite. PostgreSQL is schema/config-ready; the
  psycopg driver cutover (requirements + store port) remains.
- Rate limiting is distributed only with Redis reachable; otherwise
  it is single-process and labels itself development-only.
- Workers are a library (`JobStore.run_once`), not a deployed
  daemon; a worker process and schedule timer must be run by the
  operator (see deployment guide).
- Registration is open bootstrap; invitations/admin provisioning,
  account lockout counters, and login throttling beyond the global
  limiter are not implemented. SSO/OIDC/SAML is an extension point.
- MFA is TOTP + recovery codes; WebAuthn is not implemented.
- Agent-key XOR crypto and plaintext `.env` provider keys remain
  (documented in the security review) pending AEAD/KMS work.
- DNS-resolution SSRF check for agent endpoints is not implemented.
- Evidence tenant controls are helper functions; existing evidence
  rows are not yet stamped with tenant metadata at write time.
- Frontend foundation is session/tenant-context only; full auth
  screens, role-aware navigation, and the 24-screen dashboard are
  future work connected to these APIs.
- Continuous monitoring enqueues scheduled twin scans; it does not
  yet ingest real customer environment events.
