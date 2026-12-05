# Phase 4 P0 Security Closure Report

Overall status: **PARTIALLY COMPLETE — BLOCKERS REMAIN**
(implementation complete in code; execution verification pending)

> NOTE (2026-12-01, post Phase-0 router split): `require_api_key` moved
> `app/main.py`→`app/auth.py` verbatim (single guard home); handler file
> refs below map to `app/*_api.py` routers. `app/main.py` is 462 lines.

## P0.1 Secure agent-key encryption — IMPLEMENTED BUT NOT VERIFIED

- Files: `app/agents/key_crypto.py` (new), `app/agents/registry.py`
  (encrypt/decrypt delegate to AEAD; XOR kept only as the explicit
  legacy migration path), `scripts/migrate_agent_keys.py` (new,
  dry-run + secret backup + fail-closed), `requirements.txt`
  (`cryptography>=44,<46` added — install into the project `.venv`
  with `pip install -r requirements.txt` before running tests).
- Decisions: AES-256-GCM, random 12-byte nonces, endpoint context as
  AAD, `v1:key_id:nonce:ct` envelopes, env/file key provider,
  previous-key rotation overlap, no silent production key generation.
- Risks: deployments must install the new dependency; losing the
  master key/secret file still loses agent keys (documented).
- Tests: `tests/test_p0_security_closure.py` — round-trip, tamper,
  wrong key/context, bad nonce, rotation, legacy migration,
  no-plaintext persistence. **Not executed here**: both shell routes
  were attempted — the sandboxed shell fails with
  `windows_elevated setup required` before any command starts, and
  unsandboxed execution was denied (approval prompts disabled).
- Rollback: keep the legacy decrypt path until every record shows a
  `v1:` envelope; rollback is redeploying the prior image (legacy
  records remain readable; v1 records require the new code).

## P0.2 Core tenant isolation — IMPLEMENTED BUT NOT VERIFIED

- Files: `app/database.py` (tenant columns, `tenant_visible`,
  tenant-filtered scan/agent reads, audited `assign_record_tenant`),
  `app/judge/evidence.py` (tenant/actor stamped at creation,
  tenant-filtered reads), `migrations/002_core_tenant_scope.sql`.
- Decisions: unassigned legacy rows (`tenant_id=''`) are hidden from
  all tenant contexts and never auto-assigned; ownership moves only
  via the audited assignment function.
- Risks: per-record tenant stamping on every legacy write path is
  incremental — routes without tenant context still create
  unassigned rows (hidden, safe, but requiring assignment).
- Tests: scan/evidence/agent isolation, unassigned protection,
  audited assignment. Not executed here.
- Rollback: columns are additive; redeploy prior image (new tenant
  values remain stored harmlessly).

## P0.3 Legacy API RBAC — IMPLEMENTED BUT NOT VERIFIED

- Files: `app/main.py` (production gate in `require_api_key`:
  key + enterprise session + tenant permission; reads
  `findings:read`, mutations `twins:operate`),
  `docs/LEGACY_API_AUTHORIZATION_MATRIX.md`.
- Decisions: development/test keep documented key-only compat mode;
  production denies key-only access (403) and viewer mutations.
- Risks: coarse method-based mapping is a floor, not per-route
  granularity; enterprise-session dependency adds a store lookup
  per production legacy request.
- Tests: production key-only denied, session allowed, viewer
  mutation denied/read allowed. Not executed here.
- Rollback: remove the production gate block; dev behavior unchanged.

## P0.4 Safe production defaults — IMPLEMENTED BUT NOT VERIFIED

- Files: `docker-compose.prod.yml` (new fail-closed production
  profile), `app/main.py` (startup config gate + structured
  logging), `docs/PRODUCTION_DEPLOYMENT_SECURITY.md`.
- Decisions: three independent fail-closed layers (Compose variable
  requirement, startup config assertion, route-level production
  gate); Redis internal-only; persistent named volumes; non-root.
- Risks: production profile is untested until Compose runs it;
  startup gate depends on TestClient/lifespan behavior in tests.
- Tests: config fail-closed unit coverage in the P0 test file;
  Compose production auth tests must run on the developer machine.
- Rollback: use the development Compose profile locally only.

## Known limitations

KMS/Vault, SSO, PostgreSQL runtime, worker daemon, DNS-validated
SSRF, and per-route permission granularity remain open (P1/P2 from
the readiness audit). No customer data or agent keys should be
onboarded until the P0 test file and the production Compose profile
are executed and green on a real host.
