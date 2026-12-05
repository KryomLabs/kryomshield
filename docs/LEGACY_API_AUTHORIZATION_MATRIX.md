# Legacy API Authorization Matrix (P0.3)

## Modes

- **Development/test (compatibility mode):** legacy routes accept
  the shared `X-API-Key` as before (or loopback/dashboard rules).
  This mode exists for local development only.
- **Production:** the shared key is necessary but **not sufficient**.
  Every legacy route additionally requires `X-Session-Token` +
  `X-Tenant-Id` headers for an enterprise user whose tenant role
  grants the mapped permission. Enforcement lives in
  `app/main.py::require_api_key`.

## Permission mapping (legacy surface)

| Operation class | Required permission | Viewer | Analyst | Auditor | Operator* | Admin |
|---|---|---|---|---|---|---|
| GET/HEAD reads (scans, evidence, policies, gateway logs) | `findings:read` | allow | allow | allow | allow | allow |
| POST/PUT/DELETE mutations (scans, agents, gateway decide, settings) | `twins:operate` | deny | deny | deny | allow | allow |
| Tenant member management (`/api/enterprise/*`) | `users:manage` | deny | deny | deny | deny | allow |
| Job/schedule creation (`/api/enterprise/*`) | `twins:operate` | deny | deny | deny | allow | allow |
| Export PDF/CSV, audit-log view | tier gate + key/session rules | deny off-enterprise | — | — | — | — |

\*Operator = `redteam_operator`/`security_admin` roles holding
`twins:operate` in the Phase 4 role matrix
(`app/enterprise/store.py::ROLE_PERMISSIONS`).

## Rules

- Deny by default: unknown roles and unknown features get nothing.
- A tenant id from the client is only a claim; authorization checks
  verified membership for that exact tenant.
- The shared API key can never bypass tenant authorization in
  production (tested: key-only production request returns 403).
- Routes that cannot yet be tenant-scoped per-record rely on this
  gate plus the P0.2 tenant filters in the data layer.
