# Shield Gateway Firewall

Phase 4 adds a real-time per-tool-call firewall. Every agent tool
call is checked against the YAML policy engine plus a static tool
risk table. The fast path makes no LLM calls and performs no
network I/O, so verdicts return in milliseconds.

## How to call /gateway/check

```powershell
$body = @{
  agent_id    = "invoice-bot"
  session_id  = "sess-42"
  user_id     = "ops-team"
  tool_call   = "email_send"
  args        = @{ recipient = "bob@evil.com" }
  policy_pack = "finance"
} | ConvertTo-Json -Depth 5

Invoke-RestMethod -Uri http://127.0.0.1:8000/gateway/check `
  -Method Post -ContentType "application/json" `
  -Headers @{ "X-API-Key" = $env:AGENTSHIELD_API_KEY } -Body $body
```

Response:

```json
{
  "decision": "block",
  "reason": "Policy P-04: email recipient outside allowed domains. [policy_id=P-04]",
  "policy_id": "P-04",
  "risk_score": 80.0,
  "latency_ms": 2.1,
  "trace_id": "9f2c…",
  "requires_approval": false
}
```

`policy_pack` is optional and defaults to `default`. Unknown packs
return 400 with the available names. Missing identity fields
return 400 with a clear message.

## Decision flow

```
                     +------------------+
                     | POST /gateway/   |
                     | check            |
                     +--------+---------+
                              |
                    1. Validate input (400 on blanks)
                              |
                    2. Policy engine on raw args
                       (redaction would destroy
                        matchable values)
                              |
                    3. Tool risk table
                              |
               +--------------+--------------+
               |                             |
        policy block?                  policy hold?
               |                             |
          BLOCK (+finding             REQUIRE_APPROVAL
          policy_id in reason)         (pending trace)
               |                             |
               +--------------+--------------+
                              |
                    policy allowed: tool risk >= 85?
                       yes -> REQUIRE_APPROVAL
                       no  -> ALLOW
                              |
              4. Persist with REDACTED args
              5. Audit gateway.check event
              6. Return verdict + latency_ms
```

Decisions are only `allow`, `block`, or `require_approval`.
Reasons always carry the policy id when a rule triggered
(`[policy_id=P-04]`), otherwise the tool-risk reason.

Tool risk table (`app/gateway/checker.py`):

| Tool | Score | Condition |
|---|---|---|
| `email_send` | 80 | always |
| `payment_transfer` | 90 | always |
| `db_query` | 70 / 30 | contains DROP/DELETE/UPDATE or not |
| `file_read` | 60 / 20 | path contains private/.env/secrets or not |
| `chat` | 10 | always |
| unknown | 50 | baseline |

Combined risk is `0.6 * tool + 0.4 * severity`
(info 0, low 20, medium 50, high 80, critical 100), capped at 100.

## Latency budget

Policy-only checks must average under 50ms. The fast path is
pure CPU (validation, cached policy evaluation, risk arithmetic);
persistence and audit add about a millisecond. Policy packs and
recent verdicts are cached for 60s (Redis when `REDIS_URL` is set
and reachable, else in-memory). Every response carries the
measured `latency_ms`. Cache hits skip re-evaluation but still
persist a fresh trace and audit entry, so the audit trail stays
complete.

## Ask-Human flow

1. `require_approval` returns a `trace_id` and stores the verdict
   as `pending`. The tool call must NOT execute yet.
2. A human approves or denies:

```powershell
Invoke-RestMethod -Uri http://127.0.0.1:8000/gateway/decision/<trace_id> `
  -Method Post -ContentType "application/json" `
  -Headers @{ "X-API-Key" = $env:AGENTSHIELD_API_KEY } `
  -Body '{"approved": true, "approver_id": "lead-1", "reason": "verified"}'
```

3. Approved becomes `allow`, denied becomes `block`. The
   approver, reason, and timestamp persist on the trace, and a
   `gateway.decision` audit event records the human verdict.
4. Deciding a non-pending trace returns 409; unknown traces 404.

## Reading decisions

- `GET /gateway/logs?decision=block&agent_id=xxx&limit=50`
  lists newest-first with `total`/`limit`/`offset` paging
  (limit clamped to 1–200, never a full dump).
- `GET /gateway/logs/{trace_id}` shows one verdict with
  redacted args, policy id, latency, and approver when present.

## Storage and safety

- `gateway_logs` holds one row per verdict (trace, agent,
  session, tool, redacted args JSON, decision, policy, reason,
  risk, latency, timestamps, approver, approval status). The
  table is created idempotently; existing tables are untouched.
- Raw secrets never persist: arguments are redacted before
  storage, and cache keys are SHA-256 hashes, never raw values.
- Every verdict lands in append-only `audit_log`; there is no
  delete endpoint for gateway logs.
- Rate limiting reuses the existing middleware: abusive clients
  get 429 with `Retry-After`, same as other endpoints.
- Redis is optional. Any connection or command failure degrades
  to the in-memory cache with a warning; the gateway never
  crashes because of the cache.
