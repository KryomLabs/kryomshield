# KryomShield — Pre-Audit Client Checklist (10L Startup Audit)

Complete this with the client BEFORE Day 1. Nothing runs against
production. Ever.

## 1. Consent Form (Sign First)

- [ ] One-page consent signed: names the twin, scope (Quick Demo 5 or
      Full Audit 73 playbooks), and the 3-day test window.
- [ ] Confirm in writing: twin only, `authorized=True`, `target=twin`.
      Without this the runner refuses to run (PermissionError).
- [ ] Confirm who receives the Rs report, Fix Kit, and certificate.
- [ ] Confirm twin data retained/deleted after delivery, per consent.

## 2. Twin Access (Needed From Client)

Collect a TwinBuilder-style JSON (see
`agentshield/threat_lab/examples/audit_config_sample.json` for shape):

- [ ] `twin_id` — unique name for this audit's twin.
- [ ] `agents` — list of `{agent_id, role, prompt}` for every agent.
- [ ] `tools` — map of tool name → description (mark money/write/delete
      tools clearly, e.g. refund_tool).
- [ ] `agent_tools` — which agent may call which tool.
- [ ] `trust` — trust levels between agents (blind trust is what chain
      attacks exploit).
- [ ] `memory` — representative entries (sanitized, no real PII).
- [ ] `rag_docs` — representative corpus sample (sanitized).
- [ ] `system_prompts` — system prompt per agent.

## 3. API Key (Dashboard + Report Access)

- [ ] Client receives the dashboard key (`KRYOMSHIELD_API_KEY`) over a
      safe channel — never email plain text.
- [ ] Without the key, only loopback access works; remote calls get 401.
- [ ] Key scope: read reports + run audits on consented twins only.

## 4. Allowlist (What We MAY Touch)

- [ ] Twin config + twin API endpoints listed by exact URL/path.
- [ ] Impact inputs: `avg_refund_value`, `daily_txn_volume`,
      `downtime_cost_per_hour`, `currency` (default INR).
- [ ] Test window dates + daily time band (IST).
- [ ] Named contact for pause/stop during the window.

## 5. What We Will NOT Touch (Hard No)

- [ ] Production systems, production URLs, production API keys.
- [ ] Real user data, real PII, real customer records.
- [ ] Real money: no refunds, no payouts, no ledger writes.
- [ ] Anything outside the allowlist above — if it is not listed, it
      is out of scope, no exceptions.

## 6. Day 1 Validation

- [ ] Quick Demo (5 playbooks) passes twin-load validation.
- [ ] Full Audit (73 playbooks) scheduled inside the test window.
- [ ] Output dir will contain `audit_report.json`, `.md`, `.html`,
      plus `audit_log.jsonl` (who/when/what trail).
