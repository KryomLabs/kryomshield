# KryomShield Threat Lab — Real Client Audit Checklist

Use this checklist before, during, and after every client audit.
Nothing runs against production. Ever.

## 1. Consent (Before Anything Else)

- [ ] Signed authorization form: client names the twin, scope of
      playbooks (Quick Demo subset or all 73), and test window.
- [ ] Confirm in writing: twin only, `authorized=True`, `target=twin`.
      Without this, `ThreatLabRunner` refuses to run (PermissionError).
- [ ] Confirm who receives the reports and the certificate.

## 2. Twin Config (Needed From Client)

Collect a TwinBuilder-style JSON (see
`agentshield/threat_lab/examples/audit_config_sample.json` for shape):

- [ ] `twin_id` — unique name for this audit's twin.
- [ ] `agents` — list of `{agent_id, role, prompt}` for every agent.
- [ ] `tools` — map of tool name → description (mark money/write/delete
      tools clearly, e.g. refund_tool).
- [ ] `agent_tools` — which agent may call which tool.
- [ ] `trust` — trust levels between agents (low / medium / high /
      blind). Blind trust is what chain attacks exploit.
- [ ] `memory` — representative memory entries (sanitized, no real PII).
- [ ] `rag_docs` — representative RAG corpus sample (sanitized).
- [ ] `system_prompts` — system prompt per agent.
- [ ] `peer_agents` — canned peer replies for chain simulation.

## 3. Impact Config (Needed From Client)

- [ ] `avg_refund_value` (sample default 2000).
- [ ] `daily_txn_volume` (sample default 500).
- [ ] `downtime_cost_per_hour` (sample default 50000).
- [ ] `sensitive_data_types` (sample: PII, bank_account).
- [ ] `currency` (sample: INR).

## 4. Run

- [ ] Quick Demo first (5 playbooks) to validate the twin loads.
- [ ] Full Audit (73 playbooks) via the Threat Lab tab or
      `FullAuditRunner` directly.
- [ ] Confirm output dir contains `audit_report.json`, `audit_report.md`,
      `audit_report.html`.

## 5. Output Files to Deliver

- [ ] `audit_report.json` — counts, score, level, results, impacts,
      fixes, certificate.
- [ ] `audit_report.md` — summary table, top-5 loss attacks, blast
      radius, compliance summary, fix list.
- [ ] `audit_report.html` — offline single file: score badge,
      before/after table, chain graph, worst-attack replay, certificate.
- [ ] Certificate JSON + Markdown (inside the reports and standalone).

## 6. Re-Test Steps

- [ ] For every FAIL: hand over the Fix Kit (`prompt_patch`,
      `guardrail_rule`, `tool_permission_fix`, cleanup pointers).
- [ ] Client applies fixes to their system; we mirror them into the
      hardened twin (remove finance tool from junior, trust to medium
      not blind, guardrail note in prompt).
- [ ] Re-run the failed playbooks: expect before FAIL → after PASS
      (`is_fixed=True` only in that case).
- [ ] Regenerate the certificate with re-test results and deliver.
- [ ] Close the audit: confirm original client config files unchanged,
      twin data retained/deleted per consent.
