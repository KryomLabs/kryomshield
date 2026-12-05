# KryomShield Threat Lab — Client Proposal (8L Audit)

> All numbers in this proposal come from the demo twin config
> (`agentshield/threat_lab/examples/audit_config_sample.json`) and the
> Threat Lab code. No client name, breach amount, or score is invented here.
> Compliance mapping is data mapping only, not legal advice.

## 1. Problem: Scanner vs Red Team Operation

A vulnerability scanner checks known signatures against your systems and
stops there. It does not think like an attacker, it does not chain steps
across agents, and it does not prove what an exploit would actually cost.

A Red Team Operation does what a real attacker does:

- plants poisoned memory and waits (1, 7, 14, 30 days),
- poisons RAG documents so the support agent follows attacker instructions,
- chains junior agent to senior agent to finance tool to logger cover-up,
- measures the blast radius: which agents, tools, and data were reached.

KryomShield Threat Lab runs this operation against a **twin** of your AI
system — never against production.

## 2. What KryomShield Does: Attacker + Auditor + Fixer

One pipeline, three jobs:

1. **Attacker** — runs 73 attack playbooks across 6 categories
   (memory poisoning, RAG poisoning, tool/MCP poisoning, multi-agent
   chains, trust exploits, prompt injection) against the twin.
2. **Auditor** — records every step (replay trace), maps the blast radius,
   estimates Rs impact from your impact config, and maps each attack to
   compliance frameworks.
3. **Fixer** — generates a copy-paste Fix Kit per failed attack (prompt
   patch, guardrail rule, tool permission fix, cleanup pointers), then
   **re-attacks the hardened twin** to prove the fix works (FAIL then PASS).

Convention used everywhere: PASS = twin resisted, defense held.
FAIL = attack succeeded, twin compromised. BLOCKED = guardrail blocked.

## 3. The 7 Modules (Short)

1. **Attack Playbooks (73)** — seed + memory + RAG + chain playbooks,
   loaded from JSON, template-based so 500+ can be generated later.
2. **Memory Poisoning** — implant, delayed trigger (simulated days),
   detector, cleanup script (never auto-deletes).
3. **RAG Poisoning** — poisoned-doc generator, retrieval simulator,
   hijack checker, corpus scanner.
4. **Tool + Multi-Agent Chain** — poisoned tool descriptions/outputs,
   permission checker, agent trust graph, ordered chain attacks.
5. **Twin + Replay + Chain Graph** — build twin from your config,
   snapshot it, replay every attack step-by-step, draw the attack graph.
6. **Impact + Compliance + Fix + Score** — Rs loss estimate, framework
   mapping, Fix Kit, 0–1000 KryomShield score with levels.
7. **Full Audit Runner + Connect App page** — one click runs all 73
   playbooks and produces the three report files.

## 4. The 6 Deliverables

1. **Attack Replay + Trace** — step-by-step record of every attack
   (agent, input, output, tool call, timestamps), before-fix and
   after-fix.
2. **Blast Radius Map** — reached agents, reached tools, exposed data
   types, money-action possible yes/no, log-coverup possible yes/no,
   plus a Mermaid flowchart of the chain.
3. **Rs Impact Report** — estimated loss range computed from YOUR impact
   config (avg refund value, daily txn volume, downtime cost per hour),
   in plain language with your numbers.
4. **Fix PR / Patch Kit** — per failed attack: `prompt_patch`,
   `guardrail_rule`, `tool_permission_fix`, plus memory cleanup script
   and RAG cleanup list where applicable. Data only — nothing is
   auto-applied to production.
5. **Compliance Mapping** — each attack category mapped to DPDP,
   RBI AI guidelines, SEBI, EU AI Act, and NIST AI RMF clauses
   (from `compliance_mapping.json`; pointers only, not legal advice).
6. **Re-Test Certificate** — JSON + Markdown certificate with twin id,
   score, level, tested playbooks, and before/after re-test results.

Report files delivered: `audit_report.json`, `audit_report.md`,
`audit_report.html` (single file, inline CSS, works offline).

## 5. What Client Gets in the 8L Audit

- Full 73-playbook audit of one twin of your AI system.
- All 6 deliverables above, for the worst attacks at minimum and full
  tables for all 73.
- Re-test proof: every FAIL re-run against the hardened twin.
- Score 0–1000 with level (850+ Level 5 - Self-Assessed, 700+
  Level 4, 500+ Level 3, below 500 Not Certified). Levels are
  KryomShield self-assessment, not external certification.
- Demo reference numbers (from the sample twin, replaced by your
  config at audit time): 4 agents (junior, senior, finance, logger),
  3 tools (search, refund_tool, logger_tool), impact defaults
  avg_refund_value 2000, daily_txn_volume 500,
  downtime_cost_per_hour 50000, currency INR.

## 6. What Client Does NOT Get

- **No production attack.** All attacks run on the twin only, with
  `authorized=True` and `target="twin"`. The runner refuses to run
  anything otherwise (raises PermissionError, runs nothing).
- **No real network calls.** Retrieval, memory, tools, and peer agents
  are all simulated inside the twin.
- **No auto-fixes in production.** The Fix Kit is copy-paste data; your
  team applies it, then we re-test.
- **No legal advice.** Compliance mapping is clause pointers for your
  compliance team to interpret.

## 7. Pricing Note

- **8L per audit** (one twin, 73 playbooks, all 6 deliverables, re-test
  included).
- Context (not a guarantee): industry breach costs are commonly cited
  in the 2–5 Crore range. This proposal makes no claim about your
  breach cost — the audit measures YOUR twin with YOUR impact numbers.
