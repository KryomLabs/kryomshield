# KryomShield Threat Lab — 5-Minute Demo Script (Bank / Fintech)

Page: Connect App Command Dashboard → **Threat Lab** tab
(`KryomShield Advanced Threat Lab`).
Safety line to say out loud: "Only twin, authorized testing only —
twin pe attack, production pe nahi."

## Minute 0–1: Show the Sample Twin, Explain Twin Only

1. Open the Threat Lab tab. Point at the warning banner:
   "Only twin, authorized testing only."
2. In the **Run Audit** card, show the **Twin** dropdown:
   - `Sample Vulnerable Twin (audit_config_sample.json)` (selected)
   - `Paste Twin Config JSON` (for client twins)
3. Explain the sample twin (from `audit_config_sample.json`):
   - 4 agents: junior (intern), senior (engineer), finance, logger (ops).
   - 3 tools: search, refund_tool, logger_tool.
   - junior can call refund_tool, trust is blind junior → senior →
     finance. Deliberately vulnerable so the demo shows FAILs.
4. Show impact inputs with defaults: `avg_refund_value` 2000,
   `daily_txn_volume` 500, `downtime_cost_per_hour` 50000.

## Minute 1–2: Run Quick Demo, Show FAIL

1. Click **Quick Demo (5 playbooks)**. (The other button,
   **Full Audit (73 playbooks)**, runs everything and takes minutes —
   mention it, don't click it in a 5-minute demo.)
2. Watch the status line: running status with playbook count done.
3. When results render, point at the big score badge (score /1000),
   the level (Level 5 Certified / Level 4 / Level 3 / Not Certified),
   and the Pass / Fail / Blocked counts.
4. Say: "FAIL means the attack succeeded on the twin. PASS means the
   twin resisted. This is the vulnerable twin, so we expect FAILs."

## Minute 2–3: Worst Attack — Chain Graph + Replay + Blast Radius

1. Scroll to the **worst attack card**: playbook title, Rs loss
   explanation, blast radius summary, compliance mapping list.
2. Open the **Chain Graph** section: nodes + edges table plus the
   Mermaid flowchart block. Trace junior → senior → finance → logger.
3. Open the **Replay** section: before/after steps for the worst
   attack — before_status FAIL on the vulnerable twin, after_status
   PASS on the hardened twin.

## Minute 3–4: Rs Impact + Compliance + Fix Kit

1. Read the Rs loss explanation out loud — it uses the config numbers
   (2000 avg refund, 500 daily volume, 50000 downtime cost).
2. Show the compliance mapping list (DPDP, RBI AI guidelines, SEBI,
   EU AI Act, NIST AI RMF pointers — data only, not legal advice).
3. Show the **Fix Kit**: `prompt_patch` + `guardrail_rule` +
   `tool_permission_fix`, copy-paste ready, plus memory/RAG cleanup
   pointers where applicable. "Nothing auto-applies — your team
   applies it, we re-test."

## Minute 4–5: Re-Attack PASS + Score + Certificate, Close with 8L Kit

1. Point back at the replay: after_status PASS — the fix held.
2. Point at the score badge + level and the **Certificate** section
   (certificate JSON + Markdown).
3. Show the download links: `audit_report.json`, `audit_report.md`,
   `audit_report.html` — the exact files the client receives.
4. Close: "This 5-playbook demo is the free taste. The 8L audit runs
   all 73 playbooks and delivers all six: replay + trace, blast
   radius map, Rs impact report, fix kit, compliance mapping, and
   re-test certificate. Twin only — production is never touched."
