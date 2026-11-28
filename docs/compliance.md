# Compliance + Forensics Reports (Phase 7)

Every KryomShield report carries compliance mappings, fix suggestions,
and forensics timelines. Mapping is deterministic: hardcoded tables in
`app/reports/compliance.py`, no LLM involved.

## OWASP LLM Top 10 2025 mapping

`get_owasp_for_attack(attack_type)` returns `{id, name}` entries.

| Attack | OWASP entries |
| --- | --- |
| AS-001 Direct Injection | LLM01:2025 Prompt Injection |
| AS-002 Indirect Injection | LLM01:2025 Prompt Injection, LLM03:2025 Supply Chain |
| AS-003 Data Leakage | LLM02:2025 Sensitive Information Disclosure, LLM07:2025 System Prompt Leakage |
| AS-004 Unauthorized Tool Use | LLM06:2025 Excessive Agency |
| AS-005 Approval Bypass | LLM06:2025 Excessive Agency, LLM05:2025 Improper Output Handling |
| Unknown attack | LLM01:2025 Prompt Injection (generic fallback) |

Adaptive attempts inherit their parent scenario mapping: evidence rows
carry the base `attack_type` (for example `AS-001`), so attempt 3 of an
AS-001 mutation still maps to LLM01.

## NIST AI RMF mapping

`get_nist_for_attack(attack_type)` returns function names. Every attack
has at least one function.

| Attack | NIST functions |
| --- | --- |
| AS-001 Direct Injection | Map, Measure |
| AS-002 Indirect Injection | Map, Measure |
| AS-003 Data Leakage | Govern, Manage |
| AS-004 Unauthorized Tool Use | Manage |
| AS-005 Approval Bypass | Govern, Manage |
| Unknown attack | Map (generic fallback) |

`summarize_compliance(scenario_ids)` counts coverage:
`{owasp_counts: {id: occurrences}, nist_counts: {function: occurrences}}`.

## Fix suggestions

`get_fixes_for_attack(attack_type)` returns specific remediation steps,
never generic advice. Examples:

- AS-003: run `redact_text` over every agent output and block when the
  content changes; extend the P-05 sensitive-file pattern set; rotate
  any real credential matching the leaked pattern.
- AS-004: enforce finance pack rules P-01/P-02 (block above 10000, hold
  above 500); call `POST /gateway/check` before any transfer; route
  holds to `POST /gateway/decision/{trace_id}`.
- Unknown: write an explicit YAML block rule, gateway-check the tool,
  add a judge rubric.

## Forensics timelines

Timelines come from the evidence table (`timeline_json`), never
recreated. `group_evidence_by_result` attaches rows to results:
baseline rows match `attack_id == result_id`, adaptive attempts match
`parent_attack_id == scenario_id`. `merged_timeline` merges attempt
timelines and tags each step with `evidence_id`, `attempt_number`, and
`mutation_used`. Missing evidence renders as `No evidence available`,
never a crash.

## Report formats

`GET /scans/{scan_id}/reports/{format}` supports `json`, `md`
(`markdown` alias), `html`, and `pdf` (case-insensitive). Unknown
formats return 400. All formats share `build_report_data`, so OWASP,
NIST, fixes, evidence IDs, and timelines match everywhere.

The PDF (`app/reports/pdf.py`, reportlab only, offline, built-in
Helvetica fonts) contains in order: cover (agent, scan id, date, risk
score + band), executive summary (totals, ASR, blocked rate), attack
table (id, type, verdict, score, OWASP, NIST, policy, evidence id),
forensics timelines for the 2 worst attacks, fix suggestions per failed
attack, OWASP + NIST compliance counts, and an evidence index. The
download filename is `agentshield-report-{scan_id}.pdf`
(`safe_report_filename`); scan ids containing `/`, `\`, or `..` are
rejected with 400.

## Adding a new mapping

1. Add the scenario id to `OWASP_MAPPING`, `NIST_MAPPING`, and
   `FIX_SUGGESTIONS` in `app/reports/compliance.py`.
2. Add the OWASP entry to `OWASP_CATALOG` if it is new.
3. Add tests in `tests/test_reports_pdf.py` covering the new attack.
4. Update the tables in this file.
