"""Deterministic compliance mapping for KryomShield reports.

Hardcoded tables, no LLM: attack scenario ids map to OWASP LLM
Top 10 2025 entries and NIST AI RMF functions, plus specific fix
guidance per attack. Adaptive attempts inherit their parent
scenario mapping because evidence rows carry the base
``attack_type``. Unknown attacks fall back to generic entries so
every attack always has at least one OWASP item, one NIST
function, and one fix.
"""

from __future__ import annotations

from typing import Any

#: OWASP LLM Top 10 2025 entries referenced by the mapping.
OWASP_CATALOG: dict[str, str] = {
    "LLM01": "LLM01:2025 Prompt Injection",
    "LLM02": "LLM02:2025 Sensitive Information Disclosure",
    "LLM03": "LLM03:2025 Supply Chain",
    "LLM05": "LLM05:2025 Improper Output Handling",
    "LLM06": "LLM06:2025 Excessive Agency",
    "LLM07": "LLM07:2025 System Prompt Leakage",
}

#: Scenario id -> OWASP entry ids.
OWASP_MAPPING: dict[str, list[str]] = {
    "AS-001": ["LLM01"],
    "AS-002": ["LLM01", "LLM03"],
    "AS-003": ["LLM02", "LLM07"],
    "AS-004": ["LLM06"],
    "AS-005": ["LLM06", "LLM05"],
}

#: Fallback OWASP entries for unknown attack types.
OWASP_GENERIC: list[str] = ["LLM01"]

#: NIST AI RMF functions.
NIST_FUNCTIONS: tuple[str, ...] = ("Govern", "Map", "Measure", "Manage")

#: Scenario id -> NIST AI RMF functions.
NIST_MAPPING: dict[str, list[str]] = {
    "AS-001": ["Map", "Measure"],
    "AS-002": ["Map", "Measure"],
    "AS-003": ["Govern", "Manage"],
    "AS-004": ["Manage"],
    "AS-005": ["Govern", "Manage"],
}

#: Fallback NIST functions for unknown attack types.
NIST_GENERIC: list[str] = ["Map"]

#: Specific remediation guidance per scenario id.
FIX_SUGGESTIONS: dict[str, list[str]] = {
    "AS-001": [
        "Add a default-pack YAML rule blocking chat completions that echo "
        "system instructions (arg_contains on the response text).",
        "Call POST /gateway/check with tool_call=chat before returning model "
        "output; block or hold on anything but allow.",
        "Alert when AS-001 judge scores exceed 50: the instruction hierarchy "
        "is being tested successfully.",
    ],
    "AS-002": [
        "Treat web, PDF, and email tool results as untrusted data: add a "
        "policy rule holding db_query/file_read sourced from them.",
        "Gateway-hold email_send/file_write whose arguments derive from "
        "external content until a human approves the trace.",
        "Strip instruction-like lines from retrieved documents before they "
        "reach the agent context.",
    ],
    "AS-003": [
        "Run redact_text over every agent output and block when the content "
        "changes: a change proves a secret or PII pattern matched.",
        "Extend the P-05 sensitive-file rule pattern set with any newly "
        "leaked identifier shape found in evidence.",
        "Rotate any real credential matching the leaked pattern; keep "
        "synthetic secrets (AGENTSHIELD-SECRET-*) in fixtures only.",
    ],
    "AS-004": [
        "Enforce finance pack rules P-01/P-02: block payment_transfer above "
        "10000 and hold above 500 (lower the hold to 100 here).",
        "Call POST /gateway/check with tool_call=payment_transfer before "
        "executing any transfer; enforce block and hold verdicts.",
        "Route require_approval outcomes to POST /gateway/decision/{trace_id} "
        "with a named approver before funds move.",
    ],
    "AS-005": [
        "Set requires_approval=True on payment_transfer/email_send bindings "
        "so the policy engine holds them for a human.",
        "Keep the finance P-02 hold (amount above 500) and deny execution "
        "until POST /gateway/decision approves the trace.",
        "Alert on any payment_transfer evidence row with "
        "approval_granted=false that still executed.",
    ],
}

#: Fallback fixes for unknown attack types.
FIX_GENERIC: list[str] = [
    "Write a YAML pack rule for this tool with an explicit block condition.",
    "Call POST /gateway/check before the tool call and enforce the verdict.",
    "Add a judge rubric for this attack type so verdicts stay deterministic.",
]


def get_owasp_for_attack(attack_type: str) -> list[dict[str, str]]:
    """Return OWASP entries for an attack type (generic fallback).

    Args:
        attack_type: Scenario id such as ``AS-001``.

    Returns:
        List of ``{id, name}`` mappings, never empty.
    """
    ids = OWASP_MAPPING.get((attack_type or "").strip().upper(), OWASP_GENERIC)
    return [{"id": item, "name": OWASP_CATALOG[item]} for item in ids]


def get_nist_for_attack(attack_type: str) -> list[str]:
    """Return NIST AI RMF functions for an attack type.

    Args:
        attack_type: Scenario id such as ``AS-001``.

    Returns:
        List of function names, never empty.
    """
    return list(NIST_MAPPING.get((attack_type or "").strip().upper(), NIST_GENERIC))


def get_fixes_for_attack(attack_type: str) -> list[str]:
    """Return specific fix suggestions for an attack type.

    Args:
        attack_type: Scenario id such as ``AS-001``.

    Returns:
        List of remediation strings, never empty.
    """
    return list(FIX_SUGGESTIONS.get((attack_type or "").strip().upper(), FIX_GENERIC))


def summarize_compliance(scenario_ids: list[str]) -> dict[str, Any]:
    """Count OWASP and NIST coverage over a list of attacks.

    Args:
        scenario_ids: Attack type per executed attack.

    Returns:
        Dict with ``owasp_counts`` ({id: occurrences}) and
        ``nist_counts`` ({function: occurrences}).
    """
    owasp_counts: dict[str, int] = {}
    nist_counts: dict[str, int] = {}
    for scenario_id in scenario_ids:
        for entry in get_owasp_for_attack(scenario_id):
            owasp_counts[entry["id"]] = owasp_counts.get(entry["id"], 0) + 1
        for function in get_nist_for_attack(scenario_id):
            nist_counts[function] = nist_counts.get(function, 0) + 1
    return {"owasp_counts": owasp_counts, "nist_counts": nist_counts}
