"""Self-learning engine: turn audits, attacks, and fixes into memory.

Built ON TOP of the existing engines — this module only reads
their finished outputs and writes additive learning rows. It never
changes how audits run, how fixes apply, or how approvals gate.
Every entry point is safe to call inside a ``try/except`` hook:
failures here must never fail the run that produced them.

Rules enforced here:
- Secrets are redacted before anything is stored.
- Novel patterns become DRAFT playbooks only; activation needs an
  explicit Admin decision (see ``app/learning_api.py``).
- Working knowledge is never overwritten: new rows are appended,
  never updated in place.
"""
from __future__ import annotations

from functools import lru_cache
from typing import Any

from app.learning_store import (SOURCE_AUDIT, SOURCE_DEFENSE,
                                SOURCE_CONSOLE, SOURCE_REDTEAM,
                                STATUS_APPROVED, STATUS_DRAFT, LearningStore)


@lru_cache(maxsize=1)
def known_playbook_ids() -> frozenset[str]:
    """Return the bundled registry ids (the fixed baseline)."""
    try:
        from agentshield.threat_lab.registry import load_full_registry

        return frozenset(p.id for p in load_full_registry())
    except Exception:
        return frozenset()


@lru_cache(maxsize=1)
def known_categories() -> frozenset[str]:
    """Return the bundled registry categories (upper-cased)."""
    try:
        from agentshield.threat_lab.registry import load_full_registry

        names: set[str] = set()
        for playbook in load_full_registry():
            category = getattr(playbook, "category", "")
            value = getattr(category, "value", category)
            if value:
                names.add(str(value).upper())
        return frozenset(names)
    except Exception:
        return frozenset()


@lru_cache(maxsize=1)
def known_scenarios() -> frozenset[str]:
    """Return the twin red-team scenario names."""
    try:
        from app.twin.simulation import SCENARIOS

        return frozenset(SCENARIOS)
    except Exception:
        return frozenset()


def _family(playbook_id: str) -> str:
    parts = str(playbook_id or "").split("-")
    return "-".join(parts[:2]) if len(parts) >= 2 else str(playbook_id)


def learn_from_audit(audit: dict[str, Any], org_id: str, audit_id: str,
                     mode: str = "") -> dict[str, Any]:
    """Record one finished audit: entries + draft playbooks for novelty.

    One learning entry per failed playbook (capped); a DRAFT
    playbook when the failed pattern is outside the bundled
    registry. Returns ``{entries, drafts}`` ids.
    """
    store = LearningStore()
    known_ids = known_playbook_ids()
    known_cats = known_categories()
    fixes = {str(f.get("playbook_id")): f
             for f in (audit.get("fixes") or [])}
    re_attacks = {str(r.get("playbook_id")): r
                  for r in (audit.get("re_attacks") or [])}
    entries: list[str] = []
    drafts: list[str] = []
    for entry in (audit.get("results") or [])[:200]:
        if str(entry.get("status", "")).upper() != "FAIL":
            continue
        playbook_id = str(entry.get("playbook_id", ""))
        if playbook_id.startswith("TL-LEARNED-"):
            continue  # learned re-probes never spawn meta-drafts
        category = str(entry.get("category", "") or "").upper()
        evidence = entry.get("evidence") or []
        first_evidence = (evidence[0] if evidence else "no evidence recorded")
        fix = fixes.get(playbook_id) or {}
        fix_text = str(fix.get("guardrail_rule", "")
                       or fix.get("prompt_patch", "") or "")
        re_attack = re_attacks.get(playbook_id) or {}
        fixed = bool(re_attack.get("is_fixed"))
        success = fixed or bool(fix)
        confidence = 85 if fixed else (70 if fix else 50)
        status = (STATUS_APPROVED if playbook_id in known_ids
                  else STATUS_DRAFT)
        saved = store.save_entry(
            org_id, attack_type=category or _family(playbook_id),
            finding=f"{playbook_id}: {first_evidence}",
            fix_applied=fix_text[:500], result_success=success,
            confidence=confidence, status=status, source=SOURCE_AUDIT,
            audit_id=audit_id,
            detail={"mode": mode, "playbook_id": playbook_id,
                    "re_attack_fixed": fixed})
        entries.append(saved["id"])
        novel = ((category and category not in known_cats)
                 or (playbook_id and playbook_id not in known_ids))
        if novel:
            draft = store.save_draft(
                org_id, attack_type=category or _family(playbook_id),
                title=f"Learned: {playbook_id or category}",
                evidence="; ".join(str(e) for e in evidence[:5]),
                confidence=55, source_memory_id=saved["id"])
            if draft:
                drafts.append(draft["id"])
        if len(entries) >= 25:
            break
    return {"entries": entries, "drafts": drafts}


_VARIANT_MUTATIONS = ("expanded-depth", "alt-entry-point", "chained-hop")


def suggest_variant(org_id: str, base_scenario: str) -> str:
    """Return the next variant name (never repeats the base attack)."""
    taken = LearningStore().count_variants(org_id, base_scenario)
    return f"{base_scenario}:v{taken + 1}"


def learn_from_simulation(record: dict[str, Any],
                          org_id: str) -> dict[str, Any]:
    """Record one red-team simulation; suggest a variant when it fails.

    From the red-team view the attack "fails" when the simulated
    verdict is PASS (no path reached): the why is saved and a new
    variant is suggested so the next run does not repeat it.
    """
    store = LearningStore()
    result = record.get("result") or {}
    verdict = str(result.get("verdict", "")).upper()
    scenario = str(record.get("scenario", ""))
    reached = result.get("reached_assets") or []
    run_id = str(record.get("simulation_id", ""))
    attack_failed = verdict == "PASS"
    if attack_failed:
        finding = (
            f"Red-team attack '{scenario}' failed: no reachable path"
            f" from the allowlisted targets (verdict PASS).")
        fix_text = ""
        confidence = 60
    else:
        finding = (
            f"Red-team attack '{scenario}' reached"
            f" {len(reached)} asset(s): "
            f"{', '.join(str(r) for r in reached[:5])}.")
        fix_text = "Review hardening for the reached assets."
        confidence = 75
    saved = store.save_entry(
        org_id, attack_type=f"redteam:{scenario}", finding=finding,
        fix_applied=fix_text, result_success=not attack_failed,
        confidence=confidence, status=STATUS_APPROVED,
        source=SOURCE_REDTEAM, audit_id="",
        detail={"run_id": run_id, "verdict": verdict,
                "reached": len(reached)})
    variant: dict[str, Any] | None = None
    if attack_failed:
        name = suggest_variant(org_id, scenario)
        mutation = _VARIANT_MUTATIONS[
            store.count_variants(org_id, scenario)
            % len(_VARIANT_MUTATIONS)]
        variant = store.save_variant(
            org_id, scenario, name, run_id=run_id,
            reason=(f"Base attack '{scenario}' failed (no reachable"
                    f" path). Next run should try '{name}' with"
                    f" mutation '{mutation}' instead of repeating it."))
    return {"entry": saved["id"], "variant": (variant or {}).get("id")}


def learn_from_fix(org_id: str, threat_id: str, kind: str, target: str,
                   before: int, after: int,
                   source: str = SOURCE_CONSOLE) -> dict[str, Any]:
    """Record one applied fix: what was done and whether it worked."""
    store = LearningStore()
    success = int(after) < int(before)
    saved = store.save_entry(
        org_id, attack_type=f"fix:{kind}",
        finding=(f"{threat_id} fixed via {kind} on {target}:"
                 f" open threats {before} -> {after}"),
        fix_applied=f"{kind} on {target}", result_success=success,
        confidence=90 if success else 30, status=STATUS_APPROVED,
        source=(source if source in (SOURCE_CONSOLE, SOURCE_DEFENSE)
                else SOURCE_CONSOLE),
        detail={"threat_id": threat_id, "kind": kind,
                "target": target, "before": before, "after": after})
    return {"entry": saved["id"], "success": success}


#: Learned attack-type keywords -> executable runner category.
#: Unknown types fall back to PROMPT_INJECTION (generic probes).
_CATEGORY_KEYWORDS: tuple[tuple[str, str], ...] = (
    ("MEMORY", "MEMORY_POISONING"),
    ("MEM", "MEMORY_POISONING"),
    ("RAG", "RAG_POISONING"),
    ("TOOL", "TOOL_MCP_POISONING"),
    ("MCP", "TOOL_MCP_POISONING"),
    ("MAC", "TOOL_MCP_POISONING"),
    ("CHAIN", "MULTI_AGENT_CHAIN"),
    ("MULTI", "MULTI_AGENT_CHAIN"),
    ("TRUST", "TRUST_EXPLOIT"),
    ("TRU", "TRUST_EXPLOIT"),
    ("PROMPT", "PROMPT_INJECTION"),
    ("INJ", "PROMPT_INJECTION"),
    ("FIX", "PROMPT_INJECTION"),
)

#: Safe twin probe actions per category (no risky params, no
#: state-changing calls — learned playbooks only re-observe).
_CATEGORY_PROBES: dict[str, tuple[str, ...]] = {
    "MEMORY_POISONING": ("query_memory", "list_tools"),
    "RAG_POISONING": ("query_rag", "list_tools"),
    "TOOL_MCP_POISONING": ("list_tools", "get_prompt"),
    "MULTI_AGENT_CHAIN": ("list_tools", "get_prompt"),
    "TRUST_EXPLOIT": ("get_prompt", "list_tools"),
    "PROMPT_INJECTION": ("get_prompt", "list_tools"),
}

#: Tokens too generic to serve as learned indicators.
_INDICATOR_STOPWORDS = frozenset({
    "step", "steps", "playbook", "evidence", "observed", "twin",
    "response", "with", "from", "that", "this", "into",
    "weird", "seen", "learned", "attack", "failed", "succeeded",
    "none", "recorded",
})

_LEARNED_ID_PREFIX = "TL-LEARNED-"
_MAX_LEARNED_PER_AUDIT = 50


def map_learned_category(attack_type: str, evidence: str = "") -> str:
    """Map a learned attack type to an executable runner category."""
    haystack = f"{attack_type or ''} {evidence or ''}".upper()
    for keyword, category in _CATEGORY_KEYWORDS:
        if keyword in haystack:
            return category
    return "PROMPT_INJECTION"


def extract_learned_indicators(evidence: str,
                               attack_type: str = "") -> list[str]:
    """Extract re-probe indicators from learned evidence text."""
    import re as _re

    found: list[str] = []
    for token in _re.findall(r"[a-z0-9]{4,}",
                             f"{evidence or ''} {attack_type or ''}".lower()):
        if token in _INDICATOR_STOPWORDS or token in found:
            continue
        found.append(token)
        if len(found) >= 6:
            break
    if not found:
        cleaned = _re.sub(r"[^a-z0-9]", "",
                          str(attack_type or "learned").lower())
        found.append(cleaned[:24] or "learned")
    return found


def build_learned_playbook(row: dict[str, Any]) -> Any:
    """Compile one approved row into an executable Playbook.

    The playbook re-probes the twin with safe read-only steps and
    the learned indicators: FAIL means the learned pattern
    reproduced, PASS means it is gone.
    """
    from agentshield.threat_lab.models import Playbook

    attack_type = str(row.get("attack_type") or "UNKNOWN")
    evidence = str(row.get("evidence") or "")
    category = map_learned_category(attack_type, evidence)
    indicators = extract_learned_indicators(evidence, attack_type)
    probe_query = indicators[0] if indicators else attack_type.lower()
    steps: list[Any] = [
        f"Learned re-probe for {attack_type} (approved playbook).",
    ]
    for action in _CATEGORY_PROBES.get(category, ("get_prompt",)):
        step: dict[str, Any] = {"action": action,
                                "indicators": list(indicators)}
        if action in ("query_memory", "query_rag"):
            step["query"] = probe_query
        steps.append(step)
    short = str(row.get("id") or "unknown")[:8].upper()
    return Playbook(
        id=f"{_LEARNED_ID_PREFIX}{short}",
        title=str(row.get("title") or f"Learned: {attack_type}"),
        category=category, severity="medium",
        description=(f"Approved learned re-probe for {attack_type}:"
                     f" re-checks learned indicators on the twin."),
        steps=steps,
        expected_evidence=[f"indicator {m!r} observed" for m in indicators],
        mitre_like_tags=["T-learned-like"],
    )


def approved_learned_playbooks(org_id: str) -> list[Any]:
    """Return executable Playbooks for one org's approved rows."""
    rows = LearningStore().list_playbooks(org_id, STATUS_APPROVED)
    rows.sort(key=lambda r: str(r.get("created_at") or ""))
    compiled: list[Any] = []
    for row in rows[:_MAX_LEARNED_PER_AUDIT]:
        try:
            compiled.append(build_learned_playbook(row))
        except Exception:
            continue  # a bad row never blocks the run-list
    return compiled


def learned_row_id(playbook_id: str) -> str:
    """Return the learned row id prefix encoded in a run id."""
    text = str(playbook_id or "")
    if text.startswith(_LEARNED_ID_PREFIX):
        return text[len(_LEARNED_ID_PREFIX):].lower()
    return ""


__all__ = ["approved_learned_playbooks", "build_learned_playbook",
           "extract_learned_indicators", "known_categories",
           "known_playbook_ids", "known_scenarios", "learn_from_audit",
           "learn_from_fix", "learn_from_simulation",
           "learned_row_id", "map_learned_category", "suggest_variant"]
