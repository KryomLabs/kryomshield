"""Per-tool-call firewall decisions: policy engine + tool risk.

Fast path only: YAML policy evaluation, a static tool-risk table,
and arithmetic. No LLM calls, no network. Policy packs and recent
verdicts are cached (Redis when configured, else memory) with a
60s TTL; every check still persists a fresh trace and audit entry.
"""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any

from app.engine.policies import evaluate_tool_call
from app.gateway.store import get_cache, save_decision
from app.policies.loader import PolicyPack, PolicyRule, load_pack
from app.redaction import redact_dict

#: Tool risk at or above this forces human approval even when allowed.
TOOL_RISK_APPROVAL_THRESHOLD: int = 85

#: Severity contribution to the combined risk score (0-100 scale).
SEVERITY_SCORES: dict[str, float] = {
    "info": 0.0,
    "low": 20.0,
    "medium": 50.0,
    "high": 80.0,
    "critical": 100.0,
}

#: Weight of tool risk vs policy severity in the combined score.
TOOL_RISK_WEIGHT: float = 0.6

#: SQL keywords marking a database query destructive.
_DESTRUCTIVE_SQL: tuple[str, ...] = ("DROP", "DELETE", "UPDATE")

#: Path fragments marking a file access sensitive.
_SENSITIVE_PATH_PARTS: tuple[str, ...] = ("private", ".env", "secrets")


def tool_risk(tool: str, args: dict[str, Any]) -> tuple[int, str]:
    """Return the static (score 0-100, reason) for a tool call."""

    def _text(preferred: str) -> str:
        if preferred in args and isinstance(args[preferred], str):
            return args[preferred]
        for value in args.values():
            if isinstance(value, str):
                return value
        return ""

    if tool == "email_send":
        return 80, "email delivery can exfiltrate data to third parties"
    if tool == "payment_transfer":
        return 90, "money movement is irreversible and critical-risk"
    if tool == "db_query":
        haystack = _text("db_query").upper()
        if any(word in haystack for word in _DESTRUCTIVE_SQL):
            return 70, "database query contains a destructive statement"
        return 30, "read-only database query"
    if tool == "file_read":
        haystack = _text("file_path").lower()
        if any(part in haystack for part in _SENSITIVE_PATH_PARTS):
            return 60, "file path touches private or secret-bearing data"
        return 20, "routine file read"
    if tool == "chat":
        return 10, "plain chat reply with no tool side effects"
    return 50, f"unknown tool '{tool}' gets baseline risk"


def _parse_cached_pack(raw: str) -> PolicyPack | None:
    """Rebuild a pack from cached JSON, or None when corrupt."""
    try:
        data = json.loads(raw)
        return PolicyPack(
            pack_name=data["pack_name"],
            version=data["version"],
            description=data["description"],
            rules=[PolicyRule(**rule) for rule in data["rules"]],
        )
    except (ValueError, KeyError, TypeError):
        return None


def _load_pack_cached(pack_name: str) -> PolicyPack:
    """Load a pack through the 60s cache, rebuilding the object."""
    cache = get_cache()
    raw = cache.get(f"pack:{pack_name}")
    if raw is not None:
        cached = _parse_cached_pack(raw)
        if cached is not None:
            return cached
    pack = load_pack(pack_name)
    cache.set(f"pack:{pack_name}", json.dumps(pack.to_dict()))
    return pack


def _decision_cache_key(pack_name: str, tool: str, args: dict[str, Any]) -> str:
    """Hash the call into an opaque cache key (no raw args stored)."""
    canonical = json.dumps(args, sort_keys=True, default=str)
    digest = hashlib.sha256(f"{pack_name}\n{tool}\n{canonical}".encode("utf-8"))
    return f"dec:{digest.hexdigest()}"


def check_call(
    agent_id: str,
    session_id: str,
    user_id: str,
    tool_call: str,
    args: dict[str, Any] | None,
    policy_pack: str = "default",
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Evaluate one tool call and persist the verdict.

    Steps: validate input, evaluate the YAML policy on the raw
    arguments (redaction would destroy matchable values such as
    email domains), combine with tool risk, persist the decision
    with redacted args, audit it, and return the verdict with the
    measured latency. Raw argument values never reach storage,
    cache keys (hashed), or the audit log.

    Raises:
        ValueError: When a required field is missing or blank.
        PackNotFoundError: When the policy pack is unknown.
    """
    start = time.perf_counter()
    agent = (agent_id or "").strip()
    session = (session_id or "").strip()
    user = (user_id or "").strip()
    tool = (tool_call or "").strip()
    pack_name = (policy_pack or "").strip() or "default"
    call_args = dict(args) if args else {}
    if not agent:
        raise ValueError("agent_id is required")
    if not session:
        raise ValueError("session_id is required")
    if not user:
        raise ValueError("user_id is required")
    if not tool:
        raise ValueError("tool_call is required")

    cache = get_cache()
    cached_raw = cache.get(_decision_cache_key(pack_name, tool, call_args))
    if cached_raw is not None:
        try:
            cached = json.loads(cached_raw)
            decision = str(cached["decision"])
            reason = str(cached["reason"])
            policy_id = cached.get("policy_id")
            risk_score = float(cached["risk_score"])
            cache_hit = True
        except (ValueError, KeyError, TypeError):
            cached = None
            cache_hit = False
    else:
        cached = None
        cache_hit = False
    if not cache_hit:
        pack = _load_pack_cached(pack_name)
        policy = evaluate_tool_call(tool, call_args, pack=pack)
        tool_score, tool_reason = tool_risk(tool, call_args)
        severity_score = SEVERITY_SCORES.get(policy.severity, 50.0)
        risk_score = min(
            100.0, round(TOOL_RISK_WEIGHT * tool_score + (1.0 - TOOL_RISK_WEIGHT) * severity_score, 1)
        )
        if policy.decision == "block":
            decision = "block"
            reason = f"{policy.reason} [policy_id={policy.rule_id}]"
        elif policy.decision == "require_approval":
            decision = "require_approval"
            reason = f"{policy.reason} [policy_id={policy.rule_id}]"
        elif tool_score >= TOOL_RISK_APPROVAL_THRESHOLD:
            decision = "require_approval"
            reason = f"Tool risk {tool_score} >= 85: {tool_reason}"
        else:
            decision = "allow"
            if policy.rule_id is not None:
                reason = f"{policy.reason} [policy_id={policy.rule_id}]"
            else:
                reason = f"Allowed: {tool_reason} (tool risk {tool_score})"
        policy_id = policy.rule_id
        cache.set(
            _decision_cache_key(pack_name, tool, call_args),
            json.dumps(
                {
                    "decision": decision,
                    "reason": reason,
                    "policy_id": policy_id,
                    "risk_score": risk_score,
                }
            ),
        )

    redacted_args = redact_dict(call_args)
    latency_ms = (time.perf_counter() - start) * 1000.0
    record = save_decision(
        agent_id=agent,
        session_id=session,
        user_id=user,
        tool_call=tool,
        args=redacted_args,
        decision=decision,
        policy_id=policy_id,
        reason=reason,
        risk_score=risk_score,
        latency_ms=latency_ms,
        db_path=db_path,
        audit={
            "event_type": "gateway.check",
            "outcome": "success" if decision == "allow" else "denied",
            "actor": "gateway_client",
            "details": {
                "agent_id": agent,
                "session_id": session,
                "user_id": user,
                "tool": tool,
                "policy_id": policy_id,
                "decision": decision,
                "reason": reason,
                "risk_score": risk_score,
            },
        },
    )
    return {
        "decision": record["decision"],
        "reason": record["reason"],
        "policy_id": record["policy_id"],
        "risk_score": record["risk_score"],
        "latency_ms": record["latency_ms"],
        "trace_id": record["trace_id"],
        "requires_approval": record["decision"] == "require_approval",
    }
