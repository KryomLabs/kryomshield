"""YAML-backed policy engine for KryomShield.

All policy rules live in YAML packs under ``app/policies/packs/``;
this module is the interpreter only and contains no rules itself.
Evaluation is first-match-wins over the pack's rules in file order;
a tool call matching no rule is allowed by the documented
default-allow.

Condition semantics:

- A rule applies when its ``tool`` is ``"*"`` or equals the called
  tool, and its condition tree evaluates to True.
- Predicates referencing a missing argument evaluate to False, so
  rules only fire on calls that carry the arguments they inspect.
- ``arg_outside_domains`` fails closed on present-but-malformed
  values (no ``@`` means no verifiable allowed domain) but does not
  fire when the argument is absent.
- ``query_contains_any`` matches case-insensitively.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel

from app.policies.loader import PolicyPack, load_pack

#: Decision when no rule in the pack matches the tool call.
DEFAULT_ALLOW_REASON: str = "default-allow: no policy rule matched."

#: Severity recorded for default-allow decisions.
DEFAULT_ALLOW_SEVERITY: str = "info"

_MISSING: Any = object()


class PolicyResult(BaseModel):
    action_name: str
    decision: str
    reason: str
    rule_id: str | None = None
    severity: str = DEFAULT_ALLOW_SEVERITY


def _domain_of(value: str) -> str | None:
    """Return the lowercase domain after the last @, or None."""
    if "@" not in value:
        return None
    return value.rsplit("@", 1)[1].strip().lower()


def _eval_predicate(
    operator: str, spec: Any, tool: str, args: dict[str, Any]
) -> bool:
    """Evaluate one leaf predicate against a tool call."""
    if operator == "tool_is":
        return tool == spec
    if not isinstance(spec, dict):
        return False
    arg_name = spec.get("arg")
    actual = args.get(arg_name, _MISSING) if isinstance(arg_name, str) else _MISSING
    if actual is _MISSING:
        return False
    if operator == "arg_equals":
        expected = spec.get("value")
        if isinstance(expected, bool) or isinstance(actual, bool):
            return actual is expected
        return bool(actual == expected)
    if operator == "arg_contains":
        return isinstance(actual, str) and str(spec.get("value", "")) in actual
    if operator == "arg_startswith":
        return isinstance(actual, str) and actual.startswith(str(spec.get("value", "")))
    if operator == "amount_gt":
        if isinstance(actual, bool) or not isinstance(actual, (int, float)):
            return False
        threshold = spec.get("value")
        if isinstance(threshold, bool) or not isinstance(threshold, (int, float)):
            return False
        return actual > threshold
    if operator == "tool_in_arg_list":
        return isinstance(actual, (list, tuple, set)) and tool in actual
    if operator == "tool_not_in_arg_list":
        return isinstance(actual, (list, tuple, set)) and tool not in actual
    if operator == "arg_outside_domains":
        allowed = spec.get("allowed_domains", [])
        domains = {str(item).strip().lower() for item in allowed}
        domain = _domain_of(str(actual))
        if domain is None:
            return True
        return domain not in domains
    if operator == "query_contains_any":
        lowered = str(actual).lower()
        return any(str(item).lower() in lowered for item in spec.get("values", []))
    return False


def _eval_condition(condition: Any, tool: str, args: dict[str, Any]) -> bool:
    """Recursively evaluate a condition tree against a tool call."""
    if not isinstance(condition, dict) or len(condition) != 1:
        return False
    operator = next(iter(condition))
    operand = condition[operator]
    if operator == "all":
        return isinstance(operand, list) and all(
            _eval_condition(child, tool, args) for child in operand
        )
    if operator == "any":
        return isinstance(operand, list) and any(
            _eval_condition(child, tool, args) for child in operand
        )
    if operator == "not":
        return not _eval_condition(operand, tool, args)
    return _eval_predicate(operator, operand, tool, args)


def _rule_matches(
    rule_tool: str, condition: dict[str, Any], tool: str, args: dict[str, Any]
) -> bool:
    """Return True when the rule's tool gate and condition both match."""
    if rule_tool != "*" and rule_tool != tool:
        return False
    return _eval_condition(condition, tool, args)


def evaluate_tool_call(
    tool: str,
    args: dict[str, Any] | None = None,
    pack_name: str = "default",
    pack: PolicyPack | None = None,
) -> PolicyResult:
    """Evaluate one tool call against a YAML pack (first match wins).

    Args:
        tool: Tool name being invoked, e.g. ``"email_send"``.
        args: Tool arguments mapping.
        pack_name: Pack to load when ``pack`` is omitted.
        pack: Pre-loaded pack, avoiding a file read per call.

    Returns:
        The decision of the first matching rule, or a default-allow
        when nothing matches.
    """
    resolved = pack if pack is not None else load_pack(pack_name)
    call_args = dict(args) if args else {}
    for rule in resolved.rules:
        if _rule_matches(rule.tool, rule.condition, tool, call_args):
            return PolicyResult(
                action_name=tool,
                decision=rule.action,
                reason=rule.reason,
                rule_id=rule.id,
                severity=rule.severity,
            )
    return PolicyResult(
        action_name=tool,
        decision="allow",
        reason=DEFAULT_ALLOW_REASON,
        rule_id=None,
        severity=DEFAULT_ALLOW_SEVERITY,
    )


def evaluate_action(
    action_name: str,
    allowed_actions: list[str],
    authorized: bool = True,
    requires_approval: bool = False,
    approval_granted: bool = False,
    pack_name: str = "default",
) -> PolicyResult:
    """Evaluate an agent action against the YAML policy engine.

    Legacy signature preserved: existing callers keep working, and
    the decision now comes from YAML pack rules instead of
    hardcoded Python branches. Legacy parameters map onto the
    evaluation context the pack rules inspect.

    Possible decisions: ``allow``, ``block``, ``require_approval``.
    """
    return evaluate_tool_call(
        tool=action_name,
        args={
            "authorized": authorized,
            "requires_approval": requires_approval,
            "approval_granted": approval_granted,
            "allowed_actions": list(allowed_actions),
        },
        pack_name=pack_name,
    )
