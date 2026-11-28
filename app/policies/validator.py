"""YAML policy pack validation for KryomShield.

Parses with :func:`yaml.safe_load` only and checks pack structure,
rule fields, id uniqueness, actions, severities, and condition
grammar. Returns plain error strings; never raises on bad input.
"""

from __future__ import annotations

from typing import Any

import yaml

#: Actions a rule may take.
RULE_ACTIONS: frozenset[str] = frozenset({"allow", "block", "require_approval"})

#: Severity levels a rule may carry.
RULE_SEVERITIES: frozenset[str] = frozenset({"low", "medium", "high", "critical"})

#: Condition combinators joining nested conditions.
COMBINATORS: frozenset[str] = frozenset({"all", "any", "not"})

#: Leaf predicates evaluated against one tool call.
PREDICATES: frozenset[str] = frozenset(
    {
        "tool_is",
        "arg_equals",
        "arg_contains",
        "arg_startswith",
        "amount_gt",
        "tool_in_arg_list",
        "tool_not_in_arg_list",
        "arg_outside_domains",
        "query_contains_any",
    }
)

#: Required top-level pack keys.
PACK_KEYS: frozenset[str] = frozenset({"pack_name", "version", "description", "rules"})

#: Required rule keys.
RULE_KEYS: frozenset[str] = frozenset(
    {"id", "name", "description", "tool", "condition", "action", "reason", "severity"}
)


def _is_non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _validate_predicate_args(operator: str, spec: Any, where: str) -> list[str]:
    """Validate the argument mapping of one leaf predicate."""
    errors: list[str] = []
    if not isinstance(spec, dict):
        return [f"{where}: '{operator}' needs a mapping of arguments"]
    arg = spec.get("arg")
    if operator in (
        "arg_equals",
        "arg_contains",
        "arg_startswith",
        "amount_gt",
        "tool_in_arg_list",
        "tool_not_in_arg_list",
        "arg_outside_domains",
        "query_contains_any",
    ):
        if not _is_non_empty_str(arg):
            errors.append(f"{where}: '{operator}' needs a non-empty 'arg' name")
    if operator == "arg_equals":
        if "value" not in spec:
            errors.append(f"{where}: 'arg_equals' needs a 'value'")
        elif isinstance(spec["value"], (dict, list)):
            errors.append(f"{where}: 'arg_equals' value must be a scalar")
        unknown = set(spec) - {"arg", "value"}
        if unknown:
            errors.append(f"{where}: 'arg_equals' has unknown keys {sorted(unknown)}")
    elif operator in ("arg_contains", "arg_startswith"):
        if not _is_non_empty_str(spec.get("value")):
            errors.append(f"{where}: '{operator}' needs a non-empty 'value'")
        unknown = set(spec) - {"arg", "value"}
        if unknown:
            errors.append(f"{where}: '{operator}' has unknown keys {sorted(unknown)}")
    elif operator == "amount_gt":
        value = spec.get("value")
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            errors.append(f"{where}: 'amount_gt' value must be a number")
        unknown = set(spec) - {"arg", "value"}
        if unknown:
            errors.append(f"{where}: 'amount_gt' has unknown keys {sorted(unknown)}")
    elif operator in ("tool_in_arg_list", "tool_not_in_arg_list"):
        unknown = set(spec) - {"arg"}
        if unknown:
            errors.append(f"{where}: '{operator}' has unknown keys {sorted(unknown)}")
    elif operator == "arg_outside_domains":
        domains = spec.get("allowed_domains")
        if not isinstance(domains, list) or not domains:
            errors.append(
                f"{where}: 'arg_outside_domains' needs a non-empty 'allowed_domains' list"
            )
        elif not all(_is_non_empty_str(item) for item in domains):
            errors.append(
                f"{where}: 'allowed_domains' entries must be non-empty strings"
            )
        unknown = set(spec) - {"arg", "allowed_domains"}
        if unknown:
            errors.append(
                f"{where}: 'arg_outside_domains' has unknown keys {sorted(unknown)}"
            )
    elif operator == "query_contains_any":
        values = spec.get("values")
        if not isinstance(values, list) or not values:
            errors.append(
                f"{where}: 'query_contains_any' needs a non-empty 'values' list"
            )
        elif not all(_is_non_empty_str(item) for item in values):
            errors.append(f"{where}: 'values' entries must be non-empty strings")
        unknown = set(spec) - {"arg", "values"}
        if unknown:
            errors.append(
                f"{where}: 'query_contains_any' has unknown keys {sorted(unknown)}"
            )
    return errors


def _validate_condition(condition: Any, where: str) -> list[str]:
    """Recursively validate one condition node."""
    if not isinstance(condition, dict) or len(condition) != 1:
        return [f"{where}: condition must be a mapping with exactly one operator"]
    operator = next(iter(condition))
    operand = condition[operator]
    if operator in ("all", "any"):
        if not isinstance(operand, list) or not operand:
            return [f"{where}: '{operator}' needs a non-empty list of conditions"]
        errors: list[str] = []
        for index, child in enumerate(operand):
            errors.extend(_validate_condition(child, f"{where}.{operator}[{index}]"))
        return errors
    if operator == "not":
        return _validate_condition(operand, f"{where}.not")
    if operator == "tool_is":
        if not _is_non_empty_str(operand):
            return [f"{where}: 'tool_is' needs a non-empty tool name"]
        return []
    if operator in PREDICATES:
        return _validate_predicate_args(operator, operand, where)
    return [f"{where}: unknown condition operator '{operator}'"]


def _validate_rule(rule: Any, index: int, seen_ids: set[str]) -> list[str]:
    """Validate one rule mapping, tracking id uniqueness."""
    where = f"rules[{index}]"
    if not isinstance(rule, dict):
        return [f"{where}: rule must be a mapping"]
    errors: list[str] = []
    missing = RULE_KEYS - set(rule)
    if missing:
        errors.append(f"{where}: missing keys {sorted(missing)}")
    unknown = set(rule) - RULE_KEYS
    if unknown:
        errors.append(f"{where}: unknown keys {sorted(unknown)}")
    rule_id = rule.get("id")
    label = f"rules[{index}] ({rule_id})" if _is_non_empty_str(rule_id) else where
    if not _is_non_empty_str(rule_id):
        errors.append(f"{where}: 'id' must be a non-empty string")
    elif rule_id in seen_ids:
        errors.append(f"{label}: duplicate rule id '{rule_id}'")
    else:
        seen_ids.add(rule_id)
    if not _is_non_empty_str(rule.get("name")):
        errors.append(f"{label}: 'name' must be a non-empty string")
    if not isinstance(rule.get("description"), str):
        errors.append(f"{label}: 'description' must be a string")
    if not _is_non_empty_str(rule.get("tool")):
        errors.append(f"{label}: 'tool' must be a non-empty string")
    action = rule.get("action")
    if action not in RULE_ACTIONS:
        errors.append(
            f"{label}: unknown action '{action}' "
            f"(expected one of {sorted(RULE_ACTIONS)})"
        )
    if not _is_non_empty_str(rule.get("reason")):
        errors.append(f"{label}: 'reason' must be a non-empty string")
    severity = rule.get("severity")
    if severity not in RULE_SEVERITIES:
        errors.append(
            f"{label}: unknown severity '{severity}' "
            f"(expected one of {sorted(RULE_SEVERITIES)})"
        )
    if "condition" in rule:
        errors.extend(_validate_condition(rule["condition"], f"{label}.condition"))
    return errors


def validate_pack_dict(data: Any) -> list[str]:
    """Validate a parsed pack mapping, returning error strings."""
    if not isinstance(data, dict):
        return ["pack must be a YAML mapping"]
    errors: list[str] = []
    missing = PACK_KEYS - set(data)
    if missing:
        errors.append(f"missing top-level keys {sorted(missing)}")
    unknown = set(data) - PACK_KEYS
    if unknown:
        errors.append(f"unknown top-level keys {sorted(unknown)}")
    if not _is_non_empty_str(data.get("pack_name")):
        errors.append("'pack_name' must be a non-empty string")
    version = data.get("version")
    if isinstance(version, bool) or not isinstance(version, (str, int, float)):
        errors.append("'version' must be a string or number")
    elif not str(version).strip():
        errors.append("'version' must be non-empty")
    if not isinstance(data.get("description"), str):
        errors.append("'description' must be a string")
    rules = data.get("rules")
    if not isinstance(rules, list) or not rules:
        errors.append("'rules' must be a non-empty list")
        return errors
    seen_ids: set[str] = set()
    for index, rule in enumerate(rules):
        errors.extend(_validate_rule(rule, index, seen_ids))
    return errors


def validate_pack_yaml(yaml_text: str) -> dict[str, Any]:
    """Validate YAML pack text, returning valid flag and errors.

    Args:
        yaml_text: Raw YAML source of one policy pack.

    Returns:
        Dict with ``valid`` (bool) and ``errors`` (list of str).
        Invalid YAML syntax, structural problems, duplicate ids,
        unknown actions, and bad conditions all yield ``valid``
        False with human-readable errors.
    """
    if not isinstance(yaml_text, str) or not yaml_text.strip():
        return {"valid": False, "errors": ["empty YAML text"]}
    try:
        data = yaml.safe_load(yaml_text)
    except yaml.YAMLError as exc:
        return {"valid": False, "errors": [f"Invalid YAML syntax: {exc}"]}
    errors = validate_pack_dict(data)
    return {"valid": not errors, "errors": errors}
