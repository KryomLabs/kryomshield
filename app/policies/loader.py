"""Traversal-safe loading of YAML policy packs for KryomShield.

Packs live in ``app/policies/packs/*.yaml``. Pack names are strict
identifiers (letters, digits, ``_``, ``-``); resolved paths must stay
inside the packs directory, so ``../`` escapes always fail.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from app.policies.validator import validate_pack_dict

#: Directory holding the ``*.yaml`` policy packs.
PACKS_DIR: Path = Path(__file__).resolve().parent / "packs"

#: Allowed pack-name shape; rejects separators and ``..`` outright.
PACK_NAME_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9_-]+$")


class PackNotFoundError(FileNotFoundError):
    """Raised when a policy pack name has no matching pack file."""


class PackValidationError(ValueError):
    """Raised when a pack file fails structural validation."""


@dataclass(frozen=True)
class PolicyRule:
    """One validated policy rule from a YAML pack."""

    id: str
    name: str
    description: str
    tool: str
    condition: dict[str, Any]
    action: str
    reason: str
    severity: str


@dataclass(frozen=True)
class PolicyPack:
    """One validated policy pack with its rules in file order."""

    pack_name: str
    version: str
    description: str
    rules: list[PolicyRule] = field(default_factory=list)

    @property
    def rule_count(self) -> int:
        """Return the number of rules in the pack."""
        return len(self.rules)

    def to_dict(self) -> dict[str, Any]:
        """Return the pack as a JSON-serializable mapping."""
        return {
            "pack_name": self.pack_name,
            "version": self.version,
            "description": self.description,
            "rule_count": self.rule_count,
            "rules": [
                {
                    "id": rule.id,
                    "name": rule.name,
                    "description": rule.description,
                    "tool": rule.tool,
                    "condition": rule.condition,
                    "action": rule.action,
                    "reason": rule.reason,
                    "severity": rule.severity,
                }
                for rule in self.rules
            ],
        }


def _resolve_pack_path(pack_name: str) -> Path:
    """Resolve a pack name to its file, blocking directory escape.

    Raises:
        PackNotFoundError: For malformed names, escapes, or missing files.
    """
    if not isinstance(pack_name, str) or not PACK_NAME_RE.match(pack_name):
        raise PackNotFoundError(f"Unknown policy pack: {pack_name!r}")
    candidate = PACKS_DIR / f"{pack_name}.yaml"
    try:
        resolved = candidate.resolve()
    except OSError as exc:
        raise PackNotFoundError(f"Unknown policy pack: {pack_name!r}") from exc
    if not resolved.is_relative_to(PACKS_DIR.resolve()):
        raise PackNotFoundError(f"Unknown policy pack: {pack_name!r}")
    if not resolved.is_file():
        raise PackNotFoundError(
            f"Unknown policy pack: {pack_name!r}. "
            f"Available packs: {', '.join(list_packs())}"
        )
    return resolved


def load_pack(pack_name: str) -> PolicyPack:
    """Load and validate one pack by name.

    Args:
        pack_name: Pack identifier, e.g. ``"default"``.

    Returns:
        The validated pack with rules in file order.

    Raises:
        PackNotFoundError: When no pack file matches the name.
        PackValidationError: When the file fails validation.
    """
    path = _resolve_pack_path(pack_name)
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise PackValidationError(
            f"Policy pack {pack_name!r} has invalid YAML: {exc}"
        ) from exc
    errors = validate_pack_dict(data)
    if errors:
        raise PackValidationError(
            f"Policy pack {pack_name!r} is invalid: {'; '.join(errors)}"
        )
    return PolicyPack(
        pack_name=data["pack_name"],
        version=str(data["version"]),
        description=data["description"],
        rules=[
            PolicyRule(
                id=rule["id"],
                name=rule["name"],
                description=rule["description"],
                tool=rule["tool"],
                condition=rule["condition"],
                action=rule["action"],
                reason=rule["reason"],
                severity=rule["severity"],
            )
            for rule in data["rules"]
        ],
    )


def list_packs() -> list[str]:
    """Return the sorted names of all loadable ``*.yaml`` packs."""
    if not PACKS_DIR.is_dir():
        return []
    names: list[str] = []
    for path in sorted(PACKS_DIR.glob("*.yaml")):
        stem = path.stem
        if PACK_NAME_RE.match(stem):
            names.append(stem)
    return names
