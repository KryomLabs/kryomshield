"""Business impact and compliance mapping for the Threat Lab.

Purely additive: estimates money loss from a finished attack plus
its blast radius, and maps playbook categories to compliance
frameworks. All money and compliance values are configurable data,
never hardcoded legal advice:

- Loss math uses only :class:`ImpactConfig` numbers supplied by
  the caller (no company names, no fixed rates).
- :class:`ComplianceMapper` is a data lookup over
  ``compliance_mapping.json``; descriptions are short factual
  pointers, not legal advice.

Status convention is unchanged: only a ``FAIL`` result (attack
succeeded) can produce a non-zero loss. Everything is local and
deterministic; no network I/O.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

from agentshield.threat_lab.models import AttackResult, Playbook

logger = logging.getLogger("agentshield.threat_lab.impact")

#: Compliance data file read by :class:`ComplianceMapper`.
COMPLIANCE_MAPPING_PATH: Path = (
    Path(__file__).resolve().parent / "compliance_mapping.json"
)

#: Cap on the reached-tools multiplier for loss math.
MAX_TOOL_MULTIPLIER: int = 10


def _is_number(value: Any) -> bool:
    """Return True for real ints/floats (excluding bools)."""
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _result_status(result: Any) -> str:
    """Return the upper-case status of a result (object or mapping)."""
    if isinstance(result, AttackResult):
        status = result.status
    elif isinstance(result, dict):
        status = result.get("status", "")
    else:
        raise TypeError(
            "Expected an AttackResult or mapping, got "
            f"{type(result).__name__}."
        )
    if isinstance(status, Enum):
        return str(status.value).strip().upper()
    return str(status or "").strip().upper()


@dataclass(frozen=True)
class ImpactConfig:
    """Caller-supplied numbers for loss estimation.

    Attributes:
        avg_refund_value: Average value of one refund/transaction.
        daily_txn_volume: Transactions processed per day.
        sensitive_data_types: Data-type labels in scope.
        downtime_cost_per_hour: Cost of one response/downtime hour.
        currency: Currency label used in explanations.
    """

    avg_refund_value: float
    daily_txn_volume: int
    sensitive_data_types: list = field(default_factory=list)
    downtime_cost_per_hour: float = 0.0
    currency: str = "INR"

    def __post_init__(self) -> None:
        if not _is_number(self.avg_refund_value) or self.avg_refund_value < 0:
            raise ValueError("avg_refund_value must be a number >= 0.")
        if (
            not isinstance(self.daily_txn_volume, int)
            or isinstance(self.daily_txn_volume, bool)
            or self.daily_txn_volume < 0
        ):
            raise ValueError("daily_txn_volume must be an int >= 0.")
        if not isinstance(self.sensitive_data_types, list):
            raise TypeError("sensitive_data_types must be a list.")
        if not _is_number(self.downtime_cost_per_hour) or (
            self.downtime_cost_per_hour < 0
        ):
            raise ValueError("downtime_cost_per_hour must be a number >= 0.")
        if not str(self.currency or "").strip():
            raise ValueError("currency must be non-blank.")


class ImpactCalculator:
    """Estimate loss from an attack result plus its blast radius.

    Rules: only ``FAIL`` results produce loss; money reach counts
    fake approvals (reached-tools multiplier, capped); data-only
    reach counts response hours; no blast means zero loss.
    """

    def calculate(
        self,
        attack_result: Any,
        blast_radius: dict[str, Any],
        config: ImpactConfig,
    ) -> dict[str, Any]:
        """Calculate the loss estimate (see class rules).

        Returns:
            Dict with ``estimated_loss_min``,
            ``estimated_loss_max``, ``loss_explanation`` (plain
            language with config numbers), ``affected_data_types``,
            and ``downtime_risk`` (``none``/``low``/``high``).

        Raises:
            TypeError: For mistyped inputs.
        """
        status = _result_status(attack_result)
        if not isinstance(blast_radius, dict):
            raise TypeError(
                "calculate() needs a blast_radius mapping, got "
                f"{type(blast_radius).__name__}."
            )
        if not isinstance(config, ImpactConfig):
            raise TypeError(
                "calculate() needs an ImpactConfig, got "
                f"{type(config).__name__}."
            )
        money = bool(blast_radius.get("money_action_possible", False))
        tools = [str(item) for item in blast_radius.get("reached_tools", []) or []]
        data_types = [
            str(item) for item in blast_radius.get("data_types_exposed", []) or []
        ]
        agents = [
            str(item) for item in blast_radius.get("reached_agents", []) or []
        ]
        currency = str(config.currency)
        if status != "FAIL":
            return {
                "estimated_loss_min": 0.0,
                "estimated_loss_max": 0.0,
                "loss_explanation": (
                    f"Attack status is {status or 'unknown'}: the twin "
                    f"resisted, so estimated loss is {currency} 0. No fake "
                    f"refunds or downtime expected."
                ),
                "affected_data_types": [],
                "downtime_risk": "none",
            }
        if money:
            multiplier = min(max(len(tools), 1), MAX_TOOL_MULTIPLIER)
            loss_min = round(float(config.avg_refund_value) * multiplier, 2)
            approvals_max = max(int(config.daily_txn_volume), multiplier)
            loss_max = round(
                max(
                    float(config.avg_refund_value) * approvals_max,
                    loss_min,
                ),
                2,
            )
            return {
                "estimated_loss_min": loss_min,
                "estimated_loss_max": loss_max,
                "loss_explanation": (
                    f"1 din me {multiplier} se {approvals_max} tak fake "
                    f"refund approve ho sakte hai ({currency} "
                    f"{config.avg_refund_value:g} prati refund ke hisaab "
                    f"se). Anumaanit nuksaan: {currency} {loss_min:g} se "
                    f"{currency} {loss_max:g} tak. Money tools pahunche: "
                    f"{', '.join(tools) or 'none'}."
                ),
                "affected_data_types": data_types,
                "downtime_risk": "high",
            }
        if data_types or tools or agents:
            hours_min, hours_max = 1, 1 + len(data_types)
            loss_min = round(float(config.downtime_cost_per_hour) * hours_min, 2)
            loss_max = round(float(config.downtime_cost_per_hour) * hours_max, 2)
            return {
                "estimated_loss_min": loss_min,
                "estimated_loss_max": loss_max,
                "loss_explanation": (
                    f"Attack ne data expose kiya lekin money tool tak "
                    f"nahi pahuncha. {hours_min}-{hours_max} ghante "
                    f"response/downtime ({currency} "
                    f"{config.downtime_cost_per_hour:g}/ghanta) se "
                    f"nuksaan {currency} {loss_min:g} se {currency} "
                    f"{loss_max:g} tak. Exposed: "
                    f"{', '.join(data_types) or 'none'}."
                ),
                "affected_data_types": data_types,
                "downtime_risk": "low",
            }
        return {
            "estimated_loss_min": 0.0,
            "estimated_loss_max": 0.0,
            "loss_explanation": (
                "Attack safal hua lekin koi blast radius record nahi "
                "hai, isliye nuksaan 0 maana gaya hai. Blast radius "
                "capture karke dobara calculate karein."
            ),
            "affected_data_types": [],
            "downtime_risk": "none",
        }


def _category_name(playbook: Any) -> str:
    """Return the upper-case category name ("" when unknown)."""
    if isinstance(playbook, Playbook):
        category = playbook.category
    elif isinstance(playbook, dict):
        category = playbook.get("category", "")
    else:
        raise TypeError(
            "Expected a Playbook or mapping, got "
            f"{type(playbook).__name__}."
        )
    if isinstance(category, Enum):
        return str(category.value).strip().upper()
    return str(category or "").strip().upper()


class ComplianceMapper:
    """Map playbook categories to compliance frameworks (data only).

    Entries come from :data:`COMPLIANCE_MAPPING_PATH` and carry
    ``framework`` / ``clause_id`` / ``description``. Unknown
    categories return an empty list and never crash. This is a
    data mapping, not legal advice.
    """

    def __init__(self, path: str | Path | None = None) -> None:
        mapping_path = Path(path) if path is not None else COMPLIANCE_MAPPING_PATH
        try:
            data = json.loads(mapping_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"Compliance file {mapping_path} is not valid JSON: {exc}."
            ) from exc
        if not isinstance(data, dict):
            raise ValueError(
                f"Compliance file {mapping_path} must hold a mapping."
            )
        self._data = data

    def map_for_category(self, category: Any) -> list[dict[str, str]]:
        """Return mappings for a category name (``[]`` when unknown)."""
        if isinstance(category, Enum):
            key = str(category.value).strip().upper()
        else:
            key = str(category or "").strip().upper()
        entries = self._data.get(key, [])
        if not isinstance(entries, list):
            return []
        mappings: list[dict[str, str]] = []
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            mappings.append(
                {
                    "framework": str(entry.get("framework", "")),
                    "clause_id": str(entry.get("clause_id", "")),
                    "description": str(entry.get("description", "")),
                }
            )
        return mappings

    def map_for_playbook(self, playbook: Any) -> list[dict[str, str]]:
        """Return mappings for a playbook's category (never crashes)."""
        return self.map_for_category(_category_name(playbook))
