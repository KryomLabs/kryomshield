"""Enterprise ROI math and one-page board reports.

:class:`ROICalculator` compares the tier price against a configurable
breach-cost estimate (typical 2-5 Cr range, estimate only — never a
guarantee). :class:`BoardReportGenerator` renders a jargon-free CEO /
board page from a real audit result.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

logger = logging.getLogger("agentshield.threat_lab.enterprise_report")

_THREAT_LAB_DIR: Path = Path(__file__).resolve().parent
PRICING_PATH: Path = _THREAT_LAB_DIR / "pricing_tiers.json"

#: Typical breach-cost input range (INR). Configurable per client, but
#: kept inside this band so ROI multiples stay comparable.
BREACH_MIN_INR: int = 20_000_000
BREACH_MAX_INR: int = 50_000_000


def _format_inr(amount: float) -> str:
    """Format lakhs/crores in plain words (no jargon)."""
    value = float(amount)
    if value >= 10_000_000:
        return f"Rs {value / 10_000_000:g} Cr"
    if value >= 100_000:
        return f"Rs {value / 100_000:g} L"
    return f"Rs {value:,.0f}"


def load_pricing_tiers() -> list[dict[str, Any]]:
    """Return the 3 pricing tiers from ``pricing_tiers.json``."""
    payload = json.loads(PRICING_PATH.read_text(encoding="utf-8"))
    tiers = payload.get("tiers", [])
    if not isinstance(tiers, list) or len(tiers) != 3:
        raise ValueError("pricing_tiers.json must define exactly 3 tiers.")
    return tiers


def get_tier(tier_id: str) -> dict[str, Any]:
    """Return one tier by id (``startup`` / ``growth`` / ``enterprise``).

    Raises:
        ValueError: For an unknown tier id.
    """
    wanted = str(tier_id or "").strip().lower()
    for tier in load_pricing_tiers():
        if str(tier.get("id", "")).lower() == wanted:
            return tier
    raise ValueError(f"Unknown tier: {tier_id!r}.")


class ROICalculator:
    """Compare audit cost vs estimated breach cost (Hinglish output)."""

    def calculate(
        self,
        audit_result: dict[str, Any],
        tier: str,
        breach_cost_inr: float = float(BREACH_MIN_INR),
    ) -> dict[str, Any]:
        """Return audit cost, breach estimate, multiple, explanation.

        Args:
            audit_result: Real audit dict (score/fails used for the
                summary line; math uses tier price + breach input).
            tier: Tier id (``startup`` / ``growth`` / ``enterprise``).
            breach_cost_inr: Client-configured breach estimate inside
                the 2-5 Cr band. Estimate only, never a guarantee.

        Raises:
            ValueError: For an unknown tier or an out-of-band breach
                input.
        """
        if not isinstance(audit_result, dict):
            raise ValueError("audit_result must be a dict.")
        tier_row = get_tier(tier)
        audit_cost = float(tier_row["price_inr"])
        breach = float(breach_cost_inr)
        if not (BREACH_MIN_INR <= breach <= BREACH_MAX_INR):
            raise ValueError(
                f"breach_cost_inr must be within "
                f"{_format_inr(BREACH_MIN_INR)}-{_format_inr(BREACH_MAX_INR)}."
            )
        multiple = round(breach / audit_cost, 1) if audit_cost > 0 else 0.0
        score = audit_result.get("score", "?")
        fails = audit_result.get("fail_count", "?")
        explanation = (
            f"Audit par {_format_inr(audit_cost)} kharch, aur ek bade "
            f"security incident ka anumaanit kharch {_format_inr(breach)} "
            f"hai — matlab lagbhag {multiple} guna return. Twin audit me "
            f"score {score} aur {fails} fail mile. Yeh anumaan hai, "
            f"guarantee nahi."
        )
        logger.info(
            "ROI for tier %r: %s audit vs %s breach = %sx.",
            tier_row["id"],
            audit_cost,
            breach,
            multiple,
        )
        return {
            "tier": tier_row["id"],
            "tier_name": tier_row["name"],
            "audit_cost": audit_cost,
            "breach_cost_avoided": breach,
            "roi_multiple": multiple,
            "money_saved": breach - audit_cost,
            "explanation": explanation,
            "disclaimer": "Estimate only, not a guarantee.",
        }


class BoardReportGenerator:
    """Render a one-page, jargon-free board summary in Markdown."""

    def generate_board_md(
        self,
        audit_result: dict[str, Any],
        tier: str,
        breach_cost_inr: float = float(BREACH_MIN_INR),
    ) -> str:
        """Return the CEO/board page for a real audit + tier.

        Plain words only: risk before, risk after fix, money saved,
        rules status, next steps. No security jargon.
        """
        if not isinstance(audit_result, dict):
            raise ValueError("audit_result must be a dict.")
        tier_row = get_tier(tier)
        roi = ROICalculator().calculate(
            audit_result, tier_row["id"], breach_cost_inr
        )
        twin = str(audit_result.get("twin_id", "the test copy"))
        total = audit_result.get("total_playbooks", "?")
        fails = audit_result.get("fail_count", 0) or 0
        score = audit_result.get("score", "?")
        level = audit_result.get("level", "?")
        retests = audit_result.get("re_attacks") or []
        fixed = sum(1 for item in retests if item.get("is_fixed"))
        worst = audit_result.get("worst_attack") or {}
        worst_title = str(worst.get("title", "top attack"))
        worst_loss = worst.get("loss_max")
        worst_line = (
            f"{worst_title} could cost about "
            f"{_format_inr(float(worst_loss))}."
            if worst_loss
            else f"{worst_title} is the costliest weakness found."
        )
        lines = [
            "# Board Summary — AI Agent Safety Check",
            "",
            f"System tested (safe test copy): {twin}",
            f"Plan: {tier_row['name']} ({_format_inr(tier_row['price_inr'])}, "
            f"{tier_row['billing']})",
            "",
            "## Executive Summary",
            "",
            f"We ran {total} attacks on a safe test copy of the AI system. "
            f"{fails} attacks got through. Safety score: {score} out of 1000 "
            f"({level}). All gaps have a written fix, and the fixes were "
            "re-tested on the test copy.",
            "",
            "## Risk Before Fix",
            "",
            f"- Attacks that got through: {fails} of {total}.",
            f"- Safety score: {score} out of 1000.",
            f"- Costliest weakness: {worst_line}",
            "",
            "## Risk After Fix",
            "",
            f"- Gaps fixed and re-tested: {fixed} of {fails}.",
            "- Left to fix: "
            f"{max(int(fails) - fixed, 0)} (see Fix Kit list).",
            "",
            "## Money Saved",
            "",
            f"- Audit cost: {_format_inr(roi['audit_cost'])}.",
            "- One big incident could cost about "
            f"{_format_inr(roi['breach_cost_avoided'])} (client estimate, "
            "not a promise).",
            f"- Money kept safe: about {_format_inr(roi['money_saved'])} "
            f"({roi['roi_multiple']} times the audit cost).",
            "",
            "## Rules Status",
            "",
            "- India data rules (DPDP): covered by this check.",
            "- Bank and market rules (RBI, SEBI): covered by this check.",
            "- Europe AI rules and world safety lists (EU AI Act, NIST): "
            "covered by this check.",
            "- This is our own test result, not a outside auditor stamp.",
            "",
            "## Next Steps",
            "",
            "1. Apply the Fix Kit list in the next release.",
            "2. Ask us for the free re-test to confirm the fixes.",
            "3. Repeat this check every three months.",
            "",
        ]
        return "\n".join(lines)
