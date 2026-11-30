"""Pricing tiers and feature flags served from backend config.

Prices come from the single backend source
(``agentshield/threat_lab/pricing_tiers.json`` via
:func:`load_pricing_tiers`); the dashboard renders these values
instead of hardcoding its own. Feature flags declare which tiers
unlock gated product surface such as Continuous Monitor. The active
tier is selected with the ``KRYOMSHIELD_TIER`` environment variable
and defaults to ``startup``.
"""

from __future__ import annotations

import logging
import os
from typing import Any

from fastapi import APIRouter

from agentshield.threat_lab import load_pricing_tiers

logger = logging.getLogger("kryomshield.tiers")

#: Environment variable selecting the active tier id.
TIER_ENV_VAR: str = "KRYOMSHIELD_TIER"

#: Fallback tier when unset, blank, or unknown.
DEFAULT_TIER: str = "startup"

#: Feature flags: label plus per-tier access. Only enterprise unlocks
#: these surfaces; other tiers render an Upgrade badge instead.
FEATURES: dict[str, dict[str, Any]] = {
    "continuous_monitor": {
        "label": "Continuous Monitor",
        "tiers": {"startup": False, "growth": False, "enterprise": True},
    },
    "multi_framework_agents": {
        "label": "Multi-framework agents",
        "tiers": {"startup": False, "growth": False, "enterprise": True},
    },
    "export_reports": {
        "label": "Export PDF / CSV",
        "tiers": {"startup": False, "growth": False, "enterprise": True},
    },
    "audit_log_view": {
        "label": "Audit log view",
        "tiers": {"startup": False, "growth": False, "enterprise": True},
    },
    "roles": {
        "label": "Roles",
        "tiers": {"startup": False, "growth": False, "enterprise": True},
    },
}

router = APIRouter(prefix="/api/tiers", tags=["tiers"])


def tier_ids() -> list[str]:
    """Return known tier ids from backend pricing config."""
    return [str(tier["id"]) for tier in load_pricing_tiers()]


def current_tier() -> str:
    """Return the active tier id (validated, defaults to startup)."""
    wanted = (os.environ.get(TIER_ENV_VAR, "") or "").strip().lower()
    if wanted in set(tier_ids()):
        return wanted
    return DEFAULT_TIER


def tier_has(tier_id: str, feature_id: str) -> bool:
    """Return True when a tier unlocks a feature flag."""
    feature = FEATURES.get(feature_id)
    if not feature:
        return False
    tiers = feature.get("tiers", {})
    return bool(tiers.get(tier_id, False))


def get_tiers_payload() -> dict[str, Any]:
    """Build the tiers + features payload served to the dashboard."""
    return {
        "tiers": load_pricing_tiers(),
        "features": FEATURES,
        "current": current_tier(),
    }


@router.get("")
def read_tiers() -> dict[str, Any]:
    """Return pricing tiers, feature flags, and the active tier."""
    return get_tiers_payload()
