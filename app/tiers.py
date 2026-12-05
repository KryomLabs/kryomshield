<<<<<<< HEAD
"""Deployment tier and feature-flag source of truth (Phase 4.1).

The active tier is resolved from the ``KRYOMSHIELD_TIER`` environment
variable and defaults to the least-privileged tier (``startup``).
Tier gating is enforced server-side by callers (export and audit-log
APIs); the dashboard reads the same flags from ``GET /api/tiers`` and
must never be treated as the enforcement point.

Pricing data is read from the existing
``agentshield/threat_lab/pricing_tiers.json`` catalog so prices stay
defined in exactly one place. When the catalog cannot be read, gating
still works and the tiers list is empty; the failure is logged, never
hidden.
=======
"""Pricing tiers and feature flags served from backend config.

Prices come from the single backend source
(``agentshield/threat_lab/pricing_tiers.json`` via
:func:`load_pricing_tiers`); the dashboard renders these values
instead of hardcoding its own. Feature flags declare which tiers
unlock gated product surface such as Continuous Monitor. The active
tier is selected with the ``KRYOMSHIELD_TIER`` environment variable
and defaults to ``startup``.
>>>>>>> origin/main
"""

from __future__ import annotations

<<<<<<< HEAD
import json
import logging
import os
from pathlib import Path
from typing import Any

logger = logging.getLogger("kryomshield.tiers")

#: Environment variable selecting the active deployment tier.
TIER_ENV_VAR: str = "KRYOMSHIELD_TIER"

#: Tier ids in ascending order of capability.
TIER_IDS: tuple[str, ...] = ("startup", "growth", "enterprise")

#: Least-privileged tier used when the environment does not select one.
DEFAULT_TIER: str = "startup"

#: Existing pricing catalog (single source for prices/deliverables).
_PRICING_PATH: Path = (
    Path(__file__).resolve().parent.parent
    / "agentshield"
    / "threat_lab"
    / "pricing_tiers.json"
)

#: Feature id -> tier ids allowed to use it. Enterprise-only features
#: stay locked on lower tiers even when called directly via the API.
FEATURE_TIERS: dict[str, tuple[str, ...]] = {
    "continuous_monitor": ("enterprise",),
    "multi_framework_agents": ("enterprise",),
    "export_reports": ("enterprise",),
    "audit_log_view": ("enterprise",),
    "roles": ("enterprise",),
}


def current_tier() -> str:
    """Return the active tier id (``startup`` for unknown values)."""
    value = os.environ.get(TIER_ENV_VAR, "").strip().lower()
    if value in TIER_IDS:
        return value
    if value:
        logger.warning(
            "Unknown %s value %r; falling back to %s",
            TIER_ENV_VAR,
            value[:32],
            DEFAULT_TIER,
        )
    return DEFAULT_TIER


def tier_has(tier: str, feature: str) -> bool:
    """Return True when ``tier`` may use ``feature`` (deny by default)."""
    allowed = FEATURE_TIERS.get(feature)
    if allowed is None:
        return False
    normalized = (tier or "").strip().lower()
    return normalized in allowed


def _load_pricing_tiers() -> list[dict[str, Any]]:
    """Load pricing tiers from the existing catalog (empty on failure)."""
    try:
        data = json.loads(_PRICING_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        logger.warning("Could not load pricing catalog: %s", exc)
        return []
    tiers = data.get("tiers") if isinstance(data, dict) else None
    if not isinstance(tiers, list):
        logger.warning("Pricing catalog has no tiers list; using empty")
        return []
    return [tier for tier in tiers if isinstance(tier, dict)]


def tier_config() -> dict[str, Any]:
    """Return the dashboard payload: current tier, tiers, feature flags."""
    features = {
        feature: {
            "tiers": {tier_id: tier_id in allowed for tier_id in TIER_IDS}
        }
        for feature, allowed in FEATURE_TIERS.items()
    }
    return {
        "current": current_tier(),
        "tiers": _load_pricing_tiers(),
        "features": features,
    }


__all__ = [
    "DEFAULT_TIER",
    "FEATURE_TIERS",
    "TIER_ENV_VAR",
    "TIER_IDS",
    "current_tier",
    "tier_config",
    "tier_has",
]
=======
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
>>>>>>> origin/main
