"""Policy pack + tier API (moved verbatim from app.main).

Phase 0 router split: route paths, response shapes, and auth are
identical to the original ``@app`` handlers. Guard comes from the
single home :mod:`app.auth`.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Path
from pydantic import BaseModel, Field

from app import tiers
from app.auth import require_api_key
from app.policies.loader import PackNotFoundError, list_packs, load_pack
from app.policies.validator import validate_pack_yaml

router = APIRouter(tags=["policies"])


class PolicyValidateRequest(BaseModel):
    """Request body for validating YAML pack text."""

    yaml_text: str = Field(description="Raw YAML source of one policy pack.")


class PolicyValidateResponse(BaseModel):
    """Validation verdict with human-readable errors."""

    valid: bool
    errors: list[str]


class PolicyPackSummary(BaseModel):
    """Compact policy pack entry for the pack listing."""

    pack_name: str
    version: str
    description: str
    rule_count: int


class PolicyPackListResponse(BaseModel):
    """Policy pack listing."""

    packs: list[PolicyPackSummary]
    total: int


@router.post(
    "/policy/validate",
    response_model=PolicyValidateResponse,
    dependencies=[Depends(require_api_key)],
)
def validate_policy(body: PolicyValidateRequest) -> PolicyValidateResponse:
    """Validate YAML pack text without storing anything.

    Always returns 200: ``valid`` False carries the errors list.
    """
    outcome = validate_pack_yaml(body.yaml_text)
    return PolicyValidateResponse(valid=outcome["valid"], errors=outcome["errors"])


@router.get(
    "/api/tiers",
    # Tier payload is a plain dict; no response model.
    dependencies=[Depends(require_api_key)],
)
# Route decorator is the /api/tiers registration directly above.
def get_tiers() -> dict[str, Any]:
    return tiers.tier_config()


@router.get("/policies", response_model=PolicyPackListResponse, dependencies=[Depends(require_api_key)])
def list_policies() -> PolicyPackListResponse:
    """List all loadable policy packs with versions and rule counts."""
    packs = [
        PolicyPackSummary(
            pack_name=pack.pack_name,
            version=pack.version,
            description=pack.description,
            rule_count=pack.rule_count,
        )
        for name in list_packs()
        for pack in [load_pack(name)]
    ]
    return PolicyPackListResponse(packs=packs, total=len(packs))


@router.get(
    "/policies/{pack_name}",
    dependencies=[Depends(require_api_key)],
)
def get_policy_pack(
    pack_name: str = Path(min_length=1, max_length=64),
) -> dict:
    """Return one policy pack as JSON, or 404 when unknown."""
    try:
        pack = load_pack(pack_name)
    except PackNotFoundError:
        raise HTTPException(
            status_code=404, detail=f"Unknown policy pack: {pack_name[:64]}"
        )
    return pack.to_dict()
