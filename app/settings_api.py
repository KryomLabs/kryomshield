"""Provider selection settings API (moved verbatim from app.main).

Phase 0 router split: route paths, response shapes, and auth are
identical to the original ``@app`` handlers. Guard comes from the
single home :mod:`app.auth`.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field

from app import settings
from app.auth import audit_actor, log_audit_safe, require_api_key
from app.settings import SelectionError

router = APIRouter(tags=["settings"])


class ProviderSettingsRequest(BaseModel):
    """Save the default provider, model, and API key."""

    provider: str = Field(max_length=32)
    model: str = Field(max_length=64)
    api_key: str = Field(default="", max_length=500)


class ProviderSettingsResponse(BaseModel):
    """Saved selection with a masked key (full keys never leave)."""

    provider: str
    model: str
    key_masked: str
    status: str


class ProviderTestResponse(BaseModel):
    """Connection test outcome for the saved selection."""

    success: bool
    provider: str
    model: str
    detail: str | None = None
    error: str | None = None
    latency_ms: float | None = None


class ProviderCatalogResponse(BaseModel):
    """Selectable providers with models and key flags."""

    providers: dict[str, dict[str, Any]]


@router.get(
    "/settings/catalog",
    response_model=ProviderCatalogResponse,
    dependencies=[Depends(require_api_key)],
)
def get_settings_catalog() -> ProviderCatalogResponse:
    """List selectable providers, models, and key requirements."""
    return ProviderCatalogResponse(providers=settings.get_catalog())


@router.get(
    "/settings/provider",
    response_model=ProviderSettingsResponse,
    dependencies=[Depends(require_api_key)],
)
def get_provider_settings() -> ProviderSettingsResponse:
    """Return the saved default selection with a masked key."""
    return ProviderSettingsResponse(**settings.get_selection())


@router.post(
    "/settings/provider",
    response_model=ProviderSettingsResponse,
    dependencies=[Depends(require_api_key)],
)
def save_provider_settings(
    body: ProviderSettingsRequest,
) -> Response:
    """Validate and save the default provider selection."""
    try:
        saved = settings.set_selection(
            body.provider, body.model, body.api_key
        )
    except SelectionError as exc:
        log_audit_safe(
            event_type="settings.updated",
            outcome="failure",
            actor=audit_actor(),
            details={
                "reason": "invalid_selection",
                "provider": body.provider[:32],
                "model": body.model[:64],
            },
        )
        return JSONResponse(
            status_code=400, content={"detail": str(exc)}
        )
    log_audit_safe(
        event_type="settings.updated",
        outcome="success",
        actor=audit_actor(),
        details={
            "provider": saved["provider"],
            "model": saved["model"],
            "status": saved["status"],
        },
    )
    return ProviderSettingsResponse(**saved)


@router.post(
    "/settings/provider/test",
    response_model=ProviderTestResponse,
    dependencies=[Depends(require_api_key)],
)
def test_provider_settings() -> ProviderTestResponse:
    """Test the saved selection with a tiny chat call (never 500s)."""
    result = settings.test_connection()
    return ProviderTestResponse(
        success=result["success"],
        provider=result["provider"],
        model=result["model"],
        detail=result.get("detail"),
        error=result.get("error"),
        latency_ms=result.get("latency_ms"),
    )
