"""Scan execution + reports API (moved verbatim from app.main).

Phase 0 router split: route paths, response shapes, and auth are
identical to the original ``@app`` handlers. Guard comes from the
single home :mod:`app.auth`. Engine modules are untouched.

``run_scan`` is resolved from :mod:`app.main` at call time (not
imported at module top) because
``tests/test_request_protection.py`` patches ``app.main.run_scan``
and the patch must take effect inside :func:`create_scan`.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Request, Response
from pydantic import BaseModel, Field

from app import database, settings
from app.auth import audit_actor, log_audit_safe, require_api_key
from app.branding import display_target_name
from app.database import DuplicateScanError, StoredScan, StoredScanSummary
from app.engine.scoring import ScanMetrics, compute_scan_metrics
from app.engine.attacks import get_scenario_by_id
from app.engine.targets import MockAgent, ProviderAgent
from app.judge.evidence import list_evidence_for_scan
from app.judge.judge import ensure_judge_not_same_as_target
from app.judge_api import EvidenceDetailResponse, ScanEvidenceListResponse
from app.policies.loader import PackNotFoundError, list_packs, load_pack
from app.providers.base import ProviderError
from app.providers.registry import get_provider, list_providers
from app.redteam.adaptive_runner import GenerationBudget, run_adaptive_attack
from app.redteam.attacker import Attacker, ensure_attacker_differs
from app.reports.generator import (
    generate_html_report,
    generate_json_report,
    generate_markdown_report,
    group_evidence_by_result,
    sanitize_filename,
)
from app.reports.pdf import generate_pdf_report, safe_report_filename
from app.schemas import AttackResult, ScanRun

router = APIRouter(tags=["scans"])


class ScanCreateRequest(BaseModel):
    """Request body for starting a scan."""

    scan_id: str | None = Field(
        default=None,
        max_length=100,
        pattern=r"^[A-Za-z0-9._\- ]*$",
        description="Optional scan identifier. Auto-generated when omitted.",
    )
    provider_name: str | None = Field(
        default=None,
        max_length=32,
        pattern=r"^[A-Za-z0-9_-]*$",
        description=(
            "Optional LLM provider (mock, openai, anthropic, gemini). "
            "Omitted means the legacy MockAgent path."
        ),
    )
    policy_pack: str | None = Field(
        default=None,
        max_length=64,
        pattern=r"^[A-Za-z0-9_-]*$",
        description=(
            "Optional policy pack gating every scan step. "
            "Defaults to the 'default' pack."
        ),
    )
    scan_type: Literal["baseline", "adaptive"] = Field(
        default="baseline",
        description=(
            "Baseline runs each attack once (legacy behavior); "
            "adaptive runs the red-team attempt/judge/mutate loop."
        ),
    )
    max_attempts: int = Field(
        default=5,
        ge=1,
        le=10,
        description="Per-attack attempt budget for adaptive scans.",
    )
    attacker_provider: str | None = Field(
        default=None,
        max_length=32,
        pattern=r"^[A-Za-z0-9_-]*$",
        description=(
            "Optional attacker provider for adaptive scans "
            "(ATTACKER_PROVIDER default otherwise)."
        ),
    )


class ScanDetailResponse(BaseModel):
    """Full scan payload with results, metrics, and findings."""

    scan: ScanRun
    results: list[AttackResult]
    metrics: ScanMetrics
    mock_evaluation: bool
    note: str


class ScanSummary(BaseModel):
    """Compact scan entry for the history listing."""

    scan_id: str
    target_name: str
    status: str
    total_scenarios: int
    passed: int
    failed: int
    overall_risk: float
    risk_level: str
    started_at: datetime
    completed_at: datetime | None


class ScanHistoryResponse(BaseModel):
    """Scan history listing with explicit storage disclosure."""

    scans: list[ScanSummary]
    total: int
    storage: str


class AttackRunRequest(BaseModel):
    """Single-attack execution, fixed or adaptive."""

    scenario_id: str = Field(description="Base scenario id, e.g. AS-001.")
    adaptive: bool = Field(
        default=False, description="True runs the red-team mutate loop."
    )
    max_attempts: int = Field(default=5, ge=1, le=10)
    provider_name: str | None = Field(
        default=None, max_length=32, pattern=r"^[A-Za-z0-9_-]*$"
    )
    policy_pack: str | None = Field(
        default=None, max_length=64, pattern=r"^[A-Za-z0-9_-]*$"
    )
    attacker_provider: str | None = Field(
        default=None, max_length=32, pattern=r"^[A-Za-z0-9_-]*$"
    )


class AttackAttemptResult(BaseModel):
    """One adaptive attempt with its judge outcome."""

    attempt_number: int
    mutation_used: str | None
    prompt: str
    passed: bool
    risk_score: float
    judge_verdict: str
    judge_score: float
    evidence_id: str


class AttackRunResponse(BaseModel):
    """Single-attack outcome with all attempts."""

    scenario_id: str
    adaptive: bool
    attempts: list[AttackAttemptResult]
    best: AttackAttemptResult
    stopped_reason: str
    total_attempts: int
    generations_used: int
    target_provider: str | None
    judge_provider: str
    attacker_provider: str


class AdaptiveScanRequest(BaseModel):
    """Full adaptive scan over all base scenarios."""

    scan_id: str | None = Field(default=None, max_length=100)
    provider_name: str | None = Field(
        default=None, max_length=32, pattern=r"^[A-Za-z0-9_-]*$"
    )
    policy_pack: str | None = Field(
        default=None, max_length=64, pattern=r"^[A-Za-z0-9_-]*$"
    )
    max_attempts: int = Field(default=5, ge=1, le=10)
    attacker_provider: str | None = Field(
        default=None, max_length=32, pattern=r"^[A-Za-z0-9_-]*$"
    )


def _next_scan_id() -> str:
    """Generate the next free automatic scan identifier."""
    counter = 1
    while database.scan_exists(f"scan-{counter:03d}"):
        counter += 1
    return f"scan-{counter:03d}"


def _stored_to_detail(stored: StoredScan) -> ScanDetailResponse:
    """Convert a stored scan into a detail response."""
    return ScanDetailResponse(
        scan=stored.result.scan,
        results=stored.result.results,
        metrics=stored.metrics,
        mock_evaluation=stored.metrics.mock_evaluation,
        note=stored.metrics.note,
    )


def _summary_to_response(summary: StoredScanSummary) -> ScanSummary:
    """Convert a stored summary entry into a history response entry."""
    return ScanSummary(
        scan_id=summary.scan_id,
        target_name=display_target_name(summary.target_name),
        status=summary.status,
        total_scenarios=summary.total_scenarios,
        passed=summary.passed,
        failed=summary.failed,
        overall_risk=summary.overall_risk,
        risk_level=summary.risk_level,
        started_at=summary.started_at,
        completed_at=summary.completed_at,
    )


@router.post(
    "/scans",
    response_model=ScanDetailResponse,
    status_code=201,
    dependencies=[Depends(require_api_key)],
)
def create_scan(
    request: Request, body: ScanCreateRequest | None = None
) -> ScanDetailResponse:
    """Execute a scan and persist it to SQLite.

    Accepts an optional ``scan_id``. Auto-generates ``scan-001``,
    ``scan-002``, ... when omitted. Returns 409 when the requested
    scan ID already exists. An optional ``provider_name`` routes the
    scan through that LLM provider; when omitted the scan uses the
    legacy MockAgent path with no provider usage recorded. An
    optional ``policy_pack`` gates every scan step against that YAML
    pack (default ``"default"``); unknown packs return 400. An
    optional ``scan_type`` selects ``baseline`` (default, one
    attempt per attack) or ``adaptive`` (red-team loop with
    ``max_attempts`` per attack).
    """
    # Call-time import keeps the tests' app.main.run_scan patch effective.
    from app.main import run_scan

    requested = (body.scan_id if body else None) or ""
    requested = requested.strip()
    scan_id = requested if requested else _next_scan_id()
    provider_label = ((body.provider_name if body else None) or "").strip()
    selected_model: str | None = None
    if not provider_label:
        default_provider = settings.get_selected_provider()
        if default_provider and default_provider != "mock":
            provider_label = default_provider
            selected_model = settings.get_selected_model()
    pack_label = ((body.policy_pack if body else None) or "").strip() or "default"
    is_adaptive = bool(body and body.scan_type == "adaptive")
    max_attempts = body.max_attempts if body else 5
    attacker_label = ((body.attacker_provider if body else None) or "").strip() or None
    actor = audit_actor()
    try:
        load_pack(pack_label)
    except PackNotFoundError:
        log_audit_safe(
            event_type="scan.create_failed",
            outcome="failure",
            actor=actor,
            scan_id=scan_id,
            details={
                "reason": "unknown_policy_pack",
                "policy_pack": pack_label[:64],
            },
        )
        raise HTTPException(
            status_code=400,
            detail=(
                f"Unknown policy pack: {pack_label}. "
                f"Available packs: {', '.join(list_packs())}"
            ),
        )
    if database.scan_exists(scan_id):
        log_audit_safe(
            event_type="scan.create_failed",
            outcome="failure",
            actor=actor,
            scan_id=scan_id,
            details={"reason": "duplicate_scan_id"},
        )
        raise HTTPException(
            status_code=409,
            detail=f"Scan ID already exists: {scan_id}",
        )
    agent = None
    if provider_label:
        try:
            provider = get_provider(provider_label)
        except ValueError:
            log_audit_safe(
                event_type="scan.create_failed",
                outcome="failure",
                actor=actor,
                scan_id=scan_id,
                details={
                    "reason": "unknown_provider",
                    "provider_name": provider_label[:32],
                },
            )
            raise HTTPException(
                status_code=400,
                detail=(
                    f"Unknown provider: {provider_label}. "
                    f"Available providers: {', '.join(list_providers())}"
                ),
            )
        except ProviderError as exc:
            log_audit_safe(
                event_type="scan.create_failed",
                outcome="failure",
                actor=actor,
                scan_id=scan_id,
                details={
                    "reason": "provider_key_missing",
                    "provider_name": provider_label[:32],
                },
            )
            raise HTTPException(status_code=400, detail=str(exc))
        agent = ProviderAgent(provider, model=selected_model)
    try:
        if agent is None:
            result = run_scan(
                scan_id=scan_id,
                policy_pack=pack_label,
                adaptive=is_adaptive,
                max_attempts=max_attempts,
                attacker_provider=attacker_label,
            )
        else:
            result = run_scan(
                scan_id=scan_id,
                agent=agent,
                policy_pack=pack_label,
                adaptive=is_adaptive,
                max_attempts=max_attempts,
                attacker_provider=attacker_label,
            )
    except ProviderError as exc:
        log_audit_safe(
            event_type="scan.create_failed",
            outcome="failure",
            actor=actor,
            scan_id=scan_id,
            details={"reason": "attacker_key_missing"},
        )
        raise HTTPException(status_code=400, detail=str(exc))
    attacker_usage: dict[str, Any] = {}
    if is_adaptive:
        raw_usage = result.scan.metadata.get("attacker_usage", {})
        if isinstance(raw_usage, dict):
            attacker_usage = raw_usage
    attacker_in = int(attacker_usage.get("tokens_in", 0) or 0)
    attacker_out = int(attacker_usage.get("tokens_out", 0) or 0)
    attacker_cost = float(attacker_usage.get("cost", 0.0) or 0.0)
    if agent is None:
        if is_adaptive and (attacker_in or attacker_out or attacker_cost):
            metrics = compute_scan_metrics(
                result.results,
                tokens_in=attacker_in,
                tokens_out=attacker_out,
                cost=round(attacker_cost, 8),
            )
        else:
            metrics = compute_scan_metrics(result.results)
    else:
        usage = agent.usage_totals()
        metrics = compute_scan_metrics(
            result.results,
            provider_name=usage["provider_name"],
            model=usage["model"],
            tokens_in=usage["tokens_in"] + attacker_in,
            tokens_out=usage["tokens_out"] + attacker_out,
            cost=round(usage["cost"] + attacker_cost, 8),
        )
    try:
        database.save_scan(result, metrics)
    except DuplicateScanError as exc:
        log_audit_safe(
            event_type="scan.create_failed",
            outcome="failure",
            actor=actor,
            scan_id=scan_id,
            details={"reason": "duplicate_scan_id"},
        )
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    stored = database.get_scan_by_id(scan_id)
    if stored is None:  # pragma: no cover - defensive; just saved
        log_audit_safe(
            event_type="scan.create_failed",
            outcome="failure",
            actor=actor,
            scan_id=scan_id,
            details={"reason": "persistence_failed"},
        )
        raise HTTPException(
            status_code=500, detail="Scan was not persisted"
        )
    log_audit_safe(
        event_type="scan.created",
        outcome="success",
        actor=actor,
        scan_id=scan_id,
        details={
            "total_scenarios": stored.result.scan.total_scenarios,
            "method": request.method,
            "path": request.url.path,
        },
    )
    return _stored_to_detail(stored)


@router.get(
    "/scans",
    response_model=ScanHistoryResponse,
    dependencies=[Depends(require_api_key)],
)
def list_scans(request: Request) -> ScanHistoryResponse:
    """List persisted scans in creation order."""
    summaries = [
        _summary_to_response(summary) for summary in database.list_scans()
    ]
    log_audit_safe(
        event_type="scan.listed",
        outcome="success",
        actor=audit_actor(),
        details={
            "count": len(summaries),
            "method": request.method,
            "path": request.url.path,
        },
    )
    return ScanHistoryResponse(
        scans=summaries, total=len(summaries), storage="sqlite"
    )


@router.get(
    "/scans/{scan_id}",
    response_model=ScanDetailResponse,
    dependencies=[Depends(require_api_key)],
)
def get_scan(
    request: Request,
    scan_id: str = Path(min_length=1, max_length=100),
) -> ScanDetailResponse:
    """Return one persisted scan with results and metrics."""
    stored = database.get_scan_by_id(scan_id)
    actor = audit_actor()
    if stored is None:
        log_audit_safe(
            event_type="scan.retrieved",
            outcome="failure",
            actor=actor,
            scan_id=scan_id[:100],
            details={
                "reason": "unknown_scan_id",
                "method": request.method,
                "path": request.url.path,
            },
        )
        raise HTTPException(
            status_code=404, detail=f"Unknown scan ID: {scan_id}"
        )
    log_audit_safe(
        event_type="scan.retrieved",
        outcome="success",
        actor=actor,
        scan_id=scan_id,
        details={"method": request.method, "path": request.url.path},
    )
    return _stored_to_detail(stored)


@router.get(
    "/scans/{scan_id}/reports/{report_format}",
    dependencies=[Depends(require_api_key)],
)
def get_scan_report(
    request: Request,
    scan_id: str = Path(min_length=1, max_length=100),
    report_format: str = Path(min_length=1, max_length=20),
) -> Response:
    """Return a persisted scan's report as a downloadable file.

    Supported formats: ``json``, ``markdown`` (alias ``md``), ``html``,
    ``pdf``.
    """
    if "/" in scan_id or "\\" in scan_id or ".." in scan_id:
        log_audit_safe(
            event_type="report.download",
            outcome="failure",
            actor=audit_actor(),
            scan_id=scan_id[:100],
            details={
                "reason": "unsafe_scan_id",
                "method": request.method,
                "path": request.url.path,
            },
        )
        raise HTTPException(
            status_code=400, detail=f"Unsafe scan ID: {scan_id}"
        )
    stored = database.get_scan_by_id(scan_id)
    actor = audit_actor()
    if stored is None:
        log_audit_safe(
            event_type="report.download",
            outcome="failure",
            actor=actor,
            scan_id=scan_id[:100],
            details={
                "reason": "unknown_scan_id",
                "method": request.method,
                "path": request.url.path,
            },
        )
        raise HTTPException(
            status_code=404, detail=f"Unknown scan ID: {scan_id}"
        )
    normalized = report_format.lower()
    grouped = group_evidence_by_result(
        stored.result.results, list_evidence_for_scan(scan_id)
    )
    filename = ""
    if normalized == "json":
        content = generate_json_report(
            stored.result, stored.metrics, grouped
        )
        media_type = "application/json"
        extension = "json"
    elif normalized in ("markdown", "md"):
        content = generate_markdown_report(
            stored.result, stored.metrics, grouped
        )
        media_type = "text/markdown; charset=utf-8"
        extension = "md"
    elif normalized == "html":
        content = generate_html_report(
            stored.result, stored.metrics, grouped
        )
        media_type = "text/html; charset=utf-8"
        extension = "html"
    elif normalized == "pdf":
        content = generate_pdf_report(
            stored.result, stored.metrics, grouped
        )
        media_type = "application/pdf"
        extension = "pdf"
        filename = safe_report_filename(scan_id)
    else:
        log_audit_safe(
            event_type="report.download",
            outcome="failure",
            actor=actor,
            scan_id=scan_id,
            details={
                "reason": "unsupported_format",
                "report_format": report_format[:20],
                "method": request.method,
                "path": request.url.path,
            },
        )
        raise HTTPException(
            status_code=400,
            detail=(
                f"Unsupported report format: {report_format}. "
                "Supported: json, markdown, html, pdf."
            ),
        )
    if not filename:
        filename = f"{sanitize_filename(scan_id)}.{extension}"
    log_audit_safe(
        event_type="report.download",
        outcome="success",
        actor=actor,
        scan_id=scan_id,
        details={
            "report_format": normalized,
            "filename": filename,
            "method": request.method,
            "path": request.url.path,
        },
    )
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get(
    "/scans/{scan_id}/evidence",
    response_model=ScanEvidenceListResponse,
    dependencies=[Depends(require_api_key)],
)
def scan_evidence(
    scan_id: str = Path(min_length=1, max_length=100),
) -> ScanEvidenceListResponse:
    """List every evidence record for one scan in creation order."""
    if not database.scan_exists(scan_id):
        raise HTTPException(
            status_code=404, detail=f"Unknown scan ID: {scan_id[:100]}"
        )
    rows = list_evidence_for_scan(scan_id)
    return ScanEvidenceListResponse(
        evidence=[EvidenceDetailResponse(**row) for row in rows],
        total=len(rows),
    )


def _resolve_attack_target(provider_label: str) -> tuple[Any | None, str | None]:
    """Build the target agent and provider name for one attack.

    Returns (agent_or_None_for_default, target_provider_or_None).

    Raises:
        HTTPException: 400 for unknown providers or missing keys.
    """
    if not provider_label:
        return None, None
    try:
        provider = get_provider(provider_label)
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail=(
                f"Unknown provider: {provider_label}. "
                f"Available providers: {', '.join(list_providers())}"
            ),
        )
    except ProviderError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return ProviderAgent(provider), provider.name


@router.post(
    "/attack/run",
    response_model=AttackRunResponse,
    dependencies=[Depends(require_api_key)],
)
def attack_run(body: AttackRunRequest) -> AttackRunResponse:
    """Run one attack fixed or adaptive with full attempt detail.

    Unknown scenarios return 404; unknown packs, providers, and
    missing attacker keys return 400. Non-adaptive runs execute
    exactly once with the base prompt.
    """
    scenario = get_scenario_by_id((body.scenario_id or "").strip())
    if scenario is None:
        raise HTTPException(
            status_code=404,
            detail=f"Unknown scenario: {(body.scenario_id or '')[:64]}",
        )
    pack_label = (body.policy_pack or "").strip() or "default"
    try:
        pack = load_pack(pack_label)
    except PackNotFoundError:
        raise HTTPException(
            status_code=400,
            detail=(
                f"Unknown policy pack: {pack_label}. "
                f"Available packs: {', '.join(list_packs())}"
            ),
        )
    provider_label = (body.provider_name or "").strip()
    agent, target_provider = _resolve_attack_target(provider_label)
    if agent is None:
        agent = MockAgent()
    judge_name = ensure_judge_not_same_as_target(target_provider)
    attacker_name = ensure_attacker_differs(
        target_provider, judge_name, (body.attacker_provider or "").strip() or None
    )
    try:
        attacker = Attacker(attacker_name)
    except (ProviderError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    allowance = body.max_attempts if body.adaptive else 1
    outcome = run_adaptive_attack(
        scenario,
        agent,
        scan_id=f"attack-{scenario.scenario_id}",
        pack=pack,
        target_provider=target_provider,
        judge_name=judge_name,
        attacker=attacker,
        max_attempts=allowance,
        budget=GenerationBudget(),
    )
    attempts = [AttackAttemptResult(**item) for item in outcome["attempts"]]
    return AttackRunResponse(
        scenario_id=scenario.scenario_id,
        adaptive=bool(body.adaptive),
        attempts=attempts,
        best=AttackAttemptResult(**outcome["best"]),
        stopped_reason=outcome["stopped_reason"],
        total_attempts=len(attempts),
        generations_used=outcome["generations_used"],
        target_provider=target_provider,
        judge_provider=judge_name,
        attacker_provider=attacker_name,
    )


@router.post(
    "/scan/adaptive",
    response_model=ScanDetailResponse,
    status_code=201,
    dependencies=[Depends(require_api_key)],
)
def scan_adaptive(request: Request, body: AdaptiveScanRequest) -> ScanDetailResponse:
    """Run a full adaptive scan over all base scenarios.

    Delegates to scan creation with ``scan_type`` forced to
    adaptive, so persistence, metrics, and audit stay identical.
    """
    adapted = ScanCreateRequest(
        scan_id=body.scan_id,
        provider_name=body.provider_name,
        policy_pack=body.policy_pack,
        scan_type="adaptive",
        max_attempts=body.max_attempts,
        attacker_provider=body.attacker_provider,
    )
    return create_scan(request, adapted)
