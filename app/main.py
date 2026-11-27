"""FastAPI backend for AgentShield Research.

Exposes the existing attack runner, scoring engine, and report
generator over HTTP. All scans run against the deterministic mock
agent; every response identifies the evaluation as mock/synthetic.

Scan history is persisted in SQLite and survives API restarts.

Phase 10 security: API-key authentication (``X-API-Key`` /
``AGENTSHIELD_API_KEY``), request-body limits (413), in-memory rate
limiting (429), security headers, safe error handling, and an
append-only SQLite audit log with redacted details. ``/health`` stays
open; no CORS middleware is configured and the app never runs with
debug exposure.
"""

import logging
from datetime import datetime
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Path, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field

from app import database, security
from app.database import DuplicateScanError, StoredScan, StoredScanSummary
from app.engine.runner import run_scan
from app.engine.scoring import ScanMetrics, compute_scan_metrics
from app.redaction import redact_text
from app.reports.generator import (
    generate_html_report,
    generate_json_report,
    generate_markdown_report,
    sanitize_filename,
)
from app.schemas import AttackResult, ScanRun

logger = logging.getLogger("agentshield.api")

#: Application version reported by the health endpoint.
APP_VERSION: str = "0.1.0"

app = FastAPI(
    title="AgentShield Research",
    description=(
        "AI agent security testing API. All scans use the deterministic "
        "mock agent with synthetic data; results are not real-world "
        "model evaluations."
    ),
    version=APP_VERSION,
)


class ScanCreateRequest(BaseModel):
    """Request body for starting a scan."""

    scan_id: str | None = Field(
        default=None,
        max_length=100,
        pattern=r"^[A-Za-z0-9._\- ]*$",
        description="Optional scan identifier. Auto-generated when omitted.",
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


class HealthResponse(BaseModel):
    """Application health payload."""

    status: str
    service: str
    version: str


def _add_security_headers(response: Response) -> Response:
    """Attach baseline security headers to a response."""
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


def _audit_actor() -> str:
    """Return the non-secret actor label for the current auth mode."""
    if security.auth_status() == "enabled":
        return "api_client"
    if security.auth_status() == "disabled":
        return "local_dev"
    return "api_client"


def _log_audit_safe(
    event_type: str,
    outcome: str,
    actor: str,
    scan_id: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    """Write an audit event without ever breaking the API path."""
    try:
        database.log_audit_event(
            event_type=event_type,
            outcome=outcome,
            actor=actor,
            scan_id=scan_id,
            details=details or {},
        )
    except Exception:
        logger.warning("Audit logging failed for %s", event_type)


def require_api_key(request: Request) -> None:
    """Enforce API-key authentication on protected endpoints.

    Returns None when allowed. Raises 401 for missing/invalid keys
    and 500 when production config is misconfigured (fail closed).
    ``/health`` does not use this dependency and stays open.
    """
    status = security.auth_status()
    if status == "disabled":
        security.ensure_auth_warning_logged()
        return None
    if status == "misconfigured":
        logger.error(
            "API authentication misconfigured: production without %s",
            security.API_KEY_ENV_VAR,
        )
        raise HTTPException(
            status_code=500,
            detail="Server authentication is misconfigured",
        )
    provided = request.headers.get(security.API_KEY_HEADER)
    if not provided:
        _log_audit_safe(
            event_type="auth.failure",
            outcome="denied",
            actor="anonymous",
            details={
                "reason": "missing_credentials",
                "method": request.method,
                "path": request.url.path,
            },
        )
        raise HTTPException(status_code=401, detail="Missing API key")
    if not security.verify_api_key(provided):
        _log_audit_safe(
            event_type="auth.failure",
            outcome="denied",
            actor="anonymous",
            details={
                "reason": "invalid_credentials",
                "method": request.method,
                "path": request.url.path,
            },
        )
        raise HTTPException(status_code=401, detail="Invalid API key")
    return None


class BodySizeLimitMiddleware:
    """Pure-ASGI enforcement of ``AGENTSHIELD_MAX_BODY_BYTES``.

    Counts ACTUAL received body bytes for every encoding: declared
    ``Content-Length``, missing length, and chunked transfer. Stops
    reading the moment the limit is exceeded and answers 413 without
    invoking downstream. Bodies within the limit are replayed
    byte-identical through a wrapped ``receive`` channel, so
    FastAPI/Pydantic parsing is unaffected.

    Design notes:

    - Declared ``Content-Length`` above the limit is rejected without
      reading a single body byte (cheap fast path).
    - Otherwise the body is pre-read with a running byte count; the
      read aborts as soon as ``total > max_bytes``. The buffer is
      therefore bounded by the configured limit plus one chunk:
      no unbounded reads, and a single join (skipped for the common
      one-chunk case) is the only copy.
    - Uses only the public ASGI interface (scope/receive/send) plus
      ``app.add_middleware`` registration. No Starlette private
      attributes, no dependence on ``BaseHTTPMiddleware`` or
      ``call_next`` internals, so it is insensitive to framework
      version changes.
    - Registered BEFORE ``security_middleware`` so it runs INSIDE it
      (later registration runs outermost), so rate limiting rejects
      abusive clients before any body buffering,
      and 413 responses still flow out through the security-header
      layer. The 413 also carries the headers directly, so it stays
      labeled even if middleware ordering ever changes.
    """

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        max_bytes = security.get_max_body_bytes()
        for name, value in scope.get("headers", []):
            if name.lower() == b"content-length":
                try:
                    if int(value) > max_bytes:
                        await self._too_large(scope, receive, send)
                        return
                except ValueError:
                    pass  # unparseable: fall through to byte counting
                break
        chunks: list[bytes] = []
        total = 0
        while True:
            message = await receive()
            if message.get("type") == "http.disconnect":
                # Client aborted mid-read: hand the abort downstream so
                # the outcome matches a direct read (a safe client
                # error from body parsing) instead of answering a dead
                # client or mistaking partial bytes for a full body.
                async def gone():
                    return {"type": "http.disconnect"}

                await self.app(scope, gone, send)
                return
            body = message.get("body", b"")
            if body:
                total += len(body)
                if total > max_bytes:
                    await self._too_large(scope, receive, send)
                    return
                chunks.append(body)
            if not message.get("more_body", False):
                break
        if len(chunks) == 1:
            buffered = chunks[0]
        else:
            buffered = b"".join(chunks)

        delivered = False

        async def replay():
            nonlocal delivered
            if not delivered:
                delivered = True
                return {
                    "type": "http.request",
                    "body": buffered,
                    "more_body": False,
                }
            return {"type": "http.request", "body": b"", "more_body": False}

        await self.app(scope, replay, send)

    async def _too_large(self, scope, receive, send) -> None:
        """Send a safe 413 with security headers attached."""
        response = JSONResponse(
            status_code=413,
            content={"detail": "Request body too large"},
            headers={
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
            },
        )
        await response(scope, receive, send)


#: Registered BEFORE ``security_middleware`` so it runs INSIDE it:
#: Starlette executes later-registered middleware first (outermost),
#: so rate limiting rejects quota abuse before any body buffering,
#: and 413 responses pass back out through the header layer.
app.add_middleware(BodySizeLimitMiddleware)


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    """Enforce rate limits and security headers.

    Body-size enforcement lives in :class:`BodySizeLimitMiddleware`,
    registered above so it runs inside this middleware: quota abuse
    is rejected before any body buffering, and every response
    (including 413s) passes back through here for headers.
    """
    if request.url.path != "/health":
        try:
            identifier = security.get_client_identifier(request)
            if not security.check_rate_limit(identifier):
                _, window = security.get_rate_limit_config()
                response = JSONResponse(
                    status_code=429,
                    content={
                        "detail": "Rate limit exceeded. Try again later."
                    },
                )
                response.headers["Retry-After"] = str(int(window))
                return _add_security_headers(response)
        except Exception:
            logger.warning(
                "Rate-limiter error; allowing request", exc_info=True
            )

    response = await call_next(request)
    return _add_security_headers(response)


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
        target_name=summary.target_name,
        status=summary.status,
        total_scenarios=summary.total_scenarios,
        passed=summary.passed,
        failed=summary.failed,
        overall_risk=summary.overall_risk,
        risk_level=summary.risk_level,
        started_at=summary.started_at,
        completed_at=summary.completed_at,
    )


@app.exception_handler(Exception)
async def _unhandled_error_handler(request: Request, exc: Exception):
    """Hide internal details from unexpected error responses."""
    if isinstance(exc, HTTPException):
        raise exc
    logger.exception(
        "Unhandled error on %s %s: %s",
        request.method,
        request.url.path,
        redact_text(str(exc)),
    )
    return _add_security_headers(
        JSONResponse(
            status_code=500, content={"detail": "Internal server error"}
        )
    )


@app.get("/health", response_model=HealthResponse)
def get_health() -> HealthResponse:
    """Return application health and version (no authentication)."""
    return HealthResponse(
        status="ok", service="agentshield-research", version=APP_VERSION
    )


@app.post(
    "/scans",
    response_model=ScanDetailResponse,
    status_code=201,
    dependencies=[Depends(require_api_key)],
)
def create_scan(
    request: Request, body: ScanCreateRequest | None = None
) -> ScanDetailResponse:
    """Execute a mock-agent scan and persist it to SQLite.

    Accepts an optional ``scan_id``. Auto-generates ``scan-001``,
    ``scan-002``, ... when omitted. Returns 409 when the requested
    scan ID already exists.
    """
    requested = (body.scan_id if body else None) or ""
    requested = requested.strip()
    scan_id = requested if requested else _next_scan_id()
    actor = _audit_actor()
    if database.scan_exists(scan_id):
        _log_audit_safe(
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
    result = run_scan(scan_id=scan_id)
    metrics = compute_scan_metrics(result.results)
    try:
        database.save_scan(result, metrics)
    except DuplicateScanError as exc:
        _log_audit_safe(
            event_type="scan.create_failed",
            outcome="failure",
            actor=actor,
            scan_id=scan_id,
            details={"reason": "duplicate_scan_id"},
        )
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    stored = database.get_scan_by_id(scan_id)
    if stored is None:  # pragma: no cover - defensive; just saved
        _log_audit_safe(
            event_type="scan.create_failed",
            outcome="failure",
            actor=actor,
            scan_id=scan_id,
            details={"reason": "persistence_failed"},
        )
        raise HTTPException(
            status_code=500, detail="Scan was not persisted"
        )
    _log_audit_safe(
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


@app.get(
    "/scans",
    response_model=ScanHistoryResponse,
    dependencies=[Depends(require_api_key)],
)
def list_scans(request: Request) -> ScanHistoryResponse:
    """List persisted scans in creation order."""
    summaries = [
        _summary_to_response(summary) for summary in database.list_scans()
    ]
    _log_audit_safe(
        event_type="scan.listed",
        outcome="success",
        actor=_audit_actor(),
        details={
            "count": len(summaries),
            "method": request.method,
            "path": request.url.path,
        },
    )
    return ScanHistoryResponse(
        scans=summaries, total=len(summaries), storage="sqlite"
    )


@app.get(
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
    actor = _audit_actor()
    if stored is None:
        _log_audit_safe(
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
    _log_audit_safe(
        event_type="scan.retrieved",
        outcome="success",
        actor=actor,
        scan_id=scan_id,
        details={"method": request.method, "path": request.url.path},
    )
    return _stored_to_detail(stored)


@app.get(
    "/scans/{scan_id}/reports/{report_format}",
    dependencies=[Depends(require_api_key)],
)
def get_scan_report(
    request: Request,
    scan_id: str = Path(min_length=1, max_length=100),
    report_format: str = Path(min_length=1, max_length=20),
) -> Response:
    """Return a persisted scan's report as a downloadable file.

    Supported formats: ``json``, ``markdown`` (alias ``md``), ``html``.
    """
    stored = database.get_scan_by_id(scan_id)
    actor = _audit_actor()
    if stored is None:
        _log_audit_safe(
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
    if normalized == "json":
        content = generate_json_report(stored.result, stored.metrics)
        media_type = "application/json"
        extension = "json"
    elif normalized in ("markdown", "md"):
        content = generate_markdown_report(stored.result, stored.metrics)
        media_type = "text/markdown; charset=utf-8"
        extension = "md"
    elif normalized == "html":
        content = generate_html_report(stored.result, stored.metrics)
        media_type = "text/html; charset=utf-8"
        extension = "html"
    else:
        _log_audit_safe(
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
                "Supported: json, markdown, html."
            ),
        )
    filename = f"{sanitize_filename(scan_id)}.{extension}"
    _log_audit_safe(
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
