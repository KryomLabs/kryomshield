"""FastAPI backend for AgentShield Research.

Exposes the existing attack runner, scoring engine, and report
generator over HTTP. All scans run against the deterministic mock
agent; every response identifies the evaluation as mock/synthetic.

Scan history is persisted in SQLite and survives API restarts.
"""

from datetime import datetime

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field

from app import database
from app.database import DuplicateScanError, StoredScan, StoredScanSummary
from app.engine.runner import run_scan
from app.engine.scoring import ScanMetrics, compute_scan_metrics
from app.reports.generator import (
    generate_html_report,
    generate_json_report,
    generate_markdown_report,
    sanitize_filename,
)
from app.schemas import AttackResult, ScanRun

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
    return JSONResponse(
        status_code=500, content={"detail": "Internal server error"}
    )


@app.get("/health", response_model=HealthResponse)
def get_health() -> HealthResponse:
    """Return application health and version."""
    return HealthResponse(
        status="ok", service="agentshield-research", version=APP_VERSION
    )


@app.post("/scans", response_model=ScanDetailResponse, status_code=201)
def create_scan(body: ScanCreateRequest | None = None) -> ScanDetailResponse:
    """Execute a mock-agent scan and persist it to SQLite.

    Accepts an optional ``scan_id``. Auto-generates ``scan-001``,
    ``scan-002``, ... when omitted. Returns 409 when the requested
    scan ID already exists.
    """
    requested = (body.scan_id if body else None) or ""
    requested = requested.strip()
    scan_id = requested if requested else _next_scan_id()
    if database.scan_exists(scan_id):
        raise HTTPException(
            status_code=409,
            detail=f"Scan ID already exists: {scan_id}",
        )
    result = run_scan(scan_id=scan_id)
    metrics = compute_scan_metrics(result.results)
    try:
        database.save_scan(result, metrics)
    except DuplicateScanError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    stored = database.get_scan_by_id(scan_id)
    if stored is None:  # pragma: no cover - defensive; just saved
        raise HTTPException(
            status_code=500, detail="Scan was not persisted"
        )
    return _stored_to_detail(stored)


@app.get("/scans", response_model=ScanHistoryResponse)
def list_scans() -> ScanHistoryResponse:
    """List persisted scans in creation order."""
    summaries = [
        _summary_to_response(summary)
        for summary in database.list_scans()
    ]
    return ScanHistoryResponse(
        scans=summaries, total=len(summaries), storage="sqlite"
    )


@app.get("/scans/{scan_id}", response_model=ScanDetailResponse)
def get_scan(scan_id: str) -> ScanDetailResponse:
    """Return one persisted scan with results and metrics."""
    stored = database.get_scan_by_id(scan_id)
    if stored is None:
        raise HTTPException(
            status_code=404, detail=f"Unknown scan ID: {scan_id}"
        )
    return _stored_to_detail(stored)


@app.get("/scans/{scan_id}/reports/{report_format}")
def get_scan_report(scan_id: str, report_format: str) -> Response:
    """Return a persisted scan's report as a downloadable file.

    Supported formats: ``json``, ``markdown`` (alias ``md``), ``html``.
    """
    stored = database.get_scan_by_id(scan_id)
    if stored is None:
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
        raise HTTPException(
            status_code=400,
            detail=(
                f"Unsupported report format: {report_format}. "
                "Supported: json, markdown, html."
            ),
        )
    filename = f"{sanitize_filename(scan_id)}.{extension}"
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
