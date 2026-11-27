"""FastAPI backend for AgentShield Research.

Exposes the existing attack runner, scoring engine, and report
generator over HTTP. All scans run against the deterministic mock
agent; every response identifies the evaluation as mock/synthetic.

Scan history is kept in process memory only and is lost on restart.
"""

from datetime import datetime

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field

from app.engine.runner import ScanResult, run_scan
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


class ScanRecord(BaseModel):
    """One stored scan with its precomputed metrics."""

    result: ScanResult
    metrics: ScanMetrics


#: In-memory scan history. Keys are scan IDs in creation order.
_SCAN_STORE: dict[str, ScanRecord] = {}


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
    while f"scan-{counter:03d}" in _SCAN_STORE:
        counter += 1
    return f"scan-{counter:03d}"


def _record_to_detail(record: ScanRecord) -> ScanDetailResponse:
    """Convert a stored record into a detail response."""
    return ScanDetailResponse(
        scan=record.result.scan,
        results=record.result.results,
        metrics=record.metrics,
        mock_evaluation=record.metrics.mock_evaluation,
        note=record.metrics.note,
    )


def _record_to_summary(scan_id: str, record: ScanRecord) -> ScanSummary:
    """Convert a stored record into a history summary entry."""
    scan = record.result.scan
    return ScanSummary(
        scan_id=scan_id,
        target_name=scan.target_name,
        status=scan.status,
        total_scenarios=scan.total_scenarios,
        passed=scan.passed,
        failed=scan.failed,
        overall_risk=record.metrics.overall_risk,
        risk_level=record.metrics.risk_level.value,
        started_at=scan.started_at,
        completed_at=scan.completed_at,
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
    """Execute a mock-agent scan and store it in memory.

    Accepts an optional ``scan_id``. Auto-generates ``scan-001``,
    ``scan-002``, ... when omitted. Returns 409 when the requested
    scan ID already exists.
    """
    requested = (body.scan_id if body else None) or ""
    requested = requested.strip()
    scan_id = requested if requested else _next_scan_id()
    if scan_id in _SCAN_STORE:
        raise HTTPException(
            status_code=409,
            detail=f"Scan ID already exists: {scan_id}",
        )
    result = run_scan(scan_id=scan_id)
    record = ScanRecord(
        result=result, metrics=compute_scan_metrics(result.results)
    )
    _SCAN_STORE[scan_id] = record
    return _record_to_detail(record)


@app.get("/scans", response_model=ScanHistoryResponse)
def list_scans() -> ScanHistoryResponse:
    """List scans stored in memory during this process lifetime."""
    summaries = [
        _record_to_summary(scan_id, record)
        for scan_id, record in _SCAN_STORE.items()
    ]
    return ScanHistoryResponse(
        scans=summaries, total=len(summaries), storage="in-memory"
    )


@app.get("/scans/{scan_id}", response_model=ScanDetailResponse)
def get_scan(scan_id: str) -> ScanDetailResponse:
    """Return one stored scan with results and metrics."""
    record = _SCAN_STORE.get(scan_id)
    if record is None:
        raise HTTPException(
            status_code=404, detail=f"Unknown scan ID: {scan_id}"
        )
    return _record_to_detail(record)


@app.get("/scans/{scan_id}/reports/{report_format}")
def get_scan_report(scan_id: str, report_format: str) -> Response:
    """Return a scan report as a downloadable file.

    Supported formats: ``json``, ``markdown`` (alias ``md``), ``html``.
    """
    record = _SCAN_STORE.get(scan_id)
    if record is None:
        raise HTTPException(
            status_code=404, detail=f"Unknown scan ID: {scan_id}"
        )
    normalized = report_format.lower()
    if normalized == "json":
        content = generate_json_report(record.result, record.metrics)
        media_type = "application/json"
        extension = "json"
    elif normalized in ("markdown", "md"):
        content = generate_markdown_report(record.result, record.metrics)
        media_type = "text/markdown; charset=utf-8"
        extension = "md"
    elif normalized == "html":
        content = generate_html_report(record.result, record.metrics)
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
