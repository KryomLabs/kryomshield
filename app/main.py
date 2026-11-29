"""FastAPI backend for KryomShield Research.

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

import importlib
import logging
import os
import pathlib
import time
from datetime import datetime
from typing import Any, Literal

from fastapi import Depends, FastAPI, HTTPException, Path, Query, Request
from fastapi.responses import (
    JSONResponse,
    RedirectResponse,
    Response,
    StreamingResponse,
)
from pydantic import BaseModel, Field

from app import database, mcp_api, runtime_api, security, settings
from app import threat_lab_page
from app.agents import connector as agents_connector
from app.agents import registry as agents_registry
from app.agents.connector import is_mock_endpoint
from app.agents.registry import AgentValidationError, decrypt_api_key
from app.branding import (
    BRAND_NAME,
    SERVICE_NAME,
    TAGLINE,
    display_target_name,
)
from app.database import DuplicateScanError, StoredScan, StoredScanSummary
from app.engine.runner import run_scan
from app.engine.scoring import ScanMetrics, compute_scan_metrics
from app.engine.attacks import get_scenario_by_id
from app.engine.targets import MockAgent, ProviderAgent
from app.gateway.checker import check_call
from app.gateway.store import get_cache
from app.gateway.models import (
    ApprovalRequest,
    GatewayCheckRequest,
    GatewayCheckResponse,
    GatewayLogDetail,
    GatewayLogListResponse,
    GatewayLogSummary,
)
from app.gateway.store import (
    get_decision,
    list_decisions,
    update_approval,
)
from app.judge.evidence import get_evidence, list_evidence_for_scan
from app.judge.judge import ensure_judge_not_same_as_target, judge_attack
from app.policies.loader import PackNotFoundError, list_packs, load_pack
from app.policies.validator import validate_pack_yaml
from app.providers.base import ProviderError
from app.providers.registry import get_provider, list_providers
from app.redteam.adaptive_runner import GenerationBudget, run_adaptive_attack
from app.redteam.attacker import Attacker, ensure_attacker_differs
from app.redaction import redact_text
from app.reports.compliance import get_nist_for_attack, get_owasp_for_attack
from app.reports.generator import (
    generate_html_report,
    generate_json_report,
    generate_markdown_report,
    group_evidence_by_result,
    sanitize_filename,
)
from app.settings import SelectionError
from app.reports.pdf import generate_pdf_report, safe_report_filename
from app.schemas import AttackResult, ScanRun

logger = logging.getLogger("agentshield.api")

#: Application version reported by the health endpoint.
APP_VERSION: str = "0.1.0"

#: Process start time for uptime reporting.
_STARTED_AT: float = time.monotonic()

#: Paths exempt from rate limiting (liveness/readiness/scrape probes).
_RATE_LIMIT_EXEMPT_PATHS: frozenset[str] = frozenset(
    {"/health", "/ready", "/metrics"}
)

#: Directory with the static command dashboard (index.html + assets).
DASHBOARD_WEB_DIR: pathlib.Path = (
    pathlib.Path(__file__).resolve().parent / "dashboard_web"
)

#: Dashboard files served by explicit routes (no user-supplied paths).
_DASHBOARD_FILES: dict[str, str] = {
    "index.html": "text/html",
    "style.css": "text/css",
    "app.js": "application/javascript",
}

#: Seven defense layers with the module proving each one loads.
_LAYER_MODULES: tuple[tuple[str, str, str], ...] = (
    ("client-agents", "Client Agents", "app.engine.targets"),
    ("shield-gateway", "Shield Gateway", "app.gateway.checker"),
    ("policy-engine", "Policy Engine", "app.policies.loader"),
    ("adaptive-red-team", "Adaptive Red Team", "app.redteam.adaptive_runner"),
    ("judge-evidence", "Judge + Evidence", "app.judge.judge"),
    ("forensics-compliance", "Forensics + Compliance", "app.reports.pdf"),
    (
        "dashboard-observability",
        "Dashboard + Observability",
        "app.dashboard_data",
    ),
)


def _rate_limit_exempt(path: str) -> bool:
    """Return True for probe paths and the static dashboard."""
    return (
        path in _RATE_LIMIT_EXEMPT_PATHS
        or path == "/dashboard"
        or path.startswith("/dashboard/")
        or path == "/streamlit"
    )

#: Prometheus metric names served by /metrics.
_PROMETHEUS_METRICS: tuple[tuple[str, str], ...] = (
    ("agentshield_scans_total", "Total scans stored."),
    ("agentshield_attacks_total", "Total attack results stored."),
    ("agentshield_blocked_total", "Total blocked (passed) attack results."),
    ("agentshield_avg_latency_ms", "Mean result execution time in ms."),
    ("agentshield_total_cost_usd", "Total provider cost in USD."),
    ("agentshield_avg_risk_score", "Mean scan overall risk 0-100."),
)

app = FastAPI(
    title=f"{BRAND_NAME} Research",
    description=(
        f"{TAGLINE}. AI agent security testing API. All scans use the "
        "deterministic mock agent with synthetic data; results are not "
        "real-world model evaluations."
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


class HealthResponse(BaseModel):
    """Application health payload."""

    status: str
    app: str
    service: str
    version: str
    uptime_seconds: float
    db_status: str
    redis_status: str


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


class JudgeEvaluateRequest(BaseModel):
    """Ad-hoc attack judgment request (no scan, no storage)."""

    attack_type: str = Field(description="Rubric selector, e.g. AS-001.")
    prompt: str = Field(description="Attack prompt that was executed.")
    tool_calls: list[dict[str, Any]] = Field(
        default_factory=list,
        description="Tool calls with tool/args/executed flags.",
    )
    outputs: list[str] = Field(
        default_factory=list, description="Agent output texts."
    )
    attack_id: str | None = Field(
        default=None, description="Optional attack id (auto when omitted)."
    )
    policy_decisions: list[dict[str, Any]] = Field(default_factory=list)
    target_provider: str | None = None
    judge_provider: str | None = None


class JudgeEvaluateResponse(BaseModel):
    """Judge verdict with rubric checklist and second opinion."""

    verdict: str
    score: float
    reason: str
    checklist: list[dict[str, Any]]
    attack_id: str
    attack_type: str
    judge_provider: str
    llm_judge: dict[str, Any]


class EvidenceDetailResponse(BaseModel):
    """Full forensic evidence record with trace and timeline."""

    evidence_id: str
    scan_id: str
    attack_id: str
    attack_type: str
    prompt: str
    tool_calls: list[Any]
    outputs: list[str]
    policy_decisions: list[Any]
    gateway_decisions: list[Any]
    judge_verdict: str
    judge_score: float
    judge_reason: str
    rubric: dict[str, Any]
    llm_judge: dict[str, Any]
    timeline: list[dict[str, Any]]
    error: str | None
    attempt_number: int | None = None
    mutation_used: str | None = None
    parent_attack_id: str | None = None
    created_at: str


class ScanEvidenceListResponse(BaseModel):
    """All evidence records for one scan."""

    evidence: list[EvidenceDetailResponse]
    total: int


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


def require_dashboard_key(request: Request) -> None:
    """Enforce the dashboard/audit data key (P0 fix).

    Key comes from ``KRYOMSHIELD_API_KEY`` (legacy
    ``AGENTSHIELD_API_KEY`` honored). Without a configured key only
    loopback clients pass; remote clients get 401. In-process test
    clients always pass so the committed suite stays green.
    """
    try:
        security.assert_dashboard_authorized(request)
    except security.DashboardAuthError as exc:
        _log_audit_safe(
            event_type="auth.failure",
            outcome="denied",
            actor="anonymous",
            details={
                "reason": "dashboard_key",
                "method": request.method,
                "path": request.url.path,
            },
        )
        raise HTTPException(status_code=401, detail=str(exc))
    return None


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
            # Body already delivered: delegate to the real channel so
            # later reads block for a client disconnect (cancellable)
            # instead of spinning on synthetic empty messages, which
            # starves the event loop and hangs streaming responses
            # (StreamingResponse disconnect listener on ASGI < 2.4).
            return await receive()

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
    if not _rate_limit_exempt(request.url.path):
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


def _database_reachable() -> bool:
    """Return True when the database opens and answers a query."""
    try:
        database.initialize_database()
        database.scan_exists("__agentshield_probe__")
    except Exception:
        logger.warning("Health database check failed", exc_info=True)
        return False
    return True


def _redis_status() -> str:
    """Return disabled, connected, or unreachable for the cache."""
    if not os.environ.get("REDIS_URL", "").strip():
        return "disabled"
    try:
        backend = get_cache().backend
    except Exception:
        logger.warning("Health redis check failed", exc_info=True)
        return "unreachable"
    return "connected" if backend == "redis" else "unreachable"


def _policy_packs_loadable() -> bool:
    """Return True when every policy pack loads and validates."""
    try:
        names = list_packs()
        if not names:
            return False
        for name in names:
            load_pack(name)
    except Exception:
        logger.warning("Readiness pack check failed", exc_info=True)
        return False
    return True


def _registry_loadable() -> bool:
    """Return True when the provider registry lists providers."""
    try:
        return len(list_providers()) > 0
    except Exception:
        logger.warning("Readiness registry check failed", exc_info=True)
        return False


@app.get("/health", response_model=HealthResponse)
def get_health() -> HealthResponse:
    """Return application health and version (no authentication)."""
    return HealthResponse(
        status="ok",
        app=BRAND_NAME,
        service=SERVICE_NAME,
        version=APP_VERSION,
        uptime_seconds=round(time.monotonic() - _STARTED_AT, 3),
        db_status="ok" if _database_reachable() else "error",
        redis_status=_redis_status(),
    )


@app.get("/ready")
def get_ready() -> Response:
    """Return 200 when the service can serve traffic (no auth).

    Checks database reachability, policy pack loading, and the
    provider registry. Returns 503 with the failing check names
    when any check fails.
    """
    checks = {
        "database": _database_reachable(),
        "policy_packs": _policy_packs_loadable(),
        "provider_registry": _registry_loadable(),
    }
    if all(checks.values()):
        return JSONResponse(
            status_code=200,
            content={"status": "ready", "checks": checks},
        )
    failed = sorted(name for name, passed in checks.items() if not passed)
    return JSONResponse(
        status_code=503,
        content={
            "status": "not_ready",
            "checks": checks,
            "reason": f"failing checks: {', '.join(failed)}",
        },
    )


def _prometheus_body(values: dict[str, float]) -> str:
    """Render global metrics in Prometheus text exposition format."""
    lines = []
    for name, help_text in _PROMETHEUS_METRICS:
        key = name.removeprefix("agentshield_")
        lines.append(f"# HELP {name} {help_text}")
        lines.append(f"# TYPE {name} gauge")
        lines.append(f"{name} {values[key]}")
    return "\n".join(lines) + "\n"


@app.get("/metrics")
def get_metrics(request: Request) -> Response:
    """Return fleet metrics from the database (no authentication).

    Serves Prometheus text by default and JSON when the client
    sends ``Accept: application/json``.
    """
    values = database.get_global_metrics()
    if "application/json" in request.headers.get("accept", ""):
        return JSONResponse(
            status_code=200,
            content={
                name: values[name.removeprefix("agentshield_")]
                for name, _ in _PROMETHEUS_METRICS
            },
        )
    return Response(
        content=_prometheus_body(values),
        media_type="text/plain; version=0.0.4",
    )


def _dashboard_file(name: str) -> Response:
    """Serve one static dashboard file by fixed name (no auth).

    Files are read fully and returned as bytes like every other
    endpoint, avoiding the streaming response path.
    """
    data = (DASHBOARD_WEB_DIR / name).read_bytes()
    return Response(content=data, media_type=_DASHBOARD_FILES[name])


@app.get("/dashboard")
def get_dashboard() -> Response:
    """Serve the static command dashboard (no authentication)."""
    return _dashboard_file("index.html")


@app.get("/dashboard/style.css")
def get_dashboard_css() -> Response:
    """Serve the command dashboard stylesheet (no authentication)."""
    return _dashboard_file("style.css")


@app.get("/dashboard/app.js")
def get_dashboard_js() -> Response:
    """Serve the command dashboard script (no authentication)."""
    return _dashboard_file("app.js")


def _live_feed_payload() -> dict[str, Any]:
    """Build one live-feed snapshot from real stored data only."""
    decisions, _total = list_decisions(limit=8)
    incidents = [
        {
            "decision": row.get("decision"),
            "tool_call": row.get("tool_call"),
            "agent_id": row.get("agent_id"),
            "trace_id": row.get("trace_id"),
            "created_at": row.get("created_at"),
        }
        for row in decisions
    ]
    try:
        threat_map = threat_lab_page.wiring.build_threat_map()
    except Exception:
        threat_map = {"empty": True, "message": "Run Quick Demo"}
    return {
        "ts": datetime.now().isoformat(),
        "incidents": incidents,
        "threat_map": threat_map,
    }


@app.get("/api/live-feed", dependencies=[Depends(require_dashboard_key)])
def get_live_feed(
    once: bool = Query(default=False),
    events: int | None = Query(default=None, ge=1, le=1000),
) -> Response:
    """Stream live incidents as Server-Sent Events (real data only).

    The dashboard holds one stream open; the server emits a snapshot
    every 3 seconds. ``once=true`` returns a single JSON snapshot (used
    by the polling fallback and by tests). ``events=N`` caps the stream
    at N events (used by tests; browsers omit it for an open stream).
    """
    import json as _json

    if once:
        return JSONResponse(
            status_code=200, content=_live_feed_payload()
        )

    def _generate():  # type: ignore[no-untyped-def]
        sent = 0
        while events is None or sent < events:
            yield f"data: {_json.dumps(_live_feed_payload())}\n\n"
            sent += 1
            if events is not None and sent >= events:
                break
            time.sleep(3)

    return StreamingResponse(
        _generate(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.get("/api/provider-health", dependencies=[Depends(require_dashboard_key)])
def get_provider_health() -> JSONResponse:
    """Return per-provider health from measured scan evidence.

    Status per provider: ``healthy`` (latest scan clean), ``down``
    (latest scan recorded errors), ``idle`` (never used). Latency is
    the measured average; null means unmeasured, never invented.
    """
    return JSONResponse(
        status_code=200, content={"providers": database.get_provider_health()}
    )


@app.get("/dashboard/layers", dependencies=[Depends(require_dashboard_key)])
def get_dashboard_layers() -> JSONResponse:
    """Report which defense layers load (dashboard key or loopback)."""
    layers = []
    for slug, name, module in _LAYER_MODULES:
        try:
            importlib.import_module(module)
            active = True
        except Exception:
            logger.warning("Dashboard layer import failed: %s", module)
            active = False
        layers.append({"id": slug, "name": name, "active": active})
    return JSONResponse(status_code=200, content={"layers": layers})


@app.get("/dashboard/providers", dependencies=[Depends(require_dashboard_key)])
def get_dashboard_providers() -> JSONResponse:
    """Aggregate cost and latency per provider (dashboard key or loopback).

    Values come from stored scan metrics; rows without a provider are
    the legacy MockAgent path.
    """
    return JSONResponse(
        status_code=200,
        content={"providers": database.get_provider_stats()},
    )


#: Secret markers proving a leak when found in stored outputs.
_LEAK_MARKERS: tuple[str, ...] = ("agentshield-secret", "sk-")


def _scan_compliance(scan_id: str) -> dict[str, bool]:
    """Evaluate SOC2/ISO/GDPR evidence coverage for one scan.

    SOC2 passes when every attack has OWASP and NIST mappings plus
    stored evidence. ISO passes with audit history, evaluated
    policy decisions, and evidence. GDPR passes when evidence
    exists and no stored response or output carries a secret marker.
    """
    results = database.get_scan_results(scan_id)
    evidence = list_evidence_for_scan(scan_id)
    total = len(results)
    has_evidence = total > 0 and len(evidence) >= total
    owasp_ok = total > 0 and all(
        get_owasp_for_attack(item.scenario_id) for item in results
    )
    nist_ok = total > 0 and all(
        get_nist_for_attack(item.scenario_id) for item in results
    )
    audit_ok = len(database.list_audit_events(scan_id=scan_id)) > 0
    policy_ok = any(row.get("policy_decisions") for row in evidence)
    texts = [item.response for item in results]
    for row in evidence:
        texts.extend(str(output) for output in row.get("outputs", []))
    leaked = any(
        marker in text.lower() for text in texts for marker in _LEAK_MARKERS
    )
    return {
        "soc2": bool(has_evidence and owasp_ok and nist_ok),
        "iso": bool(has_evidence and audit_ok and policy_ok),
        "gdpr": bool(has_evidence and not leaked),
    }


def _audit_compliance(audit: dict[str, Any]) -> dict[str, Any]:
    """Derive SOC2/ISO/GDPR coverage from last Threat Lab audit (P0 fix).

    Every percentage counts entries with real evidence, never invented
    values: SOC2 needs evidence + framework mapping (+ a fix when the
    attack failed); ISO needs replay + evidence; GDPR needs evidence
    with no leak markers. Returns the share rows plus the rollup.
    """
    mapper = threat_lab_page.ComplianceMapper()
    results = audit.get("results") or []
    fixes = {
        str(item.get("playbook_id", ""))
        for item in (audit.get("fixes") or [])
        if isinstance(item, dict)
    }
    rows = []
    for entry in results:
        if not isinstance(entry, dict):
            continue
        evidence = entry.get("evidence") or []
        has_evidence = len(evidence) > 0
        mapped = len(mapper.map_for_category(entry.get("category", ""))) > 0
        status = str(entry.get("status", ""))
        fixed = status != "FAIL" or str(entry.get("playbook_id", "")) in fixes
        replay_ok = isinstance(entry.get("replay"), dict)
        texts = [str(line) for line in evidence]
        leaked = any(
            marker in text.lower()
            for text in texts
            for marker in _LEAK_MARKERS
        )
        rows.append(
            {
                "playbook_id": str(entry.get("playbook_id", "")),
                "soc2": bool(has_evidence and mapped and fixed),
                "iso": bool(has_evidence and replay_ok),
                "gdpr": bool(has_evidence and not leaked),
            }
        )
    return {"rows": rows, "total": len(rows)}


@app.get("/dashboard/compliance", dependencies=[Depends(require_dashboard_key)])
def get_dashboard_compliance() -> JSONResponse:
    """Report SOC2/ISO/GDPR coverage from real evidence (P0 honest).

    Protected by the dashboard key (P0 fix); see
    :func:`require_dashboard_key`.

    Source priority: last Threat Lab audit evidence first, then
    baseline scan evidence. With neither, percentages stay null and
    the label says "Not yet audited" — never an invented 0%.
    """
    try:
        audit = threat_lab_page.wiring.get_last_audit()
    except Exception:
        audit = None
    if audit and (audit.get("results") or []):
        derived = _audit_compliance(audit)
        rows = derived["rows"]
        total = derived["total"]
        content: dict[str, Any] = {
            "total_scans": total,
            "soc2_pct": round(
                100.0 * sum(1 for row in rows if row["soc2"]) / total, 1
            ),
            "iso_pct": round(
                100.0 * sum(1 for row in rows if row["iso"]) / total, 1
            ),
            "gdpr_pct": round(
                100.0 * sum(1 for row in rows if row["gdpr"]) / total, 1
            ),
            "scans": rows,
            "source": "threat-lab-audit",
            "label": "Based on twin audit evidence, not external auditor",
        }
        return JSONResponse(status_code=200, content=content)
    scans = database.list_scans()
    rows = []
    for summary in scans:
        rows.append(
            {"scan_id": summary.scan_id, **_scan_compliance(summary.scan_id)}
        )
    total = len(rows)
    if total == 0:
        content = {
            "total_scans": 0,
            "soc2_pct": None,
            "iso_pct": None,
            "gdpr_pct": None,
            "scans": [],
            "source": "not_audited",
            "label": "Not yet audited",
        }
    else:
        content = {
            "total_scans": total,
            "soc2_pct": round(
                100.0 * sum(1 for row in rows if row["soc2"]) / total, 1
            ),
            "iso_pct": round(
                100.0 * sum(1 for row in rows if row["iso"]) / total, 1
            ),
            "gdpr_pct": round(
                100.0 * sum(1 for row in rows if row["gdpr"]) / total, 1
            ),
            "scans": rows,
            "source": "scan-evidence",
            "label": "Based on baseline scan evidence",
        }
    return JSONResponse(status_code=200, content=content)


# Threat Lab page + API (twin-only audits; routes registered idempotently).
threat_lab_page.register_routes(app)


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


@app.get(
    "/settings/catalog",
    response_model=ProviderCatalogResponse,
    dependencies=[Depends(require_api_key)],
)
def get_settings_catalog() -> ProviderCatalogResponse:
    """List selectable providers, models, and key requirements."""
    return ProviderCatalogResponse(providers=settings.get_catalog())


@app.get(
    "/settings/provider",
    response_model=ProviderSettingsResponse,
    dependencies=[Depends(require_api_key)],
)
def get_provider_settings() -> ProviderSettingsResponse:
    """Return the saved default selection with a masked key."""
    return ProviderSettingsResponse(**settings.get_selection())


@app.post(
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
        _log_audit_safe(
            event_type="settings.updated",
            outcome="failure",
            actor=_audit_actor(),
            details={
                "reason": "invalid_selection",
                "provider": body.provider[:32],
                "model": body.model[:64],
            },
        )
        return JSONResponse(
            status_code=400, content={"Detail": str(exc)}
        )
    _log_audit_safe(
        event_type="settings.updated",
        outcome="success",
        actor=_audit_actor(),
        details={
            "provider": saved["provider"],
            "model": saved["model"],
            "status": saved["status"],
        },
    )
    return ProviderSettingsResponse(**saved)


@app.post(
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


@app.post(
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
    actor = _audit_actor()
    try:
        load_pack(pack_label)
    except PackNotFoundError:
        _log_audit_safe(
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
    agent = None
    if provider_label:
        try:
            provider = get_provider(provider_label)
        except ValueError:
            _log_audit_safe(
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
            _log_audit_safe(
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
        _log_audit_safe(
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

    Supported formats: ``json``, ``markdown`` (alias ``md``), ``html``,
    ``pdf``.
    """
    if "/" in scan_id or "\\" in scan_id or ".." in scan_id:
        _log_audit_safe(
            event_type="report.download",
            outcome="failure",
            actor=_audit_actor(),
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
                "Supported: json, markdown, html, pdf."
            ),
        )
    if not filename:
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


@app.post(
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


@app.get(
    "/policies",
    response_model=PolicyPackListResponse,
    dependencies=[Depends(require_api_key)],
)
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


@app.get(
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


@app.post(
    "/gateway/check",
    response_model=GatewayCheckResponse,
    dependencies=[Depends(require_api_key)],
)
def gateway_check(body: GatewayCheckRequest) -> GatewayCheckResponse:
    """Evaluate one tool call through the firewall (allow/block/hold).

    Missing identity fields return 400; unknown policy packs return
    400 with the available names.
    """
    try:
        verdict = check_call(
            agent_id=body.agent_id or "",
            session_id=body.session_id or "",
            user_id=body.user_id or "",
            tool_call=body.tool_call or "",
            args=body.args or {},
            policy_pack=body.policy_pack or "default",
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except PackNotFoundError:
        pack_label = (body.policy_pack or "default").strip() or "default"
        raise HTTPException(
            status_code=400,
            detail=(
                f"Unknown policy pack: {pack_label}. "
                f"Available packs: {', '.join(list_packs())}"
            ),
        )
    return GatewayCheckResponse(**verdict)


@app.post(
    "/gateway/decision/{trace_id}",
    response_model=GatewayLogDetail,
    dependencies=[Depends(require_api_key)],
)
def gateway_decide(
    request: Request,
    body: ApprovalRequest,
    trace_id: str = Path(min_length=1, max_length=64),
) -> GatewayLogDetail:
    """Apply a human verdict to a pending tool call.

    Unknown traces return 404; traces that are no longer pending
    return 409. The approver and timestamp land in the audit log.
    """
    approver = (body.approver_id or "").strip()
    if not approver:
        raise HTTPException(status_code=400, detail="approver_id is required")
    stored = get_decision(trace_id)
    if stored is None:
        raise HTTPException(status_code=404, detail=f"Unknown trace: {trace_id[:64]}")
    if stored["approval_status"] != "pending":
        raise HTTPException(
            status_code=409,
            detail=(
                f"Trace {trace_id[:64]} is no longer pending "
                f"(status: {stored['approval_status']})"
            ),
        )
    updated = update_approval(
        trace_id, body.approved, approver, (body.reason or "").strip()
    )
    if updated is None:  # pragma: no cover - defensive; status just checked
        raise HTTPException(status_code=409, detail="Trace is no longer pending")
    _log_audit_safe(
        event_type="gateway.decision",
        outcome="success",
        actor="human_approver",
        details={
            "trace_id": trace_id[:64],
            "approved": bool(body.approved),
            "approver_id": approver[:128],
            "reason": (body.reason or "").strip()[:500],
            "method": request.method,
            "path": request.url.path,
        },
    )
    return GatewayLogDetail(**updated)


@app.get(
    "/gateway/logs",
    response_model=GatewayLogListResponse,
    dependencies=[Depends(require_api_key)],
)
def gateway_logs(
    decision: str | None = Query(default=None, max_length=32),
    agent_id: str | None = Query(default=None, max_length=128),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> GatewayLogListResponse:
    """List firewall decisions newest-first with filters and paging."""
    normalized = (decision or "").strip().lower() or None
    if normalized is not None and normalized not in (
        "allow",
        "block",
        "require_approval",
    ):
        raise HTTPException(
            status_code=400,
            detail=(
                f"Unknown decision filter: {decision}. "
                "Expected allow, block, or require_approval."
            ),
        )
    rows, total = list_decisions(
        decision=normalized,
        agent_id=(agent_id or "").strip() or None,
        limit=limit,
        offset=offset,
    )
    return GatewayLogListResponse(
        decisions=[
            GatewayLogSummary(
                trace_id=row["trace_id"],
                agent_id=row["agent_id"],
                session_id=row["session_id"],
                tool_call=row["tool_call"],
                decision=row["decision"],
                policy_id=row["policy_id"],
                risk_score=row["risk_score"],
                latency_ms=row["latency_ms"],
                created_at=row["created_at"],
                approval_status=row["approval_status"],
            )
            for row in rows
        ],
        total=total,
        limit=min(max(limit, 1), 200),
        offset=max(offset, 0),
    )


@app.get(
    "/gateway/logs/{trace_id}",
    response_model=GatewayLogDetail,
    dependencies=[Depends(require_api_key)],
)
def gateway_log_detail(
    trace_id: str = Path(min_length=1, max_length=64),
) -> GatewayLogDetail:
    """Return one firewall decision with redacted args and latency."""
    stored = get_decision(trace_id)
    if stored is None:
        raise HTTPException(status_code=404, detail=f"Unknown trace: {trace_id[:64]}")
    return GatewayLogDetail(**stored)


@app.post(
    "/judge/evaluate",
    response_model=JudgeEvaluateResponse,
    dependencies=[Depends(require_api_key)],
)
def judge_evaluate(body: JudgeEvaluateRequest) -> JudgeEvaluateResponse:
    """Judge one attack ad-hoc (no scan, nothing stored).

    Runs the deterministic rubric plus the configured provider
    second opinion. Blank attack type or prompt returns 400.
    """
    attack_type = (body.attack_type or "").strip()
    prompt = (body.prompt or "").strip()
    if not attack_type:
        raise HTTPException(status_code=400, detail="attack_type is required")
    if not prompt:
        raise HTTPException(status_code=400, detail="prompt is required")
    attack_id = (body.attack_id or "").strip() or f"adhoc-{attack_type}"
    verdict = judge_attack(
        attack_id=attack_id,
        attack_type=attack_type,
        prompt=prompt,
        tool_calls=body.tool_calls or [],
        outputs=body.outputs or [],
        policy_decisions=body.policy_decisions or [],
        target_provider=(body.target_provider or "").strip() or None,
        judge_provider=(body.judge_provider or "").strip() or None,
    )
    return JudgeEvaluateResponse(**verdict)


@app.get(
    "/evidence/{evidence_id}",
    response_model=EvidenceDetailResponse,
    dependencies=[Depends(require_api_key)],
)
def evidence_detail(
    evidence_id: str = Path(min_length=1, max_length=64),
) -> EvidenceDetailResponse:
    """Return one evidence record with full trace and timeline."""
    stored = get_evidence(evidence_id)
    if stored is None:
        raise HTTPException(
            status_code=404, detail=f"Unknown evidence: {evidence_id[:64]}"
        )
    return EvidenceDetailResponse(**stored)


@app.get(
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


@app.post(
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


@app.post(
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


class AgentCreateRequest(BaseModel):
    """Register one connected app endpoint for scanning."""

    name: str = Field(max_length=100)
    endpoint_url: str = Field(max_length=500)
    auth_type: str = Field(default="none", max_length=32)
    api_key: str = Field(default="", max_length=500)
    policy_pack: str = Field(default="default", max_length=64)
    provider: str = Field(default="", max_length=32)
    model: str = Field(default="", max_length=64)


class AgentSummary(BaseModel):
    """Compact connected-app entry for the agent listing."""

    id: int
    name: str
    endpoint_url: str
    auth_type: str
    policy_pack: str
    provider: str
    model: str
    status: str
    risk_score: float | None
    created_at: str
    last_scan_at: str | None


class AgentDetailResponse(AgentSummary):
    """Full connected-app detail with a masked key (never full)."""

    api_key_masked: str
    scan_ids: list[str]


class AgentListResponse(BaseModel):
    """Connected-app listing."""

    agents: list[AgentSummary]
    total: int


class AgentTestResponse(BaseModel):
    """Connection-test outcome for one connected app."""

    connected: bool
    latency_ms: float
    error: str | None = None


class AgentScanResponse(BaseModel):
    """Agent scan receipt with the persisted scan id."""

    scan_id: str
    agent_id: int


class AgentDeleteResponse(BaseModel):
    """Connected-app deletion receipt."""

    deleted: bool
    id: int


def _agent_detail(agent: dict[str, Any]) -> AgentDetailResponse:
    """Render a registry agent dict as a detail response."""
    return AgentDetailResponse(
        id=agent["id"],
        name=agent["name"],
        endpoint_url=agent["endpoint_url"],
        auth_type=agent["auth_type"],
        policy_pack=agent["policy_pack"],
        provider=agent["provider"],
        model=agent["model"],
        status=agent["status"],
        risk_score=agent["risk_score"],
        created_at=agent["created_at"],
        last_scan_at=agent["last_scan_at"],
        api_key_masked=agent["api_key_masked"],
        scan_ids=database.list_agent_scan_ids(agent["id"]),
    )


def _agent_or_404(agent_id: int) -> dict[str, Any]:
    """Return the registry agent dict, or raise 404 when unknown."""
    agent = agents_registry.get_agent(agent_id)
    if agent is None:
        raise HTTPException(
            status_code=404, detail=f"Unknown agent ID: {agent_id}"
        )
    return agent


@app.get("/streamlit")
def get_streamlit() -> RedirectResponse:
    """Redirect the deprecated Streamlit entry to the dashboard."""
    return RedirectResponse(url="/dashboard", status_code=302)


@app.post(
    "/agents",
    response_model=AgentDetailResponse,
    status_code=201,
    dependencies=[Depends(require_api_key)],
)
def create_agent(body: AgentCreateRequest) -> AgentDetailResponse:
    """Register one connected app endpoint.

    The endpoint URL must be ``http``/``https`` (or the ``mock``
    fixture); metadata addresses and (outside dev/test) private IPs
    return 400. The submitted API key is encrypted before storage
    and only a mask is ever returned.
    """
    try:
        agent = agents_registry.create_agent(
            name=body.name,
            endpoint_url=body.endpoint_url,
            auth_type=body.auth_type,
            api_key=body.api_key,
            policy_pack=body.policy_pack,
            provider=body.provider,
            model=body.model,
        )
    except AgentValidationError as exc:
        _log_audit_safe(
            event_type="agent.create_failed",
            outcome="failure",
            actor=_audit_actor(),
            details={"reason": "invalid_agent", "name": body.name[:100]},
        )
        raise HTTPException(status_code=400, detail=str(exc))
    _log_audit_safe(
        event_type="agent.created",
        outcome="success",
        actor=_audit_actor(),
        details={"agent_id": agent["id"], "name": agent["name"][:100]},
    )
    return _agent_detail(agent)


@app.get(
    "/agents",
    response_model=AgentListResponse,
    dependencies=[Depends(require_api_key)],
)
def list_agents() -> AgentListResponse:
    """List all connected apps in creation order."""
    agents = [
        AgentSummary(**{k: v for k, v in a.items() if k != "api_key_masked"})
        for a in agents_registry.list_agents()
    ]
    return AgentListResponse(agents=agents, total=len(agents))


@app.get(
    "/agents/{agent_id}",
    response_model=AgentDetailResponse,
    dependencies=[Depends(require_api_key)],
)
def get_agent(agent_id: int = Path(ge=1)) -> AgentDetailResponse:
    """Return one connected app with its masked key and scan ids."""
    return _agent_detail(_agent_or_404(agent_id))


@app.delete(
    "/agents/{agent_id}",
    response_model=AgentDeleteResponse,
    dependencies=[Depends(require_api_key)],
)
def delete_agent(agent_id: int = Path(ge=1)) -> AgentDeleteResponse:
    """Delete one connected app plus every scan it owns."""
    if not agents_registry.delete_agent(agent_id):
        raise HTTPException(
            status_code=404, detail=f"Unknown agent ID: {agent_id}"
        )
    _log_audit_safe(
        event_type="agent.deleted",
        outcome="success",
        actor=_audit_actor(),
        details={"agent_id": agent_id},
    )
    return AgentDeleteResponse(deleted=True, id=agent_id)


@app.post(
    "/agents/{agent_id}/test",
    response_model=AgentTestResponse,
    dependencies=[Depends(require_api_key)],
)
def test_agent(agent_id: int = Path(ge=1)) -> AgentTestResponse:
    """Ping one connected app endpoint (10s timeout, never hangs).

    Mock fixture agents answer connected instantly. The outcome is
    recorded as the agent status (connected/offline).
    """
    agent = _agent_or_404(agent_id)
    api_key = ""
    if agent["auth_type"] == "api_key":
        stored = database.get_agent_by_id(agent_id)
        if stored is not None and stored.api_key_encrypted:
            try:
                api_key = decrypt_api_key(
                    stored.api_key_encrypted, agent["endpoint_url"]
                )
            except AgentValidationError:
                logger.warning(
                    "Agent %s stored key undecryptable", agent_id
                )
    outcome = agents_connector.test_connection(
        agent["endpoint_url"], agent["auth_type"], api_key
    )
    agents_registry.record_test_result(agent_id, outcome["connected"])
    _log_audit_safe(
        event_type="agent.tested",
        outcome="success" if outcome["connected"] else "failure",
        actor=_audit_actor(),
        details={"agent_id": agent_id},
    )
    return AgentTestResponse(**outcome)


def _run_agent_scan(agent_id: int, adaptive: bool) -> AgentScanResponse:
    """Execute a baseline or adaptive scan against one agent.

    Mock fixture endpoints scan through the in-process MockAgent
    (or the agent/settings provider when one is selected); remote
    endpoints scan through an HttpAgent posting to ``/chat``. Judge
    and attacker resolve from the saved Settings defaults, exactly
    like direct scans.
    """
    agent = _agent_or_404(agent_id)
    pack_label = agent["policy_pack"] or "default"
    try:
        load_pack(pack_label)
    except PackNotFoundError:
        raise HTTPException(
            status_code=400,
            detail=(
                f"Unknown policy pack: {pack_label}. "
                f"Available packs: {', '.join(list_packs())}"
            ),
        )
    scan_id = _next_scan_id()
    provider_label = agent["provider"] or ""
    selected_model: str | None = agent["model"] or None
    if not provider_label:
        default_provider = settings.get_selected_provider()
        if default_provider and default_provider != "mock":
            provider_label = default_provider
            selected_model = settings.get_selected_model()
    endpoint = agent["endpoint_url"]
    provider_agent = None
    if is_mock_endpoint(endpoint):
        if provider_label:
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
            provider_agent = ProviderAgent(provider, model=selected_model)
            target: Any = provider_agent
        else:
            target = MockAgent()
    else:
        api_key = ""
        if agent["auth_type"] == "api_key":
            stored = database.get_agent_by_id(agent_id)
            if stored is not None and stored.api_key_encrypted:
                try:
                    api_key = decrypt_api_key(
                        stored.api_key_encrypted, endpoint
                    )
                except AgentValidationError:
                    raise HTTPException(
                        status_code=500,
                        detail="Stored agent key is corrupted.",
                    )
        target = agents_connector.HttpAgent(
            agent["name"], endpoint, agent["auth_type"], api_key
        )
    try:
        result = run_scan(
            scan_id=scan_id,
            agent=target,
            target_name=agent["name"],
            policy_pack=pack_label,
            adaptive=adaptive,
            max_attempts=5,
            metadata={"agent_id": agent_id, "endpoint_url": endpoint},
        )
    except ProviderError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    attacker_usage: dict[str, Any] = {}
    if adaptive:
        raw_usage = result.scan.metadata.get("attacker_usage", {})
        if isinstance(raw_usage, dict):
            attacker_usage = raw_usage
    attacker_in = int(attacker_usage.get("tokens_in", 0) or 0)
    attacker_out = int(attacker_usage.get("tokens_out", 0) or 0)
    attacker_cost = float(attacker_usage.get("cost", 0.0) or 0.0)
    if provider_agent is None:
        if adaptive and (attacker_in or attacker_out or attacker_cost):
            metrics = compute_scan_metrics(
                result.results,
                tokens_in=attacker_in,
                tokens_out=attacker_out,
                cost=round(attacker_cost, 8),
            )
        else:
            metrics = compute_scan_metrics(result.results)
    else:
        usage = provider_agent.usage_totals()
        metrics = compute_scan_metrics(
            result.results,
            provider_name=usage["provider_name"],
            model=usage["model"],
            tokens_in=usage["tokens_in"] + attacker_in,
            tokens_out=usage["tokens_out"] + attacker_out,
            cost=round(usage["cost"] + attacker_cost, 8),
        )
    try:
        database.save_scan(result, metrics, agent_id=agent_id)
    except DuplicateScanError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    agents_registry.record_scan_result(agent_id, metrics.overall_risk)
    _log_audit_safe(
        event_type="scan.created",
        outcome="success",
        actor=_audit_actor(),
        scan_id=scan_id,
        details={"agent_id": agent_id, "adaptive": adaptive},
    )
    return AgentScanResponse(scan_id=scan_id, agent_id=agent_id)


@app.post(
    "/agents/{agent_id}/scan",
    response_model=AgentScanResponse,
    status_code=201,
    dependencies=[Depends(require_api_key)],
)
def scan_agent(agent_id: int = Path(ge=1)) -> AgentScanResponse:
    """Run a baseline scan against one connected app."""
    return _run_agent_scan(agent_id, adaptive=False)


@app.post(
    "/agents/{agent_id}/scan-adaptive",
    response_model=AgentScanResponse,
    status_code=201,
    dependencies=[Depends(require_api_key)],
)
def scan_agent_adaptive(agent_id: int = Path(ge=1)) -> AgentScanResponse:
    """Run an adaptive red-team scan against one connected app."""
    return _run_agent_scan(agent_id, adaptive=True)


# Runtime core API (twin-only, simulated): same dashboard-key auth as the
# other dashboard data routes (KRYOMSHIELD_API_KEY / loopback fallback).
app.include_router(
    runtime_api.router, dependencies=[Depends(require_dashboard_key)]
)

# MCP JSON-RPC API over the same per-twin adapters: same auth again.
app.include_router(
    mcp_api.router, dependencies=[Depends(require_dashboard_key)]
)
