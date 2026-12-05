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

Phase 0: route handlers live in dedicated ``app.*_api`` router
modules included below; this module keeps app setup, middleware,
health/readiness, and router includes. Paths, response shapes,
and auth are unchanged by the split.
"""

import logging
import os
import time
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import (
    JSONResponse,
    RedirectResponse,
    Response,
)
from pydantic import BaseModel

<<<<<<< HEAD
from app import admin_api, audit_log_api, database, enterprise_api, export_api, invoices_api, learning_api, mcp_api, orgs_api, runtime_api, security, threatlab_api
from app.twin import api as twin_api
from app.defense import api as defense_api
from app import platform_api
=======
from app import database, mcp_api, monitor, runtime_api, security, settings, tiers
>>>>>>> origin/main
from app import threat_lab_page
from app import agents_api, console_api, dashboard_api, gateway_api, judge_api, leads_api, policy_api, scans_api, settings_api
from app.auth import require_api_key, require_dashboard_key  # noqa: F401 - require_api_key re-exported for compatibility
from app.branding import (
    BRAND_NAME,
    SERVICE_NAME,
    TAGLINE,
)
from app.engine.runner import run_scan  # noqa: F401 - re-exported: tests patch app.main.run_scan
from app.gateway.store import get_cache
from app.policies.loader import list_packs, load_pack
from app.providers.registry import list_providers
from app.redaction import redact_text
from app.enterprise import observability as enterprise_observability
from app.enterprise.ratelimit import DistributedRateLimiter, limiter_health

logger = logging.getLogger("agentshield.api")

#: Application version reported by the health endpoint.
APP_VERSION: str = "0.1.0"

#: Process start time for uptime reporting.
_STARTED_AT: float = time.monotonic()

#: Paths exempt from rate limiting (liveness/readiness/scrape probes).
_RATE_LIMIT_EXEMPT_PATHS: frozenset[str] = frozenset(
    {"/health", "/ready", "/metrics"}
)


def _rate_limit_exempt(path: str) -> bool:
    """Return True for probe paths and the static dashboard."""
    return (
        path in _RATE_LIMIT_EXEMPT_PATHS
        or path == "/dashboard"
        or path.startswith("/dashboard/")
        or path == "/streamlit"
    )


#: Process-wide limiter cache keyed by REDIS_URL, so tests that change
#: the environment get a fresh limiter while production (URL fixed at
#: boot) reuses one client.
_RATE_LIMITER_CACHE: dict[str, DistributedRateLimiter] = {}


def _get_rate_limiter() -> DistributedRateLimiter:
    """Return the process limiter for the current REDIS_URL (cached)."""
    url = os.environ.get("REDIS_URL", "").strip()
    if url not in _RATE_LIMITER_CACHE:
        _RATE_LIMITER_CACHE[url] = DistributedRateLimiter.from_env()
    return _RATE_LIMITER_CACHE[url]

#: Prometheus metric names served by /metrics.
_PROMETHEUS_METRICS: tuple[tuple[str, str], ...] = (
    ("agentshield_scans_total", "Total scans stored."),
    ("agentshield_attacks_total", "Total attack results stored."),
    ("agentshield_blocked_total", "Total blocked (passed) attack results."),
    ("agentshield_avg_latency_ms", "Mean result execution time in ms."),
    ("agentshield_total_cost_usd", "Total provider cost in USD."),
    ("agentshield_avg_risk_score", "Mean scan overall risk 0-100."),
)

@asynccontextmanager
async def _lifespan(app: FastAPI):
    """Run startup validation, then serve (lifespan handler)."""
    _validate_startup_config()
    yield


app = FastAPI(
    title=f"{BRAND_NAME} Research",
    description=(
        f"{TAGLINE}. AI agent security testing API. All scans use the "
        "deterministic mock agent with synthetic data; results are not "
        "real-world model evaluations."
    ),
    version=APP_VERSION,
    lifespan=_lifespan,
)


class HealthResponse(BaseModel):
    """Application health payload."""

    status: str
    app: str
    service: str
    version: str
    uptime_seconds: float
    db_status: str
    redis_status: str
    rate_limit_mode: str


def _add_security_headers(response: Response) -> Response:
    """Attach baseline security headers to a response."""
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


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


def _validate_startup_config() -> None:
    """Fail closed at startup on invalid production configuration."""
    enterprise_observability.assert_config_valid()
    enterprise_observability.setup_structured_logging()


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
            if not _get_rate_limiter().check(identifier):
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
        rate_limit_mode=limiter_health(_get_rate_limiter())["mode"],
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


# Threat Lab page + API (twin-only audits; routes registered idempotently).
threat_lab_page.register_routes(app)


@app.get("/streamlit")
def get_streamlit() -> RedirectResponse:
    """Redirect the deprecated Streamlit entry to the console."""
    return RedirectResponse(url="/dashboard/console", status_code=302)


# Phase 0 router split: handlers moved verbatim from this module into
# dedicated routers (original file order preserved). Paths, shapes,
# response models, and guards are unchanged.
app.include_router(dashboard_api.router)
app.include_router(settings_api.router)
app.include_router(scans_api.router)
app.include_router(policy_api.router)
app.include_router(gateway_api.router)
app.include_router(judge_api.router)
app.include_router(agents_api.router)
app.include_router(console_api.router)
app.include_router(leads_api.router)
app.include_router(orgs_api.router)
app.include_router(invoices_api.router)
app.include_router(admin_api.router)
app.include_router(threatlab_api.router)
app.include_router(learning_api.router)


# Continuous Monitor API (agent light scans on a schedule): same auth.
app.include_router(
    monitor.router, dependencies=[Depends(require_dashboard_key)]
)

# Pricing tiers + feature flags (read-only backend config): same auth.
app.include_router(
    tiers.router, dependencies=[Depends(require_dashboard_key)]
)

# Runtime core API (twin-only, simulated): same dashboard-key auth as the
# other dashboard data routes (KRYOMSHIELD_API_KEY / loopback fallback).
app.include_router(
    runtime_api.router, dependencies=[Depends(require_dashboard_key)]
)

# MCP JSON-RPC API over the same per-twin adapters: same auth again.
app.include_router(
    mcp_api.router, dependencies=[Depends(require_dashboard_key)]
)

# Phase 3C export + audit-log APIs: same dashboard-key auth.
app.include_router(
    export_api.router, dependencies=[Depends(require_dashboard_key)]
)
app.include_router(
    audit_log_api.router, dependencies=[Depends(require_dashboard_key)]
)

# Phase 4 enterprise foundation API: session-token auth inside the
# router (register/login/tenants/jobs/schedules); no dashboard key.
# Phase 5 twin router is registered after this block (see file end).
app.include_router(platform_api.router)
app.include_router(defense_api.router)
app.include_router(twin_api.router)
app.include_router(enterprise_api.router
)
