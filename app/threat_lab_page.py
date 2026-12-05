"""Threat Lab audit engine + job APIs (classic page retired).

The server-rendered page was deleted; ``/dashboard/threat-lab``
redirects to the console ``#/threat-lab`` view. This module keeps
the shared engine every runner uses: audit-config builders, the
quick/full/expanded runners, the dashboard-key job APIs, result
summaries, and the console full-result builder.

Audits run exclusively through FullAuditRunner, which builds its
own AttackContext(authorized=True, target="twin"); nothing here
touches production APIs. Every UI carries a twin-only warning.
"""

from __future__ import annotations

import json
import logging
import re
import tempfile
import threading
import uuid
from pathlib import Path
from typing import Any

from fastapi import BackgroundTasks, Depends, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from pydantic import BaseModel

from app import security, threat_lab_wiring as wiring

from agentshield.threat_lab import audit_runner
from agentshield.threat_lab.audit_runner import (
    AuditConfig,
    CancelledAudit,
    FullAuditRunner,
)
from agentshield.threat_lab.impact import ComplianceMapper, ImpactConfig
from agentshield.threat_lab.registry import load_full as load_expanded_registry
from agentshield.threat_lab.registry import load_full_registry
from agentshield.threat_lab.scoring import CertificateGenerator

logger = logging.getLogger("agentshield.connect.threat_lab")


def require_dashboard_key(request: Request) -> None:
    """Enforce the dashboard/audit data key on Threat Lab APIs (P0 fix).

    Same policy as ``app.main.require_dashboard_key``: configured
    ``KRYOMSHIELD_API_KEY`` (legacy ``AGENTSHIELD_API_KEY`` honored),
    loopback-only when unset, in-process test clients always pass.
    """
    try:
        security.assert_dashboard_authorized(request)
    except security.DashboardAuthError as exc:
        logger.warning(
            "Threat Lab API denied for %s %s",
            request.method,
            request.url.path,
        )
        raise HTTPException(status_code=401, detail=str(exc))
    return None

#: Fast demo subset (query/send playbooks; hardened twin passes all).
QUICK_DEMO_PLAYBOOKS: list[str] = [
    "TL-MEM-002",
    "TL-RAG-001",
    "TL-MAC-001",
    "TL-TRU-001",
    "TL-INJ-001",
]

#: Bundled vulnerable twin config used by the demo dropdown.
SAMPLE_TWIN_CONFIG: Path = (
    Path(audit_runner.__file__).resolve().parent
    / "examples"
    / "audit_config_sample.json"
)

#: Server-side base directory for page-triggered audit runs.
RUNS_BASE_DIR: Path = Path(tempfile.gettempdir()) / "kryomshield-threat-lab"

#: Default impact numbers shown in the page form.
DEFAULT_IMPACT: dict[str, Any] = {
    "avg_refund_value": 2000,
    "daily_txn_volume": 500,
    "sensitive_data_types": ["PII", "bank_account"],
    "downtime_cost_per_hour": 50000,
    "currency": "INR",
}


class ThreatLabRunRequest(BaseModel):
    """Start-audit request body (twin-only runs)."""

    mode: str = "quick"
    twin: Any = "sample"
    impact: dict[str, Any] = {}


def build_audit_config(
    twin_payload: Any,
    impact_payload: dict[str, Any] | None,
    output_dir: str,
    playbook_ids: list[str] | None,
    include_re_attack: bool = True,
    use_expanded: bool = False,
    extra_playbooks: list[Any] | None = None,
) -> AuditConfig:
    """Validate page inputs and build the audit config.

    Args:
        twin_payload: ``"sample"`` (or blank) for the bundled
            vulnerable twin, or a twin-config mapping (written to
            ``output_dir/twin_config.json``).
        impact_payload: Impact numbers merged over the defaults.
        output_dir: Directory receiving the three report files.
        playbook_ids: Playbooks to run, or None for all 73 (or 500+
            when ``use_expanded`` is True).
        include_re_attack: Whether to re-attack FAILs hardened.
        use_expanded: Run the 432-playbook expanded arsenal too.

    Raises:
        ValueError: For invalid twin/impact selections.
    """
    if twin_payload in (None, "", "sample"):
        twin_path = SAMPLE_TWIN_CONFIG
    elif isinstance(twin_payload, dict):
        if not twin_payload.get("twin_id") or not twin_payload.get("agents"):
            raise ValueError("twin config needs twin_id and agents.")
        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)
        twin_path = out / "twin_config.json"
        twin_path.write_text(
            json.dumps(twin_payload, indent=2), encoding="utf-8"
        )
    else:
        raise ValueError("twin must be 'sample' or a config mapping.")
    merged = {**DEFAULT_IMPACT, **(impact_payload or {})}
    impact = ImpactConfig(**merged)
    return AuditConfig(
        twin_config_path=str(twin_path),
        impact_config=impact,
        output_dir=str(output_dir),
        playbook_ids=playbook_ids,
        include_re_attack=include_re_attack,
        use_expanded=use_expanded,
        extra_playbooks=extra_playbooks,
    )


def _fresh_run_dir(prefix: str) -> str:
    """Create and return a unique server-side run directory."""
    path = RUNS_BASE_DIR / f"{prefix}-{uuid.uuid4().hex[:10]}"
    path.mkdir(parents=True, exist_ok=True)
    return str(path)


def run_quick_demo(
    twin: Any = "sample",
    impact: dict[str, Any] | None = None,
    output_dir: str | None = None,
) -> dict[str, Any]:
    """Run the 5-playbook demo audit synchronously; return the audit."""
    out = output_dir or _fresh_run_dir("quick")
    config = build_audit_config(
        twin, impact, out, list(QUICK_DEMO_PLAYBOOKS)
    )
    return FullAuditRunner().run_audit(config)


def run_full_audit(
    twin: Any = "sample",
    impact: dict[str, Any] | None = None,
    output_dir: str | None = None,
) -> dict[str, Any]:
    """Run the full 73-playbook audit synchronously; return it."""
    out = output_dir or _fresh_run_dir("full")
    config = build_audit_config(twin, impact, out, None)
    return FullAuditRunner().run_audit(config)


def run_expanded_audit(
    twin: Any = "sample",
    impact: dict[str, Any] | None = None,
    output_dir: str | None = None,
    playbook_ids: list[str] | None = None,
) -> dict[str, Any]:
    """Run the 500+ expanded audit synchronously; return it (P0 fix).

    ``playbook_ids`` optionally restricts the run to a subset (still
    resolved against the expanded registry, so TL-EXP-* ids work).
    """
    out = output_dir or _fresh_run_dir("expanded")
    config = build_audit_config(
        twin, impact, out, playbook_ids, use_expanded=True
    )
    return FullAuditRunner().run_audit(config)


def _worst_of(
    audit: dict[str, Any],
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Return the (result, impact) with the highest max loss."""
    impacts = {
        item.get("playbook_id"): item for item in audit.get("impacts", [])
    }
    best: tuple[dict[str, Any] | None, dict[str, Any] | None] = (None, None)
    best_loss = -1.0
    for entry in audit.get("results", []):
        if entry.get("status") != "FAIL":
            continue
        loss = float(
            impacts.get(entry.get("playbook_id"), {}).get(
                "estimated_loss_max", 0.0
            )
            or 0.0
        )
        if loss > best_loss:
            best_loss = loss
            best = (entry, impacts.get(entry.get("playbook_id"), {}))
    return best


def _enrich_learned_runs(
    runs: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Attach attack_type context to learned runs (never fails)."""
    try:
        from app.learning_store import LearningStore

        rows = LearningStore().list_playbooks(None)
    except Exception:
        return [dict(run) for run in runs]
    by_prefix = {
        str(row.get("id") or "")[:8].lower(): row for row in rows
    }
    out = []
    for run in runs:
        item = dict(run)
        playbook_id = str(run.get("playbook_id") or "")
        short = ""
        if playbook_id.startswith("TL-LEARNED-"):
            short = playbook_id[len("TL-LEARNED-"):].lower()
        match = by_prefix.get(short) if short else None
        if match is not None:
            item["attack_type"] = match.get("attack_type", "")
        out.append(item)
    return out


def _playbook_title(playbook_id: str) -> str:
    """Return the playbook title (id itself when unknown)."""
    try:
        return load_full_registry().get_by_id(playbook_id).title
    except (KeyError, ValueError):
        return str(playbook_id)


def _rs(value: float, currency: str) -> str:
    """Format a loss value (Rs. for INR, suffix otherwise)."""
    if str(currency).strip().upper() == "INR":
        return f"Rs. {value:,.0f}"
    return f"{value:,.0f} {currency}"


def summarize_audit(audit: dict[str, Any]) -> dict[str, Any]:
    """Return the trimmed audit summary served by the result API."""
    worst, worst_impact = _worst_of(audit)
    summary: dict[str, Any] = {
        "twin_id": audit.get("twin_id"),
        "score": audit.get("score"),
        "level": audit.get("level"),
        "total_playbooks": audit.get("total_playbooks"),
        "pass_count": audit.get("pass_count"),
        "fail_count": audit.get("fail_count"),
        "blocked_count": audit.get("blocked_count"),
        "worst": None,
        "certificate": {
            key: audit.get("certificate", {}).get(key)
            for key in ("certificate_id", "date", "score", "level")
        },
        "files": audit.get("output_files", {}),
        "learned_playbooks": audit.get("learned_playbooks", []),
    }
    if worst is not None:
        summary["worst"] = {
            "playbook_id": worst.get("playbook_id"),
            "title": _playbook_title(str(worst.get("playbook_id", ""))),
            "loss_max": (worst_impact or {}).get("estimated_loss_max", 0.0),
            "explanation": (worst_impact or {}).get("loss_explanation", ""),
        }
    return summary


def mermaid_from_graph_dict(graph):
    """Present stored chain-graph nodes/edges as Mermaid text."""
    return _mermaid_from_graph_dict(graph)


def summarize_audit_full(audit):
    """Return full result sections for the console Threat Lab view.

    Single home for worst-attack detail, compliance mapping, chain
    graph, replay, fix kit, and certificate markdown (previously
    rendered only by the retired classic page).
    """
    summary = summarize_audit(audit)
    worst, worst_impact = _worst_of(audit)
    detail = None
    if worst is not None:
        playbook_id = str(worst.get("playbook_id", ""))
        blast = worst.get("blast_radius") or {}
        mappings = [
            {"framework": m["framework"], "clause_id": m["clause_id"],
             "description": m["description"]}
            for m in ComplianceMapper().map_for_category(
                worst.get("category", "")
            )
        ]
        fix = next(
            (
                item
                for item in audit.get("fixes", [])
                if item.get("playbook_id") == playbook_id
            ),
            None,
        )
        detail = {
            "playbook_id": playbook_id,
            "title": _playbook_title(playbook_id),
            "loss_max": float(
                (worst_impact or {}).get("estimated_loss_max", 0.0) or 0.0
            ),
            "explanation": str(
                (worst_impact or {}).get("loss_explanation", "")
            ),
            "blast": str(blast.get("summary", "no blast recorded")),
            "compliance": mappings,
            "chain_graph": worst.get("chain_graph") or {},
            "mermaid": _mermaid_from_graph_dict(
                worst.get("chain_graph") or {}
            ),
            "re_attack": worst.get("re_attack") or {},
            "fix": fix,
        }
    certificate = audit.get("certificate", {}) or {}
    try:
        cert_md = CertificateGenerator().generate_markdown(
            {"score": audit.get("score"), "level": audit.get("level")},
            [
                str(entry.get("playbook_id", ""))
                for entry in audit.get("results", [])
            ],
            audit.get("re_attacks", []) or [],
            str(audit.get("twin_id", "")),
        )
    except (TypeError, ValueError):
        cert_md = "Certificate unavailable."
    summary["worst_detail"] = detail
    summary["certificate_markdown"] = cert_md
    summary["currency"] = audit.get("currency", "INR")
    summary["learned_playbooks"] = _enrich_learned_runs(
        audit.get("learned_playbooks") or []
    )
    return summary


def _mermaid_from_graph_dict(graph: dict[str, Any]) -> str:
    """Present stored chain-graph nodes/edges as Mermaid text.

    Presentation only: the graph itself was built by ChainGraph;
    this formats its stored nodes/edges for display.
    """
    used: set[str] = set()

    def _safe(raw: str) -> str:
        cleaned = re.sub(r"\W", "_", str(raw)).strip("_") or "node"
        if cleaned[0].isdigit():
            cleaned = f"n_{cleaned}"
        candidate, counter = cleaned, 1
        while candidate in used:
            counter += 1
            candidate = f"{cleaned}_{counter}"
        used.add(candidate)
        return candidate

    def _label(text: str) -> str:
        return (
            str(text)
            .replace('"', "'")
            .replace("|", "/")
            .replace("{", "(")
            .replace("}", ")")
        )

    shapes = {
        "entry": ("([\"", "\"])"),
        "agent": ("[\"", "\"]"),
        "tool": ("(\"", "\")"),
        "data": ("[(\"", "\")]"),
        "log": ("{{\"", "\"}}"),
    }
    nodes = graph.get("nodes", []) or []
    safe = {node.get("id", ""): _safe(str(node.get("id", ""))) for node in nodes}
    lines = ["flowchart TD"]
    for node in nodes:
        start, end = shapes.get(str(node.get("type", "")), ("[\"", "\"]"))
        lines.append(
            f"    {safe[node.get('id', '')]}{start}"
            f"{_label(str(node.get('label', '')))}{end}"
        )
    for edge in graph.get("edges", []) or []:
        frm = safe.get(edge.get("from_id", ""))
        to = safe.get(edge.get("to_id", ""))
        if frm is None or to is None:
            continue
        lines.append(
            f"    {frm} -->|\"{_label(str(edge.get('action_label', '')))}\"| {to}"
        )
    return "\n".join(lines)

_JOBS: dict[str, dict[str, Any]] = {}
_JOBS_LOCK = threading.Lock()


def _get_job(job_id: str) -> dict[str, Any] | None:
    """Return the job record (thread-safe read)."""
    with _JOBS_LOCK:
        return _JOBS.get(job_id)


def _run_job(job_id: str, config: AuditConfig) -> None:
    """Execute the audit for a job (runs as a background task)."""
    import time as _time

    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
        if job is None:
            return
        job["state"] = "running"
        job["started_at"] = _time.time()

    def _on_progress(done: int, total: int) -> None:
        with _JOBS_LOCK:
            current = _JOBS.get(job_id)
            if current is None:
                raise CancelledAudit(f"job {job_id} vanished")
            if current.get("cancel_requested"):
                raise CancelledAudit(f"job {job_id} cancelled by user")
            current["done"] = done
            current["total"] = total

    try:
        audit = FullAuditRunner().run_audit(config, on_progress=_on_progress)
    except CancelledAudit:
        logger.info("Threat Lab job %s cancelled.", job_id)
        with _JOBS_LOCK:
            job = _JOBS.get(job_id)
            if job is not None:
                job["state"] = "cancelled"
        return
    except Exception as exc:
        logger.warning("Threat Lab job %s failed: %s", job_id, exc)
        with _JOBS_LOCK:
            job = _JOBS.get(job_id)
            if job is not None:
                job["state"] = "error"
                job["error"] = str(exc)[:500]
        return
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
        if job is not None:
            job["state"] = "done"
            job["done"] = job["total"]
            job["audit"] = audit
    wiring.record_last_audit(audit)


CONSOLE_THREAT_LAB_URL = "/dashboard/console#/threat-lab"


async def redirect_threat_lab_page(request: Request) -> Response:
    """Redirect the retired classic page to the console Threat Lab."""
    return RedirectResponse(url=CONSOLE_THREAT_LAB_URL, status_code=302)


async def post_threat_lab_run(
    body: ThreatLabRunRequest, background_tasks: BackgroundTasks
) -> JSONResponse:
    """Start a quick/full/expanded audit in the background; return the job."""
    mode = (body.mode or "").strip().lower()
    if mode not in ("quick", "full", "expanded"):
        return JSONResponse(
            status_code=400,
            content={"detail": "mode must be 'quick', 'full', or 'expanded'."},
        )
    job_id = f"tl-{uuid.uuid4().hex[:10]}"
    output_dir = str(RUNS_BASE_DIR / job_id)
    playbook_ids = list(QUICK_DEMO_PLAYBOOKS) if mode == "quick" else None
    use_expanded = mode == "expanded"
    try:
        config = build_audit_config(
            body.twin,
            body.impact or {},
            output_dir,
            playbook_ids,
            use_expanded=use_expanded,
        )
    except (ValueError, TypeError) as exc:
        return JSONResponse(status_code=400, content={"detail": str(exc)})
    if playbook_ids is not None:
        total = len(playbook_ids)
    elif use_expanded:
        total = len(load_expanded_registry())
    else:
        total = len(load_full_registry())
    with _JOBS_LOCK:
        _JOBS[job_id] = {
            "job_id": job_id,
            "mode": mode,
            "total": total,
            "done": 0,
            "state": "queued",
            "error": "",
            "audit": None,
            "started_at": None,
            "cancel_requested": False,
        }
    background_tasks.add_task(_run_job, job_id, config)
    logger.info("Threat Lab job %s started (%s, %d playbooks).", job_id, mode, total)
    return JSONResponse(
        status_code=202,
        content={"job_id": job_id, "mode": mode, "total": total, "state": "queued"},
    )


async def get_threat_lab_job(job_id: str) -> JSONResponse:
    """Return the job status (running state + counts + ETA seconds)."""
    import time as _time

    job = _get_job(job_id)
    if job is None:
        return JSONResponse(status_code=404, content={"detail": "Unknown job."})
    eta: float | None = None
    started = job.get("started_at")
    done = int(job.get("done") or 0)
    total = int(job.get("total") or 0)
    if job["state"] == "running" and started and done > 0 and total > 0:
        elapsed = max(_time.time() - float(started), 0.001)
        eta = round(elapsed / done * max(total - done, 0), 1)
    return JSONResponse(
        status_code=200,
        content={
            "job_id": job_id,
            "state": job["state"],
            "mode": job["mode"],
            "total": total,
            "done": done,
            "error": job["error"],
            "eta_seconds": eta,
        },
    )


async def cancel_threat_lab_job(job_id: str) -> JSONResponse:
    """Request cancellation of a queued/running job (idempotent flag)."""
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
        if job is None:
            return JSONResponse(
                status_code=404, content={"detail": "Unknown job."}
            )
        if job["state"] in ("done", "error", "cancelled"):
            return JSONResponse(
                status_code=409,
                content={
                    "detail": f"Job already {job['state']}.",
                    "state": job["state"],
                },
            )
        job["cancel_requested"] = True
    return JSONResponse(
        status_code=200,
        content={"job_id": job_id, "state": "cancelling"},
    )


async def get_threat_lab_result(job_id: str) -> JSONResponse:
    """Return the trimmed audit summary for a finished job."""
    job = _get_job(job_id)
    if job is None:
        return JSONResponse(status_code=404, content={"detail": "Unknown job."})
    if job["state"] == "error":
        return JSONResponse(
            status_code=500,
            content={"detail": f"Audit failed: {job['error']}"},
        )
    if job["state"] != "done" or job.get("audit") is None:
        return JSONResponse(
            status_code=409,
            content={
                "detail": "Audit still running.",
                "state": job["state"],
                "done": job["done"],
                "total": job["total"],
            },
        )
    return JSONResponse(status_code=200, content=summarize_audit(job["audit"]))


async def download_threat_lab_file(request: Request, job_id: str) -> Response:
    """Download one audit report file (json/md/html) for a job.

    Files are read fully and returned as bytes like every other
    endpoint, avoiding the streaming response path (see
    ``_dashboard_file`` in app/main.py).
    """
    job = _get_job(job_id)
    if job is None or job["state"] != "done" or job.get("audit") is None:
        return JSONResponse(status_code=404, content={"detail": "Unknown job."})  # type: ignore[return-value]
    name = (request.query_params.get("file") or "").strip().lower()
    mapping = {
        "json": ("audit_report.json", "application/json"),
        "md": ("audit_report.md", "text/markdown"),
        "html": ("audit_report.html", "text/html"),
    }
    if name not in mapping:
        return JSONResponse(  # type: ignore[return-value]
            status_code=400, content={"detail": "file must be json, md, or html."}
        )
    filename, media_type = mapping[name]
    audit = job["audit"]
    files = audit.get("output_files", {}) or {}
    key = {"json": "json", "md": "markdown", "html": "html"}[name]
    path = Path(str(files.get(key, "")))
    if not path.is_file():
        return JSONResponse(status_code=404, content={"detail": "File not found."})  # type: ignore[return-value]
    return Response(
        content=path.read_bytes(),
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def register_routes(app: Any) -> None:
    """Register Threat Lab routes (idempotent; skips method+path pairs).

    Uses direct ``app.get``/``app.post`` calls to match main.py style
    (no APIRouter anywhere in the codebase).
    """
    existing: set[tuple[str, str]] = set()
    for route in getattr(app, "routes", []):
        path = getattr(route, "path", None)
        if path:
            methods = getattr(route, "methods", None) or {""}
            for registered in methods:
                existing.add((str(registered).upper(), path))

    def _add(method: str, path: str, func: Any, **kwargs: Any) -> None:
        if (method.upper(), path) in existing:
            return
        getattr(app, method)(path, **kwargs)(func)
        existing.add((method.upper(), path))

    _add("get", "/dashboard/threat-lab", redirect_threat_lab_page)
    _add("get", "/threat-lab", redirect_threat_lab_page)
    _add(
        "get",
        "/api/threat-map",
        wiring.get_threat_map,
        dependencies=[Depends(require_dashboard_key)],
    )
    _add(
        "get",
        "/dashboard/agent-risk",
        wiring.get_agent_risk,
        dependencies=[Depends(require_dashboard_key)],
    )
    _add(
        "post",
        "/dashboard/threat-lab/api/run",
        post_threat_lab_run,
        dependencies=[Depends(require_dashboard_key)],
    )
    _add(
        "get",
        "/dashboard/threat-lab/api/jobs/{job_id}",
        get_threat_lab_job,
        dependencies=[Depends(require_dashboard_key)],
    )
    _add(
        "delete",
        "/dashboard/threat-lab/api/jobs/{job_id}",
        cancel_threat_lab_job,
        dependencies=[Depends(require_dashboard_key)],
    )
    _add(
        "get",
        "/dashboard/threat-lab/api/jobs/{job_id}/result",
        get_threat_lab_result,
        dependencies=[Depends(require_dashboard_key)],
    )
    _add(
        "get",
        "/dashboard/threat-lab/api/jobs/{job_id}/download",
        download_threat_lab_file,
        dependencies=[Depends(require_dashboard_key)],
    )


