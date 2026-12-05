"""Console Threat Lab API: session-authed, tenant-scoped audit runs.

Runs the SAME engine as the retired classic page (FullAuditRunner
via ``app.threat_lab_page`` helpers — imported, never duplicated)
but every job is tagged to its org: clients see only their own
org's jobs/audits (404 for foreign ids), global Admins may list
all orgs. Finished audits persist to the org (OrgStore) AND feed
the global last-audit wiring, so Red Team Command + Red Team
Reports update exactly as classic runs did.
"""
from __future__ import annotations

import logging
import threading
import time as _time
import uuid
from pathlib import Path
from typing import Any

from fastapi import APIRouter, BackgroundTasks, Header, HTTPException, Response
from pydantic import BaseModel, Field

from app import database
from app import threat_lab_wiring as wiring
from app.auth import log_audit_safe
from app.enterprise.store import EnterpriseStore
from app.organization import OrgStore
from app.threat_lab_page import (
    QUICK_DEMO_PLAYBOOKS,
    RUNS_BASE_DIR,
    AuditConfig,
    CancelledAudit,
    FullAuditRunner,
    build_audit_config,
    summarize_audit_full,
)
from agentshield.threat_lab.registry import load_full as load_expanded_registry
from agentshield.threat_lab.registry import load_full_registry

logger = logging.getLogger("agentshield.console.threatlab")

router = APIRouter(prefix="/api/threat-lab", tags=["threat-lab"])

_JOBS: dict[str, dict[str, Any]] = {}
_JOBS_LOCK = threading.Lock()


class ThreatLabRunRequest(BaseModel):
    mode: str = Field(default="quick", max_length=16)
    twin: Any = "sample"
    impact: dict[str, Any] = Field(default_factory=dict)


def _store() -> EnterpriseStore:
    store = EnterpriseStore(database.get_db_path())
    store.initialize()
    return store


def _caller(x_session_token: str | None) -> tuple[str, EnterpriseStore]:
    store = _store()
    user_id = store.validate_session(x_session_token or "")
    if not user_id:
        raise HTTPException(status_code=401, detail="Invalid or expired session")
    return user_id, store


def _is_admin(store: EnterpriseStore, user_id: str) -> bool:
    profile = store.get_user_profile(user_id) or {}
    return profile.get("global_role") == "admin"


def _resolve_tenant(store: EnterpriseStore, user_id: str,
                    x_tenant_id: str | None,
                    allow_all: bool = False) -> str | None:
    """Resolve the tenant scope: member tenant, admin override, or all.

    Returns None only when an Admin explicitly asks for all orgs.
    """
    if x_tenant_id:
        if x_tenant_id not in store.tenants_for_user(user_id) and not _is_admin(
            store, user_id
        ):
            raise HTTPException(status_code=403, detail="Permission denied")
        return x_tenant_id
    if allow_all and _is_admin(store, user_id):
        return None
    raise HTTPException(status_code=400, detail="X-Tenant-Id header required")


def _get_job(job_id: str) -> dict[str, Any] | None:
    with _JOBS_LOCK:
        return _JOBS.get(job_id)


def _job_visible(job: dict[str, Any], store: EnterpriseStore,
                 user_id: str) -> bool:
    if _is_admin(store, user_id):
        return True
    return job.get("tenant_id") in store.tenants_for_user(user_id)


def _own_job_or_404(job_id: str, store: EnterpriseStore,
                    user_id: str) -> dict[str, Any]:
    job = _get_job(job_id)
    if job is None or not _job_visible(job, store, user_id):
        raise HTTPException(status_code=404, detail="Unknown job.")
    return job


def _run_console_job(job_id: str, config: AuditConfig, tenant_id: str,
                     mode: str, created_by: str) -> None:
    """Execute the audit, persist to the org, feed global wiring."""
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
        logger.info("Console Threat Lab job %s cancelled.", job_id)
        with _JOBS_LOCK:
            job = _JOBS.get(job_id)
            if job is not None:
                job["state"] = "cancelled"
        return
    except Exception as exc:
        logger.warning("Console Threat Lab job %s failed: %s", job_id, exc)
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
    try:
        OrgStore().save_threatlab_audit(
            tenant_id, job_id, mode, audit, created_by=created_by
        )
    except Exception as exc:  # persistence never fails the run
        logger.warning("Could not persist console audit %s: %s", job_id, exc)
    wiring.record_last_audit(audit)
    log_audit_safe("threatlab.audit_finished", "success", created_by,
                   details={"job_id": job_id, "tenant_id": tenant_id,
                            "mode": mode,
                            "score": audit.get("score")})


@router.post("/run", status_code=202)
def start_console_audit(
    body: ThreatLabRunRequest,
    background_tasks: BackgroundTasks,
    x_session_token: str | None = Header(default=None),
    x_tenant_id: str | None = Header(default=None),
) -> dict[str, Any]:
    """Start a quick/full/expanded audit for my org; return the job."""
    user_id, store = _caller(x_session_token)
    tenant_id = _resolve_tenant(store, user_id, x_tenant_id)
    assert tenant_id is not None
    mode = (body.mode or "").strip().lower()
    if mode not in ("quick", "full", "expanded"):
        raise HTTPException(
            status_code=400,
            detail="mode must be 'quick', 'full', or 'expanded'.",
        )
    job_id = f"tl-{uuid.uuid4().hex[:10]}"
    output_dir = str(RUNS_BASE_DIR / job_id)
    playbook_ids = list(QUICK_DEMO_PLAYBOOKS) if mode == "quick" else None
    use_expanded = mode == "expanded"
    try:  # approved learned playbooks run on top of the registry list
        from app.learning_engine import approved_learned_playbooks

        learned = approved_learned_playbooks(tenant_id)
    except Exception:
        learned = []
    try:
        config = build_audit_config(
            body.twin, body.impact or {}, output_dir, playbook_ids,
            use_expanded=use_expanded, extra_playbooks=learned,
        )
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if playbook_ids is not None:
        total = len(playbook_ids)
    elif use_expanded:
        total = len(load_expanded_registry())
    else:
        total = len(load_full_registry())
    total += len(learned)
    with _JOBS_LOCK:
        _JOBS[job_id] = {
            "job_id": job_id, "mode": mode, "total": total, "done": 0,
            "state": "queued", "error": "", "audit": None,
            "started_at": None, "cancel_requested": False,
            "tenant_id": tenant_id, "created_by": user_id,
        }
    background_tasks.add_task(
        _run_console_job, job_id, config, tenant_id, mode, user_id
    )
    logger.info("Console Threat Lab job %s started (%s, %d playbooks).",
                job_id, mode, total)
    log_audit_safe("threatlab.audit_started", "success", user_id,
                   details={"job_id": job_id, "tenant_id": tenant_id,
                            "mode": mode, "total": total})
    return {"job_id": job_id, "mode": mode, "total": total, "state": "queued",
            "tenant_id": tenant_id}


@router.get("/jobs/{job_id}")
def console_job_status(
    job_id: str,
    x_session_token: str | None = Header(default=None),
    x_tenant_id: str | None = Header(default=None),
) -> dict[str, Any]:
    """Return my org's job status (counts + ETA seconds)."""
    user_id, store = _caller(x_session_token)
    job = _own_job_or_404(job_id, store, user_id)
    eta: float | None = None
    started = job.get("started_at")
    done = int(job.get("done") or 0)
    total = int(job.get("total") or 0)
    if job["state"] == "running" and started and done > 0 and total > 0:
        elapsed = max(_time.time() - float(started), 0.001)
        eta = round(elapsed / done * max(total - done, 0), 1)
    return {"job_id": job_id, "state": job["state"], "mode": job["mode"],
            "total": total, "done": done, "error": job["error"],
            "eta_seconds": eta}


@router.delete("/jobs/{job_id}")
def cancel_console_job(
    job_id: str,
    x_session_token: str | None = Header(default=None),
    x_tenant_id: str | None = Header(default=None),
) -> dict[str, Any]:
    """Request cancellation of my org's job (idempotent flag)."""
    user_id, store = _caller(x_session_token)
    job = _own_job_or_404(job_id, store, user_id)
    if job["state"] in ("done", "error", "cancelled"):
        raise HTTPException(
            status_code=409, detail=f"Job already {job['state']}.")
    with _JOBS_LOCK:
        live = _JOBS.get(job_id)
        if live is not None:
            live["cancel_requested"] = True
    return {"job_id": job_id, "state": "cancelling"}


@router.get("/jobs/{job_id}/result")
def console_job_result(
    job_id: str,
    x_session_token: str | None = Header(default=None),
    x_tenant_id: str | None = Header(default=None),
) -> dict[str, Any]:
    """Return my org's full audit sections for a finished job."""
    user_id, store = _caller(x_session_token)
    job = _own_job_or_404(job_id, store, user_id)
    if job["state"] == "error":
        raise HTTPException(
            status_code=500, detail=f"Audit failed: {job['error']}")
    if job["state"] != "done" or job.get("audit") is None:
        raise HTTPException(status_code=409, detail="Audit still running.")
    full = summarize_audit_full(job["audit"])
    # Never leak server disk paths: expose download URLs instead.
    full["files"] = {
        "json": f"/api/threat-lab/jobs/{job_id}/download?file=json",
        "markdown": f"/api/threat-lab/jobs/{job_id}/download?file=md",
        "html": f"/api/threat-lab/jobs/{job_id}/download?file=html",
    }
    full["job_id"] = job_id
    full["mode"] = job["mode"]
    return full


@router.get("/jobs/{job_id}/download")
def download_console_file(
    job_id: str,
    file: str = "json",
    x_session_token: str | None = Header(default=None),
    x_tenant_id: str | None = Header(default=None),
) -> Response:
    """Download my org's audit report file (json/md/html)."""
    user_id, store = _caller(x_session_token)
    job = _own_job_or_404(job_id, store, user_id)
    if job["state"] != "done" or job.get("audit") is None:
        raise HTTPException(status_code=404, detail="Unknown job.")
    name = (file or "").strip().lower()
    mapping = {
        "json": ("audit_report.json", "application/json"),
        "md": ("audit_report.md", "text/markdown"),
        "html": ("audit_report.html", "text/html"),
    }
    if name not in mapping:
        raise HTTPException(
            status_code=400, detail="file must be json, md, or html.")
    filename, media_type = mapping[name]
    files = (job["audit"] or {}).get("output_files", {}) or {}
    key = {"json": "json", "md": "markdown", "html": "html"}[name]
    path = Path(str(files.get(key, "")))
    if not path.is_file():
        raise HTTPException(status_code=404, detail="File not found.")
    return Response(
        content=path.read_bytes(), media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/audits")
def list_console_audits(
    tenant_id: str | None = None,
    all_orgs: bool = False,
    x_session_token: str | None = Header(default=None),
    x_tenant_id: str | None = Header(default=None),
) -> dict[str, Any]:
    """List Threat Lab audits: own org, or all orgs (Admin only).

    Clients pass their org via header (or query when member);
    Admins pass ``all_orgs=true`` or any tenant id for the selector.
    """
    user_id, store = _caller(x_session_token)
    if all_orgs:
        if not _is_admin(store, user_id):
            raise HTTPException(status_code=403, detail="Admins only")
        audits = OrgStore().list_threatlab_audits(None)
        return {"audits": audits, "total": len(audits), "scope": "all"}
    wanted = tenant_id or x_tenant_id
    scope = _resolve_tenant(store, user_id, wanted)
    assert scope is not None
    audits = OrgStore().list_threatlab_audits(scope)
    return {"audits": audits, "total": len(audits), "scope": scope}


__all__ = ["router"]
