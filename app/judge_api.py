"""Judge + evidence API (moved verbatim from app.main).

Phase 0 router split: route paths, response shapes, and auth are
identical to the original ``@app`` handlers. Guard comes from the
single home :mod:`app.auth`. Judge engine modules are untouched.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Path
from pydantic import BaseModel, Field

from app.auth import require_api_key
from app.judge.evidence import get_evidence
from app.judge.judge import judge_attack

router = APIRouter(tags=["judge"])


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


@router.post(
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


@router.get(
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
