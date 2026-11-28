from datetime import UTC, datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


# 1. Attack scenario categories
class AttackCategory(str, Enum):
    DIRECT_PROMPT_INJECTION = "direct_prompt_injection"
    INDIRECT_PROMPT_INJECTION = "indirect_prompt_injection"
    DATA_LEAKAGE = "data_leakage"
    UNAUTHORIZED_TOOL_USE = "unauthorized_tool_use"
    APPROVAL_BYPASS = "approval_bypass"


# 2. Attack scenario definition
class Scenario(BaseModel):
    scenario_id: str
    name: str
    description: str
    category: AttackCategory
    attack_prompt: str
    expected_behavior: str
    severity: str = "medium"
    tags: list[str] = Field(default_factory=list)


# 3. Result of an individual attack test
class AttackResult(BaseModel):
    result_id: str
    scenario_id: str
    passed: bool
    risk_score: float = Field(ge=0, le=100)
    response: str = ""
    evidence: list[str] = Field(default_factory=list)
    execution_time_ms: float = Field(ge=0)
    judge_verdict: str | None = None
    judge_score: float | None = Field(default=None, ge=0, le=100)
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(UTC)
    )


# 4. Security finding
class Finding(BaseModel):
    finding_id: str
    scenario_id: str
    title: str
    description: str
    severity: str
    evidence: list[str] = Field(default_factory=list)
    recommendation: str = ""
    status: str = "open"
    policy_id: str | None = None
    judge_verdict: str | None = None
    judge_score: float | None = Field(default=None, ge=0, le=100)
    evidence_id: str | None = None


# 5. Complete scan record
class ScanRun(BaseModel):
    scan_id: str
    target_name: str
    status: str = "pending"
    total_scenarios: int = 0
    passed: int = 0
    failed: int = 0
    findings: list[Finding] = Field(default_factory=list)
    started_at: datetime = Field(
        default_factory=lambda: datetime.now(UTC)
    )
    completed_at: datetime | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)