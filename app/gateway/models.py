"""Pydantic models for the Shield Gateway Firewall API."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

GatewayDecision = Literal["allow", "block", "require_approval"]


class GatewayCheckRequest(BaseModel):
    """Per-tool-call firewall check request.

    Identity fields are optional at the schema level so the handler
    can answer a clear 400 (rather than 422) when one is missing or
    blank.
    """

    agent_id: str | None = Field(default=None, max_length=128)
    session_id: str | None = Field(default=None, max_length=128)
    user_id: str | None = Field(default=None, max_length=128)
    tool_call: str | None = Field(default=None, max_length=128)
    args: dict[str, Any] = Field(default_factory=dict)
    policy_pack: str = Field(default="default", max_length=64)


class GatewayCheckResponse(BaseModel):
    """Firewall verdict for one tool call."""

    decision: GatewayDecision
    reason: str
    policy_id: str | None
    risk_score: float
    latency_ms: float
    trace_id: str
    requires_approval: bool


class ApprovalRequest(BaseModel):
    """Human verdict on a pending tool call."""

    approved: bool = Field(description="True to allow, False to block.")
    approver_id: str | None = Field(default=None, max_length=128)
    reason: str = Field(default="", max_length=500)


class GatewayLogSummary(BaseModel):
    """Compact decision entry for the logs listing."""

    trace_id: str
    agent_id: str
    session_id: str
    tool_call: str
    decision: GatewayDecision
    policy_id: str | None
    risk_score: float
    latency_ms: float
    created_at: str
    approval_status: str


class GatewayLogListResponse(BaseModel):
    """Paginated decision listing."""

    decisions: list[GatewayLogSummary]
    total: int
    limit: int
    offset: int


class GatewayLogDetail(BaseModel):
    """Full detail of one decision with redacted args."""

    trace_id: str
    agent_id: str
    session_id: str
    user_id: str
    tool_call: str
    args: dict[str, Any]
    decision: GatewayDecision
    policy_id: str | None
    reason: str
    risk_score: float
    latency_ms: float
    created_at: str
    approver_id: str | None
    approval_status: str
    approval_reason: str | None
    decided_at: str | None
