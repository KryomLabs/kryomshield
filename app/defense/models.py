"""Defense domain models (Phase 6.1-6.9). Tenant-owned, secret-free."""
from __future__ import annotations

from datetime import UTC, datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, field_validator

from app.twin.models import reject_secret_keys


def _now() -> datetime:
    return datetime.now(UTC)


class EventKind(str, Enum):
    AGENT_IDENTITY_CHANGE = "agent_identity_change"
    TOOL_INVOCATION = "tool_invocation"
    PRIVILEGE_CHANGE = "privilege_change"
    NEW_MCP_TOOL = "new_mcp_tool"
    NETWORK_DESTINATION = "network_destination"
    RAG_ACCESS = "rag_access"
    SENSITIVE_DATA_ACCESS = "sensitive_data_access"
    MODEL_CONFIG_CHANGE = "model_config_change"
    CREDENTIAL_EVENT = "credential_event"
    POLICY_VIOLATION = "policy_violation"
    AGENT_TO_AGENT = "agent_to_agent"
    GATEWAY_DECISION = "gateway_decision"


class GatewayDecision(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    MONITOR = "MONITOR"
    QUARANTINE = "QUARANTINE"


class DefenseEvent(BaseModel):
    """Normalized defense event (6.1/6.3). Raw secrets rejected."""
    event_id: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(min_length=1, max_length=64)
    source: str = Field(min_length=1, max_length=64,
                        description="connector kind that produced it")
    external_id: str = Field(default="", max_length=128,
                             description="source id for dedupe/replay guard")
    kind: EventKind
    asset_id: str = Field(default="", max_length=128)
    actor: str = Field(default="", max_length=200)
    severity: str = Field(default="medium", max_length=16)
    confidence: float = Field(default=0.5, ge=0, le=1)
    observed: bool = Field(default=True,
                           description="True=observed fact, False=inferred/simulated")
    payload: dict[str, Any] = Field(default_factory=dict)
    occurred_at: datetime = Field(default_factory=_now)

    @field_validator("payload")
    @classmethod
    def _no_secrets(cls, v: dict[str, Any]) -> dict[str, Any]:
        return reject_secret_keys(v)


class ConnectorConfig(BaseModel):
    connector_id: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(min_length=1, max_length=64)
    kind: str = Field(min_length=1, max_length=64)
    credential_ref: str = Field(
        default="", max_length=200,
        description="Reference (vault/key id) only; never a raw secret")
    scopes: list[str] = Field(default_factory=lambda: ["read"])
    enabled: bool = False
    authorized_by: str = ""

    @field_validator("credential_ref")
    @classmethod
    def _ref_only(cls, v: str) -> str:
        lowered = v.lower()
        if any(s in lowered for s in ("sk-", "bearer ", "password=", "-----begin")):
            raise ValueError("credential_ref must be a reference, not a secret")
        return v


class IncidentRecord(BaseModel):
    incident_id: str
    tenant_id: str
    title: str
    status: str = "detected"  # detected|triaged|investigating|contained|responded|verified|closed
    severity: str = "medium"
    affected_assets: list[str] = Field(default_factory=list)
    detection_source: str = ""
    evidence_refs: list[str] = Field(default_factory=list)
    attack_path_ref: str | None = None
    business_impact: dict[str, Any] = Field(default_factory=dict)
    owner: str = ""
    timeline: list[dict[str, Any]] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=_now)


class ApprovalRecord(BaseModel):
    approval_id: str
    tenant_id: str
    action_id: str
    requested_by: str
    approver: str | None = None
    status: str = "pending"  # pending|approved|rejected|expired
    reason: str = ""
    expires_at: datetime
    created_at: datetime = Field(default_factory=_now)


class RemediationAction(BaseModel):
    action_id: str
    tenant_id: str
    incident_id: str = ""
    kind: str  # disable_agent|revoke_tool_permission|disable_integration|apply_policy_restriction|request_credential_rotation|create_ticket|recommend_restriction
    target_id: str
    scope: str = ""
    high_impact: bool = False
    status: str = "planned"  # planned|awaiting_approval|approved|executing|executed|verified|rolled_back|failed|cancelled
    authorized_by: str = ""
    prior_state: dict[str, Any] = Field(default_factory=dict)
    result: dict[str, Any] = Field(default_factory=dict)
    verification: dict[str, Any] = Field(default_factory=dict)
    rollback_plan: str = ""
    created_at: datetime = Field(default_factory=_now)


__all__ = ["ApprovalRecord", "ConnectorConfig", "DefenseEvent",
           "EventKind", "GatewayDecision", "IncidentRecord",
           "RemediationAction"]
