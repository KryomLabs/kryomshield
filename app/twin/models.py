"""Digital Twin domain models (Phase 5.1/5.2/5.4).

Pydantic models, tenant-owned, with safe-metadata rules: raw system
prompts, API keys, passwords and tokens are rejected, never stored.
Only fingerprints (sha256 hex) and secret *references* are allowed.
"""
from __future__ import annotations

import re
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, field_validator, model_validator

_FINGERPRINT_RE = re.compile(r"^[a-f0-9]{64}$")
_FORBIDDEN_KEYS = ("api_key", "apikey", "password", "secret_value",
                  "raw_prompt", "system_prompt_text", "access_token",
                  "private_key", "credential_value")


def _now() -> datetime:
    return datetime.now(UTC)


def reject_secret_keys(value: Any, _path: str = "") -> Any:
    """Recursively reject raw-secret keys in untrusted metadata."""
    if isinstance(value, dict):
        for key, item in value.items():
            lowered = str(key).lower().replace("-", "_")
            if lowered in _FORBIDDEN_KEYS or lowered.endswith("_api_key"):
                raise ValueError(f"raw secret field not allowed: {key}")
            reject_secret_keys(item)
    elif isinstance(value, list):
        for item in value:
            reject_secret_keys(item)
    return value


class AssetKind(str, Enum):
    ORGANIZATION = "organization"
    TENANT = "tenant"
    ENVIRONMENT = "environment"
    ASSET = "asset"
    AI_AGENT = "ai_agent"
    AI_MODEL = "ai_model"
    LLM_ENDPOINT = "llm_endpoint"
    RAG_PIPELINE = "rag_pipeline"
    VECTOR_DATABASE = "vector_database"
    MCP_SERVER = "mcp_server"
    MCP_TOOL = "mcp_tool"
    API_ENDPOINT = "api_endpoint"
    IDENTITY = "identity"
    PERMISSION = "permission"
    SECRET_REFERENCE = "secret_reference"
    DATA_SOURCE = "data_source"
    TRUST_BOUNDARY = "trust_boundary"
    DEPENDENCY = "dependency"


class AssetStatus(str, Enum):
    ACTIVE = "active"
    INACTIVE = "inactive"
    DEPRECATED = "deprecated"
    DELETED = "deleted"  # soft-delete tombstone only


class VerificationStatus(str, Enum):
    VERIFIED = "verified"
    UNVERIFIED = "unverified"
    FIXTURE = "fixture"
    SIMULATED = "simulated"


class RelationshipType(str, Enum):
    CALLS = "CALLS"
    USES_MODEL = "USES_MODEL"
    HAS_ACCESS_TO = "HAS_ACCESS_TO"
    CONNECTS_TO = "CONNECTS_TO"
    RETRIEVES_FROM = "RETRIEVES_FROM"
    EXPOSES = "EXPOSES"
    TRUSTS = "TRUSTS"
    DEPENDS_ON = "DEPENDS_ON"
    AUTHENTICATES_WITH = "AUTHENTICATES_WITH"
    CAN_INVOKE = "CAN_INVOKE"


class PathClassification(str, Enum):
    OBSERVED = "observed"
    INFERRED = "inferred"
    SIMULATED = "simulated"
    CONFIRMED = "confirmed"  # only with linked verified evidence


class TwinAsset(BaseModel):
    """One tenant-owned twin asset (all Phase 5.1 entities)."""
    asset_id: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(min_length=1, max_length=64)
    kind: AssetKind
    name: str = Field(min_length=1, max_length=200)
    environment: str = Field(default="default", max_length=64)
    status: AssetStatus = AssetStatus.ACTIVE
    owner: str = Field(default="", max_length=200)
    provenance: str = Field(default="manual", max_length=64,
                            description="manual|import|fixture|integration")
    source_attribution: str = Field(default="", max_length=200)
    confidence: float = Field(default=0.5, ge=0, le=1)
    verification_status: VerificationStatus = VerificationStatus.UNVERIFIED
    data_classification: str = Field(default="internal", max_length=32)
    criticality: int = Field(default=3, ge=1, le=5)
    business_value: float | None = Field(
        default=None, ge=0,
        description="Customer-provided only; never invented.")
    metadata: dict[str, Any] = Field(default_factory=dict)
    version: int = Field(default=1, ge=1)
    discovered_at: datetime = Field(default_factory=_now)
    last_seen_at: datetime = Field(default_factory=_now)
    last_verified_at: datetime | None = None

    @field_validator("metadata")
    @classmethod
    def _no_secrets(cls, value: dict[str, Any]) -> dict[str, Any]:
        return reject_secret_keys(value)


class AgentRecord(TwinAsset):
    """Normalized AI agent inventory entry (Phase 5.2)."""
    kind: AssetKind = AssetKind.AI_AGENT
    framework: str = Field(default="unknown", max_length=64)
    model_provider: str = Field(default="", max_length=64)
    model_identifier: str = Field(default="", max_length=128)
    system_prompt_fingerprint: str | None = Field(
        default=None, description="sha256 hex only; raw prompt forbidden")
    tools: list[str] = Field(default_factory=list)
    permissions: list[str] = Field(default_factory=list)
    memory_config: dict[str, Any] = Field(default_factory=dict)
    rag_connections: list[str] = Field(default_factory=list)
    mcp_connections: list[str] = Field(default_factory=list)
    api_dependencies: list[str] = Field(default_factory=list)
    auth_method: str = Field(default="unknown", max_length=64)
    network_exposure: str = Field(default="internal", max_length=32)

    @field_validator("system_prompt_fingerprint")
    @classmethod
    def _fp(cls, value: str | None) -> str | None:
        if value is not None and not _FINGERPRINT_RE.match(value):
            raise ValueError("system_prompt_fingerprint must be sha256 hex")
        return value

    @field_validator("memory_config")
    @classmethod
    def _mem(cls, value: dict[str, Any]) -> dict[str, Any]:
        return reject_secret_keys(value)


class Relationship(BaseModel):
    relationship_id: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(min_length=1, max_length=64)
    source_id: str = Field(min_length=1, max_length=128)
    target_id: str = Field(min_length=1, max_length=128)
    rel_type: RelationshipType
    provenance: str = Field(default="manual", max_length=64)
    discovery_source: str = Field(default="", max_length=200)
    confidence: float = Field(default=0.5, ge=0, le=1)
    verification_status: VerificationStatus = VerificationStatus.UNVERIFIED
    permissions: list[str] = Field(default_factory=list)
    crosses_trust_boundary: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)
    version: int = Field(default=1, ge=1)
    discovered_at: datetime = Field(default_factory=_now)
    last_seen_at: datetime = Field(default_factory=_now)

    @model_validator(mode="after")
    def _no_self_loop(self) -> "Relationship":
        if self.source_id == self.target_id:
            raise ValueError("self-loop relationships are not allowed")
        return self

    @field_validator("metadata")
    @classmethod
    def _no_secrets(cls, value: dict[str, Any]) -> dict[str, Any]:
        return reject_secret_keys(value)


class FindingRecord(BaseModel):
    finding_id: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(min_length=1, max_length=64)
    title: str = Field(min_length=1, max_length=300)
    asset_refs: list[str] = Field(default_factory=list)
    discovery_source: str = ""
    severity: str = Field(default="medium", max_length=16)
    risk_score: float = Field(default=0.0, ge=0, le=100)
    confidence: float = Field(default=0.5, ge=0, le=1)
    evidence_refs: list[str] = Field(default_factory=list)
    attack_path_ref: str | None = None
    simulation_ref: str | None = None
    remediation: str = ""
    verification_status: VerificationStatus = VerificationStatus.UNVERIFIED
    created_at: datetime = Field(default_factory=_now)
    history: list[dict[str, Any]] = Field(default_factory=list)


class AttackPath(BaseModel):
    path_id: str
    tenant_id: str
    entry_point: str
    nodes: list[str]
    target: str
    required_permissions: list[str] = Field(default_factory=list)
    trust_boundary_crossings: int = 0
    sensitive_data_exposure: list[str] = Field(default_factory=list)
    classification: PathClassification = PathClassification.INFERRED
    evidence_refs: list[str] = Field(default_factory=list)
    confidence: float = Field(default=0.5, ge=0, le=1)
    severity: str = "medium"
    risk_score: float = Field(default=0.0, ge=0, le=100)
    explanation: str = ""


class BlastRadiusInput(BaseModel):
    """Customer-supplied impact inputs; nothing is invented."""
    compromised_asset_id: str
    scenario: str = Field(
        default="compromised_agent",
        description="compromised_agent|compromised_mcp_tool|"
                    "rag_poisoning|excessive_permissions|compromised_identity")
    downtime_hours: float | None = Field(default=None, ge=0)
    downtime_cost_per_hour: float | None = Field(default=None, ge=0)
    recovery_cost: float | None = Field(default=None, ge=0)
    currency: str = Field(default="USD", max_length=8)


class SimulationRecord(BaseModel):
    simulation_id: str
    tenant_id: str
    environment: str = "default"
    scenario: str
    target_allowlist: list[str] = Field(default_factory=list)
    authorized_by: str = ""
    status: str = "planned"  # planned|running|completed|blocked|killed
    mode: str = "simulation"  # always twin-only in Phase 5
    kill_switch_engaged: bool = False
    evidence_refs: list[str] = Field(default_factory=list)
    result: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=_now)


__all__ = [
    "AgentRecord", "AssetKind", "AssetStatus", "AttackPath",
    "BlastRadiusInput", "FindingRecord", "PathClassification",
    "Relationship", "RelationshipType", "SimulationRecord", "TwinAsset",
    "VerificationStatus", "reject_secret_keys",
]
