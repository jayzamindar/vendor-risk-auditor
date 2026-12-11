"""Pydantic v2 remediation, execution payload, and signed AuditPlan contracts."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from vendor_risk_auditor.models.telemetry import (
    ActionType,
    CitationSpan,
    validate_safe_identifier,
)

RiskScore = Literal[1, 2, 3, 4, 5]

QuarantineReason = Literal[
    "INVALID_ACTION_ENUM_TYPE",
    "MISSING_MANDATORY_ROLLBACK",
    "PROMPT_INJECTION_DETECTED",
    "UNGROUNDED_CITATION",
    "HOSTILE_OR_MALFORMED_DOCUMENT",
    "LEDGER_INTEGRITY_VIOLATION",
    "POLICY_RISK_FLOOR_EXCEEDED",
]

MAX_PLAN_TTL_SECONDS = 300


class RollbackSnapshot(BaseModel):
    """Deterministic pre-revocation or pre-restriction rollback snapshot."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    snapshot_id: str = Field(min_length=3, max_length=128)
    vendor_id: str = Field(min_length=3, max_length=64)
    tenant_id: str = Field(min_length=3, max_length=64)
    previous_state: str = Field(min_length=1)
    restore_command: str = Field(min_length=1)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("vendor_id", "tenant_id")
    @classmethod
    def _validate_ids(cls, value: str) -> str:
        return validate_safe_identifier(value)


class ExecutionPayload(BaseModel):
    """Deterministic execution payload synthesized by GuardrailEngine."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    iam_policy: dict[str, Any]
    dlp_boundary: dict[str, Any]
    rollback: RollbackSnapshot | None = None
    dry_run: bool = False


class RemediationAction(BaseModel):
    """Proposed or validated remediation action produced by reasoner/heuristics."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    action_type: ActionType
    risk_score: RiskScore
    vendor_id: str = Field(min_length=3, max_length=64)
    tenant_id: str = Field(min_length=3, max_length=64)
    rationale: str = Field(min_length=1)
    mitigations: tuple[str, ...] = ()
    citations: tuple[CitationSpan, ...] = ()

    @field_validator("vendor_id", "tenant_id")
    @classmethod
    def _validate_ids(cls, value: str) -> str:
        return validate_safe_identifier(value)


class AuditPlan(BaseModel):
    """Cryptographically sealed TPRM audit remediation plan with anti-replay TTL."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    plan_id: str = Field(min_length=8, max_length=128)
    tenant_id: str = Field(min_length=3, max_length=64)
    vendor_id: str = Field(min_length=3, max_length=64)
    requester_id: str = Field(min_length=3, max_length=64)
    action_type: ActionType
    risk_score: RiskScore
    quarantined: bool = False
    quarantine_reason: str | None = None
    rationale: str = Field(min_length=1)
    mitigations: tuple[str, ...] = ()
    execution_payload: dict[str, Any] = Field(default_factory=dict)
    citations: tuple[CitationSpan, ...] = ()
    engine_source: Literal["primary", "secondary", "tertiary"] = "tertiary"
    issued_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    expires_at: datetime
    plan_digest: str = ""
    plan_signature: str = ""

    @field_validator("tenant_id", "vendor_id", "requester_id")
    @classmethod
    def _validate_ids(cls, value: str) -> str:
        return validate_safe_identifier(value)

    @model_validator(mode="after")
    def _validate_ttl_and_timezone(self) -> AuditPlan:
        if self.issued_at.tzinfo is None or self.expires_at.tzinfo is None:
            raise ValueError("issued_at and expires_at must be timezone-aware UTC datetimes.")
        ttl_seconds = (self.expires_at - self.issued_at).total_seconds()
        if ttl_seconds <= 0:
            raise ValueError("expires_at must be strictly after issued_at.")
        if ttl_seconds > MAX_PLAN_TTL_SECONDS:
            raise ValueError(
                f"Plan TTL {ttl_seconds:.1f}s exceeds maximum allowed {MAX_PLAN_TTL_SECONDS}s."
            )
        return self
