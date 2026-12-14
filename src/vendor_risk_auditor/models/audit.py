"""Pydantic v2 audit ledger, HITL checkpoint, and principal contracts."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from vendor_risk_auditor.models.telemetry import validate_safe_identifier

LedgerEventType = Literal[
    "PLAN_CREATED",
    "CHECKPOINT_PAUSED",
    "APPROVED",
    "REJECTED",
    "EXPIRED",
    "QUARANTINED",
    "CAS_CONFLICT",
    "POLICY_INVALIDATED",
]

PrincipalRole = Literal["requester", "reviewer", "admin"]


class PrincipalRecord(BaseModel):
    """Authenticated API principal mapped server-side from X-Principal-Key."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    principal_id: str = Field(min_length=3, max_length=64)
    tenant_id: str = Field(min_length=3, max_length=64)
    roles: tuple[PrincipalRole, ...] = ("requester",)
    key_hash: str = Field(pattern=r"^[a-fA-F0-9]{64}$")
    created_at_ms: int = Field(ge=0)
    revoked_at_ms: int | None = None
    expires_at_ms: int | None = None

    @field_validator("principal_id", "tenant_id")
    @classmethod
    def _validate_ids(cls, value: str) -> str:
        return validate_safe_identifier(value)


class HITLCheckpoint(BaseModel):
    """Immutable HITL approval checkpoint persisted in SQLite WAL."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    checkpoint_id: str = Field(min_length=8, max_length=128)
    plan_id: str = Field(min_length=8, max_length=128)
    tenant_id: str = Field(min_length=3, max_length=64)
    requester_id: str = Field(min_length=3, max_length=64)
    reviewer_id: str = Field(min_length=3, max_length=64)
    policy_version_hash: str = Field(pattern=r"^[a-fA-F0-9]{64}$")
    approval_token_hash: str = Field(pattern=r"^[a-fA-F0-9]{64}$")
    checkpoint_signature: str = Field(min_length=1)
    expires_at_ms: int = Field(gt=0)
    consumed_at_ms: int | None = None

    @field_validator("tenant_id", "requester_id", "reviewer_id")
    @classmethod
    def _validate_ids(cls, value: str) -> str:
        return validate_safe_identifier(value)


class DecisionLedgerEntry(BaseModel):
    """Append-only hash-chained and HMAC-sealed decision ledger row."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    seq: int = Field(ge=1)
    tenant_id: str = Field(min_length=3, max_length=64)
    principal_id: str = Field(min_length=3, max_length=64)
    event_type: LedgerEventType
    plan_id: str = Field(min_length=8, max_length=128)
    plan_digest: str = Field(pattern=r"^[a-fA-F0-9]{64}$")
    policy_version_hash: str = Field(pattern=r"^[a-fA-F0-9]{64}$")
    payload_json: str = Field(min_length=2)
    prev_hash: str = Field(pattern=r"^[a-fA-F0-9]{64}$")
    entry_hash: str = Field(pattern=r"^[a-fA-F0-9]{64}$")
    entry_hmac: str = Field(min_length=1)
    created_at_ms: int = Field(ge=0)

    @field_validator("tenant_id", "principal_id")
    @classmethod
    def _validate_ids(cls, value: str) -> str:
        return validate_safe_identifier(value)
