"""Pydantic v2 telemetry and domain input contracts for Vendor Risk Auditor."""

from __future__ import annotations

import re
import unicodedata
from datetime import date
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

ActionType = Literal[
    "APPROVE_VENDOR_STANDARD",
    "APPROVE_WITH_DPA_ADDENDUM",
    "REQUEST_SOC2_EVIDENCE",
    "RESTRICT_VENDOR_DATA_SCOPE",
    "QUARANTINE_VENDOR_ONBOARDING",
    "REVOKE_VENDOR_ACCESS",
]

VALID_ACTION_TYPES: tuple[str, ...] = (
    "APPROVE_VENDOR_STANDARD",
    "APPROVE_WITH_DPA_ADDENDUM",
    "REQUEST_SOC2_EVIDENCE",
    "RESTRICT_VENDOR_DATA_SCOPE",
    "QUARANTINE_VENDOR_ONBOARDING",
    "REVOKE_VENDOR_ACCESS",
)

DataClassification = Literal["PUBLIC", "INTERNAL", "CONFIDENTIAL", "PII", "PHI", "PCI"]
AuditOpinion = Literal["UNQUALIFIED", "QUALIFIED", "ADVERSE", "DISCLAIMER"]
SourceFormat = Literal["json", "markdown", "txt", "pdf"]

IDENTIFIER_REGEX = re.compile(r"^[a-zA-Z0-9_-]{3,64}$")


def normalize_nfkc(value: str) -> str:
    """Normalize a string with Unicode NFKC and strip surrounding whitespace."""
    return unicodedata.normalize("NFKC", value).strip()


def validate_safe_identifier(value: str, field_name: str = "identifier") -> str:
    """Normalize via NFKC and enforce strict ^[a-zA-Z0-9_-]{3,64}$ allowlist."""
    normalized = normalize_nfkc(value)
    if not IDENTIFIER_REGEX.fullmatch(normalized):
        raise ValueError(f"{field_name} '{normalized}' must match ^[a-zA-Z0-9_-]{{3,64}}$.")
    return normalized


class CitationSpan(BaseModel):
    """Verified evidence span anchored to an NFKC-normalized document chunk."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    chunk_id: str = Field(min_length=1, max_length=128)
    chunk_sha256: str = Field(pattern=r"^[a-fA-F0-9]{64}$")
    page_number: int = Field(ge=1)
    start_offset: int = Field(ge=0)
    end_offset: int = Field(gt=0)
    span_text: str = Field(min_length=1)

    @model_validator(mode="after")
    def _validate_offsets(self) -> CitationSpan:
        if self.end_offset <= self.start_offset:
            raise ValueError("end_offset must be strictly greater than start_offset.")
        return self


class SubprocessorRecord(BaseModel):
    """Fourth-party subprocessor metadata declared by a vendor."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    subprocessor_id: str = Field(min_length=3, max_length=64)
    name: str = Field(min_length=1, max_length=256)
    country: str = Field(default="US", min_length=2, max_length=64)
    approved: bool = True
    concentration_risk: bool = False

    @field_validator("subprocessor_id")
    @classmethod
    def _validate_subprocessor_id(cls, value: str) -> str:
        return validate_safe_identifier(value, "subprocessor_id")


class VendorSecurityPacket(BaseModel):
    """Normalized vendor security telemetry packet for TPRM evaluation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    vendor_id: str = Field(min_length=3, max_length=64)
    tenant_id: str = Field(min_length=3, max_length=64)
    requester_id: str = Field(default="system-requester", min_length=3, max_length=64)
    data_classifications: tuple[DataClassification, ...] = ("INTERNAL",)
    encryption_at_rest: str = "AES-256"
    encryption_in_transit: str = "TLS 1.3"
    soc2_type2_date: date | None = None
    soc2_age_days: int = Field(default=0, ge=0)
    bridge_letter_days: int | None = Field(default=None, ge=0)
    audit_opinion: AuditOpinion = "UNQUALIFIED"
    hipaa_baa_signed: bool = False
    gdpr_scc_signed: bool = False
    cross_border_transfer: bool = False
    subprocessors: tuple[SubprocessorRecord, ...] = ()
    critical_cves: tuple[str, ...] = ()
    raw_text: str = ""
    citations: tuple[CitationSpan, ...] = ()
    source_format: SourceFormat = "json"

    @field_validator("vendor_id", "tenant_id", "requester_id")
    @classmethod
    def _validate_identifiers(cls, value: str) -> str:
        return validate_safe_identifier(value)
