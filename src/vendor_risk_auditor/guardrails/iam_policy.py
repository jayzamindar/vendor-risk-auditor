"""Deterministic least-privilege IAM policy and DLP boundary synthesis."""

from __future__ import annotations

from typing import Any

from vendor_risk_auditor.models.telemetry import (
    VALID_ACTION_TYPES,
    ActionType,
    validate_safe_identifier,
)

_ACTION_IAM_PRIVILEGES: dict[ActionType, tuple[str, ...]] = {
    "APPROVE_VENDOR_STANDARD": ("tprm:vendor:read", "tprm:artifact:read"),
    "APPROVE_WITH_DPA_ADDENDUM": ("tprm:vendor:read", "tprm:dpa:attach"),
    "REQUEST_SOC2_EVIDENCE": ("tprm:evidence:request",),
    "RESTRICT_VENDOR_DATA_SCOPE": ("tprm:dlp:restrict", "tprm:vendor:scope_update"),
    "QUARANTINE_VENDOR_ONBOARDING": ("tprm:vendor:quarantine",),
    "REVOKE_VENDOR_ACCESS": ("tprm:vendor:revoke_sessions", "tprm:vendor:disable_role"),
}

_ACTION_DLP_MODES: dict[ActionType, str] = {
    "APPROVE_VENDOR_STANDARD": "standard_monitored",
    "APPROVE_WITH_DPA_ADDENDUM": "dpa_enforced_tokenized",
    "REQUEST_SOC2_EVIDENCE": "read_only_sandbox",
    "RESTRICT_VENDOR_DATA_SCOPE": "restricted_no_pii_phi",
    "QUARANTINE_VENDOR_ONBOARDING": "quarantined_zero_egress",
    "REVOKE_VENDOR_ACCESS": "revoked_blocked",
}


def _assert_no_wildcards(value: Any) -> None:
    """Recursively ensure no wildcard '*' appears in generated policies."""
    if isinstance(value, str):
        if "*" in value:
            raise ValueError(f"Wildcard '*' is strictly forbidden in policy value: {value!r}")
    elif isinstance(value, dict):
        for k, v in value.items():
            _assert_no_wildcards(k)
            _assert_no_wildcards(v)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _assert_no_wildcards(item)


def synthesize_iam_policy(
    vendor_id: str,
    tenant_id: str,
    action_type: str,
) -> dict[str, Any]:
    """Synthesize a deterministic least-privilege IAM policy with zero wildcards."""
    safe_vendor = validate_safe_identifier(vendor_id, "vendor_id")
    safe_tenant = validate_safe_identifier(tenant_id, "tenant_id")
    if action_type not in VALID_ACTION_TYPES:
        raise ValueError(f"Invalid action_type for IAM synthesis: {action_type!r}")

    typed_action: ActionType = action_type  # type: ignore[assignment]
    actions = list(_ACTION_IAM_PRIVILEGES[typed_action])
    resource_arn = f"urn:tprm:{safe_tenant}:vendor/{safe_vendor}"

    policy: dict[str, Any] = {
        "Version": "2026-01-01",
        "Statement": [
            {
                "Sid": f"TPRM_{typed_action}",
                "Effect": "Allow",
                "Action": actions,
                "Resource": [resource_arn],
                "Condition": {
                    "StringEquals": {
                        "tprm:TenantId": safe_tenant,
                        "tprm:VendorId": safe_vendor,
                    }
                },
            }
        ],
    }
    _assert_no_wildcards(policy)
    return policy


def synthesize_dlp_boundary(
    vendor_id: str,
    tenant_id: str,
    action_type: str,
) -> dict[str, Any]:
    """Synthesize a deterministic DLP data-scope boundary with zero wildcards."""
    safe_vendor = validate_safe_identifier(vendor_id, "vendor_id")
    safe_tenant = validate_safe_identifier(tenant_id, "tenant_id")
    if action_type not in VALID_ACTION_TYPES:
        raise ValueError(f"Invalid action_type for DLP synthesis: {action_type!r}")

    typed_action: ActionType = action_type  # type: ignore[assignment]
    boundary: dict[str, Any] = {
        "tenant_id": safe_tenant,
        "vendor_id": safe_vendor,
        "enforcement_mode": _ACTION_DLP_MODES[typed_action],
        "allowed_classifications": (
            ["PUBLIC", "INTERNAL"]
            if typed_action in ("APPROVE_VENDOR_STANDARD", "APPROVE_WITH_DPA_ADDENDUM")
            else ["PUBLIC"]
        ),
        "block_unencrypted_egress": True,
    }
    _assert_no_wildcards(boundary)
    return boundary
