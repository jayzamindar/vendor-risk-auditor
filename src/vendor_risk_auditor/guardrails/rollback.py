"""Deterministic pre-revocation and pre-restriction rollback snapshot synthesis."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from vendor_risk_auditor.models.remediation import RollbackSnapshot
from vendor_risk_auditor.models.telemetry import (
    VALID_ACTION_TYPES,
    validate_safe_identifier,
)

ROLLBACK_REQUIRED_ACTIONS = frozenset(
    {
        "RESTRICT_VENDOR_DATA_SCOPE",
        "REVOKE_VENDOR_ACCESS",
        "QUARANTINE_VENDOR_ONBOARDING",
    }
)


def synthesize_rollback_snapshot(
    vendor_id: str,
    tenant_id: str,
    action_type: str,
) -> RollbackSnapshot | None:
    """Create a deterministic pre-execution rollback snapshot for high-impact actions."""
    safe_vendor = validate_safe_identifier(vendor_id, "vendor_id")
    safe_tenant = validate_safe_identifier(tenant_id, "tenant_id")
    if action_type not in VALID_ACTION_TYPES:
        raise ValueError(f"Invalid action_type for rollback synthesis: {action_type!r}")

    if action_type not in ROLLBACK_REQUIRED_ACTIONS:
        return None

    return RollbackSnapshot(
        snapshot_id=f"rb-{uuid.uuid4().hex[:16]}",
        vendor_id=safe_vendor,
        tenant_id=safe_tenant,
        previous_state=f"tenant={safe_tenant};vendor={safe_vendor};status=active",
        restore_command=(
            f"vendor-risk-auditor restore --tenant {safe_tenant} "
            f"--vendor {safe_vendor} --from-action {action_type}"
        ),
        created_at=datetime.now(UTC),
    )
