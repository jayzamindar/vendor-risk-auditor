"""Calibrated 1-5 TPRM safety risk scoring."""

from __future__ import annotations

from collections.abc import Iterable

from vendor_risk_auditor.models.remediation import RiskScore


def compute_calibrated_risk_score(
    base_score: int,
    floor_scores: Iterable[int] = (),
) -> RiskScore:
    """Compute monotonic risk score clamped to the 1..5 RiskScore scale."""
    all_scores = [base_score, *floor_scores]
    highest = max(all_scores)
    clamped = min(5, max(1, highest))
    return clamped  # type: ignore[return-value]
