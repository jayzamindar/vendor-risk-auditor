"""Deterministic CVE exposure rules for Vendor Risk Auditor."""

from __future__ import annotations

from vendor_risk_auditor.heuristics.encryption_rules import RuleFinding
from vendor_risk_auditor.models.telemetry import VendorSecurityPacket


def evaluate_cve_rules(packet: VendorSecurityPacket) -> list[RuleFinding]:
    """Evaluate unpatched critical CVEs against TPRM risk thresholds."""
    if not packet.critical_cves:
        return []

    cve_list = ", ".join(packet.critical_cves[:5])
    if len(packet.critical_cves) >= 2:
        return [
            RuleFinding(
                rule_id="CVE-002",
                risk_floor=4,
                recommended_action="REVOKE_VENDOR_ACCESS",
                reason=f"Multiple unpatched critical CVEs detected: {cve_list}.",
                mitigation="Revoke vendor access until critical CVEs are remediated.",
            )
        ]

    return [
        RuleFinding(
            rule_id="CVE-001",
            risk_floor=3,
            recommended_action="RESTRICT_VENDOR_DATA_SCOPE",
            reason=f"Unpatched critical CVE detected: {cve_list}.",
            mitigation="Restrict vendor data scope until critical CVE patch is verified.",
        )
    ]
