"""Deterministic legal addendum (BAA/SCC) and fourth-party subprocessor rules."""

from __future__ import annotations

from vendor_risk_auditor.heuristics.encryption_rules import RuleFinding
from vendor_risk_auditor.models.telemetry import VendorSecurityPacket


def evaluate_legal_rules(packet: VendorSecurityPacket) -> list[RuleFinding]:
    """Enforce HIPAA BAA, GDPR SCCs, and fourth-party subprocessor governance floors."""
    findings: list[RuleFinding] = []

    for sub in packet.subprocessors:
        if not sub.approved or sub.concentration_risk:
            findings.append(
                RuleFinding(
                    rule_id="SUBP-001",
                    risk_floor=4,
                    recommended_action="QUARANTINE_VENDOR_ONBOARDING",
                    reason=(
                        f"Subprocessor '{sub.subprocessor_id}' is unapproved or "
                        "presents fourth-party concentration risk."
                    ),
                    mitigation=f"Remove or formally approve subprocessor {sub.subprocessor_id}.",
                )
            )

    if "PHI" in packet.data_classifications and not packet.hipaa_baa_signed:
        findings.append(
            RuleFinding(
                rule_id="LEG-001",
                risk_floor=3,
                recommended_action="APPROVE_WITH_DPA_ADDENDUM",
                reason="Vendor handles PHI without a signed HIPAA Business Associate Agreement.",
                mitigation="Execute HIPAA BAA prior to production PHI ingestion.",
            )
        )

    if (
        packet.cross_border_transfer
        and "PII" in packet.data_classifications
        and not packet.gdpr_scc_signed
    ):
        findings.append(
            RuleFinding(
                rule_id="LEG-002",
                risk_floor=3,
                recommended_action="APPROVE_WITH_DPA_ADDENDUM",
                reason="Cross-border PII transfer lacks signed GDPR Standard Contractual Clauses.",
                mitigation="Execute GDPR SCC addendum prior to cross-border PII transfer.",
            )
        )

    return findings
