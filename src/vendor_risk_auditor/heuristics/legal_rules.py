"""Deterministic legal addendum (BAA/SCC) and fourth-party subprocessor rules."""

from __future__ import annotations

from collections.abc import Collection

from vendor_risk_auditor.heuristics.encryption_rules import RuleFinding
from vendor_risk_auditor.models.telemetry import VendorSecurityPacket, normalize_nfkc


def evaluate_legal_rules(
    packet: VendorSecurityPacket,
    *,
    approved_subprocessors: Collection[str] | None = None,
    high_concentration_subprocessors: Collection[str] | None = None,
) -> list[RuleFinding]:
    """Enforce HIPAA BAA, GDPR SCCs, and fourth-party subprocessor governance floors."""
    findings: list[RuleFinding] = []
    normalized_approved = (
        frozenset(normalize_nfkc(s).casefold() for s in approved_subprocessors)
        if approved_subprocessors is not None
        else None
    )
    normalized_high_conc = (
        frozenset(normalize_nfkc(s).casefold() for s in high_concentration_subprocessors)
        if high_concentration_subprocessors is not None
        else frozenset()
    )
    normalized_classes = {normalize_nfkc(c).upper() for c in packet.data_classifications}

    for sub in packet.subprocessors:
        sub_id_norm = normalize_nfkc(sub.subprocessor_id).casefold()
        not_in_catalog = normalized_approved is not None and sub_id_norm not in normalized_approved
        catalog_high_conc = sub_id_norm in normalized_high_conc
        if not sub.approved or sub.concentration_risk or not_in_catalog or catalog_high_conc:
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

    if "PHI" in normalized_classes and not packet.hipaa_baa_signed:
        findings.append(
            RuleFinding(
                rule_id="LEG-001",
                risk_floor=3,
                recommended_action="APPROVE_WITH_DPA_ADDENDUM",
                reason="Vendor handles PHI without a signed HIPAA Business Associate Agreement.",
                mitigation="Execute HIPAA BAA prior to production PHI ingestion.",
            )
        )

    if packet.cross_border_transfer and "PII" in normalized_classes and not packet.gdpr_scc_signed:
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
