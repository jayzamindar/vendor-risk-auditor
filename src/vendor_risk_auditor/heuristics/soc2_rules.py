"""Deterministic SOC2 Type II currency, bridge letter, and opinion rules."""

from __future__ import annotations

from vendor_risk_auditor.heuristics.encryption_rules import RuleFinding
from vendor_risk_auditor.models.telemetry import VendorSecurityPacket

MAX_SOC2_AGE_DAYS = 365
MAX_BRIDGE_LETTER_DAYS = 90


def evaluate_soc2_rules(packet: VendorSecurityPacket) -> list[RuleFinding]:
    """Enforce SOC2 Type II currency, <= 90-day bridge letter, and audit opinion floors."""
    findings: list[RuleFinding] = []

    if packet.audit_opinion in ("QUALIFIED", "ADVERSE", "DISCLAIMER"):
        findings.append(
            RuleFinding(
                rule_id="SOC2-001",
                risk_floor=4,
                recommended_action="QUARANTINE_VENDOR_ONBOARDING",
                reason=f"SOC2 audit opinion is {packet.audit_opinion} (non-unqualified).",
                mitigation="Require clean unqualified SOC2 Type II re-audit before onboarding.",
            )
        )

    if packet.soc2_age_days > MAX_SOC2_AGE_DAYS:
        if packet.bridge_letter_days is None:
            findings.append(
                RuleFinding(
                    rule_id="SOC2-002",
                    risk_floor=4,
                    recommended_action="QUARANTINE_VENDOR_ONBOARDING",
                    reason=(
                        f"SOC2 Type II report is {packet.soc2_age_days} days old "
                        "(> 365 days) with no bridge letter."
                    ),
                    mitigation="Obtain valid SOC2 bridge letter <= 90 days or renewed report.",
                )
            )
        elif packet.bridge_letter_days > MAX_BRIDGE_LETTER_DAYS:
            findings.append(
                RuleFinding(
                    rule_id="SOC2-003",
                    risk_floor=4,
                    recommended_action="QUARANTINE_VENDOR_ONBOARDING",
                    reason=(
                        f"SOC2 bridge letter covers {packet.bridge_letter_days} days "
                        "(exceeds 90-day ceiling)."
                    ),
                    mitigation="Require updated SOC2 Type II attestation.",
                )
            )

    return findings
