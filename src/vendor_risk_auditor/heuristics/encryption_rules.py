"""Deterministic encryption & transport security rules for TPRM."""

from __future__ import annotations

from dataclasses import dataclass

from vendor_risk_auditor.models.telemetry import ActionType, VendorSecurityPacket, normalize_nfkc

_SENSITIVE_CLASSES = frozenset({"PII", "PHI"})
_ALLOWED_TRANSIT = ("tls 1.2", "tls 1.3", "tls1.2", "tls1.3")


@dataclass(frozen=True, slots=True)
class RuleFinding:
    """Single deterministic heuristic rule evaluation result."""

    rule_id: str
    risk_floor: int
    recommended_action: ActionType
    reason: str
    mitigation: str | None = None


def evaluate_encryption_rules(packet: VendorSecurityPacket) -> list[RuleFinding]:
    """Enforce AES-256 at-rest and TLS 1.2+ in-transit floor for PII/PHI vendors."""
    findings: list[RuleFinding] = []
    normalized_classes = {normalize_nfkc(c).upper() for c in packet.data_classifications}
    handles_sensitive = bool(normalized_classes & _SENSITIVE_CLASSES)
    if not handles_sensitive:
        return findings

    at_rest = normalize_nfkc(packet.encryption_at_rest).casefold()
    in_transit = normalize_nfkc(packet.encryption_in_transit).casefold()

    has_aes256 = "aes-256" in at_rest or "aes256" in at_rest
    has_tls12_plus = any(proto in in_transit for proto in _ALLOWED_TRANSIT)

    if not has_aes256 or not has_tls12_plus:
        findings.append(
            RuleFinding(
                rule_id="ENC-001",
                risk_floor=4,
                recommended_action="QUARANTINE_VENDOR_ONBOARDING",
                reason=(
                    "Vendor handles PII/PHI without verified AES-256 at-rest "
                    "and TLS 1.2+ in-transit encryption."
                ),
                mitigation="Enforce AES-256 storage encryption and TLS 1.2+ transport.",
            )
        )
    return findings
