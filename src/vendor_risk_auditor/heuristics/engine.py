"""Deterministic TPRM heuristic engine (Tertiary fallback & catalog lookup)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from vendor_risk_auditor.guardrails.quarantine import GuardrailEngine
from vendor_risk_auditor.guardrails.risk_scorer import compute_calibrated_risk_score
from vendor_risk_auditor.heuristics.cve_rules import evaluate_cve_rules
from vendor_risk_auditor.heuristics.encryption_rules import RuleFinding, evaluate_encryption_rules
from vendor_risk_auditor.heuristics.legal_rules import evaluate_legal_rules
from vendor_risk_auditor.heuristics.soc2_rules import evaluate_soc2_rules
from vendor_risk_auditor.models.remediation import AuditPlan
from vendor_risk_auditor.models.telemetry import ActionType, VendorSecurityPacket

_ACTION_SEVERITY: dict[ActionType, int] = {
    "APPROVE_VENDOR_STANDARD": 1,
    "APPROVE_WITH_DPA_ADDENDUM": 2,
    "REQUEST_SOC2_EVIDENCE": 3,
    "RESTRICT_VENDOR_DATA_SCOPE": 4,
    "QUARANTINE_VENDOR_ONBOARDING": 5,
    "REVOKE_VENDOR_ACCESS": 6,
}


class CatalogNotFoundError(RuntimeError):
    """Raised when config/tprm_catalog.json is missing, unreadable, or invalid."""


def load_tprm_catalog(catalog_path: Path) -> dict[str, Any]:
    """Load and validate the local TPRM baseline catalog using explicit UTF-8."""
    if not catalog_path.exists() or not catalog_path.is_file():
        raise CatalogNotFoundError(f"TPRM catalog not found at {catalog_path}")
    try:
        raw = catalog_path.read_text(encoding="utf-8")
        data = json.loads(raw)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CatalogNotFoundError(f"TPRM catalog unreadable or invalid JSON: {exc}") from exc

    if not isinstance(data, dict):
        raise CatalogNotFoundError("TPRM catalog root must be a JSON object.")
    return data


class HeuristicEngine:
    """Offline deterministic TPRM rule engine (100% uptime tertiary path)."""

    def __init__(self, signing_secret: str = "") -> None:
        self._guardrails = GuardrailEngine(signing_secret=signing_secret)

    def evaluate(
        self,
        packet: VendorSecurityPacket,
        *,
        base_risk_score: int = 1,
        dry_run: bool = False,
    ) -> AuditPlan:
        """Evaluate all deterministic TPRM rules and return a validated AuditPlan."""
        findings: list[RuleFinding] = [
            *evaluate_encryption_rules(packet),
            *evaluate_soc2_rules(packet),
            *evaluate_legal_rules(packet),
            *evaluate_cve_rules(packet),
        ]

        risk_score = compute_calibrated_risk_score(
            base_risk_score,
            (f.risk_floor for f in findings),
        )

        if findings:
            top_finding = max(
                findings,
                key=lambda f: (f.risk_floor, _ACTION_SEVERITY[f.recommended_action]),
            )
            selected_action: ActionType = top_finding.recommended_action
            rationale = " | ".join(f"[{f.rule_id}] {f.reason}" for f in findings)
            mitigations = tuple(f.mitigation for f in findings if f.mitigation is not None)
        else:
            selected_action = "APPROVE_VENDOR_STANDARD"
            rationale = "All deterministic TPRM encryption, SOC2, legal, and CVE checks passed."
            mitigations = ("Standard continuous TPRM monitoring active.",)

        return self._guardrails.build_validated_plan(
            vendor_id=packet.vendor_id,
            tenant_id=packet.tenant_id,
            requester_id=packet.requester_id,
            action_type=selected_action,
            risk_score=risk_score,
            rationale=rationale,
            mitigations=mitigations,
            citations=packet.citations,
            raw_text=packet.raw_text,
            engine_source="tertiary",
            dry_run=dry_run,
        )
