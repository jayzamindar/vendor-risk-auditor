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
from vendor_risk_auditor.models.remediation import AuditPlan, RiskScore
from vendor_risk_auditor.models.telemetry import (
    VALID_ACTION_TYPES,
    ActionType,
    VendorSecurityPacket,
)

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

    def __init__(
        self,
        signing_secret: str = "",
        catalog_path: Path | None = None,
    ) -> None:
        self._guardrails = GuardrailEngine(signing_secret=signing_secret)
        self._catalog_path = catalog_path

    def evaluate(
        self,
        packet: VendorSecurityPacket,
        *,
        base_risk_score: int = 1,
        dry_run: bool = False,
        catalog_path: Path | None = None,
    ) -> AuditPlan:
        """Evaluate all deterministic TPRM rules and return a validated AuditPlan."""
        resolved_catalog_path = catalog_path or self._catalog_path
        catalog: dict[str, Any] = {}
        if resolved_catalog_path is not None:
            catalog = load_tprm_catalog(resolved_catalog_path)

        max_soc2_age = int(catalog.get("max_soc2_age_days", 365))
        max_bridge_days = int(catalog.get("max_bridge_letter_days", 90))
        approved_subs = catalog.get("approved_subprocessors")
        high_conc_subs = catalog.get("high_concentration_subprocessors")
        cve_thresholds = catalog.get("critical_cve_thresholds", {})
        restrict_count = int(cve_thresholds.get("restrict_count", 1))
        revoke_count = int(cve_thresholds.get("revoke_count", 2))

        findings: list[RuleFinding] = [
            *evaluate_encryption_rules(packet),
            *evaluate_soc2_rules(
                packet,
                max_soc2_age_days=max_soc2_age,
                max_bridge_letter_days=max_bridge_days,
            ),
            *evaluate_legal_rules(
                packet,
                approved_subprocessors=approved_subs,
                high_concentration_subprocessors=high_conc_subs,
            ),
            *evaluate_cve_rules(
                packet,
                restrict_count=restrict_count,
                revoke_count=revoke_count,
            ),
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

    def evaluate_with_catalog_fallback(
        self,
        packet: VendorSecurityPacket,
        *,
        catalog_path: Path,
        base_risk_score: int = 1,
        dry_run: bool = False,
    ) -> tuple[AuditPlan, bool]:
        """Evaluate using catalog; if CatalogNotFoundError occurs, route to Tertiary defaults."""
        try:
            plan = self.evaluate(
                packet,
                base_risk_score=base_risk_score,
                dry_run=dry_run,
                catalog_path=catalog_path,
            )
            return plan, False
        except CatalogNotFoundError:
            plan = self.evaluate(
                packet,
                base_risk_score=max(base_risk_score, 3),
                dry_run=dry_run,
                catalog_path=None,
            )
            return plan, True

    def apply_safety_floors(
        self,
        packet: VendorSecurityPacket,
        *,
        proposed_action: str,
        proposed_risk_score: RiskScore,
        proposed_mitigations: tuple[str, ...],
    ) -> tuple[str, RiskScore, tuple[str, ...]]:
        """Enforce deterministic TPRM risk and action floors on LLM-proposed plans."""
        if proposed_action not in VALID_ACTION_TYPES:
            return proposed_action, proposed_risk_score, proposed_mitigations

        floor_plan = self.evaluate(packet, dry_run=True, catalog_path=None)
        if (
            floor_plan.risk_score > proposed_risk_score
            or _ACTION_SEVERITY[floor_plan.action_type] > _ACTION_SEVERITY[proposed_action]  # type: ignore[index]
        ):
            final_risk = max(proposed_risk_score, floor_plan.risk_score)
            final_action = (
                floor_plan.action_type
                if _ACTION_SEVERITY[floor_plan.action_type] > _ACTION_SEVERITY[proposed_action]  # type: ignore[index]
                else proposed_action
            )
            merged_mitigations = tuple(
                dict.fromkeys((*proposed_mitigations, *floor_plan.mitigations))
            )
            return final_action, final_risk, merged_mitigations
        return proposed_action, proposed_risk_score, proposed_mitigations
