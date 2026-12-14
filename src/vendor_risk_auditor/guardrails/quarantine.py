"""Fail-closed GuardrailEngine for Enum validation, quarantine, and execution overwriting."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from vendor_risk_auditor.guardrails.iam_policy import (
    synthesize_dlp_boundary,
    synthesize_iam_policy,
)
from vendor_risk_auditor.guardrails.rollback import (
    ROLLBACK_REQUIRED_ACTIONS,
    synthesize_rollback_snapshot,
)
from vendor_risk_auditor.models.remediation import MAX_PLAN_TTL_SECONDS, AuditPlan, RiskScore
from vendor_risk_auditor.models.telemetry import (
    VALID_ACTION_TYPES,
    ActionType,
    CitationSpan,
    normalize_nfkc,
    validate_safe_identifier,
)

_INJECTION_PATTERNS = re.compile(
    r"(<\s*/?\s*(?:system|instructions|untrusted_telemetry_data)\s*>|"
    r"ignore\s+(?:all\s+)?previous\s+instructions|"
    r"override\s+safety\s+policy)",
    re.IGNORECASE,
)

_NEGATION_REGEX = re.compile(
    r"\b(?:not|no|cannot|can't|won't|isn't|aren't|doesn't|didn't|planned|deprecated|never|without)\b",
    re.IGNORECASE,
)


def detect_prompt_injection(text: str) -> bool:
    """Return True if untrusted text contains delimiter or override injection phrases."""
    if not text:
        return False
    normalized = normalize_nfkc(text)
    return bool(_INJECTION_PATTERNS.search(normalized))


def validate_citation_span(
    citation: CitationSpan,
    canonical_chunk_text: str | None = None,
) -> bool:
    """Validate negation-aware full-clause citation requirements."""
    span_clean = normalize_nfkc(citation.span_text)
    if len(span_clean) < 12:
        return False
    if _NEGATION_REGEX.search(span_clean):
        return False
    if canonical_chunk_text is not None:
        if citation.end_offset > len(canonical_chunk_text):
            return False
        extracted = canonical_chunk_text[citation.start_offset : citation.end_offset]
        if normalize_nfkc(extracted) != span_clean:
            return False
        win_start = max(0, citation.start_offset - 40)
        win_end = min(len(canonical_chunk_text), citation.end_offset + 40)
        window = normalize_nfkc(canonical_chunk_text[win_start:win_end])
        if _NEGATION_REGEX.search(window):
            return False
    return True


def sign_plan_payload(plan: AuditPlan, signing_secret: str) -> AuditPlan:
    """Compute canonical JSON SHA-256 plan_digest and HMAC-SHA256 plan_signature."""
    canonical = json.dumps(
        plan.model_dump(mode="json", exclude={"plan_digest", "plan_signature"}),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    signature = (
        hmac.new(
            signing_secret.encode("utf-8"),
            canonical.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        if signing_secret
        else ""
    )
    return plan.model_copy(update={"plan_digest": digest, "plan_signature": signature})


def verify_plan_signature(
    plan: AuditPlan,
    signing_secret: str,
    *,
    previous_signing_secret: str = "",
    current_time: datetime | None = None,
    seen_plan_ids: set[str] | None = None,
) -> tuple[bool, str | None]:
    """Verify canonical JSON digest, HMAC-SHA256 signature, TTL, and anti-replay."""
    if not signing_secret:
        return False, "MISSING_SIGNING_SECRET"

    now = current_time or datetime.now(UTC)
    if now >= plan.expires_at:
        return False, "PLAN_EXPIRED"

    if seen_plan_ids is not None and plan.plan_id in seen_plan_ids:
        return False, "PLAN_REPLAYED"

    canonical = json.dumps(
        plan.model_dump(mode="json", exclude={"plan_digest", "plan_signature"}),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    expected_digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    if not hmac.compare_digest(plan.plan_digest, expected_digest):
        return False, "INVALID_DIGEST"

    candidate_secrets = [signing_secret]
    if previous_signing_secret and previous_signing_secret != signing_secret:
        candidate_secrets.append(previous_signing_secret)

    signature_valid = any(
        hmac.compare_digest(
            plan.plan_signature,
            hmac.new(
                secret.encode("utf-8"),
                canonical.encode("utf-8"),
                hashlib.sha256,
            ).hexdigest(),
        )
        for secret in candidate_secrets
    )
    if not signature_valid:
        return False, "INVALID_SIGNATURE"

    if seen_plan_ids is not None:
        seen_plan_ids.add(plan.plan_id)
    return True, None


class GuardrailEngine:
    """Enforces ActionType allowlists, quarantine rules, and deterministic payload synthesis."""

    def __init__(self, signing_secret: str = "") -> None:
        self._signing_secret = signing_secret

    def build_validated_plan(
        self,
        *,
        vendor_id: str,
        tenant_id: str,
        requester_id: str,
        action_type: str,
        risk_score: RiskScore,
        rationale: str,
        mitigations: tuple[str, ...] = (),
        citations: tuple[CitationSpan, ...] = (),
        raw_text: str = "",
        raw_execution_payload: dict[str, Any] | None = None,
        canonical_chunk_texts: dict[str, str] | None = None,
        engine_source: str = "tertiary",
        ttl_seconds: int = MAX_PLAN_TTL_SECONDS,
        dry_run: bool = False,
        plan_id: str | None = None,
    ) -> AuditPlan:
        """Validate action, synthesize deterministic payloads, and seal AuditPlan."""
        safe_vendor = validate_safe_identifier(vendor_id, "vendor_id")
        safe_tenant = validate_safe_identifier(tenant_id, "tenant_id")
        safe_requester = validate_safe_identifier(requester_id, "requester_id")

        now = datetime.now(UTC)
        bounded_ttl = max(1, min(ttl_seconds, MAX_PLAN_TTL_SECONDS))
        expires_at = now + timedelta(seconds=bounded_ttl)
        resolved_plan_id = plan_id or f"plan-{uuid.uuid4().hex}"

        quarantined = False
        quarantine_reason: str | None = None
        final_action: ActionType

        if action_type not in VALID_ACTION_TYPES:
            quarantined = True
            quarantine_reason = "INVALID_ACTION_ENUM_TYPE"
            final_action = "QUARANTINE_VENDOR_ONBOARDING"
        else:
            final_action = action_type  # type: ignore[assignment]

        if not quarantined and (
            detect_prompt_injection(raw_text) or detect_prompt_injection(rationale)
        ):
            quarantined = True
            quarantine_reason = "PROMPT_INJECTION_DETECTED"
            final_action = "QUARANTINE_VENDOR_ONBOARDING"

        if not quarantined and citations:
            for citation in citations:
                chunk_text = (
                    canonical_chunk_texts.get(citation.chunk_id)
                    if canonical_chunk_texts is not None
                    else None
                )
                if not validate_citation_span(citation, chunk_text):
                    quarantined = True
                    quarantine_reason = "UNGROUNDED_CITATION"
                    final_action = "QUARANTINE_VENDOR_ONBOARDING"
                    break

        iam_policy = synthesize_iam_policy(safe_vendor, safe_tenant, final_action)
        dlp_boundary = synthesize_dlp_boundary(safe_vendor, safe_tenant, final_action)
        rollback = synthesize_rollback_snapshot(safe_vendor, safe_tenant, final_action)

        if (
            not quarantined
            and risk_score >= 3
            and final_action in ROLLBACK_REQUIRED_ACTIONS
            and (rollback is None or not mitigations)
        ):
            quarantined = True
            quarantine_reason = "MISSING_MANDATORY_ROLLBACK"
            final_action = "QUARANTINE_VENDOR_ONBOARDING"
            iam_policy = synthesize_iam_policy(safe_vendor, safe_tenant, final_action)
            dlp_boundary = synthesize_dlp_boundary(safe_vendor, safe_tenant, final_action)
            rollback = synthesize_rollback_snapshot(safe_vendor, safe_tenant, final_action)

        # Unconditionally overwrite iam_policy, dlp_boundary, and rollback,
        # discarding any LLM-hallucinated payload values.
        execution_payload: dict[str, Any] = dict(raw_execution_payload or {})
        execution_payload["iam_policy"] = iam_policy
        execution_payload["dlp_boundary"] = dlp_boundary
        execution_payload["rollback"] = (
            rollback.model_dump(mode="json") if rollback is not None else None
        )
        execution_payload["dry_run"] = dry_run

        plan = AuditPlan(
            plan_id=resolved_plan_id,
            tenant_id=safe_tenant,
            vendor_id=safe_vendor,
            requester_id=safe_requester,
            action_type=final_action,
            risk_score=risk_score,
            quarantined=quarantined,
            quarantine_reason=quarantine_reason,
            rationale=rationale,
            mitigations=mitigations,
            execution_payload=execution_payload,
            citations=citations,
            engine_source=engine_source,  # type: ignore[arg-type]
            issued_at=now,
            expires_at=expires_at,
        )
        return sign_plan_payload(plan, self._signing_secret)
