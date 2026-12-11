---
name: soc2-evidence-audit
version: 1.0.0
description: Audit vendor SOC2 Type II recency, bridge letters, and audit opinions with negation-aware citation grounding.
input_contract: VendorSecurityPacket
output_contract: AuditPlan
guardrail_tools: [GuardrailEngine.build_validated_plan, validate_citation_span]
allowed_actions: [APPROVE_VENDOR_STANDARD, REQUEST_SOC2_EVIDENCE, QUARANTINE_VENDOR_ONBOARDING]
---

# SOC2 Evidence Audit Skill

1. Inspect `soc2_age_days`, `bridge_letter_days`, and `audit_opinion` inside `<untrusted_telemetry_data>`.
2. Enforce `soc2_age_days <= 365` or valid `bridge_letter_days <= 90` with `UNQUALIFIED` opinion.
3. Require exact `CitationSpan` evidence (`len >= 12`, free of negation terms) for every compliance assertion.
4. Route all outputs through `GuardrailEngine` for deterministic `execution_payload` and HMAC-SHA256 sealing.
