---
name: dpa-subprocessor-review
version: 1.0.0
description: Evaluate HIPAA BAA, GDPR SCCs, and fourth-party subprocessor concentration risks.
input_contract: VendorSecurityPacket
output_contract: AuditPlan
guardrail_tools: [GuardrailEngine.build_validated_plan, synthesize_dlp_boundary]
allowed_actions: [APPROVE_WITH_DPA_ADDENDUM, REQUEST_SOC2_EVIDENCE, RESTRICT_VENDOR_DATA_SCOPE, QUARANTINE_VENDOR_ONBOARDING]
---

# DPA & Fourth-Party Subprocessor Review Skill

1. Verify `hipaa_baa_signed` when `PHI` is present and `gdpr_scc_signed` when `cross_border_transfer` involves `PII`.
2. Quarantine any vendor declaring unapproved or high-concentration fourth-party subprocessors (`Risk >= 4`).
3. Ensure `RESTRICT_VENDOR_DATA_SCOPE` actions include deterministic rollback snapshots via `GuardrailEngine`.
