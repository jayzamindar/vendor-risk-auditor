# SOC2 Evidence & Attestation Module (`prompts/modules/SOC2.md`)

- Verify SOC2 Type II report recency (`soc2_age_days <= 365`).
- If `soc2_age_days > 365`, require a valid bridge letter (`bridge_letter_days <= 90`).
- Any `QUALIFIED`, `ADVERSE`, or `DISCLAIMER` audit opinion forces `Risk >= 4` (`QUARANTINE_VENDOR_ONBOARDING`).
- Every SOC2 compliance claim must be backed by a verified `CitationSpan` (`len >= 12`, negation-free).
