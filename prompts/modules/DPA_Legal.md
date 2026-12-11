# DPA & Legal Addendum Module (`prompts/modules/DPA_Legal.md`)

- `PHI` data classification without `hipaa_baa_signed=True` forces `Risk >= 3` (`REQUEST_SOC2_EVIDENCE` or `APPROVE_WITH_DPA_ADDENDUM`).
- Cross-border `PII` transfer (`cross_border_transfer=True`) without `gdpr_scc_signed=True` forces `Risk >= 3`.
- Missing legal evidence must never be silently approved as `APPROVE_VENDOR_STANDARD`.
