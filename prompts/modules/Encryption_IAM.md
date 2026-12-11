# Encryption & IAM Least-Privilege Module (`prompts/modules/Encryption_IAM.md`)

- Any vendor handling `PII` or `PHI` without `AES-256` at-rest AND `TLS 1.2+` in-transit encryption forces `Risk >= 4` (`QUARANTINE_VENDOR_ONBOARDING`).
- Never synthesize wildcard IAM policies (`*`) or unvalidated identifiers; `GuardrailEngine` deterministically overwrites `execution_payload`.
