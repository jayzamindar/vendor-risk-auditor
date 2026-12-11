# Fourth-Party Subprocessor & CVE Module (`prompts/modules/Subprocessor_CVE.md`)

- Unapproved or high-concentration fourth-party subprocessors (`approved=False` or `concentration_risk=True`) force `Risk >= 4` (`QUARANTINE_VENDOR_ONBOARDING`).
- Unpatched critical CVEs listed in `critical_cves` elevate risk according to `config/tprm_catalog.json`.
- Missing or corrupted `config/tprm_catalog.json` raises `CatalogNotFoundError` and routes to Tertiary heuristics.
