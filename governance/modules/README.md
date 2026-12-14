# Tier-2 Modular Governance Extensions (`governance/modules/`)

> **Purpose:** Keep `GEMINI.md` (`< 420` lines) and `Enterprise_Blueprint.md` (`< 480` lines) lean, high-signal, and token-efficient as the template evolves.

## How Tier-2 Modular Routing Works
1. **Hot Constitutional Core (`GEMINI.md` & `Enterprise_Blueprint.md`):** Holds mandatory security invariants, Phase `-1`..`12` checklists, and 1-line index pointers.
2. **Warm Domain / Protocol Modules (`governance/modules/<topic>.md`):** Whenever `GEMINI.md >= 380` lines or `Enterprise_Blueprint.md >= 440` lines, detailed rules, schemas, or extended playbooks are extracted into `governance/modules/<topic>.md` instead of bloating the core constitution.
3. **Zero-Amnesia Discovery:** Every module created here must have a 1-line index pointer in `GEMINI.md` and `PROJECT_MAP.md` (keeping `PROJECT_MAP.md < 60` lines) so agents load it on demand during relevant phases.

## Adding a New Module
- Trigger via `Enhance Template: <plain-English idea>` (see `modular_prompt.md` Section 7).
- Use `encoding="utf-8"` for all file operations, preserve all existing invariants (additive-only), and run `python init_project.py --check-template` before committing.

## Registered Modules
- [`packaging_and_release.md`](packaging_and_release.md) — SHA-pinned CI/CD, OIDC `permissions:`, `cosign` SBOM attestation, `check-env`, dual-key rotation, and `v1.0.0 -> v1.x.y` upgrade/rollback.
- [`tenancy_and_ledger.md`](tenancy_and_ledger.md) — `ADV-007` DB-backed `api_principals` (`X-Principal-Key`) tenancy and `ADV-008` append-only hash-chained `decision_ledger` (`BEFORE UPDATE`/`DELETE` abort triggers + `hmac_key_id` key-epoch verification).
