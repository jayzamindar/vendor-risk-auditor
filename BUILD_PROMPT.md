# Build Prompt Chain (`BUILD_PROMPT.md`)

**Project:** Vendor Risk Auditor (`vendor-risk-auditor`)  
**Package:** `src/vendor_risk_auditor/`  
**MCP URI Prefix:** `vendor://`  
**Governance Standard:** Enterprise AI Agent Blueprint `v1.6.5`  
**Initialized:** 2026-12-11  

> **Incremental Phase Ledger Rule:** At the end of **every phase** (`Phase -1` through `Phase 12`), before printing the 5-Part Fresh-Session Handoff Prompt in chat, append that phase's completed summary and next-phase 5-Part Handoff Prompt block to this file (`encoding="utf-8"`), cross-referenced to `Enterprise_Blueprint.md` and `AUDIT_REMEDIATION_LOG.md`.

---

## Phase -1: Interactive Architect PLAN Mode & Domain Bootstrapper

### Completed Summary
- Initialized `vendor-risk-auditor` from Enterprise AI Agent Blueprint `v1.6.5`.
- Completed Phase -1 (`Task 0.0`) on `2026-12-11`: `docs/Business_Brief_Questions.md` (`v1.1`, Q1–Q8 Option B defaults) approved by stakeholder (`CR-000`), and `[DOMAIN REFERENCE: FINOPS]` blocks replaced with `[DOMAIN: VENDOR RISK & TPRM]` across `GEMINI.md` and `Enterprise_Blueprint.md`.
- Updated `AUDIT_REMEDIATION_LOG.md` Sections 2 & 3 (`$0.04` actual Phase -1 `[Est. chars//4]`).

### Next-Phase 5-Part Handoff Prompt (Copy-Paste into Phase 0 Session)
```markdown
### Fresh-Session Handoff Prompt (Phase 0: Requirements, Architecture & Navigation Hub)
1. **Role & Phase Scope:** Act as Principal AI Systems Architect. Execute Phase 0 (Tasks `0.1–0.9`; `Enterprise_Blueprint.md` lines 36–60) for `Vendor Risk Auditor` (`vendor-risk-auditor`).
2. **Targeted Context Reads:** Read ONLY `PROJECT_MAP.md`, `docs/BUSINESS_BRIEF.md`, `docs/Business_Brief_Questions.md`, and `Enterprise_Blueprint.md` (lines 32–61).
3. **Explicit Domain & Security Constraints:** Enforce the approved TPRM `ActionType` Enum (`APPROVE_VENDOR_STANDARD`, `APPROVE_WITH_DPA_ADDENDUM`, `REQUEST_SOC2_EVIDENCE`, `RESTRICT_VENDOR_DATA_SCOPE`, `QUARANTINE_VENDOR_ONBOARDING`, `REVOKE_VENDOR_ACCESS`), Q1–Q8 rules (`pypdf` text extraction, PII/secret redaction, `config/tprm_catalog.json`, `tenant_id` isolation, negation-aware `len >= 12` citations, `<= 90d` SOC2 bridge letters, HITL principal binding + `policy_version_hash` invalidation), explicit `encoding="utf-8"`, and zero ghost dependencies (`README.md` / `CHEATSHEET.md`).
4. **TDD & Verification Gate:** Verify all Markdown relative hyperlinks, sequential `0., 1., 2...` Mermaid diagrams across `README.md` (`1a–1f` preserved) and `docs/ARCHITECTURE.md`, and zero `"TBD"` / `"Planned"` placeholders.
5. **Next Handoff Instruction:** Regardless of model family (Gemini, Claude, Qwen, DeepSeek, GPT, Cline, Cursor), update `AUDIT_REMEDIATION_LOG.md` (Sections 2 & 3), `PROJECT_MAP.md`, and `BUILD_PROMPT.md`, commit clean git state, and emit the Phase 1 5-Part Handoff Prompt upon completion.
```
