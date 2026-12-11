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
- Pending Phase -1 Gap Analysis, `docs/Business_Brief_Questions.md` (`A / B / C` checkboxes), Model Stack & Pricing Confirmation, Tech Stack Trade-Offs, FinOps Budget Table, and `APPROVED` Domain Contract Adaptation.

### Next-Phase 5-Part Handoff Prompt (Copy-Paste into Phase -1 Session)
```markdown
### Fresh-Session Handoff Prompt (Phase -1 Bootstrap)
1. **Role & Phase Scope:** Act as Principal AI Systems Architect. Execute Phase -1 (Task `0.0`; `Enterprise_Blueprint.md` lines 35–40) for `Vendor Risk Auditor` (`vendor-risk-auditor`).
2. **Targeted Context Reads:** Read ONLY `PROJECT_MAP.md`, `docs/BUSINESS_BRIEF.md`, and `GEMINI.md` Phase -1 rules.
3. **Explicit Domain & Security Constraints:** Enforce Blank-Brief Guardrail, plain-English `A / B / C` checkboxes in `docs/Business_Brief_Questions.md`, explicit `encoding="utf-8"`, and HALT for `"APPROVED"` before modifying `[DOMAIN REFERENCE]` sections.
4. **TDD & Verification Gate:** Verify `docs/Business_Brief_Questions.md` and `AUDIT_REMEDIATION_LOG.md` Section 3 budget table are populated before `"APPROVED"` adaptation.
5. **Next Handoff Instruction:** Regardless of model family (Gemini, Claude, Qwen, DeepSeek, GPT, Cline, Cursor), append the completed Phase -1 summary and Phase 0 5-part handoff prompt to `BUILD_PROMPT.md` and emit it in chat upon completion.
```
