# Audit & Remediation Ledger (`AUDIT_REMEDIATION_LOG.md`)

**Project:** Vendor Risk Auditor (`vendor-risk-auditor`)  
**Lead Architect:** Principal AI Systems Architect, Lead SRE & Staff Security Engineer  
**Status:** Living Engineering Plan & Feature / Remediation Ledger  
**Target Standard:** Tier-1 Enterprise Production Grade  

---

## 1. Purpose & Protocol

This document serves as the standardized, permanent audit and remediation ledger for `vendor-risk-auditor`. While [`Blueprint_Debug_Log.md`](Blueprint_Debug_Log.md) tracks runtime incidents, build failures, and historical forensic loophole regressions, `AUDIT_REMEDIATION_LOG.md` tracks **proactive feature additions, post-audit security remediations, and master architectural enhancements** across the lifecycle of the project.

### Mandatory Update Protocol for Engineers and Autonomous Agents:
1. **Trigger Condition:** Whenever a new capability, architectural pattern, security control, CI/CD gate, or cross-model red-team finding is remediated or added, the engineer/agent must append a structured entry to this ledger.
2. **Atomic Verification:** Never log a feature or remediation as complete until verifiable automated tests pass cleanly and static analysis passes.
3. **Traceability:** Link every entry to its corresponding Phase, Task ID, or Adversarial Audit ID (e.g., `Phase 0.9`, `GEM-LH-025`, `EBP-LH-028`).
4. **Handoff Prerequisite:** Under the **Fresh-Session Handoff Protocol**, updating this ledger is a mandatory prerequisite prior to committing state and issuing the fresh-session handoff prompt.

---

## 2. Chronological Feature & Remediation Ledger

| Date / Version | Phase / Audit ID | Feature / Remediation Added | Files Modified | Verification Proof (Tests / CI / Commit) |
|---|---|---|---|---|
| 2026-12-11 / `v1.0.0` | Phase 0.0 (Project Initialized) | Initialized project governance suite from universal template for `vendor-risk-auditor`. | `GEMINI.md`, `Enterprise_Blueprint.md`, `README.md` | Master constitutional invariants, 12-phase roadmap, and remediation ledger seeded; ready for Phase -1 & Phase 0.1. |
| 2026-12-11 / `v1.1.0` | Phase -1 (Task `0.0`) | Approved `docs/Business_Brief_Questions.md` (`v1.1`, Q1–Q8 Option B) and executed Domain-Neutral Replacement across `GEMINI.md` and `Enterprise_Blueprint.md` for Vendor Risk & TPRM (`ActionType` Enum, `config/tprm_catalog.json`, `pypdf` + negation-aware citations, SOC2/bridge/BAA/SCCs floors, HITL principal binding & rollback snapshots). | `GEMINI.md`, `Enterprise_Blueprint.md`, `docs/Business_Brief_Questions.md`, `AUDIT_REMEDIATION_LOG.md`, `BUILD_PROMPT.md` | Zero residual FinOps/AWS EC2/S3/RDS/EBS/EIP domain references verified via `Select-String`; Task `0.0` marked `[x]`. |
| 2026-12-11 / `v1.2.0` | Phase -1 (Task `0.0`) — Cross-Model Pre-Build Red-Team (`ADV-006`, `ADV-007`, `ADV-008`) | Approved `docs/Business_Brief_Questions.md` `v1.2` Q9–Q11 (Option B; stakeholder-confirmed `PDF_WORKER_MAX_MEMORY_MB=512`, `PDF_MAX_CONCURRENT_WORKERS=2`, `PDF_PARSE_TIMEOUT_SEC=30`, `PDF_MAX_PAGES=500`, `PDF_MAX_EXTRACTED_CHARS=2000000`, `DECISION_LEDGER_RETENTION_DAYS=2555`). Added rules: **ADV-006** isolated `pypdf` child-process worker with fail-closed `HOSTILE_OR_MALFORMED_DOCUMENT`; **ADV-007** per-principal `X-Principal-Key` → server-derived `tenant_id` / requester / reviewer, cross-tenant 404s, pre-ranking tenant filtering; **ADV-008** append-only SHA-256 hash-chained, HMAC-sealed `decision_ledger` recording all terminal HITL events, with `LEDGER_INTEGRITY_VIOLATION` fail-closed. Strictly additive: `MCP_API_KEY` gate and 30-day JSONL pruning unchanged. | `docs/Business_Brief_Questions.md`, `docs/BUSINESS_BRIEF.md`, `GEMINI.md` (§3.4, §3.6, §3.10), `Enterprise_Blueprint.md` (Tasks `1.2`, `4.11`, `5.11`, `6.7`), `AUDIT_REMEDIATION_LOG.md`, `PROJECT_MAP.md`, `BUILD_PROMPT.md` | Governance/docs-only change (no `src/` yet). Rules are enforced as regression tests in `tests/test_pdf_isolation.py`, `tests/test_mcp.py`, and `tests/test_ledger.py` when Tasks `4.11` / `5.11` / `6.7` are built; not closed until those pass. |
| 2026-12-11 / `v1.3.0` | Phase 0 (Tasks `0.1–0.9`) | Completed Phase 0 Requirements, Architecture & Navigation Hub: authored `Blueprint_Repo_Baseline_AuditReport.md`, `docs/PRD.md`, `docs/TRD.md` (specifying `api_principals`, `decision_ledger`, and isolated `pypdf` worker contracts), `docs/URD.md`, and `docs/ARCHITECTURE.md` (`0.–3.` Mermaid diagrams); tailored `README.md` (`1a–1f` + Traffic-Light semantic colors + zero ghost dependencies) and `CHEATSHEET.md`; synced `Blueprint_Debug_Log.md`, `PROJECT_MAP.md`, `Enterprise_Blueprint.md`, and `BUILD_PROMPT.md`. | `Blueprint_Repo_Baseline_AuditReport.md`, `docs/PRD.md`, `docs/TRD.md`, `docs/URD.md`, `docs/ARCHITECTURE.md`, `README.md`, `CHEATSHEET.md`, `Blueprint_Debug_Log.md`, `PROJECT_MAP.md`, `Enterprise_Blueprint.md`, `AUDIT_REMEDIATION_LOG.md`, `BUILD_PROMPT.md` | All relative Markdown links verified (`missing_links=[]`), zero `"TBD"`/`"Planned"` placeholders, sequential Mermaid diagrams verified; Tasks `0.1–0.9` marked `[x]`. |
| 2026-12-11 / `v1.4.0` | Phase 1 (Tasks `1.1–1.6`) | Completed Phase 1 Foundation, Packaging & Environment Security: created `pyproject.toml` (Python `>=3.13`, `>=` dependency floors including `filelock>=4.2.1` & `pypdf>=6.21.4`, `pytest-timeout` `15s` thread, `asyncio_mode="auto"`, `asyncio_default_fixture_loop_scope="function"`, `ruff`, `mypy --strict`, `vendor-risk-auditor` CLI entrypoint), `.env.example` (all 27 env keys + `cp`/`Copy-Item` setup docs), verified `.gitignore` via `git check-ignore -v .env`, verified zero stray scaffolding and `GEMINI.md` parity, installed editable package `pip install -e ".[dev]"`, and generated deterministic `uv.lock` (`41` packages resolved). | `pyproject.toml`, `.env.example`, `uv.lock`, `Enterprise_Blueprint.md`, `PROJECT_MAP.md`, `AUDIT_REMEDIATION_LOG.md`, `BUILD_PROMPT.md` | `pip install -e ".[dev]"` succeeded; `uv lock --check` resolved 41 packages; `ruff check`, `ruff format --check`, `mypy src/`, `pytest --collect-only`, and `git check-ignore -v .env` all exited 0 with 0 warnings; Tasks `1.1–1.6` marked `[x]`. |
| 2026-12-11 / `v1.5.0` | Phase 2 (Tasks `2.1–2.3`) | Completed Phase 2 Modular Core Architecture & Contract Isolation: decomposed `src/vendor_risk_auditor/` into `config.py` (fail-closed production `Settings` / `Config`), `models/` (`ActionType` Enum, `VendorSecurityPacket`, `AuditPlan` with `<= 300s` UTC TTL, `DecisionLedgerEntry`, `HITLCheckpoint`, `PrincipalRecord`, all `extra="forbid", frozen=True`), `guardrails/` (`GuardrailEngine`, `risk_scorer`, `iam_policy` zero-wildcard `^[a-zA-Z0-9_-]{3,64}$`, `rollback`), `heuristics/` (`soc2_rules`, `encryption_rules`, `legal_rules`, `cve_rules`, `HeuristicEngine`, `CatalogNotFoundError`), `reasoner/` (`GeminiReasonerClient`, `OpenRouterFallbackClient`, `prompt_compiler`), `ledger/` (`AuditLedgerStore` SQLite WAL + per-op `FileLock` + MVCC reads + UTF-8 JSONL), `mcp/` (`server_stdio`, `server_sse` 10MB body guard + timing-safe auth + `SensitiveQueryParamFilter`), `cli.py`, and backward-compatibility shims in `__init__.py`. | `src/vendor_risk_auditor/**`, `tests/test_schemas.py`, `tests/test_heuristics.py`, `Enterprise_Blueprint.md`, `PROJECT_MAP.md`, `AUDIT_REMEDIATION_LOG.md`, `BUILD_PROMPT.md` | `ruff check`, `ruff format --check`, `mypy src/` (27 source files, 0 issues), and `pytest` (`17 passed`, `0 warnings`, `91.94%` coverage >= 90% gate) all passed; Tasks `2.1–2.3` marked `[x]`. |

---

## 3. Build Token & Cost FinOps Ledger

> **Protocol:** Populated upfront in **Phase -1** after confirming active coding model(s) and per-1M input/output token rates (`[User-Confirmed Rate]` or `[Estimated Planning Rate]`). Updated at the end of every phase alongside the 5-Part Fresh-Session Handoff Block using exact IDE/API dashboard numbers or deterministic `chars // 4` file-I/O measurements (`[Est. chars//4]`), and finalized in **Phase 12.5** (*Initial Estimate vs. Final Cumulative Tokens & USD Cost*).

| Phase | Active Model | Est. Input Tokens | Est. Output Tokens | Actual/Measured Tokens | Rate ($/1M In / Out) | Est. Cost (USD) | Actual Cost (USD) | Source (Measured vs. Est.) |
|---|---|---|---|---|---|---|---|---|
| Phase -1 | Gemini 4 Hydrogen (Medium) | 35,000 | 8,000 | 18,500 (15,000 in / 3,500 out) | $1.25 / $5.00 | $0.08 | $0.04 | `[Est. chars//4]` |
| Phase -1 (`v1.2` Red-Team) | Claude Opus 5.5 (Medium) | — | — | 31,000 (25,000 in / 6,000 out) | — (rate not confirmed) | — | — (pending rate confirmation) | `[Est. chars//4]` |
| Phase 0 | Gemini 4 Hydrogen (Medium) | 120,000 | 45,000 | 54,816 (35,000 in / 19,816 out) | $1.25 / $5.00 | $0.38 | $0.14 | `[Est. chars//4]` |
| Phase 1 | Gemini 4 Hydrogen (Medium) | 40,000 | 12,000 | 9,150 (7,600 in / 1,550 out) | $1.25 / $5.00 | $0.11 | $0.02 | `[Est. chars//4]` |
| Phase 2 | Gemini 4 Hydrogen (Medium) | 90,000 | 35,000 | 35,732 (12,000 in / 23,732 out) | $1.25 / $5.00 | $0.29 | $0.13 | `[Est. chars//4]` |
| Phase 3 | Gemini 4 Hydrogen (Medium) | 140,000 | 50,000 | — | $1.25 / $5.00 | $0.43 | — | `[Estimated Planning Rate]` |
| Phase 4 | Gemini 4 Hydrogen (Medium) | 100,000 | 38,000 | — | $1.25 / $5.00 | $0.32 | — | `[Estimated Planning Rate]` |
| Phase 5 | Gemini 4 Hydrogen (Medium) | 110,000 | 40,000 | — | $1.25 / $5.00 | $0.34 | — | `[Estimated Planning Rate]` |
| Phase 6 | Gemini 4 Hydrogen (Medium) | 95,000 | 32,000 | — | $1.25 / $5.00 | $0.28 | — | `[Estimated Planning Rate]` |
| Phase 7 | Gemini 4 Hydrogen (Medium) | 110,000 | 38,000 | — | $1.25 / $5.00 | $0.33 | — | `[Estimated Planning Rate]` |
| Phase 8 | Gemini 4 Hydrogen (Medium) | 75,000 | 25,000 | — | $1.25 / $5.00 | $0.22 | — | `[Estimated Planning Rate]` |
| Phase 9 | Gemini 4 Hydrogen (Medium) | 120,000 | 42,000 | — | $1.25 / $5.00 | $0.36 | — | `[Estimated Planning Rate]` |
| Phase 10 | Gemini 4 Hydrogen (Medium) | 85,000 | 28,000 | — | $1.25 / $5.00 | $0.25 | — | `[Estimated Planning Rate]` |
| Phase 11 | Gemini 4 Hydrogen (Medium) | 65,000 | 22,000 | — | $1.25 / $5.00 | $0.19 | — | `[Estimated Planning Rate]` |
| Phase 12 | Gemini 4 Hydrogen (Medium) | 80,000 | 28,000 | — | $1.25 / $5.00 | $0.24 | — | `[Estimated Planning Rate]` |
| **Cumulative Total** | **All Phases** | **1,265,000** | **443,000** | **149,198** | **$1.25 / $5.00** | **$3.80** | **$0.33 (excl. `v1.2` Red-Team; rate unconfirmed)** | **`[Est. chars//4]` (Phase -1 through Phase 2 Complete)** |
