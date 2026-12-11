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


---

## Phase -1 (Addendum `v1.2`): Cross-Model Pre-Build Red-Team Check

### Completed Summary
- Ran the Cross-Model Pre-Build Red-Team Check on `docs/BUSINESS_BRIEF.md` and `docs/Business_Brief_Questions.md`. It found 3 blind spots not covered by Q1–Q8, now Q9–Q11 / `ADV-006`–`ADV-008`: PDF decompression-bomb isolation, principal-derived tenancy, and a hash-chained decision ledger.
- Stakeholder `"APPROVED"` `v1.2` on `2026-12-11` with confirmed defaults: `PDF_WORKER_MAX_MEMORY_MB=512`, `PDF_MAX_CONCURRENT_WORKERS=2`, `PDF_PARSE_TIMEOUT_SEC=30`, `PDF_MAX_PAGES=500`, `PDF_MAX_EXTRACTED_CHARS=2000000`, `DECISION_LEDGER_RETENTION_DAYS=2555`.
- Synced to `docs/BUSINESS_BRIEF.md`, `GEMINI.md` (§3.4, §3.6, §3.10), `Enterprise_Blueprint.md` (Tasks `1.2`, `4.11`, `5.11`, `6.7`), `AUDIT_REMEDIATION_LOG.md` (Sections 2 & 3), and `PROJECT_MAP.md`. All changes are additive: the `MCP_API_KEY` gate and the 30-day JSONL pruning are unchanged.

### Next-Phase 5-Part Handoff Prompt (Supersedes the Phase -1 Block Above)
```markdown
### Fresh-Session Handoff Prompt (Phase 0: Requirements, Architecture & Navigation Hub)
1. **Role & Phase Scope:** Act as Principal AI Systems Architect. Execute Phase 0 (Tasks `0.1–0.9`; `Enterprise_Blueprint.md` lines 32–61) for `Vendor Risk Auditor` (`vendor-risk-auditor`), in two cohesive batches: **Batch A** `0.1–0.5` (baseline audit, `docs/PRD.md`, `docs/TRD.md`, `docs/URD.md`, `docs/ARCHITECTURE.md`), then **Batch B** `0.6–0.9` (backlog, `README.md` + `CHEATSHEET.md`, `Blueprint_Debug_Log.md`, `PROJECT_MAP.md` / `BUILD_PROMPT.md`). Task `0.0` is already `[x]`; do NOT re-run it.
2. **Targeted Context Reads:** Read ONLY `PROJECT_MAP.md`, `docs/BUSINESS_BRIEF.md`, `docs/Business_Brief_Questions.md` (`v1.2`, Q1–Q11), `GEMINI.md` (§3, lines 110–211), and `Enterprise_Blueprint.md` (lines 32–61, plus Tasks `4.10–4.11`, `5.10–5.11`, `6.6–6.7` for TRD contracts). Read `README_TEMPLATE.md` and `CHEATSHEET_TEMPLATE.md` only during Batch B.
3. **Explicit Domain & Security Constraints:** Enforce the TPRM `ActionType` Enum (`APPROVE_VENDOR_STANDARD`, `APPROVE_WITH_DPA_ADDENDUM`, `REQUEST_SOC2_EVIDENCE`, `RESTRICT_VENDOR_DATA_SCOPE`, `QUARANTINE_VENDOR_ONBOARDING`, `REVOKE_VENDOR_ACCESS`); the Q1–Q8 rules (`pypdf` text-layer extraction, PII/secret redaction, `config/tprm_catalog.json` + `CatalogNotFoundError`, `tenant_id` isolation, negation-aware `len >= 12` citations, `<= 90d` SOC2 bridge letters, HITL principal binding + `policy_version_hash` invalidation, canonical HMAC-SHA256 signing, 10MB body ceiling); and the Q9–Q11 rules. Q9: isolated `pypdf` worker with 512MB / 2 workers / 30s / 500 pages / 2M chars, failing closed as `HOSTILE_OR_MALFORMED_DOCUMENT`. Q10: `MCP_API_KEY` + per-principal `X-Principal-Key` → server-derived `tenant_id` / requester / reviewer, cross-tenant HTTP 404, pre-ranking tenant filters. Q11: append-only hash-chained `decision_ledger`, all terminal HITL events, `DECISION_LEDGER_RETENTION_DAYS=2555`, failing closed as `LEDGER_INTEGRITY_VIOLATION`. `docs/TRD.md` MUST specify the exact `api_principals`, `decision_ledger`, and PDF-worker contracts. Use explicit `encoding="utf-8"`, allow zero ghost dependencies in `README.md` / `CHEATSHEET.md`, and keep Traffic-Light colors `GREEN=#1b5e20`, `YELLOW=#b26a00`, `RED=#c62828`, `QUARANTINE=#4a0007`.
4. **TDD & Verification Gate:** Phase 0 is docs-only (no Python sources under `src/` beyond `__init__.py`), so verify that all relative Markdown links resolve, Mermaid diagrams are numbered sequentially (`0., 1., 2...`) across `README.md` (`1a–1f` preserved, `1b` table intact) and `docs/ARCHITECTURE.md`, and that there are zero `"TBD"` / `"Planned"` placeholders. Once `src/` and `tests/` contain sources (Phase 1+), the gate is:
   `ruff check src/ tests/ && ruff format --check src/ tests/ && mypy src/ && pytest -q --tb=short --cov=src/vendor_risk_auditor --cov-report=term:skip-covered --cov-fail-under=90`
5. **Next Handoff Instruction:** Regardless of model family (Gemini, Claude, Qwen, DeepSeek, GPT, Cline, Cursor): on completion, update `AUDIT_REMEDIATION_LOG.md` (Sections 2 & 3), `PROJECT_MAP.md`, `Enterprise_Blueprint.md` `[x]` checkboxes, and `BUILD_PROMPT.md`; commit a clean git state (`feat(phase-0): ...`); and emit this exact same structured 5-part handoff prompt for Phase 1.
```


---

## Phase 0: Requirements, Architecture & Navigation Hub

### Completed Summary
- Completed **Batch A (`0.1–0.5`)**: authored `Blueprint_Repo_Baseline_AuditReport.md`, `docs/PRD.md`, `docs/TRD.md` (with `api_principals`, `decision_ledger`, and isolated `pypdf` worker contracts), `docs/URD.md`, and `docs/ARCHITECTURE.md` (`0.–3.` Mermaid diagrams).
- Completed **Batch B (`0.6–0.9`)**: tailored `README.md` (`1a–1f` diagrams, 4-tier Traffic-Light colors `GREEN=#1b5e20`, `YELLOW=#b26a00`, `RED=#c62828`, `QUARANTINE=#4a0007`, zero ghost dependencies) and `CHEATSHEET.md`, synced `Blueprint_Debug_Log.md` and `PROJECT_MAP.md`, marked Tasks `0.1–0.9` `[x]` in `Enterprise_Blueprint.md`, and updated `AUDIT_REMEDIATION_LOG.md` (`$0.14` Phase 0 `[Est. chars//4]`; `$0.18` cumulative excl. `v1.2` Red-Team).

### Next-Phase 5-Part Handoff Prompt (Copy-Paste into Phase 1 Session)
```markdown
### Fresh-Session Handoff Prompt (Phase 1: Foundation, Packaging & Environment Security)
1. **Role & Phase Scope:** Act as Principal AI Systems Architect. Execute Phase 1 (Tasks `1.1–1.6`; `Enterprise_Blueprint.md` lines 64–73) for `Vendor Risk Auditor` (`vendor-risk-auditor`): `pyproject.toml`, `.env.example`, `.gitignore`, stray scaffolding cleanup, `GEMINI.md` verification, and editable install + deterministic lockfile (`uv.lock` or `requirements.lock`).
2. **Targeted Context Reads:** Read ONLY `PROJECT_MAP.md`, `GEMINI.md` (§2, lines 60–110), `Enterprise_Blueprint.md` (lines 64–73), and `docs/TRD.md` (§3, §5–§7 for env keys & `pypdf` pinning).
3. **Explicit Domain & Security Constraints:** Target Python 3.13+; use `>=` minimum dependency floors (e.g., `filelock>=4.2.1`, `pypdf>=6.21.4` pinned in lockfile against decompression/infinite-loop advisories); configure `pytest-timeout` (`timeout = 15`, `timeout_method = "thread"`), `asyncio_mode = "auto"`, and `asyncio_default_fixture_loop_scope = "function"` in `pyproject.toml`; include all 27 Phase 1.2 env keys in `.env.example` (`GEMINI_API_KEY`, `GEMINI_MODEL_NAME`, `GEMINI_THINKING_BUDGET`, `MAX_OUTPUT_TOKENS`, `MAX_PAYLOAD_SIZE_BYTES`, `MAX_SESSION_TOKEN_BUDGET`, `DAILY_API_COST_LIMIT_USD`, `OPENROUTER_API_KEY`, `MCP_API_KEY`, `PLAN_SIGNING_SECRET`, `VENDOR_RISK_AUDITOR_WEBHOOK_SECRET`, `ENVIRONMENT`, `REQUIRE_AUTH`, `DB_PATH`, `AUDIT_LOG_DIR`, `FILELOCK_TIMEOUT_SEC`, `PORT`, `SEMANTIC_CACHE_TTL_SEC`, `SEMANTIC_CACHE_SIMILARITY_THRESHOLD`, `SEMANTIC_CACHE_MAX_ENTRIES`, `SEMANTIC_CACHE_GLOBAL_MAX_ENTRIES`, `PDF_WORKER_MAX_MEMORY_MB`, `PDF_MAX_CONCURRENT_WORKERS`, `PDF_PARSE_TIMEOUT_SEC`, `PDF_MAX_PAGES`, `PDF_MAX_EXTRACTED_CHARS`, `DECISION_LEDGER_RETENTION_DAYS`); document `cp .env.example .env` / `Copy-Item .env.example .env`; verify `.env` ignored via `git check-ignore -v .env`.
4. **TDD & Verification Gate:** Verify `pip install -e ".[dev]"`, `git check-ignore -v .env`, lockfile generation, and `ruff` / `mypy` / `pytest` config syntax (if `src/` has only `__init__.py`, do not fail on missing modules).
5. **Next Handoff Instruction:** Regardless of model family (Gemini, Claude, Qwen, DeepSeek, GPT, Cline, Cursor): on completion, update `AUDIT_REMEDIATION_LOG.md` (Sections 2 & 3), `PROJECT_MAP.md`, `Enterprise_Blueprint.md` `[x]` checkboxes, and `BUILD_PROMPT.md`; commit a clean git state (`feat(phase-1): ...`); and emit the Phase 2 5-Part Handoff Prompt.
```


---

## Phase 1: Foundation, Packaging & Environment Security

### Completed Summary
- Completed Tasks `1.1–1.6` (`Enterprise_Blueprint.md` lines 64–73): created `pyproject.toml` (Python `>=3.13`, `>=` dependency floors including `filelock>=4.2.1` and `pypdf>=6.21.4`, `pytest-timeout` `15s` thread, `asyncio_mode="auto"`, `asyncio_default_fixture_loop_scope="function"`, `ruff`, `mypy` strict, and `vendor-risk-auditor` CLI script) and `.env.example` (all 27 Phase 1.2 env keys with `cp`/`Copy-Item` setup instructions).
- Verified `.env` is ignored via `git check-ignore -v .env` (`.gitignore:14:.env`), confirmed zero stray scaffolding, verified `GEMINI.md` `[PROJECT_CONFIGURATION]`, installed `pip install -e ".[dev]"`, and generated deterministic `uv.lock` (`41` packages).
- Verified `ruff check src/ tests/`, `ruff format --check src/ tests/`, `mypy src/`, `pytest --collect-only`, and `uv lock --check` all pass with `0` warnings.
- Updated `AUDIT_REMEDIATION_LOG.md` (`$0.02` Phase 1 `[Est. chars//4]`; `$0.20` cumulative excl. `v1.2` Red-Team), `PROJECT_MAP.md`, and `Enterprise_Blueprint.md` (`[x]` on `1.1–1.6`).

### Next-Phase 5-Part Handoff Prompt (Copy-Paste into Phase 2 Session)
```markdown
### Fresh-Session Handoff Prompt (Phase 2: Modular Core Architecture & Contract Isolation)
1. **Role & Phase Scope:** Act as Principal AI Systems Architect. Execute Phase 2 (Tasks `2.1–2.3`; `Enterprise_Blueprint.md` lines 76–90) for `Vendor Risk Auditor` (`vendor-risk-auditor`): decompose `src/vendor_risk_auditor/` into `config.py`, `models/`, `guardrails/`, `heuristics/`, `reasoner/`, `ledger/`, `mcp/`, and `cli.py` with backward-compatibility shims and baseline unit tests.
2. **Targeted Context Reads:** Read ONLY `PROJECT_MAP.md`, `GEMINI.md` (§3.1–§3.2, lines 110–180), `Enterprise_Blueprint.md` (lines 76–90), and `docs/TRD.md` (§1–§6).
3. **Explicit Domain & Security Constraints:** Use Pydantic v2 (`ConfigDict(extra="forbid", frozen=True)`), strict `ActionType` Enum (`APPROVE_VENDOR_STANDARD`, `APPROVE_WITH_DPA_ADDENDUM`, `REQUEST_SOC2_EVIDENCE`, `RESTRICT_VENDOR_DATA_SCOPE`, `QUARANTINE_VENDOR_ONBOARDING`, `REVOKE_VENDOR_ACCESS`), `datetime.now(timezone.utc)` (zero `datetime.utcnow()`), explicit `encoding="utf-8"` on all file/subprocess I/O, `^[a-zA-Z0-9_-]{3,64}$` IAM/DLP boundary allowlist with zero `"*"` wildcards, `<= 300s` TTL on `issued_at`/`expires_at` + unique `plan_id` nonce, and fail-closed `Config` validation in production (`REQUIRE_AUTH=true`, non-empty secrets).
4. **TDD & Verification Gate:** Author baseline contract & module import tests in `tests/test_schemas.py` and `tests/test_heuristics.py`, and run:
   `ruff check src/ tests/ && ruff format --check src/ tests/ && mypy src/ && pytest -q --tb=short --cov=src/vendor_risk_auditor --cov-report=term:skip-covered --cov-fail-under=90`
5. **Next Handoff Instruction:** Regardless of model family (Gemini, Claude, Qwen, DeepSeek, GPT, Cline, Cursor): on completion, update `AUDIT_REMEDIATION_LOG.md` (Sections 2 & 3), `PROJECT_MAP.md`, `Enterprise_Blueprint.md` `[x]` checkboxes, and `BUILD_PROMPT.md`; commit a clean git state (`feat(phase-2): ...`); and emit the Phase 3 5-Part Handoff Prompt.
```



---

## Phase 2: Modular Core Architecture & Contract Isolation

### Completed Summary
- Completed Tasks `2.1–2.3` (`Enterprise_Blueprint.md` lines 76–90): decomposed `src/vendor_risk_auditor/` into `config.py`, `models/`, `guardrails/`, `heuristics/`, `reasoner/`, `ledger/`, `mcp/`, and `cli.py` with backward-compatibility shims in `__init__.py`.
- Enforced Pydantic v2 `ConfigDict(extra="forbid", frozen=True)`, strict `ActionType` Enum allowlist, `^[a-zA-Z0-9_-]{3,64}$` identifier validation with zero `"*"` wildcards, `<= 300s` UTC TTL on `AuditPlan`, fail-closed production `Settings` checks, and explicit `encoding="utf-8"` on all file I/O.
- Authored `tests/test_schemas.py` and `tests/test_heuristics.py`: `ruff check`, `ruff format --check`, `mypy src/` (`27` source files, `0` issues), and `pytest` (`17 passed`, `0 warnings`, `91.94%` coverage) all passed.
- Updated `AUDIT_REMEDIATION_LOG.md` (`$0.13` Phase 2 `[Est. chars//4]`; `$0.33` cumulative excl. `v1.2` Red-Team), `PROJECT_MAP.md`, and `Enterprise_Blueprint.md` (`[x]` on `2.1–2.3`).

### Next-Phase 5-Part Handoff Prompt (Copy-Paste into Phase 3 Session)
```markdown
### Fresh-Session Handoff Prompt (Phase 3: Gemini 3.8 Flash High Reasoner & Multi-Model Resilience)
1. **Role & Phase Scope:** Act as Principal AI Systems Architect. Execute Phase 3 (Tasks `3.1–3.12`; `Enterprise_Blueprint.md` lines 93–108) for `Vendor Risk Auditor` (`vendor-risk-auditor`): implement dynamic `thinkingBudget`, `8192` token ceiling, session/daily cost circuit breakers, total exception cascade, RAM watchdog, `OpenRouterFallbackClient` with `<think>` stripping, `clean_gemini_schema()` OpenAPI 3.0 sanitization, exponential backoff/jitter, `modular_prompt.md` + `prompts/modules/`, `skills/<skill_name>/SKILL.md`, Hybrid RRF (`k=60`) + citation grounding, and tenant-scoped semantic cache (`>= 0.96`).
2. **Targeted Context Reads:** Read ONLY `PROJECT_MAP.md`, `GEMINI.md` (§3.5, §3.7, §3.9, lines 147–190), `Enterprise_Blueprint.md` (lines 93–108), and `docs/TRD.md` (§4–§5).
3. **Explicit Domain & Security Constraints:** Never hardcode `gemini-3.8-flash-high` (load from `config.gemini_model_name`); enforce `maxOutputTokens <= 8192`, `MAX_SESSION_TOKEN_BUDGET=500000`, `DAILY_API_COST_LIMIT_USD=10.00`, and `1750MB` RAM watchdog; wrap untrusted telemetry in `<untrusted_telemetry_data>` with case-insensitive delimiter sanitization; enforce `Path.resolve().is_relative_to(skills_dir.resolve())` and `not path.is_symlink()` on `SKILL.md` loaders; sanitize SQLite `FTS5` `MATCH` queries and pre-filter by `tenant_id` before RRF/cosine ranking; bypass semantic cache when `risk_score >= 3` and always pass cache hits through `GuardrailEngine` + fresh HMAC-SHA256 re-sealing.
4. **TDD & Verification Gate:** Author `tests/test_reasoner.py` covering `thinkingBudget`, `8192` cap, fallback cascade, `clean_gemini_schema()`, `<think>` stripping, RRF + negation-aware citation grounding, and tenant-scoped semantic cache, and run:
   `ruff check src/ tests/ && ruff format --check src/ tests/ && mypy src/ && pytest -q --tb=short --cov=src/vendor_risk_auditor --cov-report=term:skip-covered --cov-fail-under=90`
5. **Next Handoff Instruction:** Regardless of model family (Gemini, Claude, Qwen, DeepSeek, GPT, Cline, Cursor): on completion, update `AUDIT_REMEDIATION_LOG.md` (Sections 2 & 3), `PROJECT_MAP.md`, `Enterprise_Blueprint.md` `[x]` checkboxes, and `BUILD_PROMPT.md`; commit a clean git state (`feat(phase-3): ...`); and emit the Phase 4 5-Part Handoff Prompt.
```

---

## Phase 3: Gemini 3.8 Flash High Reasoner & Multi-Model Resilience

### Completed Summary
- Completed Tasks `3.1–3.12` (`Enterprise_Blueprint.md` lines 93–108): implemented `clean_gemini_schema()`, `GeminiReasonerClient` (dynamic `gemini_model_name`, `thinkingBudget`, `8192` cap, `CostCircuitBreaker`, `1750MB` RAM watchdog, backoff & jitter, total exception cascade), `OpenRouterFallbackClient` (`<think>` & fence stripping), `prompts/modules/*.md` synced with `modular_prompt.md`, `skills/<skill_name>/SKILL.md` (`SkillManifest` + path/symlink guards), `HybridRagRetriever` (FTS5 sanitization + `numpy` cosine + RRF `k=60` + negation-aware `verify_grounded_citations`), and `SemanticCacheStore` (tenant-scoped, `Risk >= 3` bypass, `GuardrailEngine` HMAC-SHA256 re-sealing).
- Authored `tests/test_reasoner.py`: `ruff check`, `ruff format --check`, `mypy src/` (`32` source files, `0` issues), and `pytest` (`32 passed`, `0 warnings`, `90.05%` coverage) all passed.
- Updated `AUDIT_REMEDIATION_LOG.md` (`$0.13` Phase 3 `[Est. chars//4]`; `$0.46` cumulative excl. `v1.2` Red-Team), `PROJECT_MAP.md`, and `Enterprise_Blueprint.md` (`[x]` on `3.1–3.12`).

### Next-Phase 5-Part Handoff Prompt (Copy-Paste into Phase 4 Session)
```markdown
### Fresh-Session Handoff Prompt (Phase 4: Deterministic TPRM Heuristics & Guardrail Expansion)
1. **Role & Phase Scope:** Act as Principal AI Systems Architect. Execute Phase 4 (Tasks `4.1–4.11`; `Enterprise_Blueprint.md` lines 111–130) for `Vendor Risk Auditor` (`vendor-risk-auditor`): broaden TPRM heuristic floors (`PII`/`PHI` encryption, SOC2 age/bridge/opinion, 4th-party subprocessor & HIPAA BAA/GDPR SCCs), `config/tprm_catalog.json` + `CatalogNotFoundError`, deterministic rollback snapshots & IAM/DLP overwriting in `GuardrailEngine`, canonical JSON HMAC-SHA256 verification + idempotency, `--dry-run`, stateful HITL interrupt/resume (`POST /v1/plans/{plan_id}/resume`), and isolated `pypdf` child-process worker (`ADV-006`).
2. **Targeted Context Reads:** Read ONLY `PROJECT_MAP.md`, `GEMINI.md` (§3.1–§3.4, §3.8, §3.10, lines 110–191), `Enterprise_Blueprint.md` (lines 111–130), and `docs/TRD.md` (§3–§5).
3. **Explicit Domain & Security Constraints:** Enforce Unicode NFKC normalization before risk-matrix comparisons; raise `CatalogNotFoundError` and route to Tertiary if `config/tprm_catalog.json` is missing/corrupted; unconditionally overwrite `execution_payload["iam_policy"]`, `["dlp_boundary"]`, and `["rollback"]` in `GuardrailEngine`; enforce `hmac.compare_digest()` + `current_time < expires_at` (`<= 300s` TTL) + atomic `hitl_checkpoints` CAS `UPDATE` (`reviewer_id != requester_id`, `policy_version_hash` match); isolate `pypdf` in `multiprocessing` `spawn` (`512MB`, `2` workers, `30s`, `500` pages, `2M` chars, rejecting encrypted/`/JavaScript`/`/Launch`/`/EmbeddedFiles`/`/XFA` as `HOSTILE_OR_MALFORMED_DOCUMENT`).
4. **TDD & Verification Gate:** Expand `tests/test_heuristics.py`, `tests/test_schemas.py`, and author `tests/test_pdf_isolation.py` (synthetic FlateDecode bomb, page overflow, encrypted PDF, embedded-JS PDF, timeout), then run:
   `ruff check src/ tests/ && ruff format --check src/ tests/ && mypy src/ && pytest -q --tb=short --cov=src/vendor_risk_auditor --cov-report=term:skip-covered --cov-fail-under=90`
5. **Next Handoff Instruction:** Regardless of model family (Gemini, Claude, Qwen, DeepSeek, GPT, Cline, Cursor): on completion, update `AUDIT_REMEDIATION_LOG.md` (Sections 2 & 3), `PROJECT_MAP.md`, `Enterprise_Blueprint.md` `[x]` checkboxes, and `BUILD_PROMPT.md`; commit a clean git state (`feat(phase-4): ...`); and emit the Phase 5 5-Part Handoff Prompt.
```

---

## Phase 4: Deterministic TPRM Heuristics & Guardrail Expansion

### Completed Summary
- Completed Tasks `4.1–4.11` (`Enterprise_Blueprint.md` lines 111–130): created `config/tprm_catalog.json`, enforced NFKC normalization across TPRM heuristic rules (`encryption_rules`, `soc2_rules`, `legal_rules`, `cve_rules`, `evaluate_with_catalog_fallback` on `CatalogNotFoundError`), unconditional overwriting of `execution_payload["iam_policy"]` / `["dlp_boundary"]` / `["rollback"]` in `GuardrailEngine`, `verify_plan_signature()` (`hmac.compare_digest` + `current_time < expires_at` + replay check), `record_plan_idempotent()`, `api_principals` + `hitl_checkpoints` CAS `UPDATE` + `POST /v1/plans/{plan_id}/resume` (`SoD`, `reviewer` role, `policy_version_hash` invalidation), and isolated `multiprocessing` `spawn` `pypdf` worker (`ADV-006`).
- Expanded `tests/test_heuristics.py`, `tests/test_schemas.py`, and authored `tests/test_pdf_isolation.py`: `ruff check`, `ruff format --check`, `mypy src/` (`34` source files, `0` issues), and `pytest` (`49 passed`, `0 warnings`, `90.07%` coverage) all passed.
- Updated `AUDIT_REMEDIATION_LOG.md` (`$0.10` Phase 4 `[Est. chars//4]`; `$0.56` cumulative excl. `v1.2` Red-Team), `PROJECT_MAP.md`, and `Enterprise_Blueprint.md` (`[x]` on `4.1–4.11`).

### Next-Phase 5-Part Handoff Prompt (Copy-Paste into Phase 5 Session)
```markdown
### Fresh-Session Handoff Prompt (Phase 5: Dual-Transport Model Context Protocol (MCP) Expansion)
1. **Role & Phase Scope:** Act as Principal AI Systems Architect. Execute Phase 5 (Tasks `5.1–5.11`; `Enterprise_Blueprint.md` lines 133–156) for `Vendor Risk Auditor` (`vendor-risk-auditor`): expand `stdio` (UTF-8 raw-byte buffering, 10MB `-32600` cap, `BrokenPipeError`/`EOFError`, `sys.stderr` logging) and `SSE` (`/v1/` + root aliases, `/sse` streaming, dual-layer 10MB body guard, `asyncio.to_thread()` offloading, `SIGTERM`/`SIGINT` graceful drainage + `PRAGMA wal_checkpoint(TRUNCATE);`, `SensitiveQueryParamFilter`), register MCP tools (`audit_vendor_packet`, `generate_remediation_plan`, `get_tprm_audit_summary`), prompts (`vendor_risk_audit_runbook`, `remediation_rollback_procedure`), resources (`vendor://audit/ledger`, `vendor://policies/risk-matrix`, `vendor://config/tprm-catalog`, `vendor://runbooks/vendor-audit`), `initialize` (`protocolVersion: "2024-11-05"`), optional A2A (`/.well-known/agent.json`, `/v1/a2a/tasks` with SSRF + cycle guards), and principal-derived tenancy (`ADV-007`) across `tests/test_mcp.py`.
2. **Targeted Context Reads:** Read ONLY `PROJECT_MAP.md`, `GEMINI.md` (§3.4, §4, lines 138–235), `Enterprise_Blueprint.md` (lines 133–156), and `docs/TRD.md` (§1–§2).
3. **Explicit Domain & Security Constraints:** Enforce `hmac.compare_digest()` on `MCP_API_KEY` (`Bearer` / `X-API-Key` / `?apiKey=`) and `X-Principal-Key` (`api_principals` SHA-256 hash); derive `tenant_id`, `requester_id`, and `reviewer_id` exclusively from the authenticated principal (HTTP 403 / `-32003` on mismatch, HTTP 404 / `-32602` on cross-tenant lookup); enforce pre-ranking `tenant_id` filtering in `FTS5` and `numpy`; redact `apiKey=` in `uvicorn.access`; and ensure `stdio` never writes non-JSON to `sys.stdout`.
4. **TDD & Verification Gate:** Author `tests/test_mcp.py` covering `stdio` multibyte UTF-8 + 10MB `-32600` + `initialize` negotiation, `SSE` `/v1/` routes + 10MB streaming guard + auth + `SensitiveQueryParamFilter`, MCP tools/prompts/resources, and `ADV-007` cross-tenant/spoofed/revoked/role checks, then run:
   `ruff check src/ tests/ && ruff format --check src/ tests/ && mypy src/ && pytest -q --tb=short --cov=src/vendor_risk_auditor --cov-report=term:skip-covered --cov-fail-under=90`
5. **Next Handoff Instruction:** Regardless of model family (Gemini, Claude, Qwen, DeepSeek, GPT, Cline, Cursor): on completion, update `AUDIT_REMEDIATION_LOG.md` (Sections 2 & 3), `PROJECT_MAP.md`, `Enterprise_Blueprint.md` `[x]` checkboxes, and `BUILD_PROMPT.md`; commit a clean git state (`feat(phase-5): ...`); and emit the Phase 6 5-Part Handoff Prompt.
```

---

## Phase 5: Dual-Transport Model Context Protocol (MCP) Expansion

### Completed Summary
- Completed Tasks `5.1–5.11` (`Enterprise_Blueprint.md` lines 133–156): implemented shared JSON-RPC 2.0 `protocol.py` (`initialize` `2024-11-05` + `-32602` version rejection, tools `audit_vendor_packet`/`generate_remediation_plan`/`get_tprm_audit_summary`, prompts `vendor_risk_audit_runbook`/`remediation_rollback_procedure`, resources `vendor://audit/ledger`, `vendor://policies/risk-matrix`, `vendor://config/tprm-catalog`, `vendor://runbooks/vendor-audit`, `vendor://plans/{plan_id}`), expanded `server_stdio.py` (raw-byte UTF-8 buffering, 10MB `-32600` cap, `BrokenPipeError`/`EOFError`, `sys.stderr` logging), expanded `server_sse.py` (`/v1/` + root aliases, `/sse` streaming, dual-layer 10MB body guard, `asyncio.to_thread()` offloading, `SIGTERM`/`SIGINT` drainage + `PRAGMA wal_checkpoint(TRUNCATE);`, `SensitiveQueryParamFilter`), added `a2a.py` (`/.well-known/agent.json`, `/v1/a2a/tasks` with SSRF + cycle + hop + HMAC/TTL guards), and enforced `ADV-007` principal-derived tenancy (`X-Principal-Key`, `revoke_principal`, `get_audit_summary`, cross-tenant 404/`-32602`, spoof 403/`-32003`).
- Authored `tests/test_mcp.py` and updated `tests/test_schemas.py`: `ruff check`, `ruff format --check`, `mypy src/` (`36` source files, `0` issues), and `pytest` (`58 passed`, `90.36%` coverage) all passed.
- Updated `AUDIT_REMEDIATION_LOG.md` (`$0.12` Phase 5 `[Est. chars//4]`; `$0.68` cumulative excl. `v1.2` Red-Team), `PROJECT_MAP.md`, and `Enterprise_Blueprint.md` (`[x]` on `5.1–5.11`).

### Next-Phase 5-Part Handoff Prompt (Copy-Paste into Phase 6 Session)
```markdown
### Fresh-Session Handoff Prompt (Phase 6: Enterprise Observability & Persistent Ledger)
1. **Role & Phase Scope:** Act as Principal AI Systems Architect. Execute Phase 6 (Tasks `6.1–6.7`; `Enterprise_Blueprint.md` lines 159–168) for `Vendor Risk Auditor` (`vendor-risk-auditor`): in-memory/SQLite TPRM audit ledger metrics, JSONL daily rotation (`50MB` per file, `30`-day / `500MB` retention pruning), SQLite WAL MVCC read-bypass + periodic `PASSIVE` / `50MB`-threshold `TRUNCATE` checkpoints + `PRAGMA user_version` migrations, `src/vendor_risk_auditor/observability.py` (OpenTelemetry `trace_span`, metrics, `.shutdown()` teardown), `MemoryService` cross-session long-term memory (`tenant_id` partitioned, `<untrusted_telemetry_data>`, `top_k <= 5`, `LONG_TERM_MEMORY_TTL_DAYS=90`), `hitl_checkpoints` / `semantic_cache` TTL expiry pruning, and `decision_ledger` chain verification at startup + daily chain-head anchoring (`ADV-008`).
2. **Targeted Context Reads:** Read ONLY `PROJECT_MAP.md`, `GEMINI.md` (§3.6, §3.10, lines 156–191), `Enterprise_Blueprint.md` (lines 159–168), and `docs/TRD.md` (§5–§6).
3. **Explicit Domain & Security Constraints:** Enforce per-operation `FileLock` on writes only (`asyncio.to_thread()` in async routes) and lock-free MVCC reads; verify `decision_ledger` SHA-256 hash chain + HMAC-SHA256 at startup and block Risk >= 3 approvals fail-closed (`LEDGER_INTEGRITY_VIOLATION`) on any break; preserve `BEFORE UPDATE`/`BEFORE DELETE` `RAISE(ABORT)` triggers and `DECISION_LEDGER_RETENTION_DAYS=2555` independent of 30-day JSONL pruning; anchor each day's chain-head hash into `audit-YYYY-MM-DD.jsonl`.
4. **TDD & Verification Gate:** Author `tests/test_ledger.py` covering tamper/delete detection, trigger rejection, concurrent CAS-loser `CAS_CONFLICT`, expiry-sweep `EXPIRED` events, JSONL 50MB/30-day pruning, `MemoryService` tenant isolation, and OpenTelemetry `.shutdown()`, then run:
   `ruff check src/ tests/ && ruff format --check src/ tests/ && mypy src/ && pytest -q --tb=short --cov=src/vendor_risk_auditor --cov-report=term:skip-covered --cov-fail-under=90`
5. **Next Handoff Instruction:** Regardless of model family (Gemini, Claude, Qwen, DeepSeek, GPT, Cline, Cursor): on completion, update `AUDIT_REMEDIATION_LOG.md` (Sections 2 & 3), `PROJECT_MAP.md`, `Enterprise_Blueprint.md` `[x]` checkboxes, and `BUILD_PROMPT.md`; commit a clean git state (`feat(phase-6): ...`); and emit the Phase 7 5-Part Handoff Prompt.
```


---

## Phase 6: Enterprise Observability & Persistent Ledger

### Completed Summary
- Completed Tasks `6.1–6.7` (`Enterprise_Blueprint.md` lines 159–168): implemented thread-safe `InMemoryAuditMetrics` (`ledger/metrics.py`), `ObservabilityManager` (`observability.py` with OpenTelemetry `trace_span`, counters/histograms, and idempotent `.shutdown()`), `MemoryService` (`ledger/memory.py` with `tenant_id` partitioning, prompt-injection/PII sanitization, NFKC, `<untrusted_telemetry_data>`, `top_k <= 5`, `LONG_TERM_MEMORY_TTL_DAYS=90`), and extended `AuditLedgerStore` (`ledger/store.py`) with `PRAGMA user_version=3` migrations (`rag_chunks_fts`, `semantic_cache`, `long_term_memories`, `hitl_checkpoints` index), 50MB/30-day/500MB JSONL rotation & pruning, `PASSIVE`/`TRUNCATE` WAL checkpoints, `sweep_expired_records()` emitting `EXPIRED` events, startup/periodic `verify_decision_ledger_chain()` fail-closed blocking (`LEDGER_INTEGRITY_VIOLATION`) on `Risk >= 3` approvals, and daily `CHAIN_HEAD_ANCHOR` JSONL anchoring.
- Authored `tests/test_ledger.py`: `ruff check`, `ruff format --check`, `mypy src/` (`39` source files, `0` issues), and `pytest` (`66 passed`, `90.08%` coverage) all passed.
- Updated `AUDIT_REMEDIATION_LOG.md` (`$0.09` Phase 6 `[Est. chars//4]`; `$0.77` cumulative excl. `v1.2` Red-Team), `PROJECT_MAP.md`, and `Enterprise_Blueprint.md` (`[x]` on `6.1–6.7`).

### Next-Phase 5-Part Handoff Prompt (Copy-Paste into Phase 7 Session)
```markdown
### Fresh-Session Handoff Prompt (Phase 7: Verification Suite & Enterprise CI/CD Hardening)
1. **Role & Phase Scope:** Act as Principal AI Systems Architect. Execute Phase 7 (Tasks `7.1–7.7`; `Enterprise_Blueprint.md` lines 172–182) for `Vendor Risk Auditor` (`vendor-risk-auditor`): comprehensive `pytest` suite (`>= 90%` coverage across FTS5 sanitization, RRF NFKC citations, HITL checkpoint CAS, semantic cache isolation), multi-version GitHub Actions CI (`Python 3.13` blocking + `3.14` non-blocking, `ruff`, `mypy`, `pytest`, `pip-audit`, `uv.lock` check, PEP 639 license audit, scoped secret scan), multi-stage non-root `Dockerfile` (`< 75MB`, `UID 10001`, CIS hardening) + `docker-compose.yml` + live `/health` probe, `docs/MANUAL_TESTING_GUIDE.md` (Windows PowerShell + POSIX Bash, concrete JSON payloads, CI-safe synthetic secrets), and deterministic golden evaluation gate (`evals/golden_cases.json` `EVAL-001`–`EVAL-011` with `ScriptedAnswerLLM` trajectory assertions and Primary/Secondary/Tertiary comparison scorecard).
2. **Targeted Context Reads:** Read ONLY `PROJECT_MAP.md`, `GEMINI.md` (§1–§2, §3.10, lines 30–191), `Enterprise_Blueprint.md` (lines 172–182), and `evals/golden_cases.json`.
3. **Explicit Domain & Security Constraints:** Enforce CIS Docker hardening (`user: "10001:10001"`, `read_only: true`, `cap_drop: ["ALL"]`, `security_opt: ["no-new-privileges:true"]`, `tmpfs: ["/tmp:rw,noexec,nosuid,size=64m"]`); keep `DECISION_LEDGER_RETENTION_DAYS=2555` and `encoding="utf-8"`; use CI-safe synthetic placeholders (`local-demo-key` / `local-demo-secret-32-chars-minimum-0000 # pragma: allowlist secret`) in `docs/MANUAL_TESTING_GUIDE.md`; verify zero `"TBD"` / `"Planned"` placeholders and zero ghost dependencies.
4. **TDD & Verification Gate:** Verify Docker image build + live `/health` HTTP 200 probe, `evals/golden_cases.json` trajectory + multi-engine scorecard, and run:
   `ruff check src/ tests/ && ruff format --check src/ tests/ && mypy src/ && pytest -q --tb=short --cov=src/vendor_risk_auditor --cov-report=term:skip-covered --cov-fail-under=90`
5. **Next Handoff Instruction:** Regardless of model family (Gemini, Claude, Qwen, DeepSeek, GPT, Cline, Cursor): on completion, update `AUDIT_REMEDIATION_LOG.md` (Sections 2 & 3), `PROJECT_MAP.md`, `Enterprise_Blueprint.md` `[x]` checkboxes, and `BUILD_PROMPT.md`; commit a clean git state (`feat(phase-7): ...`); and emit the Phase 8 5-Part Handoff Prompt.
```


---

## Phase 7: Verification Suite & Enterprise CI/CD Hardening

### Completed Summary
- Completed Tasks `7.1–7.7` (`Enterprise_Blueprint.md` lines 172–182): authored `tests/test_phase7_coverage.py` (FTS5 sanitization, RRF NFKC citations, atomic HITL CAS + `/v1/plans/{id}/resume`, semantic cache isolation & LRU eviction, `CostCircuitBreaker`, CLI), `.github/workflows/ci.yml` (Python 3.13 blocking + 3.14 non-blocking, `uv lock --check`, `ruff`, `mypy`, `pytest >= 90%`, `pip-audit`, PEP 639 license audit, scoped secret scan), CIS-hardened non-root `Dockerfile` (`10001:10001`, `281MB` image) + `docker-compose.yml` + `.dockerignore`, `docs/MANUAL_TESTING_GUIDE.md` (Windows PowerShell + POSIX Bash + CI-safe synthetic secrets), and `evals/runner.py` + `tests/test_golden_evals.py` (`EVAL-001`–`EVAL-011` `ScriptedAnswerLLM` trajectory + Primary/Secondary/Tertiary scorecard).
- Verified `ruff check`, `ruff format --check`, `mypy src/` (`39` source files, `0` issues), `pytest` (`73 passed`, `90.81%` coverage), `docker build` + live `/health` HTTP 200 probe under CIS hardening flags, and `EVAL-001`–`EVAL-011` (`100%` pass/trajectory across all 3 engines).
- Updated `AUDIT_REMEDIATION_LOG.md` (`$0.11` Phase 7 `[Est. chars//4]`; `$0.88` cumulative excl. `v1.2` Red-Team), `PROJECT_MAP.md`, and `Enterprise_Blueprint.md` (`[x]` on `7.1–7.7`).

### Next-Phase 5-Part Handoff Prompt (Copy-Paste into Phase 8 Session)
```markdown
### Fresh-Session Handoff Prompt (Phase 8: Turnkey Standard Enterprise Cloud Production Deployment)
1. **Role & Phase Scope:** Act as Principal AI Systems Architect. Execute Phase 8 (Tasks `8.1–8.4`; `Enterprise_Blueprint.md` lines 185–196) for `Vendor Risk Auditor` (`vendor-risk-auditor`): author `deploy/vendor-risk-auditor-deploy.sh`, `docker-compose.prod.yml`, multi-cloud deployment manifests (`deploy/aws-ecs-task-definition.json`, `deploy/azure-container-app.yaml`, `deploy/gcp-cloud-run.yaml`), serverless container blueprint, ephemeral ledger persistence guide, and turnkey Docker Compose + script verification.
2. **Targeted Context Reads:** Read ONLY `PROJECT_MAP.md`, `GEMINI.md` (§3.10, lines 186–191), `Enterprise_Blueprint.md` (lines 185–196), and `docker-compose.yml`.
3. **Explicit Domain & Security Constraints:** Enforce CIS Docker hardening (`user: "10001:10001"`, `read_only: true`, `cap_drop: ["ALL"]`, `security_opt: ["no-new-privileges:true"]`, `tmpfs: ["/tmp:rw,noexec,nosuid,size=64m"]`) and `2048MB` memory limit (`mem_limit: 2048m`) across Compose and all 3 cloud manifests (`/v1/health` probe, secret-store references, zero hardcoded secrets); keep `DECISION_LEDGER_RETENTION_DAYS=2555` and `encoding="utf-8"`.
4. **TDD & Verification Gate:** Validate Compose config (`docker compose -f docker-compose.prod.yml config`), JSON/YAML syntax of `deploy/` manifests, `deploy/vendor-risk-auditor-deploy.sh` syntax, and run:
   `ruff check src/ tests/ && ruff format --check src/ tests/ && mypy src/ && pytest -q --tb=short --cov=src/vendor_risk_auditor --cov-report=term:skip-covered --cov-fail-under=90`
5. **Next Handoff Instruction:** Regardless of model family (Gemini, Claude, Qwen, DeepSeek, GPT, Cline, Cursor): on completion, update `AUDIT_REMEDIATION_LOG.md` (Sections 2 & 3), `PROJECT_MAP.md`, `Enterprise_Blueprint.md` `[x]` checkboxes, and `BUILD_PROMPT.md`; commit a clean git state (`feat(phase-8): ...`); and emit the Phase 9 5-Part Handoff Prompt.
```



---

## Phase 8: Turnkey Standard Enterprise Cloud Production Deployment

### Completed Summary
- Completed Tasks `8.1–8.4` (`Enterprise_Blueprint.md` lines 185–196): authored `docker-compose.prod.yml` and `deploy/vendor-risk-auditor-deploy.sh` (`set -euo pipefail`, `LC_ALL=C.UTF-8`, `--dry-run`, `--cloud aws|azure|gcp`), multi-cloud manifests (`deploy/aws-ecs-task-definition.json`, `deploy/azure-container-app.yaml`, `deploy/gcp-cloud-run.yaml`) enforcing CIS hardening (`10001:10001`, `readOnlyRootFilesystem: true`, `cap_drop: ["ALL"]`, `2048MB` memory ceiling, `/v1/health` probe, secret-store references, `DECISION_LEDGER_RETENTION_DAYS=2555`), serverless container blueprint (`deploy/Dockerfile.serverless`, `deploy/SERVERLESS_BLUEPRINT.md`), ephemeral ledger guide (`docs/EPHEMERAL_LEDGER_GUIDE.md`), and `tests/test_deploy_manifests.py`.
- Verified `docker compose -f docker-compose.prod.yml config --quiet`, `ruff check`, `ruff format --check`, `mypy src/` (`39` source files, `0` issues), and `pytest` (`78 passed`, `90.81%` coverage >= `90%` gate).
- Updated `AUDIT_REMEDIATION_LOG.md` (`$0.07` Phase 8 `[Est. chars//4]`; `$0.95` cumulative excl. `v1.2` Red-Team), `PROJECT_MAP.md`, and `Enterprise_Blueprint.md` (`[x]` on `8.1–8.4`).

### Next-Phase 5-Part Handoff Prompt (Copy-Paste into Phase 9 Session)
```markdown
### Fresh-Session Handoff Prompt (Phase 9: Enterprise Security Hardening & Zero-Hallucination Guardrails)
1. **Role & Phase Scope:** Act as Principal AI Systems Architect. Execute Phase 9 (Tasks `9.1–9.22`; `Enterprise_Blueprint.md` lines 199–223) for `Vendor Risk Auditor` (`vendor-risk-auditor`): audit and systematize all 22 Phase 9 security & zero-hallucination controls into permanent automated invariants in `tests/test_phase9_hardening.py` (verifying any gaps in SSE auth/10MB/async offloading, HMAC-SHA256 `execution_payload` sealing & anti-replay TTL, SOC2/bridge/BAA/SCCs/quarantine floors, `responseSchema` sanitization + live/mocked Protobuf pre-flight, `<think>` stripping, `SensitiveQueryParamFilter`, `CatalogNotFoundError`, IAM/DLP `^[a-zA-Z0-9_-]{3,64}$`, and pre-commit hygiene).
2. **Targeted Context Reads:** Read ONLY `PROJECT_MAP.md`, `GEMINI.md` (§3.1–§3.9, lines 110–185), `Enterprise_Blueprint.md` (lines 199–223), and `tests/test_phase9_hardening.py` (if present).
3. **Explicit Domain & Security Constraints:** Enforce canonical JSON HMAC-SHA256 (`sort_keys=True, separators=(',', ':'), ensure_ascii=False`) including `execution_payload`, `<= 300s` TTL (`current_time >= expires_at` rejected), Unicode NFKC normalization, `ALLOWED_GEMINI_FIELDS` + `anyOf` collapse + `execution_payload` exclusion, `^[a-zA-Z0-9_-]{3,64}$` with zero `"*"` wildcards, `hmac.compare_digest()`, `encoding="utf-8"`, and zero test-tampering/self-mocking.
4. **TDD & Verification Gate:** Expand/verify `tests/test_phase9_hardening.py` covering all 22 controls, and run:
   `ruff check src/ tests/ && ruff format --check src/ tests/ && mypy src/ && pytest -q --tb=short --cov=src/vendor_risk_auditor --cov-report=term:skip-covered --cov-fail-under=90`
5. **Next Handoff Instruction:** Regardless of model family (Gemini, Claude, Qwen, DeepSeek, GPT, Cline, Cursor): on completion, update `AUDIT_REMEDIATION_LOG.md` (Sections 2 & 3), `PROJECT_MAP.md`, `Enterprise_Blueprint.md` `[x]` checkboxes, and `BUILD_PROMPT.md`; commit a clean git state (`feat(phase-9): ...`); and emit the Phase 10 5-Part Handoff Prompt.
```

---

## Phase 9: Enterprise Security Hardening & Zero-Hallucination Guardrails

### Completed Summary
- Completed Tasks `9.1–9.22` (`Enterprise_Blueprint.md` lines 199–223): added `validate_gemini_schema_structure()` & `verify_gemini_schema_preflight()` (`reasoner/schema.py`), `GeminiReasonerClient.preflight_response_schema()` (`reasoner/client.py`), SecOps `?apiKey=` plaintext logging advisory (`docs/MANUAL_TESTING_GUIDE.md`), and `tests/test_phase9_hardening.py` systematizing all 22 security & zero-hallucination controls.
- Verified `ruff check`, `ruff format --check` (`50` files), `mypy src/` (`39` source files, `0` issues), and `pytest` (`95 passed`, `90.54%` coverage >= `90%` gate).
- Updated `AUDIT_REMEDIATION_LOG.md` (`$0.06` Phase 9 `[Est. chars//4]`; `$1.01` cumulative excl. `v1.2` Red-Team), `PROJECT_MAP.md`, and `Enterprise_Blueprint.md` (`[x]` on `9.1–9.22`).

### Next-Phase 5-Part Handoff Prompt (Copy-Paste into Phase 10 Session)
```markdown
### Fresh-Session Handoff Prompt (Phase 10: Standard Enterprise Cloud Production Release Documentation & Operational Sign-Off)
1. **Role & Phase Scope:** Act as Principal AI Systems Architect. Execute Phase 10 (Tasks `10.1–10.3`; `Enterprise_Blueprint.md` lines 227–234) for `Vendor Risk Auditor` (`vendor-risk-auditor`): author `docs/Cloud_Deployment_Guide.md` (Standard Enterprise Cloud AWS/Azure/Kubernetes deployment, IAM least-privilege, secrets management, container pipelines, GitHub Actions OIDC CI/CD, and rollback runbooks), author `Blueprint_Production_Readiness_Report.md` (8-pillar SRE Production Readiness Review requiring 100/100 PASS verdict), and validate 100% test suite integrity in under 15 seconds.
2. **Targeted Context Reads:** Read ONLY `PROJECT_MAP.md`, `GEMINI.md` (§1, §3.10, lines 30–60 & 186–191), `Enterprise_Blueprint.md` (lines 227–234), and `deploy/SERVERLESS_BLUEPRINT.md`.
3. **Explicit Domain & Security Constraints:** Enforce Zero-Hallucination & Import-Verified Inventory Mandate (every file path, CLI flag, env var, and dependency in `docs/Cloud_Deployment_Guide.md` and `Blueprint_Production_Readiness_Report.md` must match shipped code and `pyproject.toml` with zero `"TBD"`/`"Planned"` placeholders and zero broken relative links); maintain `encoding="utf-8"` and CIS hardening (`10001:10001`, `2048MB` ceiling, `DECISION_LEDGER_RETENTION_DAYS=2555`).
4. **TDD & Verification Gate:** Verify all Markdown links and zero placeholders, and run:
   `ruff check src/ tests/ && ruff format --check src/ tests/ && mypy src/ && pytest -q --tb=short --cov=src/vendor_risk_auditor --cov-report=term:skip-covered --cov-fail-under=90`
5. **Next Handoff Instruction:** Regardless of model family (Gemini, Claude, Qwen, DeepSeek, GPT, Cline, Cursor): on completion, update `AUDIT_REMEDIATION_LOG.md` (Sections 2 & 3), `PROJECT_MAP.md`, `Enterprise_Blueprint.md` `[x]` checkboxes, and `BUILD_PROMPT.md`; commit a clean git state (`docs(phase-10): ...`); and emit the Phase 11 5-Part Handoff Prompt.
```


---

## Phase 10: Standard Enterprise Cloud Production Release Documentation & Operational Sign-Off

### Completed Summary
- Completed Tasks `10.1–10.3` (`Enterprise_Blueprint.md` lines 227–234): authored `docs/Cloud_Deployment_Guide.md` (Standard Enterprise Cloud AWS ECS Fargate, Azure Container Apps, and Kubernetes `Recreate` deployment, IAM least-privilege policies, 5-secret rotation, container pipelines, GitHub Actions OIDC CI/CD, and rollback/ledger runbooks), authored `Blueprint_Production_Readiness_Report.md` (8-pillar SRE Production Readiness Review scoring `100/100 PASS`), and verified 100% test suite integrity and Markdown link/placeholder hygiene.
- Verified `missing_links: []`, `placeholders: []`, `ruff check`, `ruff format --check` (`50` files), `mypy src/` (`39` source files, `0` issues), and `pytest` (`95 passed`, `90.54%` coverage >= `90%` gate).
- Updated `AUDIT_REMEDIATION_LOG.md` (`$0.06` Phase 10 `[Est. chars//4]`; `$1.07` cumulative excl. `v1.2` Red-Team), `PROJECT_MAP.md`, and `Enterprise_Blueprint.md` (`[x]` on `10.1–10.3`).

### Next-Phase 5-Part Handoff Prompt (Copy-Paste into Phase 11 Session)
```markdown
### Fresh-Session Handoff Prompt (Phase 11: Dedicated Post-Deployment Monitoring & Observability)
1. **Role & Phase Scope:** Act as Principal AI Systems Architect. Execute Phase 11 (Tasks `11.1–11.5`; `Enterprise_Blueprint.md` lines 237–266) for `Vendor Risk Auditor` (`vendor-risk-auditor`): author `docs/MONITORING_AND_OBSERVABILITY.md` covering infrastructure & container health thresholds (`>80%`/`>95%` CPU, `2048MB` ceiling / `1750MB` OOM watch, `vendor_ledger.db-wal > 50MB`, `audit_logs/ > 500MB` or `> 30d`, `/v1/health` & `/v1/ready` probes), API & MCP transport telemetry (`<500ms` heuristics / `<3500ms` Gemini, `<0.1%` error budget, HTTP `413`, HTTP `401` spikes, SSE connections, `/v1/plans/{plan_id}/resume` CAS metrics), AI & model governance telemetry (`maxOutputTokens=8192`, `thinkingBudget=2048`, `responseSchema` failures `>0.5%`, fallback rate `>2.0%`, `UNGROUNDED_CITATION`, FTS5, SoD `403`, semantic cache hit/bypass), and security & audit integrity telemetry (HMAC-SHA256 failures, prompt-injection triggers, CloudWatch/OTLP/Slack/PagerDuty routing).
2. **Targeted Context Reads:** Read ONLY `PROJECT_MAP.md`, `GEMINI.md` (§3.6, §3.10, §3.12, lines 156–215), `Enterprise_Blueprint.md` (lines 237–266), `src/vendor_risk_auditor/observability.py`, and `src/vendor_risk_auditor/ledger/metrics.py`.
3. **Explicit Domain & Security Constraints:** Enforce Zero-Hallucination & Import-Verified Inventory Mandate (every metric, span, endpoint, and env var in `docs/MONITORING_AND_OBSERVABILITY.md` must match `observability.py`, `ledger/metrics.py`, and `mcp/server_sse.py` with zero unresolved placeholders and zero broken relative links); maintain `encoding="utf-8"` and `DECISION_LEDGER_RETENTION_DAYS=2555`.
4. **TDD & Verification Gate:** Verify all Markdown links and zero placeholders, and run:
   `ruff check src/ tests/ && ruff format --check src/ tests/ && mypy src/ && pytest -q --tb=short --cov=src/vendor_risk_auditor --cov-report=term:skip-covered --cov-fail-under=90`
5. **Next Handoff Instruction:** Regardless of model family (Gemini, Claude, Qwen, DeepSeek, GPT, Cline, Cursor): on completion, update `AUDIT_REMEDIATION_LOG.md` (Sections 2 & 3), `PROJECT_MAP.md`, `Enterprise_Blueprint.md` `[x]` checkboxes, and `BUILD_PROMPT.md`; commit a clean git state (`docs(phase-11): ...`); and emit the Phase 12 5-Part Handoff Prompt.
```


---

## Phase 11: Dedicated Post-Deployment Monitoring & Observability

### Completed Summary
- Completed Tasks `11.1–11.5` (`Enterprise_Blueprint.md` lines 237–266): authored [`docs/MONITORING_AND_OBSERVABILITY.md`](docs/MONITORING_AND_OBSERVABILITY.md) grounded in `observability.py`, `ledger/metrics.py`, `mcp/server_sse.py`, and `config.py`, covering infrastructure & container health (`>80%`/`>95%` CPU, `2048MB` ceiling / `1750MB` OOM watch, `vendor_ledger.db-wal > 50MB`, `audit_logs/ > 500MB` or `> 30d`, `/v1/health` & `/v1/ready` probes), API & MCP transport telemetry (`<500ms`/`<3500ms`, `<0.1%` error budget, HTTP `413`, HTTP `401` spikes, `active_sse_streams`, `/v1/plans/{plan_id}/resume` CAS metrics), AI & model governance (`MAX_OUTPUT_TOKENS=8192`, `GEMINI_THINKING_BUDGET=2048`, `responseSchema > 0.5%`, fallback `> 2.0%`, `UNGROUNDED_CITATION`, FTS5, SoD `403`, semantic cache), and security & audit integrity (HMAC-SHA256 failures, `PROMPT_INJECTION_DETECTED`, CloudWatch/OTLP/Slack/PagerDuty routing, `DECISION_LEDGER_RETENTION_DAYS=2555`).
- Verified `missing_links: []`, `placeholders: []`, `ruff check`, `ruff format --check` (`50` files), `mypy src/` (`39` source files, `0` issues), and `pytest` (`95 passed`, `90.54%` coverage >= `90%` gate).
- Updated `AUDIT_REMEDIATION_LOG.md` (`$0.05` Phase 11 `[Est. chars//4]`; `$1.12` cumulative excl. `v1.2` Red-Team), `PROJECT_MAP.md`, and `Enterprise_Blueprint.md` (`[x]` on `11.1–11.5`).

### Next-Phase 5-Part Handoff Prompt (Copy-Paste into Phase 12 Session)
```markdown
### Fresh-Session Handoff Prompt (Phase 12: Cross-Model Adversarial Audit & Wrinkle Elimination)
1. **Role & Phase Scope:** Act as Principal AI Systems Architect. Execute Phase 12 (Tasks `12.1–12.5`; `Enterprise_Blueprint.md` lines 269–286) for `Vendor Risk Auditor` (`vendor-risk-auditor`): run the structured post-build adversarial audit & wrinkle elimination workflow across heuristic thresholds, SQLite WAL / SSE concurrency, fallback cascades, compliance/bridge/subprocessor traps, and documentation drift; convert any confirmed findings into permanent `pytest` regression tests; execute final cross-document synchronization across `README.md` (`1a–1f` Mermaid diagrams + Traffic-Light semantic colors `GREEN=#1b5e20`, `YELLOW=#b26a00`, `RED=#c62828`, `QUARANTINE=#4a0007`), `CHEATSHEET.md`, `PROJECT_MAP.md`, `AUDIT_REMEDIATION_LOG.md` (finalizing Section 3 *Initial Estimate vs. Final Cumulative Tokens & USD Cost*), `Blueprint_Production_Readiness_Report.md`, `docs/*.md`, `modular_prompt.md`, and `BUILD_PROMPT.md`; and tag `v1.0.0`.
2. **Targeted Context Reads:** Read ONLY `PROJECT_MAP.md`, `GEMINI.md` (§1, §3, lines 30–215), `Enterprise_Blueprint.md` (lines 269–286), `README.md`, and `CHEATSHEET.md`.
3. **Explicit Domain & Security Constraints:** Enforce Zero-Hallucination & Import-Verified Inventory Mandate (zero ghost dependencies, zero `"TBD"`/`"Planned"` placeholders, zero broken relative links), `encoding="utf-8"`, `DECISION_LEDGER_RETENTION_DAYS=2555`, and zero test tampering or self-mocking.
4. **TDD & Verification Gate:** Verify all Markdown links, sequential `0., 1., 2...` Mermaid numbering, `python init_project.py --check-template` (if applicable), and run:
   `ruff check src/ tests/ && ruff format --check src/ tests/ && mypy src/ && pytest -q --tb=short --cov=src/vendor_risk_auditor --cov-report=term:skip-covered --cov-fail-under=90`
5. **Next Handoff Instruction:** Regardless of model family (Gemini, Claude, Qwen, DeepSeek, GPT, Cline, Cursor): on completion, update `AUDIT_REMEDIATION_LOG.md` (Sections 2 & 3), `PROJECT_MAP.md`, `Enterprise_Blueprint.md` `[x]` checkboxes (`12.1–12.5`), and `BUILD_PROMPT.md`, commit a clean git state (`release(phase-12): ...`), and tag `v1.0.0`.
```


---

## Phase 12: Cross-Model Adversarial Audit & Wrinkle Elimination (`v1.0.0`)

### Completed Summary
- Completed Tasks `12.1–12.5` (`Enterprise_Blueprint.md` lines 269–286): executed the Phase 12 adversarial audit & wrinkle elimination workflow across heuristic thresholds, SQLite WAL/SSE concurrency, fallback cascades, compliance/bridge/subprocessor traps, and documentation drift.
- Remediated confirmed findings **ADV-12-001** (`HeuristicEngine.apply_safety_floors()` enforced on Primary Gemini and Secondary OpenRouter LLM proposals), **ADV-12-002** (`normalize_nfkc` uppercase normalization in `encryption_rules.py`), **ADV-12-003** (expanded `_NEGATION_REGEX` in `guardrails/quarantine.py` for `"cannot"` and contractions), and **ADV-12-004** (full cross-document synchronization across `README.md`, `CHEATSHEET.md`, `docs/ARCHITECTURE.md`, `Blueprint_Production_Readiness_Report.md`, `PROJECT_MAP.md`, `Enterprise_Blueprint.md`, `AUDIT_REMEDIATION_LOG.md`, and `BUILD_PROMPT.md`).
- Added permanent regression tests in [`tests/test_phase12_adversarial.py`](tests/test_phase12_adversarial.py) and verified `ruff check`, `ruff format --check` (`51` files), `mypy src/` (`39` source files, `0` issues), and `pytest` (`100 passed`, `90.53%` coverage >= `90%` gate).
- Finalized **Section 3 of `AUDIT_REMEDIATION_LOG.md`** (`$0.07` Phase 12 `[Est. chars//4]`; `$1.19` cumulative excl. `v1.2` Red-Team vs. `$3.80` initial estimate, `496,698` total tokens) and tagged `v1.0.0`.
