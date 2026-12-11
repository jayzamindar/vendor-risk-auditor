# Product Requirements Document (`docs/PRD.md`)

**Project:** Vendor Risk Auditor (`vendor-risk-auditor`)  
**Version:** `v1.2` (Phase 0 — Task `0.2`)  
**Owner:** Principal AI Systems Architect & Product Engineering  
**Source Brief:** [docs/BUSINESS_BRIEF.md](BUSINESS_BRIEF.md) | [docs/Business_Brief_Questions.md](Business_Brief_Questions.md)

---

## 1. Product Vision & Business Objectives

Enterprise Third-Party Risk Management (TPRM) teams manually review SOC2 Type II reports, Data Processing Addendums (DPAs), SIG questionnaires, and vendor IAM access policies. Manual review cycles take days, miss buried subprocessor and bridge-letter gaps, and scale poorly. Conversely, naive LLM-based document reviewers risk hallucinating compliance approvals, leaking PII/secrets to external model APIs, falling victim to PDF prompt injections, or allowing unapproved high-risk vendor onboardings.

**Vendor Risk Auditor (`vendor-risk-auditor`)** is a deterministic-first, AI-assisted TPRM auditing engine and dual-transport Model Context Protocol (MCP) service. It combines isolated `pypdf` ingestion, hybrid lexical + vector RAG with character-span citation verification, a 3-tier AI reasoning cascade (Gemini 3.8 Flash High → OpenRouter → Offline Deterministic Heuristics), fail-closed safety guardrails, Separation-of-Duties Human-in-the-Loop (HITL) checkpointing, and a tamper-evident hash-chained decision ledger.

---

## 2. Target Personas

| Persona | Primary Role | Core Needs & Expectations |
|---|---|---|
| **TPRM Analyst** (`requester`) | Submits vendor security packets (SOC2, DPA, SIG, IAM JSON) for triage. | Fast `< 3.5s` AI audit or `< 500ms` offline triage, clear 1–5 risk score, exact page/clause citations, and zero manual JSON-to-IAM policy drafting. |
| **Information Security Reviewer** (`reviewer`) | Reviews paused Tier 3–4 decisions (`RESTRICT_VENDOR_DATA_SCOPE`, `REQUEST_SOC2_EVIDENCE`). | Strict Separation of Duties (cannot self-approve own requests), single-use `<= 300s` approval tokens, and deterministic rollback snapshots before any access change. |
| **Procurement Lead** | Tracks vendor onboarding clearance and required legal addendums. | Deterministic distinction between `APPROVE_VENDOR_STANDARD`, `APPROVE_WITH_DPA_ADDENDUM` (SCCs/BAA), and `QUARANTINE_VENDOR_ONBOARDING`. |
| **Compliance & External Auditor** | Verifies historical vendor approvals, rejections, expiries, and policy versions. | 7-year (`2555 days`) tamper-evident, hash-chained `decision_ledger` proving who approved/rejected each vendor, under which catalog version, with zero PII exposure. |

---

## 3. Functional Specifications (`FS-1` to `FS-8`)

### `FS-1`: Bounded Multi-Format Ingestion & Isolated PDF Extraction
- Support structured `JSON`, `Markdown`, `TXT`, and text-layer `PDF` packets up to `10MB` (`10,485,760` bytes) per request.
- Execute `pypdf` text-layer extraction in an isolated `spawn` child process (`PDF_WORKER_MAX_MEMORY_MB=512`, `PDF_MAX_CONCURRENT_WORKERS=2`, `PDF_PARSE_TIMEOUT_SEC=30`, `PDF_MAX_PAGES=500`, `PDF_MAX_EXTRACTED_CHARS=2000000`) (`ADV-006`).
- Strip PDF annotations, metadata, and hidden control characters; reject encrypted PDFs and PDFs containing `/JavaScript`, `/Launch`, `/EmbeddedFiles`, or `/XFA`. Any worker crash, timeout, or limit breach fails closed with `quarantined=True` and `quarantine_reason="HOSTILE_OR_MALFORMED_DOCUMENT"`.
- Apply Unicode `NFKC` normalization at ingestion before computing chunk boundaries and offsets, and redact PII/secrets locally before external LLM calls.

### `FS-2`: Hybrid RAG & Negation-Aware Citation Grounding
- Fuse `SQLite FTS5` lexical search (with sanitized `MATCH` queries and `UNINDEXED tenant_id` pre-filtering) and `numpy` cosine similarity (pre-filtered by tenant mask) via Reciprocal Rank Fusion (`k=60`).
- Require every compliance claim to reference an exact `chunk_id`, `chunk_sha256`, `page_number`, and post-NFKC character span `(start_offset, end_offset)` with `len(span_text.strip()) >= 12` for compliance claims (and `>= 3` minimum across all spans).
- Reject claims whose surrounding clause contains negation/deferral windows (`"not"`, `"no"`, `"planned"`, `"deprecated"`) or empty retrieved context, failing closed with `quarantine_reason="UNGROUNDED_CITATION"`.

### `FS-3`: 3-Tier AI Reasoning Cascade & Token/Cost Circuit Breaker
- **Primary:** Gemini (`GEMINI_MODEL_NAME`, default `gemini-3.8-flash-high`, `thinkingBudget=2048`, `maxOutputTokens=8192`) with sanitized OpenAPI 3.0 `responseSchema`.
- **Secondary:** OpenRouter fallback (`openrouter/qwen-2.5-coder-32b-instruct`) with `<think>...</think>` stripping.
- **Tertiary:** 100% offline Deterministic TPRM Heuristics backed by `config/tprm_catalog.json` (raising `CatalogNotFoundError` and routing to Tertiary if missing/corrupted).
- Enforce `MAX_SESSION_TOKEN_BUDGET=500000`, `DAILY_API_COST_LIMIT_USD=10.00`, and a `1750MB` proactive RAM watchdog (within `2048MB` ceiling).
- Partition `semantic_cache` by `(tenant_id, embedding_model_id, policy_version_hash)` and strictly bypass cache for `risk_score >= 3`.

### `FS-4`: Canonical `ActionType` Matrix & 1–5 Risk Scoring
Every evaluation must produce a `1–5` risk score and an action strictly from:
- `APPROVE_VENDOR_STANDARD` (`Risk 1–2`)
- `APPROVE_WITH_DPA_ADDENDUM` (`Risk 2–3`)
- `REQUEST_SOC2_EVIDENCE` (`Risk 3`)
- `RESTRICT_VENDOR_DATA_SCOPE` (`Risk 3–4`)
- `QUARANTINE_VENDOR_ONBOARDING` (`Risk 4–5`)
- `REVOKE_VENDOR_ACCESS` (`Risk 5`)

Any action outside this allowlist fails closed (`quarantine_reason="INVALID_ACTION_ENUM_TYPE"`).

### `FS-5`: Deterministic TPRM Safety Floors & Prompt-Injection Defense
- Force `Risk >= 4` (`QUARANTINE_VENDOR_ONBOARDING`) if:
  - Vendor handles `PII`/`PHI` without `AES-256` at-rest AND `TLS 1.2+` in-transit.
  - SOC2 Type II report is `> 365 days` old without a valid bridge letter, or bridge letter exceeds `<= 90 days` past audit period end date.
  - SOC2 audit opinion is `Qualified`, `Adverse`, or `Disclaimer`.
  - Unapproved or high-concentration fourth-party subprocessors are detected.
- Force `Risk >= 3` (`REQUEST_SOC2_EVIDENCE` or `APPROVE_WITH_DPA_ADDENDUM`) if `PHI` lacks a HIPAA BAA or cross-border `PII` lacks GDPR SCCs.
- Trigger `PROMPT_INJECTION_DETECTED` quarantine on instruction-override or mixed-case delimiter tags (`<system>`, `<instructions>`, `<untrusted_telemetry_data>`).

### `FS-6`: Deterministic Execution Overwriting & Cryptographic Sealing
- `GuardrailEngine` unconditionally overwrites `execution_payload["iam_policy"]`, `execution_payload["dlp_boundary"]`, and `execution_payload["rollback"]` using deterministic Python templates (strict identifier regex `^[a-zA-Z0-9_-]{3,64}$`, zero `"*"` wildcards, mandatory pre-revocation rollback snapshots for `RESTRICT_VENDOR_DATA_SCOPE` and `REVOKE_VENDOR_ACCESS`).
- Seal every plan with canonical JSON `plan_digest` (SHA-256) and `plan_signature` (HMAC-SHA256) including `plan_id`, `issued_at`, and `expires_at` (`<= 300s` TTL).

### `FS-7`: Principal-Derived Tenancy & Stateful HITL Checkpointing
- Authenticate transport via `MCP_API_KEY` (`hmac.compare_digest()`) and caller identity via `X-Principal-Key` mapped server-side in `api_principals` (`principal_id`, `tenant_id`, `roles`) (`ADV-007`).
- Derive `tenant_id`, `requester_id`, and `reviewer_id` exclusively server-side; return `HTTP 403` on body-spoofed mismatch or missing `reviewer` role, and `HTTP 404` / JSON-RPC `-32602` on cross-tenant ID lookups.
- Pause Tier 3–4 decisions in `hitl_checkpoints` (`<= 300s` TTL) and resume via `POST /v1/plans/{plan_id}/resume` with atomic `BEGIN IMMEDIATE` CAS, Separation of Duties (`NFKC(reviewer_id) != NFKC(requester_id)`), and `policy_version_hash` invalidation.

### `FS-8`: Tamper-Evident Hash-Chained Decision Ledger & Dual MCP Transports
- Record every terminal event (`PLAN_CREATED`, `CHECKPOINT_PAUSED`, `APPROVED`, `REJECTED`, `EXPIRED`, `QUARANTINED`, `CAS_CONFLICT`, `POLICY_INVALIDATED`) in an append-only, SHA-256 hash-chained, HMAC-sealed `decision_ledger` retained for `2555` days (`ADV-008`), blocking new `Risk >= 3` approvals (`LEDGER_INTEGRITY_VIOLATION`) if integrity verification fails.
- Expose MCP over `stdio` (newline-buffered UTF-8 JSON-RPC 2.0) and authenticated FastAPI/SSE (`/v1/sse`, `/v1/messages`, `/v1/health`, `/v1/plans/{plan_id}/resume`, plus root aliases), plus CLI (`vendor-risk-auditor`).

---

## 4. Edge Cases & Failure Handling

- **Decompression Bomb / Hostile PDF:** Worker killed at 512MB or 30s → fail-closed `HOSTILE_OR_MALFORMED_DOCUMENT` quarantine.
- **Negated Compliance Claim:** `"We do not enforce AES-256"` → rejected by negation window, quarantined as `UNGROUNDED_CITATION`.
- **Catalog Corruption:** Missing/invalid `config/tprm_catalog.json` → raises `CatalogNotFoundError`, routes to Tertiary offline heuristics, and invalidates stale `hitl_checkpoints` / `semantic_cache` via `policy_version_hash`.
- **Concurrent HITL Resume Race:** Two reviewers submit the same `approval_token` → first succeeds (`APPROVED`), second fails CAS (`rowcount == 0`) and records `CAS_CONFLICT` in `decision_ledger`.
- **Total External AI Outage:** Primary and Secondary fail → Tertiary deterministic heuristics complete evaluation offline with `< 500ms` latency.

---

## 5. Key Performance Indicators (KPIs)

| KPI | Target | Measurement Method |
|---|---|---|
| **p95 AI Audit Latency** | `< 3.5s` | OpenTelemetry span duration across Primary/Secondary evaluation |
| **Offline Heuristic Triage Latency** | `< 500ms` | Deterministic Tertiary engine benchmark |
| **Citation Grounding Accuracy** | `100%` | Zero unverified compliance claims passing `GuardrailEngine` (`EVAL-009`) |
| **Ungoverned High-Risk Leakage** | `0` | Zero `Risk >= 3` onboardings bypassing HITL/quarantine |
| **Container Memory Footprint** | `<= 2048MB` | Container RSS + isolated `512MB` PDF workers (`<= 2` concurrent) |
| **Automated Test Coverage** | `>= 90%` | `pytest --cov=src/vendor_risk_auditor --cov-fail-under=90` (`0` warnings) |
