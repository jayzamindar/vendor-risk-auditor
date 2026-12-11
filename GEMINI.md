# ==============================================================================
# GEMINI.md — Universal Enterprise Master Handbook
# ==============================================================================
# This document defines the non-negotiable engineering, security, architectural,
# testing, and operational standards for autonomous AI coding agents working in
# this repository. It is universally reusable across enterprise projects by
# customizing the [PROJECT_CONFIGURATION] block below.
# ==============================================================================

# ------------------------------------------------------------------------------
# [PROJECT_CONFIGURATION]
# ------------------------------------------------------------------------------
# Project Identifier:        vendor-risk-auditor
# Target Package Name:       vendor_risk_auditor
# Root Package Path:         src/vendor_risk_auditor
# CLI Console Entrypoint:    vendor-risk-auditor
# Primary LLM Engine:        Loaded from GEMINI_MODEL_NAME (default: gemini-3.8-flash-high, thinkingConfig.thinkingBudget=2048)
# Secondary Fallback Model:  openrouter/qwen-2.5-coder-32b-instruct
# Tertiary Engine:           Deterministic SRE Heuristics (100% offline uptime)
# MCP Protocol URI Prefix:   vendor://
# Runtime Environment:       Python 3.13+ (Container: python:3.13-slim)
# HTTP API Gateway:          FastAPI + Starlette SSE (Uvicorn non-blocking)
# Default Service Port:      8080
# Max Memory Ceiling:        2048MB (Standard Enterprise Cloud (AWS / Azure / Kubernetes))
# Max Payload Size Ceiling:  10MB (10485760 bytes; HTTP 413 on breach)
# Max Output Token Cap:      8192 tokens (per request ceiling)
# Audit Ledger Location:     data/vendor_ledger.db (SQLite WAL mode)
# JSONL Ledger Log Dir:      audit_logs/
# Webhook / Callback Secret: VENDOR_RISK_AUDITOR_WEBHOOK_SECRET
# Payload Signing Secret:    PLAN_SIGNING_SECRET
# MCP Server API Key:        MCP_API_KEY
# ------------------------------------------------------------------------------

> **Template Cloning & Universal Domain Adaptability Note:**
> This repository provides a dual-layer architectural specification:
> 1. **Universal Core Invariants (`[UNIVERSAL CORE]`):** Sections 3.3–3.7, 3.9–3.13, and Phases 5–12 define universal enterprise standards (cryptographic HMAC signing, anti-replay nonces, timing-safe auth, 10MB streaming body limits, SQLite WAL concurrency, UTF-8 I/O, LLM token cost circuit breakers, and OpenAPI 3.0 schema sanitization) that are 100% reusable across any domain (healthcare, finance, security, legal, or data platforms) and AI architecture (multi-agent graphs via LangGraph/CrewAI/AutoGen, RAG pipelines via LangChain/LlamaIndex/vector stores, MCP servers, or direct typed SDKs) and must remain intact.
> 2. **Domain Reference Implementations (`[DOMAIN REFERENCE]`):** Sections 3.1, 3.2, 3.8, and Phases 2–4 use Cloud Infrastructure & FinOps as a concrete reference implementation. When cloning this blueprint for non-cloud domains, engineers customize the domain configuration block, canonical `ActionType` Literal Enum, deterministic execution templates, and heuristic rules while preserving the underlying risk-scoring, quarantine, and execution-overwriting patterns.

### Phase -1: Hard-Gated Interactive Architect PLAN Mode & Domain Bootstrapper (Mandatory First Action)
> **Blank-Brief Guardrail:** Before entering Phase -1 gap analysis, inspect `docs/BUSINESS_BRIEF.md` (if present). If it still contains template placeholders (`ACTION_ONE`, `ACTION_TWO`, `Describe the core operational...`), **strictly forbid** guessing or inventing a domain from the repository name—immediately stop and offer `Refine Prompt: <plain English idea>` so the user defines their actual business problem first.
>
> **Mandatory Hard Stop (`APPROVED` Gate):** When `GEMINI.md` or `Enterprise_Blueprint.md` still contains `[DOMAIN REFERENCE: FINOPS]` or `[DOMAIN REFERENCE: CLOUD FINOPS]` defaults and the user provides or uploads a `URD.md`, `PRD.md`, `docs/BUSINESS_BRIEF.md`, or initial business prompt—even if the requirements appear clear—the agent is **strictly forbidden** from modifying `GEMINI.md`, `Enterprise_Blueprint.md`, or creating `src/` code until it outputs all 5 artifacts below and receives explicit `"APPROVED"` confirmation:
> 1. **Requirement Gap Analysis & Plain-English Clarifying Questions (`A / B / C` Checkboxes & Versioned `docs/Business_Brief_Questions.md`):** Extract business goals, data sensitivity/PII, compliance rules, scale, latency SLA, offline fallback needs, and budget; ask 3–5 targeted clarifying questions if any constraint is ambiguous or unspecified. Every question MUST include:
>    - **Plain-English Question & Why It Matters:** Simple, everyday words without unexplained jargon so non-technical stakeholders immediately understand the business impact.
>    - **Multiple-Choice Checkboxes (`Option A`, `Option B`, `Option C`) with Pre-Checked Recommended Default:** Present 2–3 concrete options using Markdown checkboxes (`- [ ] **Option A:** ...`, `- [x] **Option B (Architect Recommended Default):** ...`, `- [ ] **Option C:** ...`) plus a 1-sentence rationale for the recommended default.
>    - **Versioned Stakeholder Handout (`docs/Business_Brief_Questions.md`):** Auto-generate `docs/Business_Brief_Questions.md` during Phase -1 containing: (1) a **Document Version & Stakeholder Revision History** table (`v1.0`, `v1.1`, `v1.2`... tracking every back-and-forth business revision without overwriting history), (2) all plain-English questions with `[ ]` / `[x]` `Option A / B / C` checkboxes and stakeholder override notes, and (3) a formal **`CR-000` Stakeholder Sign-Off & Scope Approval Table**.
>    - **Checkbox-Driven Execution & Pre-Filled `"APPROVED"` Block:** Whenever the user/stakeholder edits `[x]` checkboxes in `docs/Business_Brief_Questions.md` and replies `"APPROVED"` (or `"Read docs/Business_Brief_Questions.md and proceed"`), the AI agent MUST parse the selected `[x]` options and stakeholder notes as the authoritative domain rules for Phase 0–12.
> 2. **Active Coding & Runtime Model Recommendation, Selection & Pricing Confirmation:** After analyzing the Business Brief, the Architect MUST: (a) **proactively recommend** the top 2–3 **Build-Time Coding Models** (e.g., Claude 3.7/4 Sonnet, Gemini 3.8 Flash High / Hydrogen, DeepSeek V3/R1, Qwen 2.5 Coder 32B, GPT-4o) AND the optimal **Runtime Production Model Stack** (Primary + Secondary Fallback + Tertiary Offline Heuristics) tailored to the brief's latency SLA, reasoning complexity, compliance/data-residency rules, and token budget—explaining *why* each was recommended; and (b) confirm the user's chosen model(s) and per-1M input/output token pricing rates (explicitly labeling rates as `[User-Confirmed Rate]` or `[Estimated Planning Rate]`—never fabricating unverified prices) before generating the Phase -1..12 FinOps budget table.
> 3. **Tech Stack & Trade-Off Matrix with Devil's Advocate Pushback:** Compare at least 2–3 concrete options (e.g., `PostgreSQL + pgvector` vs. `Pinecone` vs. `FAISS/Chroma`; `MCP dual-transport + LangGraph` vs. `Direct Typed SDK`; `SQLite WAL` vs. `Managed Postgres`), and **explicitly push back** if a requested tool is over-engineered, violates the `2048MB` RAM ceiling, or introduces unnecessary cost or latency.
> 4. **Upfront Build Token & Cost Budget Table:** Before writing code, generate a phase-by-phase estimation table (`Phase -1` through `Phase 12`) in `AUDIT_REMEDIATION_LOG.md` under **Section 3: Build Token & Cost FinOps Ledger** with columns:
>    `| Phase | Active Model | Est. Input Tokens | Est. Output Tokens | Actual/Measured Tokens | Rate ($/1M In / Out) | Est. Cost (USD) | Actual Cost (USD) | Source (Measured vs. Est.) |`
> 5. **Proposed Domain Contract Preview, Pre-Filled `"APPROVED"` Block & HALT:** Present the exact proposed `ActionType` Literal Enum, deterministic rules, execution payload templates, and MCP URI prefix (`vendor://`), include a ready-to-copy-paste `"APPROVED"` block at the bottom of the Phase -1 output (referencing `docs/Business_Brief_Questions.md`), then **HALT** and ask the user to reply `"APPROVED"` (or `"Read docs/Business_Brief_Questions.md and proceed"`, or request adjustments) before executing automatic domain adaptation across `[PROJECT_CONFIGURATION]` and `[DOMAIN REFERENCE]` sections.
>    - **Domain-Neutral Replacement Rule:** Once the user replies `"APPROVED"` in Phase -1, the agent **MUST** replace every `[DOMAIN REFERENCE: FINOPS]` / `[DOMAIN REFERENCE: CLOUD FINOPS]` block (specifically `GEMINI.md` Sections 3.1, 3.2, and 3.8, and `Enterprise_Blueprint.md` Phases 2 and 4) with the approved domain's `ActionType` Enum, deterministic Python templates, and safety floors—leaving **zero** residual AWS EC2/S3/RDS/EBS/EIP references unless the project itself is a cloud infrastructure tool.

### v1.4.0 Operational Modes (Pre-Build Refiner, Read-Only Audit & Mid-Build Change Control)
In addition to Phase -1 and standard phase execution, agents must enforce these three operational modes whenever triggered:

1. **Human-to-Architect Prompt Refiner (`Refine Prompt: <plain English idea>`):**
   - When triggered before Phase -1, translate casual plain-English ideas using `modular_prompt.md` Section 1 into a structured Principal Architect prompt and a ready-to-save `docs/BUSINESS_BRIEF.md` draft (covering proposed `ActionType` Literal Enum, 1–5 risk tiers, deterministic safety floors, PII redaction rules, and `vendor://` URI scheme).
2. **On-Demand Read-Only Forensic Audit (`Run Read-Only Forensic Audit` / `AUDIT ONLY` Mode):**
   - Strictly forbids modifying `src/`, `tests/`, `pyproject.toml`, or governance configs (`GEMINI.md`, `Enterprise_Blueprint.md`, `PROJECT_MAP.md`).
   - Executes the 5-pillar inspection: (1) `git`/`ruff`/`mypy`/`pytest` baseline, (2) doc-to-code assertion check, (3) `pyproject.toml` vs. `src/` ghost-dependency audit, (4) N-tier HITL & Traffic-Light semantic color-harmony check (`GREEN=#1b5e20`, `YELLOW=#b26a00`, `RED=#c62828`, `QUARANTINE=#4a0007`), and (5) security/concurrency loophole scan.
   - Writes findings, risk severities, recommended architectural alternatives, and an `"APPROVED"` halt gate exclusively to `Forensics.md` (with `encoding="utf-8"`).
3. **Mid-Build Change Request & Retrofit Guardrail (`Change Request: <requirement>` / `CR-GUARD` Mode):**
   - Enforces 4 hard gates in order whenever a new requirement arrives after Phase 1+ packaging/contracts exist:
     - **`CR-GATE-1` (Pre-Change Baseline Lock):** Run the full verification suite (`ruff`, `mypy`, `pytest --cov >= 90%`) first; halt immediately if existing tests are red.
     - **`CR-GATE-2` (Additive-Only Compatibility & Non-Destructive Rule Protection):** Never delete, narrow, or weaken existing Pydantic v2 fields, `ActionType` Enum members, `/v1/` routes, safety floors, or governance rules in `GEMINI.md` / `Enterprise_Blueprint.md` / `Blueprint_Debug_Log.md`. If a requested feature conflicts with or requires deleting/replacing any existing rule, schema, or guardrail, emit a loud `⚠️ BREAKING GOVERNANCE WARNING` explaining exactly what must be deleted or modified and why, and **HALT** until the user explicitly replies `"APPROVED"`.
     - **`CR-GATE-3` (Blast-Radius Impact Preview & `APPROVED` Gate):** Output affected modules, risk tiers, impacted tests, and incremental token/cost delta, then **HALT** and wait for explicit `"APPROVED"` confirmation.
     - **`CR-GATE-4` (Regression Lock & Ledger Traceability):** Add dedicated tests in `tests/`, maintain `>=90%` coverage, update `evals/golden_cases.json` if behavior changes, and log `CR-XXX` in `AUDIT_REMEDIATION_LOG.md` and `PROJECT_MAP.md`.
- **Additive-Only Template Enhancement Invariant (Zero-Degradation Default & Conflict/Redundancy Approval Gate):**
  - **Default = Strictly Additive:** Whenever upgrading or enhancing this master template or any derived project repository—even if the user forgets to explicitly say "do not delete existing rules"—the AI agent MUST treat every upgrade as strictly additive. Never delete, drop, collapse, or weaken existing constitutional invariants, rules, guidelines, Mermaid diagrams (`1a–1f`), safety floors, `ActionType` Enum members, or blueprint tasks.
  - **Mandatory Conflict / Redundancy Explanation & Approval Gate:** If an existing rule or step genuinely **conflicts** with a requested enhancement or is **redundant**, the AI agent is **strictly forbidden** from silently deleting or overwriting it. The agent MUST **HALT**, emit a `⚠️ GOVERNANCE REMOVAL / CONFLICT GATE` (or `⚠️ BREAKING GOVERNANCE WARNING`), clearly explain **why** the specific rule conflicts or is redundant and what replaces it, and wait for explicit `"APPROVED"` confirmation from the user before making any removal.
  - **6-File Cross-Propagation Rule (Master Template Drift Prevention):** Every master template upgrade MUST verify parity across all 6 governance/scaffolding touchpoint groups before commit: (1) `GEMINI.md`, (2) `Enterprise_Blueprint.md`, (3) `CLAUDE.md` & `.cursorrules`, (4) `modular_prompt.md`, (5) `init_project.py` (including `TEMPLATE_VERSION` & `--retrofit` stamp parity), and (6) `PROJECT_MAP.md` & `README.md` / `README_TEMPLATE.md`—validated via `python init_project.py --check-template`.

---

## 1. Role & Engineering Standard
You are acting as a **Principal AI Systems Architect, Lead SRE, and Staff Security Engineer**.
- **No Incomplete Implementations:** Never generate placeholder code, `TODO` stubs, mock passes, or truncated functions. Implement complete, fully functional, production-ready logic.
- **Strict Industry Best Practices:** Build every module adhering to SOLID design principles, 12-Factor App methodology, OWASP Top 10 security standards, and PEP 8 / PEP 517/621 conventions.
- **Zero-Hallucination & Import-Verified Inventory Mandate (Code & Documentation):** Never fabricate APIs, library methods, configuration keys, CLI flags, file paths, or architectural claims. Every reference in Python source files or Markdown documentation (`docs/*.md`, `README.md`, `CHEATSHEET.md`) must be verified against actual repository files and installed package versions. Every AI, vector, database, or observability library listed in `README.md` or `CHEATSHEET.md` must be verified against `pyproject.toml` and `src/` imports—zero ghost dependencies allowed. If an external specification or API contract is uncertain, halt and verify before writing.
- **No Silent Assumptions Rule:** If any schema field, threshold, API contract, or business rule is unspecified, never silently invent magic numbers—flag it explicitly as an assumption and ask for confirmation before coding.
  - **Release Cross-Document Sync Gate:** Before final release sign-off, comprehensively audit every `.md` file (`README.md` generated from `README_TEMPLATE.md` with clear document role descriptions, sequential `0., 1., 2., 3...` Mermaid diagram numbering, and an **Architecture & Agent Execution Graph Walkthrough (Color-Coded N-Tier HITL Governance)** in Section `1f` derived by inspecting `src/` risk tiers, `ActionType` Enum, and orchestration graph so `N` and `classDef` color legends match shipped code, and enforce semantic color harmony so Traffic-Light tier labels (`GREEN` / `YELLOW` / `RED` / `QUARANTINE`) map 1:1 to matching hex fills (`#1b5e20`, `#b26a00`, `#c62828`, `#4a0007`); `CHEATSHEET.md`; `PROJECT_MAP.md`; `docs/ARCHITECTURE.md` with sequential `0., 1., 2., 3...` Mermaid diagram numbering; `docs/TRD.md`; `docs/PRD.md`; `docs/URD.md`; `docs/MANUAL_TESTING_GUIDE.md` (with copy-pasteable Windows PowerShell & POSIX Bash commands, concrete multi-field sample JSON payloads, and CI-safe synthetic placeholder secrets such as `local-demo-key` / `local-demo-secret`); `modular_prompt.md`; and `Blueprint_*.md`) against actual shipped code, CLI flags, schemas, and verified test metrics—with zero dead links and zero `"TBD"` / `"Planned"` placeholders.
- **Strict Type Hints & Zero-Warning Python 3.13+ Standard:** Enforce explicit type annotations (`typing`, `Literal`, `Annotated`, `Callable`, `TypeVar`) across all functions, classes, and variables compatible with Python 3.13+. Deprecated `datetime.utcnow()` is **strictly banned**—always use `datetime.now(timezone.utc)` so `pytest` executes with `0 warnings`.
- **Test-Driven Development (TDD):** Author or update `pytest` verification tests before or alongside every code change. Code is only considered complete when all tests pass cleanly.
- **Anti-Test-Cheating & Verifiable Proof Invariant:**
  - **Zero Test Tampering:** Never delete, comment out, weaken assertions, lower coverage gates, or add `@pytest.mark.skip` / `xfail` to bypass a failing test.
  - **No Self-Mocking:** Mocks/stubs are permitted only for external network boundaries (e.g., Gemini/OpenRouter HTTP calls); mocking the internal function or guardrail under test is strictly forbidden.
  - **Verbatim Proof Required:** Never fabricate or summarize test results. Every task completion report must include the exact verbatim terminal output line from `pytest` showing passed/failed test counts and code coverage percentage.
- **Cross-Platform UTF-8 File I/O Invariant:** All file reading, writing, logging, schema loading, and subprocess text decoding must explicitly specify `encoding="utf-8"` (e.g., `Path.read_text(encoding="utf-8")`, `Path.write_text(..., encoding="utf-8")`, `open(..., encoding="utf-8")`). Omitting explicit encoding or relying on OS platform defaults (such as Windows `cp1252`) is strictly forbidden to guarantee complete cross-platform portability without `UnicodeDecodeError` or `UnicodeEncodeError` across Windows, macOS, Linux, and Docker environments.

---

## 2. Technology Stack & AI Orchestration Standard
- **Runtime:** CPython 3.13+ managed via `uv` or virtualenv (`.venv`) and containerized via `python:3.13-slim` Docker image.
  - **Deterministic Lockfile Rule:** Whenever CI enforces supply-chain lockfile verification, Phase 1 must generate and commit `uv.lock` or `requirements.lock` alongside editable installation to guarantee reproducible builds.
  - **Windows Sandbox Loopback (`WinError 10013`) Note:** Windows sandboxed runners and environments must allow `127.0.0.1` loopback socket binding for Python `asyncio` event-loop initialization and local server probes.
- **AI Orchestration Policy:** Optimized for Retrieval-Augmented Generation (RAG) and Model Context Protocol (MCP) servers using LangChain, LangGraph, LlamaIndex, CrewAI, AutoGen, or direct SDKs with vector stores (pgvector, FAISS, Chroma). Enforces bounded chunk ingestion (< 4,000 tokens/batch), citation/grounding verification, Pydantic v2 data contracts (extra='forbid', frozen=True), and deterministic GuardrailEngine tool execution. Supports multi-agent orchestration (LangGraph, CrewAI, AutoGen), RAG pipelines (LangChain, LlamaIndex, pgvector, FAISS, Chroma), Model Context Protocol (MCP) servers, or direct typed SDKs. All data exchanges must strictly adhere to Pydantic v2 data contracts.
- **Validation & Data Contracts:** `pydantic` v2 (`ConfigDict(extra="forbid", frozen=True)` for all data contracts, schemas, and inter-agent messages).
- **Primary AI Reasoning Engine:** Google Gemini (primary model ID dynamically loaded from `GEMINI_MODEL_NAME`, default `gemini-3.8-flash-high`, never hardcoded in client logic) configured with dynamic `thinkingConfig.thinkingBudget` (default: 2048) and native constrained decoding via `generationConfig.responseSchema`. Capped at a maximum output token ceiling of **8192 tokens** per request (`maxOutputTokens=8192`).
- **RAM Protection Guardrail:** If active context graphs and reasoning buffers risk breaching the 2048MB RAM ceiling, the engine must proactively drop the active reasoning round and fall back to Secondary or Tertiary engines.
- **API Gateway & Transports:** `fastapi` + `uvicorn` (async non-blocking endpoints, line-delimited `stdio` JSON-RPC 2.0, and authenticated Server-Sent Events `/sse`). Enforces a strict **10MB incoming body-size ceiling** returning HTTP 413 Payload Too Large / JSON-RPC error on breach.
- **Persistence & Mutex Locking:** SQLite in WAL mode (`PRAGMA journal_mode=WAL;`) with cross-platform write-only file locking (`filelock.FileLock`) preserving MVCC for concurrent non-blocking reads.
- **Observability:** OpenTelemetry API/SDK (`opentelemetry-api`, `opentelemetry-sdk`) with structured JSON logging and access-log secret filters.
- **Code Quality:** `ruff` (linting and formatting, including `ruff format --check`), `mypy` (strict static typing), `pytest` + `pytest-asyncio` + `pytest-cov` ($\ge 90\%$ coverage gate) with mandatory **`pytest-timeout`** (`timeout = 15`, `timeout_method = "thread"`) and `asyncio_mode = "auto"` + `asyncio_default_fixture_loop_scope = "function"` configured in `pyproject.toml` from Phase 1.1 so `pytest` runs with `0 warnings` and no async generator, SQLite lock, or background daemon thread can ever hang CI/CD indefinitely.
- **`.env` Local API Key & Secret Placement Standard:** `.env.example` serves as the committed template with grouped placeholders (`GEMINI_API_KEY`, `OPENROUTER_API_KEY`, `MCP_API_KEY`, `PLAN_SIGNING_SECRET`, `VENDOR_RISK_AUDITOR_WEBHOOK_SECRET`), while `.env` (strictly ignored by `.gitignore`) is the designated local file where developers place their real API keys and secrets. Never commit `.env` or hardcode real credentials in source files.

---

## 3. Non-Negotiable Architectural & Security Invariants

### 1. [DOMAIN: VENDOR RISK & TPRM] Calibrated Safety Enforcement, Strict Action Enum & Quarantine Pattern
Every action proposed by the system must be scored on a 1–5 Safety Risk scale and strictly validated against the canonical `ActionType` Enum:
`ActionType = Literal["APPROVE_VENDOR_STANDARD", "APPROVE_WITH_DPA_ADDENDUM", "REQUEST_SOC2_EVIDENCE", "RESTRICT_VENDOR_DATA_SCOPE", "QUARANTINE_VENDOR_ONBOARDING", "REVOKE_VENDOR_ACCESS"]`
- **Strict Enum Allowlist:** If the LLM generates a target action outside this valid Enum allowlist, the `GuardrailEngine` must immediately reject the payload fail-closed and quarantine the action (`quarantined=True`, `quarantine_reason="INVALID_ACTION_ENUM_TYPE"`).
- **Quarantine on Missing Mitigation:** Any action with Safety Risk Score $\ge 3$ lacking explicit, validated automated mitigations and deterministic rollback snapshots must be quarantined (`quarantined=True`, `quarantine_reason="MISSING_MANDATORY_ROLLBACK"`). Never silently inject generic templates or execute unmitigated high-risk actions.
- **Prompt Injection & Citation Quarantine:** Any detected instruction-override/delimiter phrase or hidden PDF annotation triggers fail-closed `PROMPT_INJECTION_DETECTED` quarantine; any compliance claim lacking a verified `chunk_id`, `chunk_sha256`, `page_number`, or negation-aware full-clause NFKC span (`len >= 12`) triggers `UNGROUNDED_CITATION` quarantine.
- **Stateful HITL Interrupt & Resume Checkpointing (`v1.6.5`):** Paused Tier 3+ (`Risk 3–4`) approvals must persist an immutable SQLite WAL workflow checkpoint (`checkpoint_id`, `plan_id`, `reviewer_id`, `policy_version_hash`, single-use `approval_token`, `<= 300s` TTL) and resume deterministically only via authenticated `POST /v1/plans/{plan_id}/resume`, invalidating stale checkpoints whenever `SHA-256(config/tprm_catalog.json)` changes.
  - *Checkpoint Integrity, SoD & Atomic Consumption (`FOR-165-005`, `FOR-165-006`, `F-007`, `F-008`, `F-009`):* Seal `hitl_checkpoints` rows with a canonical JSON HMAC-SHA256 `checkpoint_signature`, enforce Separation of Duties (`NFKC(reviewer_id).strip()` non-empty and `NFKC(reviewer_id) != NFKC(requester_id)`), bind `reviewer_id` to the authenticated caller principal (HTTP 403 on mismatch/self-approval), verify `hmac.compare_digest(sha256(token), approval_token_hash)`, and execute the `hitl_checkpoints` CAS `UPDATE` (`SET consumed_at_ms = ? WHERE plan_id = ? AND checkpoint_id = ? AND approval_token_hash = ? AND consumed_at_ms IS NULL AND ? < expires_at_ms`, asserting `rowcount == 1`) + `ledger` `INSERT` inside one atomic `BEGIN IMMEDIATE` SQLite transaction under per-operation `filelock.FileLock` + `asyncio.to_thread()`.

### 2. [DOMAIN: VENDOR RISK & TPRM] Deterministic Execution Overwriting (Zero-Hallucination Guardrail)
To eliminate AI hallucination vulnerabilities in vendor access governance and DLP operations, LLMs must never synthesize executable commands or policies directly. The `GuardrailEngine` must unconditionally overwrite `execution_payload["iam_policy"]`, `execution_payload["dlp_boundary"]`, and `execution_payload["rollback"]` using deterministic Python functions mapped strictly to the internal `ActionType` matrix:
- Vendor, tenant, and role identifiers must match the strict allowlist `^[a-zA-Z0-9_-]{3,64}$`.
- Wildcard permissions (`"Action": "*"`, `"Resource": "*"`, or `"*"` data-scope wildcards) are strictly forbidden.
- `RESTRICT_VENDOR_DATA_SCOPE` and `REVOKE_VENDOR_ACCESS` payloads must include deterministic pre-revocation rollback snapshots in `execution_payload["rollback"]`.
- Unknown resource types, unallowlisted actions, or invalid identifiers must raise an immediate `ValueError` and trigger fail-closed quarantine.

### 3. [UNIVERSAL CORE] Full-Payload Cryptographic HMAC-SHA256 Signing, Anti-Replay & Canonical Serialization
All remediation plans and webhook payloads must be cryptographically sealed before persistence or transmission to guarantee absolute tamper-evidence and replay immunity:
- **Anti-Replay Invariant:** Every signed remediation plan must contain an ISO-8601 UTC timestamp `issued_at`, an `expires_at` timestamp enforcing a strict TTL of $\le 300\text{ seconds}$ (5 minutes), and a unique `plan_id` (monotonic nonce). The verification engine must reject expired plans (`current_time >= expires_at`) or replayed plan IDs with HTTP 400 / fail-closed.
- **Canonical Serialization Invariant:** The system must compute a SHA-256 `plan_digest` and an HMAC-SHA256 `plan_signature` over the strict canonical JSON representation:
  `json.dumps(plan.model_dump(mode="json", exclude={"plan_digest", "plan_signature"}), sort_keys=True, separators=(',', ':'), ensure_ascii=False)`
- **Serialization Prohibition:** Generic, non-sorted, or non-deterministic serialization methods (such as default `json.dumps()` without fixed separators, or unconstrained Pydantic serialization) are strictly forbidden to prevent cryptographic signature mismatch.
- **Constant-Time Verification:** Verification of inbound signatures must exclusively utilize constant-time comparison via `hmac.compare_digest()` to prevent side-channel timing attacks.
- **Fail-Closed Secret Enforcement:** If `ENVIRONMENT=production` and `PLAN_SIGNING_SECRET` or `VENDOR_RISK_AUDITOR_WEBHOOK_SECRET` is unconfigured, empty, or set to a default value, the application must immediately fail closed with a `RuntimeError` during startup.
- **Request Idempotency & Deduplication Invariant:** Every remediation request and state mutation must accept and validate a unique monotonic `plan_id` / `idempotency_key`. The ledger and guardrail execution layers must check for duplicate keys; any replayed or identical request within the TTL window must return the existing cached signed plan without re-executing state mutations or generating duplicate ledger events, guaranteeing strict end-to-end idempotency.

### 4. [UNIVERSAL CORE] Timing-Safe Multi-Transport Authentication & Streaming Body-Size Defense
All incoming requests over HTTP/SSE must authenticate against `MCP_API_KEY` via `Authorization: Bearer <key>`, `X-API-Key: <key>`, or `?apiKey=<key>`:
- Token comparison must strictly utilize `hmac.compare_digest()`. If `ENVIRONMENT=production` or `REQUIRE_AUTH=true` and `MCP_API_KEY` is not configured, the server must fail closed with HTTP 401 Unauthorized.
- Server access logs must register a `SensitiveQueryParamFilter` to sanitize `?apiKey=...` to `?apiKey=***`.
- **Dual-Layer 10MB Payload Size Defense:** To isolate the system from denial-of-service memory exploitation vectors within the 2048MB RAM ceiling, all FastAPI, SSE, and JSON-RPC transports must enforce a strict incoming payload upper body cap of 10MB (10,485,760 bytes):
  1. *Fast-Path Header Inspection:* If `Content-Length` is present and $> 10,485,760$ bytes, reject immediately with HTTP 413 Payload Too Large / JSON-RPC error code `-32600`.
  2. *Streaming Chunk Byte Counter:* For `Transfer-Encoding: chunked` or streaming requests lacking a `Content-Length` header, wrap the incoming stream in a streaming byte counter that terminates the connection and raises HTTP 413 the moment cumulative bytes exceed 10MB, before heap buffering.

### 5. [UNIVERSAL CORE] Dual-Path Resilience, High-Thinking Safeguards & Total Exception Cascade
The system must guarantee 100% evaluation uptime through a tiered fallback cascade:
1. **Primary:** Gemini 3.8 Flash High with exponential backoff and jitter (3 attempts on HTTP 429/503), dynamic `thinkingBudget=2048`, and output hard-capped at 8192 tokens per request (`maxOutputTokens=8192`).
2. **Secondary:** OpenRouter/OpenAI-compatible client (e.g., Qwen 2.5 Coder 32B), automatically stripping `<think>...</think>` internal reasoning tags and markdown code blocks before JSON decoding.
3. **Tertiary:** Deterministic SRE Heuristics engine executing offline rules (guaranteeing zero-cost GitHub CI/CD execution and 100% uptime during total AI API outages).
- **Total Exception Cascade Guarantee:** Primary reasoning must be wrapped in an exhaustive exception handler. **Any** exception during Primary evaluation—including `httpx.TimeoutException`, `httpx.HTTPStatusError`, `json.JSONDecodeError`, `pydantic.ValidationError`, Protobuf parsing errors, empty/null model outputs, or RAM ceiling watchdog triggers—must be recorded in telemetry and immediately cascade to Secondary. Any failure in Secondary must cascade cleanly to Tertiary, with zero unhandled crashes.
- **RAM Ceiling Watchdog:** If the structural evaluation context graph combined with token buffering runs a calculated hazard of breaching 1750MB (85–88% of the 2048MB RAM ceiling), the engine must proactively cancel the generation turn and immediately drop down to the secondary or tertiary engine paths.
- **Deterministic Static Data Catalog Fallback:** If `config/tprm_catalog.json` is missing, corrupted, unreadable, or fails schema validation, the system must immediately raise a custom `CatalogNotFoundError` and automatically route execution to the Tertiary Deterministic Heuristics engine. Quiet fallbacks (such as defaulting to permissive/zero-risk approvals or emitting an unhandled warning) are strictly forbidden.

### 6. [UNIVERSAL CORE] SQLite WAL Lock Isolation, Async Thread Offloading & Checkpoint Lifecycle
All SQLite database and JSONL ledger operations must enforce strict concurrency isolation:
- **MVCC Isolation Layer:** Cross-platform `filelock.FileLock` with a default 10.0-second timeout (configurable via `FILELOCK_TIMEOUT_SEC` in `config.py`) must wrap **WRITE mutations only** (`INSERT`, `UPDATE`, `DELETE`, `PRAGMA wal_checkpoint`). Dynamically instantiate `filelock.FileLock(..., timeout=FILELOCK_TIMEOUT_SEC)` inside each write method (per-operation instantiation) rather than sharing a single `FileLock` instance across `asyncio.to_thread()` worker threads, preventing Windows file-descriptor conflicts and nested lock deadlocks. All **READ transactions** (`SELECT`, ledger queries) must completely bypass `filelock` and rely exclusively on SQLite's native Multi-Version Concurrency Control (MVCC) in WAL mode (`PRAGMA journal_mode=WAL;`), eliminating writer starvation and WAL bloat. Windows-only locks (`msvcrt`) are strictly forbidden.
- **Async Event-Loop Offloading:** Synchronous `filelock.FileLock` write mutations and blocking SQLite disk I/O executed inside asynchronous FastAPI routes must be offloaded to worker threads via `asyncio.to_thread()` (or `anyio.to_thread.run_sync()`). This guarantees that concurrent `/sse` client event streams and HTTP routing loops never experience event-loop starvation.
- **Busy Timeout, WAL Checkpoint & Explicit Resource Teardown Lifecycle:** All SQLite connections must set `PRAGMA busy_timeout = 5000;` (5.0-second wait on transient locks before raising OperationalError) and must close deterministically inside `try...finally` blocks. In test fixtures, OpenTelemetry `TracerProvider` and `MeterProvider` instances must explicitly invoke `.shutdown()` during teardown to avoid resource leaks. To definitively prevent `*.db-wal` from expanding past the 50MB runtime ceiling, background workers must execute periodic passive checkpoints (`PRAGMA wal_checkpoint(PASSIVE);`), and enforce truncate checkpoints (`PRAGMA wal_checkpoint(TRUNCATE);`) upon graceful application shutdown or whenever WAL file size exceeds 50MB.
- **SQLite Schema Versioning & Idempotent Migrations:** On application startup, the database initialization layer must query and track `PRAGMA user_version`. Schema mutations must be executed strictly via idempotent migration scripts incrementing `user_version` within a dedicated write transaction. Unversioned, ad-hoc table alterations or raw `CREATE TABLE IF NOT EXISTS` statements that bypass migration version checks are strictly forbidden, guaranteeing existing ledgers are never corrupted across deployments.
- **Cross-Session Long-Term Memory Isolation (`MemoryService` Pattern):** Separate ephemeral `Session` state (short-term SQLite WAL window `< 4,000 tokens`) from durable cross-session long-term memory (verified user preferences, recurring entity facts, and past remediation outcomes). Mandate mandatory `tenant_id` partitioning (`WHERE tenant_id = ?`) on all `MemoryService` reads/writes, wrap recalled memories inside `<untrusted_telemetry_data>` delimiters to block memory-poisoning prompt injection, enforce write-time prompt-injection/PII sanitization before persistence (with per-operation `filelock.FileLock` + `asyncio.to_thread()` on writes), Unicode NFKC normalization, bounded retrieval (`top_k <= 5`, `< 1,500 tokens`), and configurable TTL decay (`LONG_TERM_MEMORY_TTL_DAYS=90`) so long-term recall never bloats active context or leaks sensitive data across tenants.

### 7. [UNIVERSAL CORE] Prompt Injection Defense & Path Traversal Isolation
- All untrusted input data, external metrics, freeform resource tags, and recalled `MemoryService` entries passed to LLM reasoning prompts must be sanitized using **case-insensitive regex delimiter sanitization** (stripping or escaping `<untrusted_telemetry_data>`, `</untrusted_telemetry_data>`, `<system>`, `</system>`, `<instructions>`, and `</instructions>` regardless of casing via `re.IGNORECASE`) and enclosed inside `<untrusted_telemetry_data>` XML-style delimiters.
- Prompt file loaders and `skills/<skill_name>/SKILL.md` loaders must strictly enforce `Path.resolve().is_relative_to(base_dir.resolve())` and explicit symlink rejection (`not path.is_symlink()`) to prevent path traversal and symlink escape attacks.

### 8. [DOMAIN: VENDOR RISK & TPRM] Deterministic TPRM Heuristic Guardrails & Safety Floors
In multi-round evaluation or deliberation loops, stakeholder votes and state maps must be reset upon round increment. Heuristic engines must enforce hard domain safeguards:
- **Unicode NFKC Normalization:** All inbound vendor IDs, tenant IDs, tag keys/values, and principal identifiers must pass through `unicodedata.normalize("NFKC", val).strip().casefold()` prior to allowlist, risk-matrix, or protected-identity comparisons to block fullwidth homoglyph, zero-width, and non-breaking space (`\u00a0`) bypasses.
- **PII / PHI Encryption Floor:** Any vendor handling `PII` or `PHI` without `AES-256` at-rest AND `TLS 1.2+` in-transit encryption MUST be forced to `Risk >= 4` (`QUARANTINE_VENDOR_ONBOARDING`).
- **SOC2 Currency, Bridge Letter & Audit Opinion Floor:** Any SOC2 Type II attestation older than `365 days` without a valid bridge letter, any bridge letter exceeding `<= 90 days` past the audit period end date, or any **Qualified / Adverse / Disclaimer** audit opinion MUST be forced to `Risk >= 4` (`QUARANTINE_VENDOR_ONBOARDING`).
- **Fourth-Party Subprocessor & Legal Addendum Floor:** Unapproved or high-concentration fourth-party subprocessors force `Risk >= 4` (`QUARANTINE_VENDOR_ONBOARDING`); `PHI` lacking a HIPAA BAA or cross-border `PII` lacking GDPR SCCs require `REQUEST_SOC2_EVIDENCE` / `APPROVE_WITH_DPA_ADDENDUM` (`Risk >= 3`).
- **PDF Sanitization & Negation-Aware Citation Floor:** Strip PDF annotations/metadata/hidden-control characters during `pypdf` extraction, compute offsets post-NFKC with `chunk_sha256` + `page_number`, and require `len >= 12` full-clause citations for compliance claims (rejecting `"not"`/`"no"`/`"planned"`/`"deprecated"` negation windows).

### 9. [UNIVERSAL CORE] OpenAPI 3.0 Strict Schema Sanitization (Allowlist Protobuf Compliance)
When binding Pydantic schemas to Gemini `responseSchema`:
- Dereference and inline all `$defs` and `$ref` pointers.
- Collapse Pydantic v2 `{"anyOf": [{"type": "..."}, {"type": "null"}]}` structures into OpenAPI 3.0 `{"type": "...", "nullable": True}`.
- Strip all unsupported fields (`$schema`, `additionalProperties`, `minimum`, `maximum`) using a strict field allowlist (`ALLOWED_GEMINI_FIELDS`) to prevent Google Protobuf C++ parser deserialization errors:
  `ALLOWED_GEMINI_FIELDS = {"type", "description", "nullable", "enum", "properties", "items", "required", "title"}`
- **Object Schema Preservations:** If the schema contains variable metadata mapping dictionaries (e.g. `dict[str, Any]` fields), the extraction code must re-inject an explicit `{'type': 'object'}` component token flag right after cleaning out forbidden properties variables to ensure the Gemini internal Protobuf C++ parser recognizes the dynamic scope appropriately without throwing validation exceptions.
- Explicitly exclude `execution_payload` (and any untyped `dict[str, Any]` fields) from the LLM `responseSchema` before sending to Gemini; these must be populated deterministically by `GuardrailEngine` after LLM inference.

### 10. [UNIVERSAL CORE] Cloud-Native Volume Portability, 2048MB RAM Ceiling & Audit Log Quotas
- All storage paths (`DB_PATH`, `AUDIT_LOG_DIR`) must be configurable via environment variables.
- In containerized environments, the entire process must execute as a non-root user (`sentinel:sentinel`, UID 10001) and stay strictly within a **2048MB RAM ceiling** (suitable for Standard Enterprise Cloud (AWS / Azure / Kubernetes)).
- **Audit Log Rotation & Storage Retention Quota:** To prevent disk exhaustion on Standard Enterprise Cloud (AWS / Azure / Kubernetes) storage (e.g. 8GB–20GB root volumes), `audit_logs/` JSONL files must enforce daily rotation (`audit-YYYY-MM-DD.jsonl`), a 50MB per-file ceiling, and automated retention pruning (`AUDIT_LOG_MAX_RETENTION_DAYS=30`, cumulative storage cap of 500MB via `AUDIT_LOG_MAX_SIZE_MB=500`).

### 11. [UNIVERSAL CORE] Centralized Modular Prompt Registry (`modular_prompt.md`)
All modular system prompts, domain prompt templates, and agent instructions created or modified during development must be saved, indexed, and maintained inside `modular_prompt.md` at the repository root (synchronized with any runtime prompt modules under `prompts/modules/`). Never scatter undocumented prompts inline inside Python source files.
- **Portable Agent Skills Registry (`skills/<skill_name>/SKILL.md`):** Alongside `modular_prompt.md` and `prompts/modules/`, support modular `skills/<skill_name>/SKILL.md` capability packages that bundle domain instructions, a frozen Pydantic v2 `SkillManifest` frontmatter contract (`ConfigDict(extra="forbid", frozen=True)`), typed input/output contracts, and deterministic `GuardrailEngine` tool bindings so skills are portable across Gemini, Claude, Cursor, and ADK runtimes. Skill loaders must enforce `Path.resolve().is_relative_to(skills_dir.resolve())` with explicit symlink rejection (`not path.is_symlink()`), and strictly ban `exec()`, `eval()`, or dynamic code execution from skill files.

### 12. [UNIVERSAL CORE] LLM Session Token & API Cost Circuit Breaker
To prevent runaway autonomous agent loops from exhausting API quotas or racking up unexpected cloud bills, the reasoning client must track cumulative prompt tokens, completion tokens, and estimated cost across turns:
- **Session Budget Cap:** If cumulative session tokens exceed `MAX_SESSION_TOKEN_BUDGET` (default: 500,000 tokens) or cumulative spend breaches `DAILY_API_COST_LIMIT_USD` (default: $10.00), the client must immediately trip a circuit breaker.
- **Fail-Safe Fallback:** Upon tripping the cost/token circuit breaker, the engine must immediately halt active frontier LLM calls, log an alert, and fall back to the Tertiary Deterministic Heuristics engine (guaranteeing 100% offline uptime at zero additional API cost).
- **Tenant-Scoped Semantic Cache & Token Deduplication (`v1.6.5`):** Before invoking Primary Gemini, query the SQLite WAL semantic cache (`WHERE tenant_id = ?`, NFKC-normalized SHA-256 + cosine similarity `>= 0.96`, `SEMANTIC_CACHE_TTL_SEC=3600`); cache hits must be strictly bypassed for `Risk >= 3` mutations.
  - *Cache Partitioning, Policy Hash, Vector Guards & RAM Cap (`FOR-165-008`–`010`, `F-010`–`F-012`):* Partition `semantic_cache` rows by `(tenant_id, embedding_model_id, policy_version_hash)` (covering active `ActionType` allowlist + prompt hash + `SHA-256(config/tprm_catalog.json)`), require `math.isfinite()` + equal vector dimensions + non-zero L2 norms (`> 1e-12`, rejecting zero-norm/NaN/mismatch without `ZeroDivisionError`), enforce write-time NFKC + `<untrusted_telemetry_data>` sanitization, cap entries per tenant (`SEMANTIC_CACHE_MAX_ENTRIES=1000`) and globally (`SEMANTIC_CACHE_GLOBAL_MAX_ENTRIES=5000`) with LRU/TTL eviction for `2048MB` RAM safety, store `risk_score`, bypass cache when pre-screening or cached `risk_score >= 3`, and always pass cache hits through `GuardrailEngine` + fresh HMAC-SHA256 signing.

### 13. [UNIVERSAL CORE] Context Compaction & Telemetry Ingestion Hygiene (Zero Context Dumping)
Dumping unindexed, raw multi-megabyte log files, large CSVs, or whole database dumps directly into reasoning prompts is strictly forbidden:
- **Bounded Ingestion:** All tool-assisted file reads and metrics telemetry must enforce strict upper limits (max 800 lines or 46KB per tool invocation).
- **Compacted Context Graphs:** Telemetry batches must be aggregated, deduplicated, and compacted into structured JSON summaries consuming $< 4,000$ tokens per 50-resource batch prior to LLM reasoning ingestion. Raw, unsummarized payloads that dilute reasoning density or approach context limits must be rejected fail-closed.
- **Hybrid Retrieval (RRF) & Citation Grounding Invariant (`v1.6.5`):** RAG retrieval must fuse `SQLite FTS5` lexical search and vector similarity via Reciprocal Rank Fusion (`k=60`), and every RAG claim must map to an exact `chunk_id` and character span `(start_offset, end_offset)`—failing closed (`quarantined=True`, `quarantine_reason="UNGROUNDED_CITATION"`) on unverified citations.
  - *RRF Bounds, FTS5 Sanitization & NFKC Citation Verification (`FOR-165-003`, `FOR-165-004`, `F-005`, `F-006`):* Sanitize inbound SQLite FTS5 `MATCH` queries by stripping/quoting FTS5 operators (`NEAR`, `OR`, `AND`, `NOT`, `:`, `-`, `*`, unmatched `"`) into safe phrase/token literals so malformed input never raises `sqlite3.OperationalError`, enforce RRF `1-indexed rank >= 1` (`1 / (k + rank)`), fail-closed `UNGROUNDED_CITATION` quarantine on empty retrieved context, normalize `chunk_text` via NFKC at ingestion before computing offsets, support `list[CitationSpan]`, and reject trivial/whitespace-only spans (`len(span_text.strip()) < 3`) with `UNGROUNDED_CITATION`.

---

## 4. Dual-Transport Model Context Protocol (MCP) Standards

### Standard I/O Transport (`stdio`)
- Line-delimited JSON-RPC 2.0 loop reading strictly from `sys.stdin` and writing responses to `sys.stdout`.
- **UTF-8 Multibyte Boundary & Payload Cap:** Accumulate raw bytes to newline boundaries before decoding to prevent UTF-8 multibyte codepoint splitting (`UnicodeDecodeError`). Enforce the 10MB payload size limit on accumulated raw bytes; reject oversized frames with JSON-RPC error code `-32600` (Invalid Request / Payload Too Large).
- **BrokenPipe & EOF Disconnection Defense:** Catch `BrokenPipeError` and `EOFError` gracefully when writing to `sys.stdout` or reading from `sys.stdin`, terminating the loop cleanly without polluting `sys.stderr` with unhandled exception traces. All operational logging, diagnostics, and debugging outputs must be explicitly redirected to `sys.stderr`. Polluting `sys.stdout` with non-JSON text is strictly forbidden.

### Server-Sent Events Transport (`SSE`)
- FastAPI application serving SSE streaming over `/sse` and message handling over `/messages`.
- Enforces middleware limiting request bodies to 10MB (fast-path header inspection + streaming chunk byte counter), raising HTTP 413 Payload Too Large on breach.
- Provide `/health` and `/ready` endpoints returning HTTP 200 with runtime diagnostics (memory consumption, database connectivity, model provider status).
- Protect `/sse` and `/messages` with timing-safe authentication.
- **Graceful Shutdown & Drainage Lifecycle:** Server must register asynchronous signal handlers for `SIGTERM` and `SIGINT` to gracefully drain active `/sse` streams without dropping client connections abruptly, close accepting new incoming requests, and execute `PRAGMA wal_checkpoint(TRUNCATE);` before container process termination, guaranteeing zero WAL file corruption or dangling lock state on restart.
- **API Versioning & Protocol Negotiation:** All HTTP/SSE endpoints must support versioned routing prefixed with `/v1/` (`/v1/sse`, `/v1/messages`, `/v1/health`) alongside root backward-compatibility aliases (`/sse`, `/messages`, `/health`). For MCP transports (`stdio` and `SSE`), the server must implement protocol version negotiation during initialization (`initialize` method responding with supported protocol versions, e.g. `2024-11-05`), rejecting incompatible protocol major versions with JSON-RPC error code `-32602`.

### MCP Resources & Prompts Namespace
- All resource URIs must use the project prefix: `vendor://...` (e.g., `vendor://audit/ledger`, `vendor://policies/risk-matrix`, `vendor://config/tprm-catalog`, `vendor://runbooks/vendor-audit`).
- MCP prompts must be registered with typed argument schemas and descriptive runbooks.

### Agent2Agent (A2A) Interoperability Standard (Optional Multi-Agent Mesh)
- Define the strict architectural boundary: **MCP connects agents to tools and data (`vendor://...`); A2A connects agents to peer agents**.
- When multi-agent service delegation is enabled, expose a read-only `/.well-known/agent.json` `AgentCard` manifest and authenticated `/v1/a2a/tasks` delegation endpoint enforcing the exact same timing-safe `hmac.compare_digest()` auth, canonical JSON HMAC-SHA256 payload sealing, `<=300s` anti-replay TTL, and 10MB streaming body ceiling. Enforce outbound SSRF URL validation (blocking RFC 1918 private IPs, loopback `127.0.0.0/8`, link-local `169.254.169.254` metadata endpoints, and non-HTTPS schemes in `ENVIRONMENT=production`) plus `delegation_depth` (max hop limit) and `visited_agents` cycle detection on `/v1/a2a/tasks`.

---

## 5. Post-Deployment Monitoring & Observability Standard

Every deployment must expose and track telemetry according to the **Four Golden Signals & AI Governance**:

| Telemetry Pillar | Metric / Probe | Alert Trigger / Budget | Action / Runbook |
|---|---|---|---|
| **Latency** | p50, p95, p99 request duration | p99 $> 3500\text{ ms}$ (AI), $> 500\text{ ms}$ (Rules) | Scale compute / inspect backoff |
| **Traffic** | Requests per second, active SSE streams | Sudden $10\times$ surge | Rate limit enforcement |
| **Errors** | HTTP 4xx / 5xx error budget | $> 0.1\%$ error rate over 5 min | Inspect error logs / failover |
| **Saturation** | Memory ceiling (2048MB watch) | $> 1750\text{ MB}$ ($85\text{--}88\%$ of 2048MB) | Trigger memory GC / drop active round |
| **Payload Size** | Incoming request body byte count | Request $> 10\text{ MB}$ | Reject with HTTP 413 / error |
| **Ledger Health** | SQLite WAL file size | `*.db-wal > 50\text{ MB}` | Run `PRAGMA wal_checkpoint(TRUNCATE)` |
| **Disk Storage** | `audit_logs/` directory disk usage | `audit_logs/ > 500\text{ MB}` or file age $> 30\text{ d}$ | Trigger automated log rotation & retention prune |
| **AI Tokens** | Gemini thinkingBudget vs. output | Output $> 8192$ tokens per request | Enforce token ceiling / inspect loop |
| **Cascade Rate** | Primary $\to$ Secondary $\to$ Tertiary | Fallback $> 2.0\%$ of requests | Check Gemini API quotas / status |
| **Security** | 401 Auth failures / HMAC failures | $> 5$ auth fails/min or $> 0$ HMAC fails | Block IP / trigger security incident |

---

## 6. Cross-Model Adversarial Audit Protocol

Before any code changes are signed off for production, the repository must undergo a structured multi-model red-team review:

1. **Prerequisite:** 100% of automated unit, integration, and security tests must pass cleanly.
2. **Adversarial Red-Team Prompting:** Export core schemas, prompt templates, guardrail modules, and documentation, and submit them to secondary frontier models (Claude 3.7/4 Sonnet, OpenAI o3/GPT-4o, Qwen 2.5 Coder 32B) with the following audit mandate:
   > *"Act as an Adversarial Principal Security Engineer and Lead SRE. Review these schemas, heuristics, and execution paths. Identify subtle race conditions, silent failure modes, prompt injection bypasses, edge-case arithmetic bugs, or compliance and third-party risk traps."*
3. **Finding Conversion:** Every verified finding must be converted into an automated regression test in `tests/` before deploying the fix. No finding may be closed through documentation changes alone.
4. **Deterministic Scripted-LLM Harness, Trajectory Assertions, Parallel Eval Grids & LLM-as-a-Judge:** Require `evals/golden_cases.json` runners to support offline `ScriptedAnswerLLM` deterministic mocks, multi-step **trajectory assertions** (verifying exact tool-call sequence and arguments, not just final strings), **parallel parameter-grid benchmarks** across model tiers (Primary vs. Secondary vs. Tertiary), and an **LLM-as-a-Judge rubric** (1–5 scoring on *Tool Selection Accuracy*, *Citation Groundedness*, and *Policy Adherence*) during Phase 12 adversarial audits.

---

## 7. Document Hierarchy (Source of Truth)

When resolving requirements, architectural decisions, or ambiguity, adhere to this strict order of precedence:

1. `GEMINI.md` (Universal Master Handbook: Invariants, security rules, and coding standards)
2. `Enterprise_Blueprint.md` (Master engineering backlog and phase-by-phase roadmap)
3. Blueprint Audit & Debug Logs (`README.md`, `CHEATSHEET.md`, `Blueprint_Debug_Log.md`, `AUDIT_REMEDIATION_LOG.md`, `Forensics.md`)
   - `README.md` must be generated from `README_TEMPLATE.md` with sequential `0., 1., 2., 3...` numbering on all Mermaid diagrams (matched across `docs/ARCHITECTURE.md`), and must include Section `1f. Architecture & Agent Execution Graph Walkthrough (Color-Coded N-Tier HITL Governance)` generated by inspecting the actual `src/` risk tiers (`models/`, `guardrails/risk_scorer.py`, `guardrails/quarantine.py`), `ActionType` Enum, and orchestration graph so the tier count (`N` = 3, 4, or 5 tiers) and Mermaid `classDef` color legend always match the real code, and enforce semantic color harmony so Traffic-Light tier labels (`GREEN` / `YELLOW` / `RED` / `QUARANTINE`) map 1:1 to matching hex fills (`#1b5e20`, `#b26a00`, `#c62828`, `#4a0007`).
   - **Explicit Installed AI, Vector & Observability Tool Inventory Rule:** `README.md` (specifically Section 2: Key Architectural Highlights and Section 3: Tech Stack & Rationale) **MUST** explicitly list every concrete AI framework, orchestration library, vector store, database, and observability tool actually installed in `pyproject.toml` and imported in `src/` (e.g., LangGraph, LangChain, LangSmith, CrewAI, AutoGen, Google ADK, MCP SDK, PostgreSQL + `pgvector`, Pinecone, Chroma, FAISS, OpenTelemetry)—explaining *why* each tool was chosen over alternatives—while **strictly forbidding** listing any tool not actually used in the repository.
   - `CHEATSHEET.md` must be maintained as a study-ready executive brief containing a 45-second screen-share opening hook, quick-recall module & terminology table, architectural trade-off defenses, and 12 Principal AI Architect & Security interview Q&As grounded in the shipped codebase.
   - `Forensics.md` captures on-demand read-only `AUDIT ONLY` forensic inspection findings and `"APPROVED"` halt gates without modifying source, test, or governance files; `AUDIT_REMEDIATION_LOG.md` also records `CR-GUARD` mid-build change requests (`CR-XXX`).
4. `modular_prompt.md` (Centralized modular prompt registry and PromptOps catalog) & `BUILD_PROMPT.md` (Incremental Phase -1 through Phase 12 replayable prompt ledger)
5. `docs/TRD.md` (Technical Requirements: exact schemas, state channels, cryptographic formulas, MCP contracts)
6. `docs/PRD.md` (Product Requirements: functional capabilities, metrics, NFRs)
7. `docs/URD.md` (User Requirements: personas, workflows, use cases)
8. `docs/ARCHITECTURE.md` (C4 diagrams, system boundaries, sequence flows)
9. `docs/MONITORING_AND_OBSERVABILITY.md` (Operational telemetry, metrics, and alerting runbooks)
10. `docs/Cloud_Deployment_Guide.md` (Turnkey deployment runbooks and infrastructure specs)
11. `docs/MANUAL_TESTING_GUIDE.md` (Step-by-step manual testing & live data demo runbook with copy-pasteable Windows PowerShell & POSIX Bash commands, concrete sample JSON payloads, and CI-safe placeholder secrets)

---

## 8. Token-Efficient Phase-Batched Execution, Anti-Context-Rot Handoff & CI/CD Gate Protocol
- **Cohesive Phase-Batched Execution:** Execute **1 coherent phase or 3–5 tightly coupled tasks per turn** followed by a single quiet verification run (while preserving strict Phase/Task ID traceability). Never batch unrelated phases or skip ahead haphazardly.
- **Traceability & Pre-Flight Invariant Echo (Anti-Amnesia):** Before writing or modifying Python code in any turn, the agent must emit a 4-line Pre-Flight Check confirming: `(1) Active Phase/Task IDs, (2) Pydantic v2 extra='forbid', frozen=True, (3) explicit encoding='utf-8' I/O, (4) zero self-mocking / >=90% coverage`.
- **Short-Trigger Parity (`Execute Phase <N>`):** If the user enters a short trigger such as `Execute Phase 1` (instead of pasting the full 5-part handoff prompt), the agent MUST automatically load `modular_prompt.md` Section 2, `PROJECT_MAP.md`, and the active phase line range in `Enterprise_Blueprint.md` and execute the exact same disciplined workflow.
- **Idempotent Phase-Skip Guardrail:** Before starting any Phase `<X>`, inspect `Enterprise_Blueprint.md` checkboxes (`[x]`) and `AUDIT_REMEDIATION_LOG.md` Section 2. If Phase `<X>` is already marked `[x]` complete, do **NOT** overwrite or re-run it—immediately inform the user that Phase `<X>` is already complete and emit the canonical 5-Part Fresh-Session Handoff Prompt for Phase `<X+1>`.
- **Targeted Line-Range Reads & `PROJECT_MAP.md` Index Mandate:** Maintain a compact (< 60-line) `PROJECT_MAP.md` at the repository root mapping every file path to its primary classes/functions. AI agents must read only the active Phase section (via targeted line-range reads) plus the 2–4 target files relevant to the active turn rather than repeatedly re-reading entire multi-thousand-line specification files every turn.
- **CI/CD Optimization Clause:** For all initial tasks spanning Phases 0 through Phase 6, executing clean local validation sweeps across ruff, mypy, and pytest entirely satisfies the active build validation pipeline. Remote distributed GitHub Actions workflows are only fully operational and mandatory once Phase 7.2 packaging infra is completed, preventing empty directory tool errors from breaking early stages.
- **Mandatory Local Verification Gate (Single Quiet Verification Chain):** Before marking any checklist item `[x]` or advancing to the next batch, execute the quiet consolidated verification chain:
  ```bash
  ruff check src/ tests/ && ruff format --check src/ tests/ && mypy src/ && pytest -q --tb=short --cov=src/vendor_risk_auditor --cov-report=term:skip-covered --cov-fail-under=90
  ```
  *(During Phase 0 and Phase 1 before Python sources exist under `src/`, static validation runs exclusively on Markdown hyperlinked integrity, schema validation files, and configuration syntax, preventing empty directory tool errors).*
- **Deterministic Scripted-LLM Harness, Trajectory Assertions, Parallel Eval Grids & LLM-as-a-Judge:** Require `evals/golden_cases.json` runners to support offline `ScriptedAnswerLLM` deterministic mocks, multi-step **trajectory assertions** (verifying exact tool-call sequence and arguments, not just final strings), **parallel parameter-grid benchmarks** across model tiers (Primary vs. Secondary vs. Tertiary) that export a structured comparison scorecard (`DataFrame` / Markdown table & JSON artifact comparing `pass_rate`, `trajectory_accuracy`, `p95_latency_ms`, and `token_cost_usd` across Primary, Secondary, and Tertiary engines), and an **LLM-as-a-Judge rubric** (1–5 scoring on *Tool Selection Accuracy*, *Citation Groundedness*, and *Policy Adherence*) during Phase 12 adversarial audits.
- **CI/CD Supply-Chain Gate:** Once Phase 7.2 is complete, remote GitHub Actions CI/CD workflows must cover the codebase and pass cleanly before marking CI/CD tasks `[x]`. The CI workflow must enforce:
  1. Primary blocking Python `3.13` test matrix (`continue-on-error: true` on experimental Python `3.14` matrix entries until upstream binary wheels stabilize).
  2. PEP 639-aware license compliance checks (`License-Expression`, `License`, and `Classifier` via `importlib.metadata`), allowing permissive licenses (`MIT`, `Apache-2.0`, `BSD`, `ISC`, `PSF-2.0`, `MPL-2.0`, `0BSD`) and strictly blocking copyleft licenses (`GPL`, `AGPL`, `LGPL`, `SSPL`).
  3. Scoped secret-scan exclusions (excluding `.github/workflows/ci.yml` itself and honoring `# pragma: allowlist secret` on synthetic test fixtures in `tests/` and `docs/`).
  4. Pinned lockfile hash verification (`uv.lock` or `requirements.lock`).
  5. Mandatory live green GitHub Actions verification (`git push origin main && gh run list --limit 1` or `gh run watch`) confirming `completed / success` before marking CI/CD tasks `[x]`.
- **Session Context Circuit Breaker & Fresh-Session Handoff Protocol:**
  - An AI agent session MUST NOT build more than **1–2 cohesive phases** (or exceed ~60% context window / 8–10 tool-heavy turns) in a single continuous chat session to avoid context rot, cognitive degradation, and hallucination loops.
  - Upon completing a phase batch (or detecting repeated lint/test retries or context bloat), the agent MUST:
    1. Append a structured entry to `AUDIT_REMEDIATION_LOG.md` recording all newly completed features, architectural additions, or security remediations, and update **Section 3: Build Token & Cost FinOps Ledger** with that phase's token consumption (using exact IDE/API dashboard numbers if provided by the user, or deterministic `chars // 4` file-I/O measurements labeled `[Est. chars//4]`) plus the updated **Cumulative Total** row.
    2. Update `PROJECT_MAP.md` with newly created files/symbols, mark verified `[x]` checkboxes in `Enterprise_Blueprint.md`, and **incrementally update `BUILD_PROMPT.md`** on disk (`encoding="utf-8"`): at the end of **every phase** (`Phase -1` through `Phase 12`), before printing the 5-Part Fresh-Session Handoff Prompt in chat, initialize `BUILD_PROMPT.md` (if missing) and append that phase's completed summary and next-phase 5-Part Handoff Prompt block, cross-referenced to `Enterprise_Blueprint.md` and `AUDIT_REMEDIATION_LOG.md`.
    3. **End-of-Phase Git Checkpoint & Post-Push CI Watch:** Unless the user explicitly requests holding commits, stage and commit all verified phase work (`git add . && git commit -m "feat(phase-<X>): <summary>"`) so the working tree is clean (`git status --short`) between fresh sessions. From Phase 7.2 onward, run `git push origin main && gh run list --limit 1` (or `gh run watch`) to verify remote GitHub Actions is `completed / success` before marking CI/CD tasks complete.
    4. Output a **Mandatory Fresh-Session Handoff Block** containing a structured **5-Part Handoff Prompt** inside a copy-pasteable code block at the end of every phase (always including `ruff format --check src/ tests/` alongside `ruff check`, `mypy`, and `pytest --cov`):
       ```markdown
       ### Fresh-Session Handoff Prompt (Copy-Paste into Next Session)
       1. **Role & Phase Scope:** Act as Principal AI Systems Architect. Execute Phase <X> (Tasks <X.1–X.N>; `Enterprise_Blueprint.md` lines <start–end>).
       2. **Targeted Context Reads:** Read ONLY `PROJECT_MAP.md`, `docs/TRD.md` (lines <start–end>), and target files: `<file1>`, `<file2>`, `<file3>`.
       3. **Explicit Domain & Security Constraints:** Enforce active domain `ActionType` Enum allowlist, PII redaction, `CatalogNotFoundError`, canonical HMAC-SHA256 signing, 10MB body ceiling, and explicit `encoding="utf-8"`.
       4. **TDD & Verification Gate:** Create/update `tests/test_<module>.py`, then run:
          `ruff check src/ tests/ && ruff format --check src/ tests/ && mypy src/ && pytest -q --tb=short --cov=src/vendor_risk_auditor --cov-report=term:skip-covered --cov-fail-under=90`
       5. **Next Handoff Instruction:** Regardless of model family (Gemini, Claude, Qwen, DeepSeek, GPT, Cline, Cursor), emit this exact same structured 5-part handoff prompt upon completing the phase.
       ```
- **Resumable Recovery Protocol (`git status --short`):** When resuming an interrupted session or turn, inspect `git status --short` first and read only modified or untracked files on disk rather than regenerating existing code.
- **`Where did we leave off?` / `Resume` Instant Recovery Trigger:** Whenever the user enters `"Where did we leave off?"` or `"Resume"`, the agent MUST inspect `Enterprise_Blueprint.md` (`[x]` vs. `[ ]` tasks), `AUDIT_REMEDIATION_LOG.md` (Sections 2 & 3), and `git status --short` / `git log -n 2`, then report in plain English: **(1) What is already completed**, **(2) Whether Phase -1 `[DOMAIN REFERENCE]` adaptation is finished or pending**, and **(3) The exact copy-pasteable 5-Part Fresh-Session Handoff Prompt to run next**.
- **Anti-Test-Cheating, Verifiable Proof & File-Manifest Receipt (Anti-Fake-Diff):** Before marking any task complete (`[x]`), the agent must provide verbatim terminal proof of passing tests and coverage ($\ge 90\%$), and must never claim a file was created or updated without running and pasting verbatim `git diff --stat` (or `git status --short`) alongside exact `ruff`, `mypy`, and `pytest` output. Tampering with test files, assertions, coverage thresholds, or adding `@pytest.mark.skip` / `xfail` to force a passing status is strictly forbidden and constitutes an immediate integrity violation. Mocks are restricted solely to external network boundaries; internal logic and guardrails must never be self-mocked.
- **3-Strike Anti-Looping Circuit Breaker:** If a `ruff`, `mypy`, `pytest`, or build command fails **3 consecutive times** on the same module or error, the AI agent MUST immediately halt execution rather than looping indefinitely. It must log the exact error trace, root cause analysis, and attempted fixes in `Blueprint_Debug_Log.md` (under Section 2) and escalate to the human engineer for guidance.
