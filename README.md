# 🏛️ Universal Enterprise AI Agent Blueprint & Governance Framework

<p align="center">
  <a href="#1-overview--architecture-of-the-governance-suite"><strong>Architecture</strong></a> •
  <a href="#2-universal-placeholder-token-specification"><strong>Token Matrix</strong></a> •
  <a href="#3-quick-start-automated-bootstrapper-init_projectpy"><strong>Quick Start</strong></a> •
  <a href="#4-the-first-5-minutes-after-cloning-quick-start-guide"><strong>First 5 Minutes</strong></a> •
  <a href="#5-post-bootstrap-domain-customization-protocol"><strong>Domain Customization</strong></a> •
  <a href="#6-verification--integrity-checklist"><strong>Integrity Checklist</strong></a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.13+-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.13+" />
  <img src="https://img.shields.io/badge/Architecture-Hexagonal%20Clean-orange?style=for-the-badge" alt="Hexagonal Architecture" />
  <img src="https://img.shields.io/badge/Pydantic-v2.0+-E92063?style=for-the-badge&logo=pydantic&logoColor=white" alt="Pydantic v2" />
  <img src="https://img.shields.io/badge/Protocol-MCP%20Dual--Transport-blueviolet?style=for-the-badge" alt="MCP Dual-Transport" />
  <img src="https://img.shields.io/badge/Security-Cryptographic%20HMAC-success?style=for-the-badge" alt="Cryptographic HMAC" />
  <img src="https://img.shields.io/badge/Governance-v1.6.5%20Enterprise-blue?style=for-the-badge" alt="v1.6.5 Enterprise Standard" />
  <img src="https://img.shields.io/badge/Coverage-≥90%25-brightgreen?style=for-the-badge" alt="Coverage ≥90%" />
</p>

> **Universal Template Standard:** Tier-1 Enterprise Autonomous Agent Governance Framework.  
> **Status:** Turnkey Standalone Template Repository with `{{...}}` Universal Parameter Tokens.  
> **Runtime:** Python 3.13+ Standard Library (Zero External Dependencies for Bootstrapping).  
> **Forensic Memory:** 96 Battle-Tested Historical Loophole Defenses (`GEM-LH-001`–`047` & `EBP-LH-001`–`049`).

> **v1.6.5 Production Agentic Hardening Highlights:**
> Hardens the `v1.6.5` runtime with three production-grade safety invariants: (1) **Hybrid Retrieval (RRF `k=60`) & NFKC Character-Offset Citation Grounding** (`SQLite FTS5` + vector similarity, `UNGROUNDED_CITATION` fail-closed quarantine), (2) **Stateful HITL Interrupt & Atomic Resume Checkpointing** (HMAC-sealed `hitl_checkpoints`, `reviewer_id` principal binding, single-use `approval_token` SQLite WAL CAS via `POST /v1/plans/{plan_id}/resume`), and (3) **Tenant-Scoped Semantic Cache & Token Deduplication** (`(tenant_id, embedding_model_id)` partitioning, `SEMANTIC_CACHE_MAX_ENTRIES=1000` LRU/TTL eviction, `Risk >= 3` bypass, and fresh HMAC re-sealing).

> **v1.6.0–v1.6.5 Agentic Architecture Highlights:**
> Adds 10 enterprise agentic capabilities without breaking `v1.5.0` invariants: (1) **Additive-Only + Conflict/Redundancy Approval Gate** (`⚠️ GOVERNANCE REMOVAL / CONFLICT GATE`), (2) **Cross-Session Long-Term Memory Isolation** (`MemoryService` with mandatory `tenant_id` partitioning, `<untrusted_telemetry_data>` recall wrapping, PII/injection scrubbing & bounded recall), (3) **Portable Agent Skills** (`skills/<skill_name>/SKILL.md` manifests with `Path.resolve().is_relative_to()`, symlink rejection, frozen `SkillManifest` & `exec()`/`eval()` ban), (4) **Optional A2A Interoperability** (`/.well-known/agent.json` & `/v1/a2a/tasks` with outbound SSRF blocking & `delegation_depth`/`visited_agents` cycle defense), (5) **Deterministic `ScriptedAnswerLLM` Trajectory Assertions, Parallel Eval Grids with Comparison Scorecard Export (`DataFrame`/Markdown/JSON) & LLM-as-a-Judge 1–5 Rubric**, (6) **Phase -1 Plain-English `A / B / C` Checkboxes + Versioned `docs/Business_Brief_Questions.md` (`CR-000`), `.env` Auto-Setup, `Where did we leave off?` Recovery Trigger, Case-Insensitive Regex Delimiter Sanitizer, & Windows App Control Safe Hooks**, plus **Phase -1 Proactive Build-Time & Runtime Model Stack Recommendations**, (7) **Incremental Phase-by-Phase `BUILD_PROMPT.md` Ledger & 6-File Cross-Propagation Drift Gate (`--check-template`)**, (8) **Hybrid Retrieval (RRF) & Citation Grounding** (`SQLite FTS5` + vector `k=60`, `UNGROUNDED_CITATION` fail-closed), (9) **Stateful HITL Interrupt & Resume Checkpointing** (`POST /v1/plans/{plan_id}/resume`), and (10) **Tenant-Scoped Semantic Cache** (`WHERE tenant_id = ?`, `Risk >= 3` bypass).

> **v1.5.0 Production Hardening Highlights (Field-Tested on `veritas-claims-rag-mcp`):**
> Incorporates 13 battle-tested enhancements: **Blank-Brief Guardrail** in Phase -1, **`--brief-file`** spin-up injection (`init_project.py` & `bootstrap.*`), strict **`1a–1f` Mermaid diagram preservation** in Task 0.7, zero-warning `asyncio_mode="auto"` + `datetime.now(timezone.utc)`, non-restrictive `>=` dependency floors (`pip-audit` resilience), **Idempotent Phase-Skip Guardrail**, CIS non-root `HEALTHCHECK` Docker defaults, synthetic 32-char prod secret CI/local rule, end-of-phase Git checkpoints, post-push `gh run list` green CI verification, and multi-cloud AWS/Azure/GCP deployment manifests.

---

## 1. Overview & Architecture of the Governance Suite

The **Universal Enterprise AI Agent Blueprint** solves the defining dilemma of autonomous software engineering: **how to maintain institutional-grade code quality, deterministic security invariants, and complete operational transparency across multi-turn autonomous coding agent sessions.**

Autonomous coding agents frequently suffer from context drift, hallucinated APIs, silent error suppression, premature checklist sign-offs, and architectural regression. To prevent these failure modes, this template establishes a battle-tested governance architecture across a **synchronized multi-file governance suite**:

### High-Level Coverage, Regulated Industry Fit & Enterprise Scaling

- **What It Covers at a Glance:** End-to-end AI engineering governance from plain-English idea refinement (`Refine Prompt:`), Phase -1 architecture & FinOps token budgeting, TDD code + frozen Pydantic v2 contracts, deterministic execution overwriting, 3-tier LLM fallback cascades, canonical JSON HMAC-SHA256 sealing, dual-transport MCP (`stdio` + SSE), CI/CD supply-chain gates, and multi-cloud deployment manifests (AWS ECS, Azure Container Apps, GCP Cloud Run).
- **Ideal Regulated & High-Stakes Domains:** Built specifically for domains where hallucinated actions, math errors, or PII leaks are unacceptable—including **Insurance** (claims adjudication, underwriting triage, SIU fraud escalation), **Medical & Healthcare** (clinical intake, prior-authorization validation, HIPAA PII masking), **Pharmacy** (formulary checks, drug-interaction escalation, controlled-substance guardrails), **Banking & FinTech** (transaction compliance, credit/limit policy gates, tamper-evident audit trails), and **Cloud SecOps / FinOps**.
- **Enterprise Scale-Up Path (Single-Container Golden Path → Fortune 100 Platform):** `v1.6.5` ships as a zero-bloat single-container Golden Path (`SQLite WAL` + `numpy`, API-key/HMAC auth, `512MB–2048MB` RAM). At Fortune 100 scale, the hexagonal architecture extends cleanly with per-user OAuth2/OIDC JWT + RAG document ACLs, Managed PostgreSQL + `pgvector`, Terraform/Bicep IaC, and Kafka/EventBridge async event queues.

### Complete Template Capabilities & Enterprise Features (1–19)

1. **1-Command Project Setup ([bootstrap.ps1](bootstrap.ps1) / [bootstrap.sh](bootstrap.sh) / [init_project.py](init_project.py)):** Spin up a brand-new repository or retrofit an existing codebase in seconds with one command—automatically setting up the Python environment, security hooks, and project docs (`--deploy-target`, `--orchestrator`, `--brief-file`, `--primary-model`, `--port`, `{{...}}` substitution, `.venv` provisioning).
2. **Plain-English Idea Refinement ([modular_prompt.md](modular_prompt.md) & [INTERVIEW.md](INTERVIEW.md)):** Turn a rough 2-sentence business idea into a clear, engineer-ready specification before any code is written (`Refine Prompt: <idea>` generating `docs/BUSINESS_BRIEF.md`, protected by the Phase -1 Blank-Brief Guardrail).
3. **Upfront Architecture, Model & Budget Approval (`Phase -1` `APPROVED` Gate):** Prevent expensive mid-project surprises by requiring AI agents to ask clarifying questions, recommend models with transparent pricing, compare tech-stack trade-offs, and get your sign-off on a token budget before writing code (Gap Analysis, Build-Time/Runtime Model Stack, Devil's Advocate Matrix, Phase -1–12 FinOps Budget, `ActionType` preview).
4. **Consistent Rules Across Every AI Coding Tool ([GEMINI.md](GEMINI.md), [CLAUDE.md](CLAUDE.md), [.cursorrules](.cursorrules), [PROJECT_MAP.md](PROJECT_MAP.md)):** Keep Antigravity/Gemini, Claude Code, and Cursor following the exact same security and coding standards without forgetting rules mid-session (synchronized governance + `< 60`-line `PROJECT_MAP.md` index).
5. **Step-by-Step 12-Phase Build Roadmap ([Enterprise_Blueprint.md](Enterprise_Blueprint.md)):** Build complex AI systems one verified milestone at a time, with automatic Git checkpoints and clean handoffs between sessions (idempotent phase-skip guardrail, `gh run list` CI verification, 5-part handoff prompts).
6. **Safe Change Control & Read-Only Audits (`CR-GUARD`, `AUDIT ONLY`, `⚠️ GOVERNANCE REMOVAL / CONFLICT GATE`):** Inspect any codebase without touching files and add new features mid-build without breaking existing APIs or deleting prior safety rules (`Forensics.md` 5-pillar audits, `CR-GATE-1`–`4`, additive-only upgrade protection).
7. **Strict Input/Output Contracts & Automatic Quarantine:** Reject malformed AI outputs and pause any high-risk action that lacks a verified rollback plan before it can touch production (`ConfigDict(extra="forbid", frozen=True)`, OpenAPI 3.0 Protobuf allowlist, `ActionType` Enum, `quarantined=True` on Risk `>= 3`).
8. **Zero-Hallucination Deterministic Execution:** Never let the AI invent raw shell commands, SQL, or cloud permissions—the AI picks an approved action, and deterministic Python templates build the exact execution payload (wildcard permissions and untrusted command synthesis forbidden).
9. **Tamper-Proof Approvals & Replay Protection:** Seal every approved plan with a cryptographic signature and short expiration window so attackers cannot alter approvals or replay old requests (canonical JSON SHA-256 `plan_digest` + HMAC-SHA256 `plan_signature`, `<= 300s` TTL nonces, `idempotency_key`, `hmac.compare_digest()`, fail-closed in `ENVIRONMENT=production`).
10. **3-Tier Reliability, Memory Guard & Cost Circuit Breaker:** Keep the service online and within budget even if an AI provider goes down or context grows too large (Primary Gemini -> Secondary OpenRouter -> Tertiary 100% offline deterministic heuristics, proactive RAM ceiling watchdog, session token/cost circuit breaker).
11. **IDE, Web API & Multi-Agent Connectivity (`stdio`, SSE & Optional A2A):** Connect seamlessly to local developer tools, web APIs, and peer agents while blocking oversized payloads and SSRF attacks (JSON-RPC 2.0 `stdio`, timing-safe SSE `/sse`, `SensitiveQueryParamFilter`, 10MB streaming body cap HTTP 413/`-32600`, `/.well-known/agent.json`, `/v1/a2a/tasks` with SSRF & cycle-depth defense).
12. **Fast Concurrent Database, Tenant-Isolated Memory & Portable Skills:** Store audit records safely under concurrent traffic, remember user preferences without leaking data across tenants, and reuse modular skills across agent frameworks (`PRAGMA journal_mode=WAL` + per-op `filelock.FileLock`, `MemoryService` with `tenant_id` partitioning & `<untrusted_telemetry_data>` recall wrapping, `skills/<skill_name>/SKILL.md` with symlink/traversal & `exec()`/`eval()` guards).
13. **Automated Quality, Trajectory & Anti-Cheating Gates ([evals/golden_cases.json](evals/golden_cases.json)):** Catch behavioral regressions before release by testing exact AI decision steps across models and blocking agents from skipping or faking tests (`ScriptedAnswerLLM` trajectory & `expected_tool_args`/`forbidden_tools` assertions, parallel eval grids + scorecard export, 1–5 LLM-as-a-Judge, `>= 90%` `pytest-cov`, `pytest-timeout`, `0 warnings`).
14. **Cloud-Ready Containers, Supply-Chain Security & Doc Sync:** Ship hardened containers to AWS, Azure, or GCP with automated dependency checks and documentation that always matches the shipped code (non-root `python:3.13-slim` Docker + `HEALTHCHECK`, ECS/ACA/Cloud Run manifests, [.pre-commit-config.yaml](.pre-commit-config.yaml), `ruff`/`mypy`/`pip-audit`, [README_TEMPLATE.md](README_TEMPLATE.md), [CHEATSHEET_TEMPLATE.md](CHEATSHEET_TEMPLATE.md), `1a–1f` Mermaid diagrams).
15. **Full Build Cost & Change History Ledger ([AUDIT_REMEDIATION_LOG.md](AUDIT_REMEDIATION_LOG.md)):** Give leadership a clear, audit-ready timeline of every feature, security fix, change request, and AI token dollar spent (`CR-XXX` entries + Phase `-1`–`12` `Est.` vs. `Actual/Measured` FinOps ledger).
16. **Institutional Bug Memory ([Blueprint_Debug_Log.md](Blueprint_Debug_Log.md)):** Stop teams from repeating the same subtle production bugs by baking **96 battle-tested loophole defenses** directly into every new project (`GEM-LH-001`–`047` and `EBP-LH-001`–`049`).
17. **Hybrid Search & Verified Citation Grounding (`SQLite FTS5` + Vector RRF):** Combine keyword and semantic search so every AI claim must point to an exact verified document chunk and character span—automatically quarantining ungrounded answers (`RRF k=60`, NFKC-normalized offset bounds `0 <= start_offset < end_offset <= len(canonical_chunk_text)`, `UNGROUNDED_CITATION` fail-closed gate).
18. **Stateful Human-in-the-Loop (HITL) Pause & Resume (`POST /v1/plans/{plan_id}/resume`):** Pause high-risk (`Tier 3+`) approvals mid-workflow in a tamper-evident database checkpoint and resume cleanly after verified human sign-off (HMAC-SHA256 `checkpoint_signature`, authenticated `reviewer_id` binding, single-use `approval_token` atomic SQLite WAL compare-and-swap, `<= 300s` TTL).
19. **Tenant-Isolated Semantic Caching & Token Deduplication:** Reuse verified answers for repeat low-risk questions per tenant to slash API spend while blocking cross-tenant leaks and high-risk cache shortcuts (`(tenant_id, embedding_model_id)` partitioning, cosine `>= 0.96`, `SEMANTIC_CACHE_MAX_ENTRIES=1000` eviction, `Risk >= 3` bypass, and post-cache `GuardrailEngine` HMAC re-sealing).

```
┌─────────────────────────────────────────────────────────────────────────────────────────────┐
│                                   SUPREME SOURCE OF TRUTH                                   │
│                                                                                             │
│   ┌─────────────────────────────────────────────────────────────────────────────────────┐   │
│   │                                      GEMINI.md                                      │   │
│   │                         (The Supreme Law & Security Invariants)                     │   │
│   └──────────────────────────────────────────┬──────────────────────────────────────────┘   │
│                                              │ Governs Invariants & Bounds                  │
│                                              ▼                                              │
│   ┌─────────────────────────────────────────────────────────────────────────────────────┐   │
│   │                               Enterprise_Blueprint.md                               │   │
│   │                         (The 12-Phase Master Engineering Roadmap)                   │   │
│   └────────────────────┬─────────────────────────────────────────────────┬──────────────┘   │
│                        │ Gates Delivery & Verification                   │ Maps Symbols     │
│                        ▼                                                 ▼                  │
│   ┌──────────────────────────────────────────┐      ┌───────────────────────────────────┐   │
│   │          Blueprint_Debug_Log.md          │      │          PROJECT_MAP.md           │   │
│   │   (Incidents & 96 Forensic Loopholes)    │      │  (Compact < 60-Line Target Index) │   │
│   └────────────────────┬─────────────────────┘      └───────────────────────────────────┘   │
│                        │ Tracks Feature & Remediation Milestones                            │
│                        ▼                                                                    │
│   ┌─────────────────────────────────────────────────────────────────────────────────────┐   │
│   │                               AUDIT_REMEDIATION_LOG.md                              │   │
│   │               (Chronological Feature Additions & Security Remediations)             │   │
│   └─────────────────────────────────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────────────────────────────────┘
```

### Numbered Master Bootstrap & Build Workflow (0–5)

```mermaid
flowchart LR
    B0["0. Clone Template<br/>(enterprise-ai-agent-blueprint)"] --> B1["1. Run init_project.py<br/>(--deploy-target, --orchestrator, --domain-brief)"]
    B1 --> B2["2. Upload URD.md / PRD.md<br/>or Fill docs/BUSINESS_BRIEF.md"]
    B2 --> B3["3. Phase -1: Architect PLAN Mode<br/>(Gap Analysis, Clarifying Qs & Trade-Offs)"]
    B3 -->|"User Approves Plan"| B4["4. Phase 0–12 Phased Build<br/>(TDD, 5-Part Handoffs & Verification)"]
    B4 --> B5["5. Numbered README, CHEATSHEET.md<br/>& v1.0.0 Release"]
```

### Master Governance & Entrypoint File Inventory

1. **[`README.md`](README.md) (Central Hub & Template Specification):**
   - Serves as the executive navigation root and operational manual for engineers and autonomous agents.
   - Defines the universal `{{...}}` placeholder token matrix and provides turnkey CLI runbooks for cloning new projects.

2. **[`README_TEMPLATE.md`](README_TEMPLATE.md) & [`CHEATSHEET_TEMPLATE.md`](CHEATSHEET_TEMPLATE.md) (Target Project README & Study Cheatsheet Blueprints):**
   - `README_TEMPLATE.md` is cloned into new projects as the standardized target `README.md` template featuring sequential `0., 1., 2., 3...` Mermaid diagrams, pipeline tables, N-tier HITL semantic color-harmony walkthroughs, and quickstart guides.
   - `CHEATSHEET_TEMPLATE.md` provides a parameter-driven executive/interview study guide out of the box (45-second screen-share hook, quick-recall module map, architectural trade-off defenses, 12 Principal AI Architect & Security Q&As, and Phase 12.5 FinOps cost summary).

3. **[`CLAUDE.md`](CLAUDE.md) & [`.cursorrules`](.cursorrules) (Universal Model Entrypoint Pointers):**
   - Model-agnostic governance entrypoints instructing Claude, Qwen, DeepSeek, Cline, and Cursor agents to enforce `GEMINI.md`, `Enterprise_Blueprint.md`, Phase -1 Architect PLAN Mode, operational modes (`Refine Prompt`, `AUDIT ONLY`, `CR-GUARD`), and the 5-Part Handoff Standard.

4. **[`GEMINI.md`](GEMINI.md) (The Supreme Law / Non-Negotiable Invariants):**
   - Acts as the unyielding system constitution for both human engineers and AI coding agents.
   - Defines runtime constraints, type safety requirements (`typing`, Pydantic v2 `extra="forbid", frozen=True`), strict `ActionType` Enum permit matrices, deterministic execution overwriting (zero LLM command synthesis), full-payload HMAC-SHA256 signing with anti-replay TTLs ($\le 300\text{s}$ rejecting `current_time >= expires_at`), request idempotency deduplication (`idempotency_key`), dual-layer 10MB payload size defense, multi-tier resilience cascades (Gemini $\to$ OpenRouter $\to$ Deterministic Heuristics), dynamically instantiated per-operation SQLite WAL `filelock.FileLock` with MVCC read-bypass, startup schema versioning (`PRAGMA user_version`), graceful `SIGTERM`/`SIGINT` SSE stream drainage with WAL truncate checkpoints, Unicode NFKC normalization (`unicodedata.normalize("NFKC", val).strip().casefold()`), and OpenAPI 3.0 Protobuf sanitization.
   - Enforces **Cohesive Phase-Batched Execution (3–5 tightly coupled tasks/turn)**, targeted line-range reads via `PROJECT_MAP.md`, **quiet `pytest -q --tb=short` verification**, **Anti-Test-Cheating & Verifiable Proof Invariant**, **Session Context Circuit Breaker & Fresh-Session Handoff Protocol**, and the **3-Strike Anti-Looping Circuit Breaker**.

5. **[`Enterprise_Blueprint.md`](Enterprise_Blueprint.md) (The Master Backlog & 12-Phase Execution Roadmap):**
   - Serves as the living engineering roadmap and task checklist across Phases 0–12.
   - Defines the strict architectural Definition of Done (DoD) for every milestone.
   - Enforces cohesive phase-batched execution with mandatory local (`ruff`, `mypy`, `pytest >= 90%`) and CI/CD supply-chain verification gates (PEP 639 license audits, scoped secret scans, pinned lockfiles, live GitHub Actions proof) before any task checkbox (`[ ]`) can be marked complete (`[x]`).

6. **[`Blueprint_Debug_Log.md`](Blueprint_Debug_Log.md) (Living Operational Ledger & Forensic Memory):**
   - Centralizes real-time incident tracking across all build phases using a strict 5-step operational protocol (quarantine, forensic RCA, fix implementation, regression test, ledger recording).
   - **Historical Loophole Registry:** Permanently preserves **96 battle-tested architectural loophole entries** (`GEM-LH-001` through `GEM-LH-047` and `EBP-LH-001` through `EBP-LH-049`) documenting edge cases so new projects never repeat identical design flaws.

7. **[`AUDIT_REMEDIATION_LOG.md`](AUDIT_REMEDIATION_LOG.md) (Chronological Feature & Remediation Ledger):**
   - Standardized, permanent chronological ledger of all proactive feature additions, architectural enhancements, Build Token & Cost FinOps Ledger (`Section 3`), and red-team security remediations across all versions and build phases.

8. **[`PROJECT_MAP.md`](PROJECT_MAP.md) (Compact Repository Index):**
   - Compact (< 60-line) architectural index mapping all repository paths to primary classes/functions.
   - Enables targeted line-range reads and eliminates prompt context rot from re-reading whole repository trees.

9. **[`modular_prompt.md`](modular_prompt.md) (6-Section Reusable Operator Prompt Registry & `BUILD_PROMPT.md`):**
   - Standardized copy-paste prompt templates for: (1) Human-to-Architect Prompt Refiner, (2) Guided Autopilot Progression, (3) Read-Only Forensic Audit (`AUDIT ONLY` $\to$ `Forensics.md`), (4) Mid-Build Change Request (`CR-GUARD`), (5) Runtime Application Prompts, and (6) Cross-Model Red-Team Reviews, paired with Day-0 `BUILD_PROMPT.md` scaffolding and incremental per-phase prompt appending (`Phase -1` through `Phase 12`).

10. **[`QUICKSTART_INSTRUCTIONS.md`](QUICKSTART_INSTRUCTIONS.md) (1-Command Operator Onboarding & Daily Triggers):**
    - Concise operator manual for spinning up greenfield GitHub template repos or retrofitting existing brownfield repositories with `bootstrap.ps1` / `bootstrap.sh`, `.venv`, and VS Code.

11. **[`bootstrap.ps1`](bootstrap.ps1) & [`bootstrap.sh`](bootstrap.sh) (Cross-Platform 1-Command Setup Wrappers):**
    - Automated Windows PowerShell and POSIX Bash wrappers that create `.venv`, install `ruff`/`mypy`/`pytest`/`pytest-cov`/`pytest-timeout`/`pre-commit`, activate `.pre-commit-config.yaml` hooks, invoke `init_project.py` (including `--retrofit`), and launch VS Code.

12. **[`.pre-commit-config.yaml`](.pre-commit-config.yaml) & [`evals/golden_cases.json`](evals/golden_cases.json) (Local Pre-Commit Gates & Golden Evaluation Dataset):**
    - Enforces local `ruff`, `mypy`, secret-hygiene, and UTF-8 checks prior to commit, alongside an 8-case domain-adaptable deterministic evaluation dataset (`EVAL-001`–`EVAL-008`) verifying risk scoring, HITL escalation, fail-closed quarantine, tenant-isolated memory, A2A SSRF/cycle defense, and skill path-traversal invariants.

13. **[`init_project.py`](init_project.py) (The Zero-Dependency Project Bootstrapper):**
    - Standalone Python 3.13+ standard library automation script.
    - Automates cloning, input validation, atomic `{{...}}` token substitutions, checkbox re-initialization, Day-0 `BUILD_PROMPT.md` scaffolding, non-destructive `--retrofit` brownfield onboarding, directory scaffolding, Git repository initialization, `--check-template` 6-file drift verification, and post-run residual audits.

14. **[`INTERVIEW.md`](INTERVIEW.md) (Live Screen-Share Interview Playbook):**
    - Plain-English executive walkthrough for live technical interviews: 90-second 4-click screen-share hook, technical-to-business translation table, 3 role-specific portfolio pivot bridges, top 8 interview Q&As, and a 30-second pre-call checklist (automatically cleaned up in fresh child repos, which use [`CHEATSHEET.md`](CHEATSHEET_TEMPLATE.md)).

---

## 2. Universal Placeholder Token Specification

This template repository is 100% parameter-driven using universal double-brace `{{...}}` tokens. When initializing a new project via [`init_project.py`](init_project.py), every token is atomically replaced with project-specific values:

| Placeholder Token | Description / Semantic Role | Example Value | Target Files Reconfigured |
|---|---|---|---|
| `{{PROJECT_ID}}` | Kebab-case unique project identifier and CLI console entrypoint command name | `demo-ai-platform`, `secops-sentinel` | [`GEMINI.md`](GEMINI.md), [`Enterprise_Blueprint.md`](Enterprise_Blueprint.md), [`Blueprint_Debug_Log.md`](Blueprint_Debug_Log.md), [`AUDIT_REMEDIATION_LOG.md`](AUDIT_REMEDIATION_LOG.md), [`PROJECT_MAP.md`](PROJECT_MAP.md), [`README.md`](README.md) |
| `{{PACKAGE_NAME}}` | PEP 8 snake_case Python package identifier and root import directory (`src/<pkg>/`) | `demo_ai_platform`, `secops_sentinel` | [`GEMINI.md`](GEMINI.md), [`Enterprise_Blueprint.md`](Enterprise_Blueprint.md), [`Blueprint_Debug_Log.md`](Blueprint_Debug_Log.md), [`PROJECT_MAP.md`](PROJECT_MAP.md), [`README.md`](README.md) |
| `{{PROJECT_TITLE}}` | Human-readable title of the project | `Demo AI Platform`, `Secops Sentinel` | [`GEMINI.md`](GEMINI.md), [`Enterprise_Blueprint.md`](Enterprise_Blueprint.md), [`Blueprint_Debug_Log.md`](Blueprint_Debug_Log.md), [`AUDIT_REMEDIATION_LOG.md`](AUDIT_REMEDIATION_LOG.md), [`PROJECT_MAP.md`](PROJECT_MAP.md), [`README.md`](README.md) |
| `{{MCP_URI_PREFIX}}` | Scheme prefix for Model Context Protocol resource URIs (`<prefix>://...`) | `demo`, `secops` | [`GEMINI.md`](GEMINI.md), [`Enterprise_Blueprint.md`](Enterprise_Blueprint.md) |
| `{{DB_PREFIX}}` | Prefix for the SQLite WAL persistence ledger (`<prefix>_ledger.db`) | `demo`, `secops` | [`GEMINI.md`](GEMINI.md), [`Enterprise_Blueprint.md`](Enterprise_Blueprint.md) |
| `{{ENV_PREFIX}}` | Uppercase prefix for webhook, callback, and signing secret environment variables (`<PREFIX>_WEBHOOK_SECRET`) | `DEMO_AI_PLATFORM`, `SECOPS_SENTINEL` | [`GEMINI.md`](GEMINI.md), [`Enterprise_Blueprint.md`](Enterprise_Blueprint.md) |
| `{{DEPLOY_TARGET_LABEL}}` | Human-readable cloud deployment compute target and instance/service profile | `AWS Free Tier (t3.micro / t4g.small)`, `Azure Free Tier (App Service F1 / Container Apps)`, `Standard Enterprise Cloud (AWS / Azure / Kubernetes)` | [`GEMINI.md`](GEMINI.md), [`Enterprise_Blueprint.md`](Enterprise_Blueprint.md) |
| `{{MAX_MEMORY_MB}}` | Hard upper memory ceiling in megabytes (`512`, `1024`, `2048`) | `512`, `1024`, `2048` | [`GEMINI.md`](GEMINI.md), [`Enterprise_Blueprint.md`](Enterprise_Blueprint.md) |
| `{{MEMORY_WATCH_MB}}` | Active reasoning RAM watchdog threshold in megabytes (`450`, `850`, `1750`) triggering fallback cascades | `450`, `850`, `1750` | [`GEMINI.md`](GEMINI.md), [`Enterprise_Blueprint.md`](Enterprise_Blueprint.md) |
| `{{MAX_OUTPUT_TOKENS}}` | Hard output token cap for LLM responses (`4000` for Free Tier, `8192` for Standard Cloud) | `4000`, `8192` | [`GEMINI.md`](GEMINI.md), [`Enterprise_Blueprint.md`](Enterprise_Blueprint.md) |
| `{{ORCHESTRATION_POLICY}}` | AI framework governance clause (`orchestrated` multi-agent/RAG/MCP vs. `rag-mcp` vs. `zero-bloat` direct SDK) | Governed universal framework allowance (LangChain, LangGraph, LlamaIndex, CrewAI, AutoGen, Google ADK, direct SDKs) or zero-bloat standard | [`GEMINI.md`](GEMINI.md), [`Enterprise_Blueprint.md`](Enterprise_Blueprint.md) |
| `{{CLOUD_DEPLOYMENT_GUIDE}}` | Target cloud deployment runbook filename (`AWS_Deployment_Guide.md`, `Azure_Deployment_Guide.md`, `Cloud_Deployment_Guide.md`) | `AWS_Deployment_Guide.md`, `Cloud_Deployment_Guide.md` | [`GEMINI.md`](GEMINI.md), [`Enterprise_Blueprint.md`](Enterprise_Blueprint.md) |

### Smart Build Token & Cost FinOps Ledger

Every bootstrapped project initializes **Section 3: Build Token & Cost FinOps Ledger** inside [`AUDIT_REMEDIATION_LOG.md`](AUDIT_REMEDIATION_LOG.md):
- **Phase -1 Upfront Budget:** Before writing code, the agent confirms your active coding model(s) and per-1M input/output token pricing (`[User-Confirmed Rate]` or `[Estimated Planning Rate]`) and emits a phase-by-phase token/cost budget (`Phase -1` through `Phase 12`).
- **Phase-by-Phase Tracking & Release Summary:** At the end of each phase (alongside the 5-Part Fresh-Session Handoff Block), the agent logs actual IDE/API token counts or deterministic `chars // 4` measurements (`[Est. chars//4]`), updates the **Cumulative Total**, and finalizes the *Initial Estimate vs. Final Cumulative* tally in **Phase 12.5** (`Blueprint_Production_Readiness_Report.md` and `CHEATSHEET.md`).

---

## 3. Quick-Start: Automated Bootstrapper (`init_project.py`)

A zero-dependency, production-grade Python 3.13+ standard library bootstrapper is built directly into [`init_project.py`](init_project.py) to automate the entire cloning and customization lifecycle.

> **100% Universal Project Applicability:** While `init_project.py` provides `--orchestrator` presets for `orchestrated`, `rag-mcp`, and `zero-bloat`, this master blueprint is **100% universal** and can bootstrap any Python/AI backend, microservice, data pipeline, or agentic system.

### Option A: 1-Command GitHub Template + Local `.venv` + VS Code (Recommended)
Create a new repository from this template, clone it, create `.venv`, install dev/governance tooling (`ruff`, `mypy`, `pytest`, `pre-commit`), run `init_project.py`, activate git hooks, and open VS Code in a single command:
```powershell
gh repo create jayzamindar/<new-repo> --template jayzamindar/enterprise-ai-agent-blueprint --private --clone; Set-Location <new-repo>; .\bootstrap.ps1 -ProjectId "<new-repo>"
```
*(Optional: pass `-BriefFile "..\my-brief.md"` to `bootstrap.ps1` or `--brief-file ../my-brief.md` to `bootstrap.sh` / `init_project.py` to pre-populate `docs/BUSINESS_BRIEF.md` during spin-up. For existing brownfield repositories, pass `-Retrofit` to `bootstrap.ps1` or `--retrofit` to `bootstrap.sh` / `init_project.py` to preserve existing `src/`, `tests/`, `pyproject.toml`, `README.md`, `CHEATSHEET.md`, `[x]` progress, and ledger history.)*

> **Clean-Start Child Workspace Behavior:** On fresh spin-ups (without `--retrofit` / `-Retrofit`), `init_project.py` automatically promotes rendered `README_TEMPLATE.md` → `README.md` and `CHEATSHEET_TEMPLATE.md` → `CHEATSHEET.md`, and `bootstrap.ps1` / `bootstrap.sh` remove template-only installer scripts and playbooks (`init_project.py`, `bootstrap.*`, `QUICKSTART_INSTRUCTIONS.md`, `INTERVIEW.md`) once `.venv` is ready. In `--retrofit` / `-Retrofit` mode, existing `README.md`, `CHEATSHEET.md`, and `*_TEMPLATE.md` files are preserved.

### Option B: Turnkey `init_project.py` Bootstrapping (Greenfield & Brownfield)
Clone, reconfigure, scaffold starter directories, initialize Git repository, and verify zero residual strings in a single command:

**Standard Enterprise Cloud (Universal Multi-Agent / RAG / MCP Orchestrated - Default):**
```bash
python init_project.py \
  --project-id secops-sentinel \
  --target-dir ../secops-sentinel \
  --deploy-target standard-cloud \
  --orchestrator orchestrated \
  --mcp-prefix secops \
  --port 8080 \
  --primary-model gemini-3.8-flash-high \
  --scaffold-dirs \
  --git-init
```

**Retrieval-Augmented Generation (RAG) + Model Context Protocol (MCP) Server:**
```bash
python init_project.py \
  --project-id rag-mcp-demo \
  --target-dir ../rag-mcp-demo \
  --deploy-target standard-cloud \
  --orchestrator rag-mcp \
  --mcp-prefix demo \
  --scaffold-dirs \
  --git-init
```

**AWS Free Tier Compute (t3.micro / t4g.small, 512MB RAM, Zero-Bloat Direct SDK):**
```bash
python init_project.py \
  --project-id finops-worker \
  --target-dir ../finops-worker \
  --deploy-target aws-free-tier \
  --orchestrator zero-bloat \
  --scaffold-dirs \
  --git-init
```

### 2. Dry-Run Preview Mode
Inspect all planned file copies, directory scaffolding, regex substitutions, and residual audits without writing anything to disk:
```bash
python init_project.py \
  --dry-run \
  --project-id secops-sentinel \
  --target-dir ../secops-sentinel \
  --scaffold-dirs \
  --git-init
```

### 3. Interactive Guided Mode & Brownfield Retrofit
Run the script with zero arguments to be prompted with smart, auto-derived defaults for every parameter, or use `--retrofit` on an existing repository:
```bash
python init_project.py
python init_project.py --retrofit --project-id my-existing-service --target-dir .
```

### Complete CLI Flags Reference (`init_project.py`)

| CLI Flag | Type / Choices | Default | Semantic Description |
|---|---|---|---|
| `--project-id` | `str` (kebab-case) | *Interactive prompt* | Unique project identifier (e.g. `secops-sentinel`) |
| `--package-name` | `str` (snake_case) | Auto-derived | Python package identifier (`src/<pkg>/`) |
| `--cli-entrypoint` | `str` (kebab-case) | Auto-derived | CLI console script entrypoint command |
| `--mcp-prefix` | `str` (alphanumeric) | Auto-derived | MCP protocol scheme prefix (`<prefix>://...`) |
| `--port` | `int` (1024–65535) | `8080` | Default HTTP / SSE gateway service port |
| `--primary-model` | `str` | `gemini-3.8-flash-high` | Primary frontier LLM engine identifier |
| `--deploy-target` | `standard-cloud`, `aws-free-tier`, `azure-free-tier` | `standard-cloud` | Cloud deployment compute profile & memory cap |
| `--orchestrator` | `orchestrated`, `rag-mcp`, `zero-bloat` | `orchestrated` | AI framework standard (universal multi-agent/RAG/MCP frameworks vs. RAG-MCP vs. zero-bloat direct SDK) |
| `--target-dir` | `path` | `.` | Destination root directory for cloned project |
| `--dry-run` | Flag | `False` | Preview transformations without touching disk |
| `--force` | Flag | `False` | Allow in-place modification of current repository |
| `--retrofit` | Flag | `False` | Non-destructive brownfield retrofit mode preserving existing `src/`, `tests/`, `pyproject.toml`, `README.md`, `[x]` progress, and historical ledgers |
| `--git-init` | Flag | `False` | Initialize Git repository on branch `main` with `.gitignore` and stage files |
| `--scaffold-dirs` | Flag | `False` | Generate starter directory skeleton (`src/`, `tests/`, `docs/`, `prompts/`, `skills/`) |
| `--domain-brief` | Flag | `False` | Scaffold starter `docs/BUSINESS_BRIEF.md` template for Phase -1 Architect PLAN Mode |
| `--brief-file` | `path \| None` | `None` | Copy and render a pre-written business brief Markdown file directly into `docs/BUSINESS_BRIEF.md` during spin-up |

### What `init_project.py` Automates:
1. **Input Validation:** Enforces kebab-case project IDs (`^[a-z][a-z0-9-]*[a-z0-9]$`), PEP 8 package identifiers (`^[a-z][a-z0-9_]*$`), and valid port numbers (`1024`–`65535`).
2. **Safe Isolated Cloning:** Copies [`GEMINI.md`](GEMINI.md), [`Enterprise_Blueprint.md`](Enterprise_Blueprint.md), [`Blueprint_Debug_Log.md`](Blueprint_Debug_Log.md), [`AUDIT_REMEDIATION_LOG.md`](AUDIT_REMEDIATION_LOG.md), [`README.md`](README.md), [`README_TEMPLATE.md`](README_TEMPLATE.md), [`CHEATSHEET_TEMPLATE.md`](CHEATSHEET_TEMPLATE.md), [`CLAUDE.md`](CLAUDE.md), [`.cursorrules`](.cursorrules), [`PROJECT_MAP.md`](PROJECT_MAP.md), [`modular_prompt.md`](modular_prompt.md), [`QUICKSTART_INSTRUCTIONS.md`](QUICKSTART_INSTRUCTIONS.md), [`bootstrap.ps1`](bootstrap.ps1), [`bootstrap.sh`](bootstrap.sh), [`.pre-commit-config.yaml`](.pre-commit-config.yaml), [`evals/golden_cases.json`](evals/golden_cases.json), and [`init_project.py`](init_project.py) into `--target-dir`, leaving the original template repository pristine (or requires explicit `--force` / `--retrofit` for in-place modifications).
3. **Universal Placeholder Reconfiguration:** Replaces `{{PROJECT_ID}}`, `{{PACKAGE_NAME}}`, `{{PROJECT_TITLE}}`, `{{MCP_URI_PREFIX}}`, `{{DB_PREFIX}}`, `{{ENV_PREFIX}}`, `{{DEPLOY_TARGET_LABEL}}`, `{{MAX_MEMORY_MB}}`, `{{MEMORY_WATCH_MB}}`, `{{MAX_OUTPUT_TOKENS}}`, `{{ORCHESTRATION_POLICY}}`, and `{{CLOUD_DEPLOYMENT_GUIDE}}` across all files.
4. **Task & Checkbox Reset:** Re-initializes all completed tasks (`- [x]`) in [`Enterprise_Blueprint.md`](Enterprise_Blueprint.md) back to open status (`- [ ]`) (skipped in `--retrofit` mode to preserve brownfield progress).
5. **State & Incident Ledger Reset:** Resets Section 2 of [`Blueprint_Debug_Log.md`](Blueprint_Debug_Log.md) to a single clean baseline initialization entry while **100% preserving Section 3 historical architectural loopholes** (`GEM-LH-001` through `GEM-LH-047` and `EBP-LH-001` through `EBP-LH-049`), and resets Section 2 of [`AUDIT_REMEDIATION_LOG.md`](AUDIT_REMEDIATION_LOG.md) to a clean baseline initialization entry (preserved in `--retrofit` mode).
6. **Starter Skeleton Scaffolding (`--scaffold-dirs`):** Generates package and test skeletons (`src/<package>/__init__.py`, `tests/__init__.py`, `docs/`, `prompts/modules/`, `skills/`) with valid package metadata.
7. **Git Repository Initialization (`--git-init`):** Initializes a fresh Git repository on branch `main`, generates a comprehensive production `.gitignore`, and stages initial governance files (`git add .`).
8. **Automated Post-Run Residual & Token Audit:** Scans all generated files to guarantee **zero unreplaced `{{...}}` tokens** and **zero legacy template tokens** remain, printing `[PASS]` confirmations.

### Daily Operator Trigger Matrix

| Operator Goal | Exact Trigger / Command | Expected Output / Gate |
|---|---|---|
| **New Project Bootstrapper** | `.\bootstrap.ps1 -ProjectId "<new-repo>"` (or `./bootstrap.sh --project-id <new-repo>`) | `.venv`, dev tools, pre-commit hooks, configured governance suite, and VS Code opened. |
| **Prompt Refiner (Pre-Build)** | `Refine Prompt: <plain English idea>` | Structured Principal Architect prompt + `docs/BUSINESS_BRIEF.md` draft via [`modular_prompt.md`](modular_prompt.md) Sec 1. |
| **Phase -1 Architect PLAN Mode** | Upload `URD.md` / `PRD.md` / `docs/BUSINESS_BRIEF.md` or send initial prompt | 5-artifact plan (gap analysis, model/pricing, trade-off matrix, FinOps budget, domain contract) + `APPROVED` halt gate. |
| **Read-Only Forensic Audit** | `Run Read-Only Forensic Audit` (`AUDIT ONLY` Mode) | 5-pillar inspection written exclusively to `Forensics.md` with `APPROVED` halt gate; zero `src/`/`tests/` edits. |
| **Mid-Build Change Request** | `Change Request: <requirement>` (`CR-GUARD` Mode) | Enforces `CR-GATE-1`..`4` (baseline green lock, additive-only check, blast-radius `APPROVED` gate, regression + `CR-XXX` log). |

---

## 4. The First 5 Minutes After Cloning (Quick-Start Guide)

Whether you are a human engineer or an autonomous AI coding agent, follow this exact sequence immediately after running `init_project.py`:

1. **Inspect Configuration & Repository Map:**
   - Copy `.env.example` to `.env` (`cp .env.example .env` on Linux/macOS, or `Copy-Item .env.example .env` on Windows PowerShell).
   - Configure secrets: `GEMINI_API_KEY`, `PLAN_SIGNING_SECRET`, `MCP_API_KEY`, and optional `OPENROUTER_API_KEY`.
   - Review [`PROJECT_MAP.md`](PROJECT_MAP.md) to familiarize with the module layout and target file responsibilities without running full directory scans.
2. **Review Domain Action Permits in `GEMINI.md`:**
   - Locate `[DOMAIN REFERENCE]` in Section 3.1: Replace reference cloud infrastructure verbs (`TERMINATE_INSTANCE`, `STOP_INSTANCE`, etc.) with your domain's canonical state mutations (e.g., `REVOKE_ACCESS`, `ISOLATE_HOST`, `EXECUTE_TRADE`, `FLAG_TRANSACTION`).
   - In Section 3.2: Bind those canonical action verbs to deterministic Python templates (IAM policies, CLI strings, rollback routines) ensuring zero LLM command synthesis.
3. **Align Living Roadmap in `Enterprise_Blueprint.md` & Initialize Ledgers:**
   - In Phase 2.1: Adjust domain model filenames under `src/{{PACKAGE_NAME}}/models/` and heuristics under `src/{{PACKAGE_NAME}}/heuristics/`.
   - In Phase 5: Adjust registered MCP tools and prompts under `{{MCP_URI_PREFIX}}://...`.
   - Maintain [`AUDIT_REMEDIATION_LOG.md`](AUDIT_REMEDIATION_LOG.md) to log all completed features, architectural changes, and security remediations throughout the build lifecycle.
4. **Execute Phase 0.1 Forensic Baseline Audit:**
   - Run the Phase 0.1 audit evaluating your repository across the 10 enterprise dimensions and generate `Blueprint_Repo_Baseline_AuditReport.md`.
   - Mark `[x]` on Phase 0.1 in `Enterprise_Blueprint.md` only after verifying all hyperlinks and document contracts.
5. **Begin Phase 1 Modular Build:**
   - Author `pyproject.toml` (Task 1.1) and verify editable installation (`pip install -e ".[dev]"`).

---

## 5. Post-Bootstrap Domain Customization Protocol

After running [`init_project.py`](init_project.py), engineers must manually customize **five domain-specific sections** to align the governance suite with their project's domain requirements (e.g., healthcare informatics, cybersecurity, financial trading):

1. **[`GEMINI.md`](GEMINI.md) Section 3.1 (`ActionType` Enum Allowlist):**
   - Replace the reference FinOps cloud infrastructure actions (`TERMINATE_INSTANCE`, `STOP_INSTANCE`, `MODIFY_S3_LIFECYCLE`, etc.) with your domain's canonical state mutations (e.g., `BLOCK_IP`, `REVOKE_CREDENTIAL`, `ISOLATE_NODE`, `FLAG_TRANSACTION`).
2. **[`GEMINI.md`](GEMINI.md) Section 3.2 (`Deterministic Execution Overwriting`):**
   - Bind each canonical action verb to deterministic Python template functions (IAM policies, API execution payloads, rollback commands), ensuring the LLM never synthesizes executable commands directly.
3. **[`GEMINI.md`](GEMINI.md) Section 3.8 (`[Reference Domain Implementation: Cloud FinOps & SRE]`):**
   - Replace reference FinOps heuristics (EC2 CPU/memory floors, S3 object size thresholds) with your domain's specific safety bounds (e.g., maximum transaction velocity, blast-radius container caps, patient data redaction rules).
4. **[`Enterprise_Blueprint.md`](Enterprise_Blueprint.md) Phases 2–4 (`Domain Heuristics & Guardrails`):**
   - Replace the reference FinOps heuristics (EC2, RDS, S3, EBS, EIP rules) with your domain's deterministic rule engines, automated rollback generators, and catalog lookup structures.
5. **[`Enterprise_Blueprint.md`](Enterprise_Blueprint.md) Phase 5 (Tasks 5.5–5.7: `MCP Tools, Prompts & Resources`):**
   - Register your domain-specific tools, prompts, and resources under `{{MCP_URI_PREFIX}}://...`.

---

## 6. Verification & Integrity Checklist

Whenever you modify any document within this governance suite, run the following verification checks:
* [x] **Zero Broken Links:** Ensure all relative markdown hyperlinks point to valid, existing repository paths.
* [x] **Strict Invariant Parity:** Ensure every security invariant in `GEMINI.md` is mapped to an explicit verification task in `Enterprise_Blueprint.md`.
* [x] **Non-Destructive Debug Logging:** Never renumber or remove historical loophole entries (`GEM-LH-*` or `EBP-LH-*`) in `Blueprint_Debug_Log.md`.
* [x] **Zero-Hallucination Gate:** Never claim tests pass or modules exist until physical code files are written, executed, and verified on disk.
* [x] **Anti-Test-Cheating Compliance:** Include verbatim pytest terminal output lines showing passed counts and code coverage ($\ge 90\%$); never mock internal logic or weaken assertions.
* [x] **3-Strike Circuit Breaker:** Immediately halt, record forensic RCA in `Blueprint_Debug_Log.md`, and escalate if 3 consecutive failures occur on the same command.
