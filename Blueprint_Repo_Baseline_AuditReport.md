# Forensic Baseline Audit Report (`Blueprint_Repo_Baseline_AuditReport.md`)

**Project:** Vendor Risk Auditor (`vendor-risk-auditor`)  
**Audit Date:** 2026-12-11  
**Audit Phase:** Phase 0 — Task `0.1` (Pre-Code Baseline Assessment)  
**Lead Architect:** Principal AI Systems Architect, Lead SRE & Staff Security Engineer  
**Governance Standard:** Enterprise AI Agent Blueprint `v1.6.5` (with `v1.2` Red-Team Addendum `ADV-006`–`ADV-008`)

---

## 1. Executive Summary

`vendor-risk-auditor` has completed **Phase -1 (Task `0.0`)** domain adaptation and cross-model pre-build red-team hardening (`v1.2`). The repository currently contains a mature, domain-adapted governance and specification suite ([GEMINI.md](GEMINI.md), [Enterprise_Blueprint.md](Enterprise_Blueprint.md), [docs/BUSINESS_BRIEF.md](docs/BUSINESS_BRIEF.md), [docs/Business_Brief_Questions.md](docs/Business_Brief_Questions.md), [AUDIT_REMEDIATION_LOG.md](AUDIT_REMEDIATION_LOG.md), [Blueprint_Debug_Log.md](Blueprint_Debug_Log.md), [PROJECT_MAP.md](PROJECT_MAP.md), and [BUILD_PROMPT.md](BUILD_PROMPT.md)), alongside an empty package skeleton (`src/vendor_risk_auditor/__init__.py` and `tests/__init__.py`).

Because Python source modules, packaging (`pyproject.toml`), and automated tests are scheduled for **Phases 1–7**, governance and domain-design dimensions score high (`A` / `A-`), while runtime implementation, packaging, CI/CD, and test-coverage dimensions are explicitly at pre-build baseline (`D` / `F`—expected prior to Phase 1 execution).

---

## 2. 10-Dimension Enterprise Baseline Scorecard

| # | Enterprise Dimension | Grade | Observed Evidence in Repository | Key Gaps / Technical Debt |
|---|---|---|---|---|
| 1 | **Domain & Requirements Clarity** | **A** | `docs/BUSINESS_BRIEF.md` and `docs/Business_Brief_Questions.md` (`v1.2`, Q1–Q11) are stakeholder-approved (`CR-000`) with zero FinOps template residue. | Formalize `docs/PRD.md`, `docs/TRD.md`, `docs/URD.md`, and `docs/ARCHITECTURE.md` (Phase 0 Tasks `0.2–0.5`). |
| 2 | **Security & Threat Modeling** | **A-** | `GEMINI.md` §3 defines 13 invariants including HMAC-SHA256 canonical signing, `<= 300s` anti-replay, `X-Principal-Key` tenancy (`ADV-007`), `pypdf` isolation (`ADV-006`), and hash-chained `decision_ledger` (`ADV-008`). | Runtime enforcement in `guardrails/`, `ingestion/`, `mcp/`, and `ledger/` not yet implemented (Phases 4–6). |
| 3 | **Data Contracts & Type Safety** | **C** | Canonical `ActionType` Enum and Pydantic v2 `extra="forbid", frozen=True` rules are specified in `GEMINI.md`. | No `pyproject.toml`, `src/vendor_risk_auditor/models/`, or `mypy` strict configuration yet (Phases 1–2). |
| 4 | **AI Reasoning & Fallback Resilience** | **B** | 3-tier cascade (Gemini 3.8 Flash High → OpenRouter Qwen 2.5 Coder 32B → Offline Deterministic TPRM Heuristics) and 2048MB RAM watchdog specified. | Reasoner client, OpenAPI 3.0 `responseSchema` sanitizer, and token/cost circuit breaker not yet coded (Phase 3). |
| 5 | **RAG & Citation Grounding** | **B** | Hybrid SQLite FTS5 + `numpy` cosine RRF (`k=60`), NFKC ingestion-time offsets, and negation-aware `len >= 12` citation rules specified. | Hybrid retriever and citation verifier not yet implemented (Phases 3–4). |
| 6 | **Persistence & Concurrency** | **B-** | SQLite WAL, per-operation `filelock.FileLock` (writes only), MVCC read-bypass, `asyncio.to_thread()`, `hitl_checkpoints`, `semantic_cache`, and `decision_ledger` designed. | Schema migrations (`PRAGMA user_version`) and `ledger/store.py` not yet implemented (Phase 6). |
| 7 | **Transport & API Gateway** | **C+** | Dual MCP (`stdio` + SSE), `/v1/` routes, 10MB dual-layer body guard, `SensitiveQueryParamFilter`, and `POST /v1/plans/{plan_id}/resume` specified. | FastAPI/SSE server and `stdio` JSON-RPC 2.0 loop not yet implemented (Phase 5). |
| 8 | **Packaging & Environment Hygiene** | **D** | `.gitignore` and `.pre-commit-config.yaml` exist at root; `.venv` directory present. | Missing `pyproject.toml`, `uv.lock`, `.env.example`, `config/tprm_catalog.json`, and `src/vendor_risk_auditor/config.py` (Phase 1). |
| 9 | **Testing & Evaluation Readiness** | **D** | `evals/golden_cases.json` exists; `tests/__init__.py` exists; `pytest-timeout` and `>= 90%` coverage gates defined in `GEMINI.md`. | Zero test files under `tests/` yet; `evals/golden_cases.json` needs TPRM domain alignment and `EVAL-001`–`EVAL-011` execution (Phases 2–7). |
| 10 | **Containerization & Cloud Ops** | **C** | 2048MB RAM ceiling, CIS non-root `sentinel:sentinel` (UID `10001`), and multi-cloud targets (`AWS ECS`, `Azure Container Apps`, `GCP Cloud Run`) specified. | Missing `Dockerfile`, `docker-compose.yml`, `.github/workflows/ci.yml`, and `deploy/` manifests (Phases 7–8). |

---

## 3. Prioritized Technical Debt & Execution Backlog

1. **P0 — Phase 0 Specification Completion (`Tasks 0.2–0.9`):** Author `docs/PRD.md`, `docs/TRD.md`, `docs/URD.md`, `docs/ARCHITECTURE.md`, and synchronize `README.md`, `CHEATSHEET.md`, `PROJECT_MAP.md`, `AUDIT_REMEDIATION_LOG.md`, and `BUILD_PROMPT.md`.
2. **P0 — Phase 1 Packaging & TPRM Catalog (`Tasks 1.1–1.4`):** Create `pyproject.toml` (CPython 3.13+, `ruff`, `mypy`, `pytest-timeout`, pinned `pypdf`), `uv.lock`, `.env.example`, `src/vendor_risk_auditor/config.py`, and `config/tprm_catalog.json`.
3. **P0 — Phase 2–4 Core Domain, RAG & Guardrails:** Implement Pydantic v2 contracts (`models/`), Hybrid FTS5 + `numpy` RRF retriever, 3-tier AI reasoner (`reasoner/`), isolated `pypdf` child worker (`ingestion/`, `ADV-006`), deterministic TPRM heuristics (`heuristics/`), `GuardrailEngine` with canonical HMAC-SHA256 signing, and HITL checkpointing.
4. **P1 — Phase 5–6 MCP Transports & Tamper-Evident Ledger:** Implement `stdio` + SSE MCP server with `X-Principal-Key` (`ADV-007`), `POST /v1/plans/{plan_id}/resume`, `decision_ledger` hash-chain (`ADV-008`), `MemoryService`, and OpenTelemetry observability.
5. **P1 — Phase 7–9 Verification, CI/CD & Hardening:** Achieve `>= 90%` `pytest` coverage, activate GitHub Actions CI, build `< 75MB` non-root Docker image, and validate `evals/golden_cases.json`.
