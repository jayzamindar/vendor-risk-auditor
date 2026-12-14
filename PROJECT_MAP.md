# Project Map — Universal Enterprise AI Agent Blueprint

> Compact repository index for targeted reads (< 60 lines).
> Runtime: Python 3.13+ | Architecture: Clean Modular Hexagonal

## Master Governance & Operations Documents
- `GEMINI.md` & `Enterprise_Blueprint.md` - Master constitution, 12-phase engineering plan, and active `[x]` checklist.
- `Blueprint_Debug_Log.md` & `AUDIT_REMEDIATION_LOG.md` - Incident/loophole registry (`GEM-LH-*`, `EBP-LH-*`) and `CR-*` remediation/FinOps ledger.
- `README.md`, `README_TEMPLATE.md`, `CHEATSHEET_TEMPLATE.md`, `INTERVIEW.md` - Root navigation hub, templates, and interview playbook.
- `CLAUDE.md`, `.cursorrules`, `PROJECT_MAP.md`, `modular_prompt.md`, `BUILD_PROMPT.md` - Model-agnostic rulesets, operator prompts, and phase ledger.
- `QUICKSTART_INSTRUCTIONS.md`, `bootstrap.ps1`, `bootstrap.sh`, `init_project.py` - Onboarding runbook, 1-command `.venv` wrappers, and `--retrofit` bootstrapper.
- `pyproject.toml`, `.env.example`, `uv.lock`, `.pre-commit-config.yaml` - PEP 517/621 packaging, 27 env keys, 41-pkg lockfile, and pre-commit hooks.
- `evals/` - `golden_cases.json` (`EVAL-001`–`EVAL-020`), `runner.py` (`ScriptedAnswerLLM`), `scorecard.json`, `scorecard.md`.
- `.github/workflows/ci.yml` & `.github/workflows/release-container.yml` - Multi-version CI (SHA-pinned) and multi-cloud OCI build, SBOM/cosign OIDC attestation, 1-click `@sha256:` rollback & `/v1/health` probe (`CR-001`, `CR-002`).
- `Dockerfile`, `docker-compose.yml`, `docker-compose.prod.yml`, `.dockerignore` - CIS-hardened non-root container (`10001:10001`) and dev/prod Compose stacks.
- `deploy/` - `vendor-risk-auditor-deploy.sh`, `aws-ecs-task-definition.json`, `azure-container-app.yaml`, `gcp-cloud-run.yaml`, `Dockerfile.serverless`, `SERVERLESS_BLUEPRINT.md`.
- `docs/` - `BUSINESS_BRIEF.md`, `Business_Brief_Questions.md`, `PRD.md`, `TRD.md`, `URD.md`, `ARCHITECTURE.md`, `MANUAL_TESTING_GUIDE.md`, `EPHEMERAL_LEDGER_GUIDE.md`, `Cloud_Deployment_Guide.md`, `MONITORING_AND_OBSERVABILITY.md`.
- `Blueprint_Repo_Baseline_AuditReport.md`, `Blueprint_Production_Readiness_Report.md`, `Forensics.md` - Pre-code baseline, Phase 10.2 SRE sign-off (`100/100`), and `AUDIT ONLY` report.

## Implemented Package Layout (`src/vendor_risk_auditor/`)
- `__init__.py` & `config.py` - Shim exports and fail-closed `Settings`/`Config` (`pydantic-settings`, 27 env keys).
- `models/` - `telemetry.py` (`ActionType`, `VendorSecurityPacket`, `CitationSpan`), `remediation.py` (`AuditPlan` <=300s TTL, `RollbackSnapshot`), `audit.py` (`DecisionLedgerEntry`, `HITLCheckpoint`, `PrincipalRecord`).
- `guardrails/` - `risk_scorer.py`, `quarantine.py` (`GuardrailEngine`, HMAC-SHA256, prompt-injection & negation-aware citations), `iam_policy.py`, `rollback.py`.
- `heuristics/` - `encryption_rules.py`, `soc2_rules.py`, `legal_rules.py`, `cve_rules.py`, `engine.py` (`HeuristicEngine`, `CatalogNotFoundError`, `config/tprm_catalog.json`).
- `ingestion/pdf_worker.py` - Isolated `multiprocessing` `spawn` `pypdf` worker (`512MB` / `2` workers / `30s` / `500` pages / `2M` chars, `ADV-006`).
- `reasoner/` - `client.py` (`GeminiReasonerClient`), `openrouter.py` (`OpenRouterFallbackClient`), `schema.py` (`clean_gemini_schema`), `resilience.py` (`CostCircuitBreaker`, RAM watchdog), `prompt_compiler.py`, `skills.py`, `rag.py` (`HybridRagRetriever`), `semantic_cache.py`.
- `ledger/` - `metrics.py` (`InMemoryAuditMetrics`), `memory.py` (`MemoryService`, `90d` TTL), `store.py` (`AuditLedgerStore` SQLite WAL `user_version=4`, `hmac_key_id` key-epoch `decision_ledger` chain, 50MB/30d/500MB JSONL rotation, `FileLock` writes, MVCC reads).
- `observability.py` & `cli.py` - `ObservabilityManager` (OpenTelemetry `TracerProvider`/`MeterProvider`, `.shutdown()`) and Click CLI (`check-env`, `audit`, `serve`).
- `mcp/` - `protocol.py` (JSON-RPC 2.0 `2024-11-05`, `MAX_JSONRPC_BATCH_SIZE=10`, `ADV-007`), `a2a.py` (`/.well-known/agent.json`, `/v1/a2a/tasks`, IP-pinned `dispatch_a2a_callback`), `server_stdio.py`, `server_sse.py` (FastAPI `/v1/sse`, `/v1/messages`, `/v1/plans/{plan_id}/resume`, 10MB guard, `SSE_DRAIN_TIMEOUT_SEC=15s` WAL truncate).

## Portable Agent Skills, Prompts & Governance Triggers
- `skills/<skill_name>/SKILL.md` & `prompts/modules/*.md` - Portable manifests (`soc2-evidence-audit`, `dpa-subprocessor-review`) and runtime prompt modules.
- Triggers: `Refine Prompt:` | `Where did we leave off?` | `Execute Phase <N>` | `AUDIT ONLY` | `CR-GUARD` | `python init_project.py --check-template`

## Test Suite Layout (`tests/`) & Release Status
- `test_schemas.py`, `test_heuristics.py`, `test_reasoner.py`, `test_mcp.py` - Contracts, heuristics, LLM cascade/schema, and stdio/SSE transport tests.
- `test_ledger.py` - SQLite WAL MVCC, `decision_ledger` tamper blocking, CAS `CAS_CONFLICT`, `EXPIRED` sweep, JSONL rotation, `MemoryService`, OTel `.shutdown()`.
- `test_phase9_hardening.py`, `test_pdf_isolation.py`, `test_phase7_coverage.py` - HMAC/anti-replay, PDF bomb/active-content (`ADV-006`), FTS5/RRF/HITL/cache.
- `test_golden_evals.py` & `test_phase12_adversarial.py` - `EVAL-001`–`EVAL-020` scorecard and Phase 12 adversarial regression (`ADV-12-001`–`003`).
- `test_deploy_manifests.py` - CIS Docker hardening, `2048MB` limit, UID `10001`, `/v1/health`, `2555d` retention, SHA-pinned workflows, SBOM/cosign OIDC, and `rollback_tag` (`CR-001`, `CR-002`).
- **Release Status:** `v1.0.1` (`CR-002`: `FOR-VRA-01`–`FOR-VRA-13` remediated, `v1.7.2` blueprint sync).
