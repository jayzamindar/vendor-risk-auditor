# Project Map — Universal Enterprise AI Agent Blueprint

> Compact repository index for targeted reads (< 60 lines).
> Runtime: Python 3.13+ | Architecture: Clean Modular Hexagonal

## Master Governance Documents
- `GEMINI.md` - Master constitution, security invariants, operational rules, and Phase-Batched protocol.
- `Enterprise_Blueprint.md` - 12-phase master engineering plan, Definition of Done, and active checklist.
- `Blueprint_Debug_Log.md` - Incident debugging ledger and forensic loophole registry (`GEM-LH-*`, `EBP-LH-*`).
- `AUDIT_REMEDIATION_LOG.md` - Standardized chronological ledger of feature additions and security remediations.
- `README.md` - Root navigation hub, architecture overview, token matrix, and operational quick-start.
- `README_TEMPLATE.md` - Standardized target project README template with sequential `0., 1., 2...` Mermaid diagrams.
- `CHEATSHEET_TEMPLATE.md` - Parameter-driven executive/interview study guide template (45s hook, trade-offs, 12 Q&As).
- `CLAUDE.md` - Model-agnostic entrypoint pointer for Claude, Qwen, DeepSeek, and Cline agents.
- `.cursorrules` - Model-agnostic governance ruleset for Cursor IDE agents.
- `PROJECT_MAP.md` - Compact repository symbol and component index for targeted agent reads.
- `modular_prompt.md` - 6-section operator prompt registry (Refiner, Autopilot, `AUDIT ONLY`, `CR-GUARD`, Runtime, Red-Team).
- `BUILD_PROMPT.md` - Target-project Phase -1..12 replayable prompt ledger (scaffolded Day-0, appended every phase).
- `QUICKSTART_INSTRUCTIONS.md` - 1-command onboarding runbook & Daily Operator Trigger Matrix.
- `INTERVIEW.md` - Live screen-share interview playbook (90s hook, plain-English table, 3 role pivots, 8 Q&As).
- `bootstrap.ps1` & `bootstrap.sh` - Cross-platform 1-command `.venv`, pre-commit, `init_project.py` (`--retrofit`), and VS Code wrappers.
- `pyproject.toml`, `.env.example`, `uv.lock` - PEP 517/621 packaging, 27 env keys, and deterministic lockfile (41 packages).
- `.pre-commit-config.yaml` - Local pre-commit hooks (`ruff`, `mypy`, secret-hygiene, UTF-8 checks).
- `evals/` - `golden_cases.json` (`EVAL-001`–`EVAL-011`), `runner.py` (`ScriptedAnswerLLM` & parallel engine grid), `scorecard.json`, `scorecard.md`.
- `.github/workflows/ci.yml`, `Dockerfile`, `docker-compose.yml`, `docker-compose.prod.yml`, `.dockerignore` - Multi-version CI, CIS-hardened non-root container (`10001:10001`), and dev/prod Compose stacks.
- `deploy/` - `vendor-risk-auditor-deploy.sh`, `aws-ecs-task-definition.json`, `azure-container-app.yaml`, `gcp-cloud-run.yaml`, `Dockerfile.serverless`, `SERVERLESS_BLUEPRINT.md`.
- `docs/` - `BUSINESS_BRIEF.md`, `Business_Brief_Questions.md` (`v1.2`), `PRD.md`, `TRD.md`, `URD.md`, `ARCHITECTURE.md`, `MANUAL_TESTING_GUIDE.md`, `EPHEMERAL_LEDGER_GUIDE.md`, `Cloud_Deployment_Guide.md`, `MONITORING_AND_OBSERVABILITY.md`.
- `Blueprint_Repo_Baseline_AuditReport.md` - Phase 0.1 10-dimension pre-code baseline scorecard.
- `Blueprint_Production_Readiness_Report.md` - Phase 10.2 8-pillar SRE Production Readiness Review (100/100 PASS).
- `Forensics.md` - On-demand read-only audit report generated only during `AUDIT ONLY` runs.
- `init_project.py` - Zero-dependency bootstrapper (`--retrofit`, `--brief-file`, `--domain-brief`, `--scaffold-dirs`, `--git-init`).

## Implemented Package Layout (`src/vendor_risk_auditor/`)
- `__init__.py` - Backward-compatibility shim exports (`Config`, `Settings`, `GuardrailEngine`, `HeuristicEngine`, `AuditLedgerStore`, `create_app`, `main`).
- `config.py` - `Settings` / `Config` (`pydantic-settings`), 27 env keys, fail-closed production secret/auth checks.
- `models/` - `telemetry.py` (`ActionType`, `VendorSecurityPacket`, `CitationSpan`), `remediation.py` (`AuditPlan` <=300s UTC TTL, `RollbackSnapshot`), `audit.py` (`DecisionLedgerEntry`, `HITLCheckpoint`, `PrincipalRecord`).
- `guardrails/` - `risk_scorer.py`, `quarantine.py` (`GuardrailEngine`, HMAC-SHA256 signing & `verify_plan_signature`, prompt-injection & negation-aware citation checks), `iam_policy.py` (zero-wildcard `^[a-zA-Z0-9_-]{3,64}$`), `rollback.py`.
- `heuristics/` - `encryption_rules.py`, `soc2_rules.py`, `legal_rules.py`, `cve_rules.py`, `engine.py` (`HeuristicEngine`, `CatalogNotFoundError`, `config/tprm_catalog.json`).
- `ingestion/` - `pdf_worker.py` (isolated `multiprocessing` `spawn` `pypdf` worker with `512MB` / `2` workers / `30s` / `500` pages / `2M` chars & active-content rejection, `ADV-006`).
- `reasoner/` - `client.py` (`GeminiReasonerClient`, `preflight_response_schema`), `openrouter.py` (`OpenRouterFallbackClient`, `strip_think_and_fences`), `schema.py` (`clean_gemini_schema`, `validate_gemini_schema_structure`, `verify_gemini_schema_preflight`), `resilience.py` (`CostCircuitBreaker`, `check_ram_watchdog`, `execute_with_backoff`), `prompt_compiler.py` (secret redaction, bounded reads, batch compaction & `<untrusted_telemetry_data>`), `skills.py` (`SkillManifest`, `load_skill_manifest`), `rag.py` (`HybridRagRetriever`, `sanitize_fts5_query`, `verify_grounded_citations`), `semantic_cache.py` (`SemanticCacheStore`, `compute_policy_version_hash`).
- `ledger/` - `metrics.py` (`InMemoryAuditMetrics`), `memory.py` (`MemoryService`, `MemoryRecord`, `LONG_TERM_MEMORY_TTL_DAYS=90`), `store.py` (`AuditLedgerStore` SQLite WAL `user_version=3` + `decision_ledger` chain verification & daily anchoring + `sweep_expired_records` + 50MB/30d/500MB JSONL rotation + `PASSIVE`/`TRUNCATE` checkpoints + per-op `FileLock` writes + MVCC reads).
- `observability.py` - `ObservabilityManager` (OpenTelemetry `TracerProvider`, `MeterProvider`, `trace_span`, counters/histograms, idempotent `.shutdown()`).
- `mcp/` - `protocol.py` (shared JSON-RPC 2.0 `initialize` `2024-11-05` + tools/prompts/resources + `ADV-007`), `a2a.py` (`/.well-known/agent.json`, `/v1/a2a/tasks` SSRF + cycle + HMAC/TTL), `server_stdio.py` (raw-byte UTF-8 + 10MB `-32600` + `stderr` logging), `server_sse.py` (FastAPI + `/v1/sse` + `/v1/messages` + `POST /v1/plans/{plan_id}/resume` + dual-layer 10MB body guard + `asyncio.to_thread()` + graceful `SIGTERM`/`SIGINT` WAL truncate + `SensitiveQueryParamFilter`).
- `cli.py` - Click CLI (`vendor-risk-auditor audit [--dry-run]`, `serve --transport stdio|sse`).

## Portable Agent Skills & Prompt Modules (`skills/`, `prompts/modules/`)
- `skills/<skill_name>/SKILL.md` - Portable capability manifests (`soc2-evidence-audit`, `dpa-subprocessor-review`) & typed contracts (path-traversal & symlink guarded).
- `prompts/modules/` - Runtime prompt modules (`SOC2.md`, `DPA_Legal.md`, `Encryption_IAM.md`, `Subprocessor_CVE.md`, `Guardrails_DLP.md`, `MCP_Runbooks.md`) indexed in `modular_prompt.md`.

## Governance Triggers & Parity
- `Refine Prompt:` | `Where did we leave off?` | `Execute Phase <N>` (Idempotent Phase-Skip) | `AUDIT ONLY` | `CR-GUARD` | `⚠️ GOVERNANCE REMOVAL / CONFLICT GATE` | `UNGROUNDED_CITATION` | `python init_project.py --check-template`

## Test Suite Layout (`tests/`)
- `test_schemas.py` - Contract validation, ActionType enum allowlist tests.
- `test_heuristics.py` - Heuristic rule coverage, catalog fallback verification.
- `test_reasoner.py` - LLM reasoning, responseSchema sanitization, cascade tests.
- `test_mcp.py` - stdio and SSE transport protocols, 10MB limits, auth verification.
- `test_ledger.py` - SQLite WAL MVCC read-bypass, `user_version=3` migrations, `decision_ledger` trigger/tamper fail-closed blocking (`LEDGER_INTEGRITY_VIOLATION`), concurrent CAS `CAS_CONFLICT`, expiry-sweep `EXPIRED`, JSONL 50MB/30d pruning & daily chain-head anchoring, `MemoryService` tenant isolation/TTL, and OpenTelemetry `.shutdown()`.
- `test_phase9_hardening.py` - Cryptographic HMAC, anti-replay, Unicode normalization.
- `test_pdf_isolation.py` - PDF bomb, page/char limits, encrypted/active-content rejection, worker timeout (`ADV-006`).
- `test_phase7_coverage.py` - FTS5 sanitization, RRF NFKC citations, HITL CAS + `/v1/plans/{id}/resume`, semantic cache isolation, resilience, and CLI.
- `test_golden_evals.py` - Deterministic `EVAL-001`–`EVAL-011` trajectory & Primary/Secondary/Tertiary scorecard gate.
- `test_deploy_manifests.py` - Phase 8 CIS Docker hardening, `2048MB` memory limit, UID `10001`, `/v1/health` probe, `DECISION_LEDGER_RETENTION_DAYS=2555`, and secret-store checks across Compose & multi-cloud manifests.
- `test_phase12_adversarial.py` - Phase 12 adversarial regression tests (`ADV-12-001` Primary/Secondary TPRM safety floor enforcement, `ADV-12-002` NFKC encryption classification, `ADV-12-003` `"cannot"`/contraction negation-aware citations, and 365/90-day boundary checks).

## Release Status
- **v1.0.0** — Phases `-1` through `12` complete; all verification gates passing (`>= 90%` coverage).
