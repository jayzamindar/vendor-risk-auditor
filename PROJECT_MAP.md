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
- `evals/golden_cases.json` - 11-case domain-adaptable deterministic evaluation dataset (`EVAL-001`–`EVAL-011`) & `ScriptedAnswerLLM` trajectory evals.
- `docs/` - `BUSINESS_BRIEF.md`, `Business_Brief_Questions.md` (`v1.2`), `PRD.md`, `TRD.md`, `URD.md`, `ARCHITECTURE.md`.
- `Blueprint_Repo_Baseline_AuditReport.md` - Phase 0.1 10-dimension pre-code baseline scorecard.
- `Forensics.md` - On-demand read-only audit report generated only during `AUDIT ONLY` runs.
- `init_project.py` - Zero-dependency bootstrapper (`--retrofit`, `--brief-file`, `--domain-brief`, `--scaffold-dirs`, `--git-init`).

## Scaffold Target Layout (`src/vendor_risk_auditor/`)
- `config.py` - Pydantic settings, model identifiers, memory/token thresholds, secrets.
- `models/` - Pydantic v2 data contracts, ActionType Enum, telemetry, plans.
- `guardrails/` - Safety scoring, quarantine patterns, deterministic IAM/rollback synthesis.
- `heuristics/` - Offline deterministic rule engines, pricing catalog lookups.
- `reasoner/` - Gemini client (thinkingBudget, responseSchema), OpenRouter fallback.
- `ledger/` - SQLite WAL persistent audit store with per-op FileLock, `MemoryService`, FTS5 RRF, HITL checkpoints, tenant semantic cache, & hash-chained `decision_ledger` (`ADV-008`).
- `mcp/` - Dual-transport MCP server (`stdio` & SSE, `POST /v1/plans/{plan_id}/resume`, `api_principals` / `X-Principal-Key` tenant derivation `ADV-007`) + optional A2A (`/.well-known/agent.json`, `/v1/a2a/tasks`).
- `ingestion/` - Isolated `pypdf` child-process worker (512MB / 2 workers / 30s / 500 pages / 2M chars, `ADV-006`).
- `observability.py` - OpenTelemetry spans, metrics, and structured logging.
- `cli.py` - Click console entrypoint commands (`vendor-risk-auditor`).

## Portable Agent Skills (`skills/`)
- `skills/<skill_name>/SKILL.md` - Portable capability manifests & typed contracts (path-traversal & symlink guarded).

## Governance Triggers & Parity
- `Refine Prompt:` | `Where did we leave off?` | `Execute Phase <N>` (Idempotent Phase-Skip) | `AUDIT ONLY` | `CR-GUARD` | `⚠️ GOVERNANCE REMOVAL / CONFLICT GATE` | `UNGROUNDED_CITATION` | `python init_project.py --check-template`

## Test Suite Layout (`tests/`)
- `test_schemas.py` - Contract validation, ActionType enum allowlist tests.
- `test_heuristics.py` - Heuristic rule coverage, catalog fallback verification.
- `test_reasoner.py` - LLM reasoning, responseSchema sanitization, cascade tests.
- `test_mcp.py` - stdio and SSE transport protocols, 10MB limits, auth verification.
- `test_ledger.py` - SQLite WAL concurrency, MVCC read-bypass, migration tests.
- `test_phase9_hardening.py` - Cryptographic HMAC, anti-replay, Unicode normalization.
- `test_pdf_isolation.py` - PDF bomb, page/char limits, encrypted/active-content rejection, worker timeout (`ADV-006`).
