# Vendor Risk Auditor — Executive & Principal Architect Study Cheatsheet

> **Project ID:** `vendor-risk-auditor` | **Package:** `src/vendor_risk_auditor/` | **MCP URI:** `vendor://`
> **Deployment Target:** Standard Enterprise Cloud (AWS / Azure / Kubernetes) | **RAM Ceiling:** 2048MB | **Max Output:** 8192 tokens | **Audit DB:** `data/vendor_ledger.db`

---

## 1. 45-Second Screen-Share Opening Hook

Use this 4-step walkthrough when presenting `Vendor Risk Auditor` in an architecture review, executive demo, or technical interview:

1. **Problem & Risk Boundary (10s):**
   > *"Vendor Risk Auditor is an autonomous AI system built in Python 3.13+ that never lets an LLM execute unvalidated or hallucinated actions. Every proposed operation must pass a strict `ActionType` Literal Enum allowlist and a 1–5 safety risk score."*
2. **Deterministic Guardrail & Crypto Seal (15s):**
   > *"Before any action is persisted or dispatched, our `GuardrailEngine` deterministically overwrites the execution payload in Python—zero LLM-synthesized commands—and seals the frozen Pydantic v2 plan with a canonical-JSON HMAC-SHA256 signature and a `<=300s` anti-replay TTL."*
3. **Resilience & Resource Isolation (10s):**
   > *"On the inference path, we run a 3-tier cascade—Primary Gemini with constrained decoding, Secondary OpenRouter fallback, and a 100% offline Deterministic Heuristics engine—protected by a 2048MB RAM watchdog and a dual-layer 10MB streaming payload cap."*
4. **Concurrency & Auditability (10s):**
   > *"State is persisted in SQLite WAL mode with per-operation `FileLock` writes and non-blocking MVCC reads, backed by OpenTelemetry traces and secret-scrubbed JSONL audit logs."*

---

## 2. Quick-Recall Module & Architecture Map

| Module (`src/vendor_risk_auditor/`) | Core Responsibility | Non-Negotiable Security / SRE Invariant |
|---|---|---|
| `config.py` | Fail-closed settings, secrets, and resource limits | Fails closed (`RuntimeError`) in production if signing/webhook/API secrets are missing or default |
| `models/` | Frozen Pydantic v2 contracts & input normalization | `ConfigDict(extra="forbid", frozen=True)` + Unicode NFKC normalization |
| `ingestion/` | Isolated `pypdf` `spawn` worker (`ADV-006`) | `512MB` `RLIMIT_DATA` + RSS (Linux), `<= 2` workers, `30s` timeout, `os.killpg()` cleanup, `500` pages, `2M` chars; rejects encrypted/JS/XFA PDFs (`HOSTILE_OR_MALFORMED_DOCUMENT`) |
| `guardrails/` | `ActionType` Enum allowlist, payload overwrite, HMAC & quarantine | Rejects unknown enums (`INVALID_ACTION_ENUM_TYPE`), quarantines Risk >= 3 without rollback, enforces negation-aware `len >= 12` citations, overwrites IAM/DLP/rollback |
| `heuristics/` | Offline deterministic rule engine & static catalog | Raises `CatalogNotFoundError` on missing/corrupt `config/tprm_catalog.json`; guarantees 100% offline CI/CD uptime |
| `reasoner/` | Primary Gemini + OpenRouter cascade & RAM watchdog | `maxOutputTokens=8192`, strips `<think>` tags on fallback, drops turn before breaching 2048MB RAM |
| `ledger/` | SQLite WAL, `api_principals`, `hitl_checkpoints` & `decision_ledger` | `PRAGMA journal_mode=WAL;`, per-op `FileLock` writes, MVCC reads, hash-chained `decision_ledger` (`2555d`, `ADV-008`) |
| `mcp/` | Dual-transport gateway (`stdio` JSON-RPC 2.0 & Starlette SSE) | `MCP_API_KEY` + `X-Principal-Key` tenancy (`ADV-007`), `SensitiveQueryParamFilter`, 10MB streaming body cap (HTTP 413) |
| `observability.py` | OpenTelemetry spans, metrics, and structured JSON logs | Scrubs `?apiKey=...` and secret headers before log emission |
| `cli.py` | Console entrypoint (`vendor-risk-auditor`) | Exposes `check-env` (secrets, `PLAN_SIGNING_SECRET_PREVIOUS`, `PLAN_SIGNING_ROTATION_MAX_AGE_HOURS`, `PLAN_SIGNING_ROTATION_STARTED_AT`, `ALLOW_SHARED_MCP_KEY_FALLBACK`, DB schema), `audit`, and `serve` (`MAX_JSONRPC_BATCH_SIZE`, `SSE_DRAIN_TIMEOUT_SEC`) |
| `skills/` | Portable Agent Skills (`SKILL.md` manifests) | Path-traversal-guarded skill loading (`Path.resolve().is_relative_to()`), symlink rejection, `exec()`/`eval()` ban, & explicit `encoding="utf-8"` |
| `evals/` | `golden_cases.json` & `ScriptedAnswerLLM` trajectory evals | Deterministic tool-call trajectory assertions, parallel eval grids + scorecard export, & 1–5 LLM-as-a-Judge |
| `Governance Ledgers` | `BUILD_PROMPT.md`, `Blueprint_Debug_Log.md`, `docs/Business_Brief_Questions.md` | Incremental per-phase prompt replay, 90 historical loophole defenses, & versioned `CR-000` stakeholder sign-off |

### 2a. v1.6.5 Retrieval, HITL Checkpoint & Semantic Cache Defenses

| Capability / Failure Mode | Deterministic Guardrail Defense | Enforcement Location |
|---|---|---|
| **Hybrid Retrieval (RRF) & Citation Grounding** | `SQLite FTS5` lexical + vector similarity (`k=60`) requiring exact `chunk_id` and `(start_offset, end_offset)`; fails closed (`UNGROUNDED_CITATION`) on unverified claims | `ledger/` & `guardrails/` |
| **Stateful HITL Interrupt & Resume Checkpointing** | SQLite WAL `hitl_checkpoints` (`checkpoint_id`, `plan_id`, `reviewer_id`, `approval_token_hash`, `checkpoint_signature`, `<=300s` TTL, SoD `reviewer_id != requester_id`) for Tier 3+ (`Risk 3–4`) resumed atomically via `POST /v1/plans/{plan_id}/resume` | `ledger/` & `mcp/` |
| **Tenant Semantic Cache & Vector Guards** | SQLite WAL `semantic_cache` partitioned by `(tenant_id, embedding_model_id, policy_version_hash)`, `SEMANTIC_CACHE_MAX_ENTRIES=1000` (`SEMANTIC_CACHE_GLOBAL_MAX_ENTRIES=5000`), finite/non-zero cosine `>= 0.96`, and `Risk >= 3` bypass | `ledger/` & `guardrails/` |
| **Tenant-Scoped Semantic Cache** | SQLite WAL cache (`WHERE tenant_id = ?`, NFKC SHA-256 + cosine `>= 0.96`, `SEMANTIC_CACHE_TTL_SEC=3600`) checked before Gemini and strictly bypassed for `Risk >= 3` mutations | `ledger/` & `reasoner/` |

---

## 3. Top Architectural Trade-Off Defenses

1. **Why Pydantic v2 `ConfigDict(extra="forbid", frozen=True)` instead of plain `dict` or permissive schemas?**
   - **Defense:** Eliminates schema drift, silent field injection, and mid-pipeline mutation bugs across agent boundaries. Rejecting unknown keys fail-closed stops prompt-injection payloads from smuggling unexpected parameters downstream.
2. **Why deterministic execution overwriting instead of letting the LLM generate CLI/API/IAM payloads directly?**
   - **Defense:** LLMs are probabilistic and vulnerable to subtle syntax hallucinations or privilege escalation (e.g., wildcard `"*"` permissions). Mapping `ActionType` Enum values to pure Python templates guarantees zero-hallucination execution.
3. **Why SQLite WAL MVCC + per-operation `FileLock` instead of a single global lock or immediate Managed Postgres?**
   - **Defense:** Fits cleanly inside the 2048MB ceiling (Standard Enterprise Cloud (AWS / Azure / Kubernetes)) with zero external DB ops overhead. `PRAGMA journal_mode=WAL` allows concurrent non-blocking reads while `FileLock` serializes writes safely across async thread-pool workers.
4. **Why a 3-tier fallback cascade + 2048MB RAM watchdog instead of retrying the primary LLM indefinitely?**
   - **Defense:** Any network timeout, 429/503, schema error, or memory spike cascades cleanly (Primary Gemini -> Secondary OpenRouter -> Tertiary Deterministic Heuristics), ensuring 100% evaluation availability and bounded memory.
5. **Why canonical JSON HMAC-SHA256 + `<=300s` TTL instead of standard `json.dumps()` or unsigned plan IDs?**
   - **Defense:** Default `json.dumps()` formatting varies by whitespace/key order and breaks signature verification. Canonical serialization (`sort_keys=True, separators=(',', ':'), ensure_ascii=False`) paired with `hmac.compare_digest()`, monotonic `plan_id` nonces, and `current_time >= expires_at` rejection prevents tampering and replay attacks.
6. **Why ship a single-container Golden Path (`SQLite WAL` + `numpy`) instead of a full Fortune 100 distributed stack on day one?**
   - **Defense:** Keeps cold starts fast and memory under 2048MB (Standard Enterprise Cloud (AWS / Azure / Kubernetes)) with zero external DB/queue ops overhead—ideal for regulated MVP/departmental services. Because persistence, auth, and transport sit behind hexagonal boundaries, horizontal enterprise scale-up is additive: swap to `Managed PostgreSQL + pgvector`, per-user OAuth2/OIDC RBAC + RAG ACLs, Terraform/Bicep IaC, and Kafka/EventBridge async queues.

---

## 4. 12 Principal AI Architect & Security Interview Q&As

1. **How do you prevent an LLM from hallucinating dangerous or out-of-scope actions?**
   - Every proposed action is validated against a strict `ActionType` `Literal` Enum allowlist. Any unallowlisted verb triggers fail-closed quarantine (`quarantined=True`, `INVALID_ACTION_ENUM_TYPE`), and execution payloads are overwritten deterministically in Python.
2. **How do you enforce Human-in-the-Loop (HITL) safety for high-risk operations?**
   - Actions are scored 1–5. Any action with Risk >= 3 without a validated mitigation and deterministic rollback is quarantined (`MISSING_MANDATORY_ROLLBACK`) and routed through traffic-light governance tiers before execution.
3. **How do you protect against prompt injection or Unicode homoglyph bypasses?**
   - All inbound text and identifiers undergo Unicode NFKC normalization (`unicodedata.normalize("NFKC", val).strip().casefold()`), strict Pydantic `extra="forbid"` validation, and `vendor://` / path-traversal checks.
4. **How do you guarantee tamper-evident and replay-safe remediation plans?**
   - Plans are sealed with a SHA-256 `plan_digest` and HMAC-SHA256 `plan_signature` over canonical JSON, include a monotonic `plan_id` / `idempotency_key`, and enforce a `<=300s` TTL checked via `hmac.compare_digest()`.
5. **What happens if the primary LLM API goes down or returns malformed JSON?**
   - The `Reasoner` catches all transport, timeout, HTTP, JSON, and Pydantic validation errors and cascades to Secondary (OpenRouter, stripping `<think>...</think>` tags) and then Tertiary (offline Deterministic Heuristics).
6. **How do you prevent Denial-of-Service via oversized payloads within 2048MB RAM?**
   - Dual-layer 10MB (10,485,760 bytes) defense: fast-path `Content-Length` header check plus a streaming chunk byte counter for chunked transfers, returning HTTP 413 / JSON-RPC `-32600` before heap buffering.
7. **How do you prevent OOM crashes during large reasoning turns?**
   - Output is capped at `maxOutputTokens=8192`, and the RAM watchdog proactively cancels the active reasoning round and falls back if context/token buffers approach the 2048MB ceiling.
8. **How do you avoid SQLite `database is locked` errors under async FastAPI concurrency?**
   - SQLite runs in WAL mode (`PRAGMA journal_mode=WAL;`), write operations are offloaded and serialized via per-operation `filelock.FileLock`, and reads use lock-free MVCC snapshots.
9. **How do you handle duplicate or retried mutation requests safely?**
   - Every mutation carries a unique `idempotency_key` / `plan_id`. The ledger checks for existing keys within the TTL window and returns the cached signed plan without re-executing state changes.
10. **How do you keep secrets out of logs and telemetry?**
    - `SensitiveQueryParamFilter` redacts `?apiKey=...` to `?apiKey=***` in access logs, structured JSON logging scrubs credential fields, and production startup fails closed if required secrets are missing.
11. **How do you ensure cross-platform reliability across Windows, macOS, Linux, and Docker?**
    - All file I/O, logging, and subprocess decoding explicitly pass `encoding="utf-8"` (avoiding Windows `cp1252` failures), and `pytest-timeout` prevents hanging async loops or locks in CI.
12. **How do you verify that documentation and architecture diagrams never drift from shipped code?**
    - Through the Release Cross-Document Sync Gate (Phase 12.5) and `AUDIT ONLY` forensic checks verifying `pyproject.toml` imports, `ActionType` Enum members, sequential Mermaid diagram numbering, and verbatim `ruff`/`mypy`/`pytest` receipts.
13. **How does MCP (agent-to-tool) differ from A2A (agent-to-agent) interoperability?**
    - **MCP (`stdio` / SSE)** standardizes how a single agent invokes tools, prompts, and resources (`vendor://`). **A2A** (`/.well-known/agent.json` & `/v1/a2a/tasks`) standardizes cross-agent discovery and task delegation while preserving the same timing-safe auth, 10MB body cap, and `GuardrailEngine` boundaries.
14. **How do you separate Short-Term Session state from Long-Term Memory without leaking PII or bloating RAM?**
    - Short-term session state tracks the active turn/workflow inside `2048MB` RAM; Long-Term Memory (`MemoryService`) stores only PII-scrubbed, tenant-isolated facts in SQLite WAL with bounded top-K recall.
15. **How do you prevent ungrounded RAG citations, lost Tier 3+ HITL pauses, and cross-tenant semantic cache poisoning?**
    - Hybrid Retrieval sanitizes `SQLite FTS5` queries and fuses lexical + vector similarity via RRF (`k=60`), quarantining unverified or trivial (`< 3` chars) `chunk_id` / `(start_offset, end_offset)` spans (`UNGROUNDED_CITATION`); paused Tier 3+ approvals persist SQLite WAL `hitl_checkpoints` (`checkpoint_signature`, `approval_token_hash`, SoD `reviewer_id != requester_id`) resumed atomically via `POST /v1/plans/{plan_id}/resume` (`<=300s` single-use `approval_token`); and the SQLite WAL `semantic_cache` partitions by `(tenant_id, embedding_model_id, policy_version_hash)` (NFKC SHA-256 + finite/non-zero cosine `>= 0.96`, `SEMANTIC_CACHE_TTL_SEC=3600`, `SEMANTIC_CACHE_MAX_ENTRIES=1000` / `SEMANTIC_CACHE_GLOBAL_MAX_ENTRIES=5000`) while strictly bypassing `Risk >= 3` mutations.

---

## 5. Cumulative Build Token & Cost Summary

> *Synced from `AUDIT_REMEDIATION_LOG.md` Section 3 during Phase 12.5.*

| Metric | Initial Estimate (Phase -1) | Final Cumulative Actual (Phase 12.5) | Variance |
|---|---|---|---|
| **Active Coding Model(s)** | Gemini 4 Hydrogen (Medium) (`$1.25 / $5.00` per 1M) | Gemini 4 Hydrogen (Medium) + Claude Opus 5.5 (`v1.2` Red-Team) | — |
| **Total Input Tokens** | `1,265,000` | `295,600` (excl. `25,000` `v1.2` Red-Team; `320,600` incl.) | `-74.7%` |
| **Total Output Tokens** | `443,000` | `170,098` (excl. `6,000` `v1.2` Red-Team; `176,098` incl.) | `-60.2%` |
| **Total Build Cost (USD)** | `$3.80` | `$1.19` (excl. `v1.2` Red-Team; rate unconfirmed) | `-68.7%` |
