# Technical Requirements Document (`docs/TRD.md`)

**Project:** Vendor Risk Auditor (`vendor-risk-auditor`)  
**Version:** `v1.2` (Phase 0 — Task `0.3`)  
**Runtime:** CPython 3.13+ (`python:3.13-slim`), FastAPI + Uvicorn, SQLite WAL  
**Governance:** [GEMINI.md](../GEMINI.md) | [docs/PRD.md](PRD.md)

---

## 1. System Interfaces & Transport Contracts

### 1.1 Dual-Transport MCP & HTTP Gateway
- **Standard I/O (`stdio`):** Line-delimited JSON-RPC 2.0 over `sys.stdin` / `sys.stdout`. Accumulates raw bytes to `\n` before UTF-8 decoding; enforces `MAX_PAYLOAD_SIZE_BYTES = 10485760` (10MB) on raw bytes (JSON-RPC `-32600` on breach). All logs go to `sys.stderr`; `BrokenPipeError` and `EOFError` terminate cleanly.
- **Authenticated SSE / HTTP (`/v1/` + root aliases):**
  - `GET /v1/health` (alias `/health`), `GET /v1/ready` (alias `/ready`)
  - `GET /v1/sse` (alias `/sse`), `POST /v1/messages` (alias `/messages`)
  - `POST /v1/plans/{plan_id}/resume` — HITL checkpoint resume endpoint (`reviewer` role required)
  - Optional A2A: `GET /.well-known/agent.json`, `POST /v1/a2a/tasks`
- **Dual-Layer 10MB Defense:** Fast-path `Content-Length > 10485760` → HTTP `413`; streaming chunk byte counter aborts `Transfer-Encoding: chunked` streams with HTTP `413` before heap buffering.
- **Transport Auth & Log Redaction:** `MCP_API_KEY` validated via `hmac.compare_digest()` across `Authorization: Bearer <key>`, `X-API-Key: <key>`, or `?apiKey=<key>`. `SensitiveQueryParamFilter` masks `apiKey=...` to `apiKey=***` in `uvicorn.access`.

### 1.2 JSON-RPC 2.0 MCP Contract
- **`initialize`:** Returns `protocolVersion: "2024-11-05"`, server capabilities (`tools`, `prompts`, `resources`), and server metadata.
- **Tools (`tools/list`, `tools/call`):**
  - `audit_vendor_packet`: Ingests vendor packet, runs Hybrid RAG + 3-Tier Reasoner + `GuardrailEngine`, returns signed `AuditPlan` (or paused HITL checkpoint).
  - `generate_remediation_plan`: Generates deterministic IAM/DLP/rollback payloads for a validated vendor finding.
  - `get_tprm_audit_summary`: Returns tenant-scoped cumulative ledger metrics.
- **Prompts (`prompts/list`, `prompts/get`):** `vendor_risk_audit_runbook`, `remediation_rollback_procedure`.
- **Resources (`resources/list`, `resources/read`):** `vendor://audit/ledger`, `vendor://policies/risk-matrix`, `vendor://config/tprm-catalog`, `vendor://runbooks/vendor-audit` (all tenant-scoped where applicable).

---

## 2. Principal-Derived Tenancy Contract (`api_principals` — `ADV-007`)

### 2.1 SQLite Table Schema
```sql
CREATE TABLE IF NOT EXISTS api_principals (
    principal_id   TEXT PRIMARY KEY,
    tenant_id      TEXT NOT NULL,
    roles_json     TEXT NOT NULL,       -- JSON array subset of ["requester", "reviewer", "admin"]
    key_hash       TEXT NOT NULL UNIQUE,-- SHA-256 hex digest of X-Principal-Key
    created_at_ms  INTEGER NOT NULL,
    revoked_at_ms  INTEGER              -- NULL if active; epoch-ms when revoked
);
CREATE INDEX IF NOT EXISTS idx_api_principals_tenant ON api_principals(tenant_id);
```

### 2.2 Derivation & Enforcement Rules
1. Caller presents `MCP_API_KEY` (transport gate) **and** `X-Principal-Key` (HTTP header or JSON-RPC `meta.principal_key`).
2. Server hashes `X-Principal-Key` with SHA-256 and looks up `api_principals` (`revoked_at_ms IS NULL`), verifying with `hmac.compare_digest()`. Missing, unknown, or revoked keys return `HTTP 401` (JSON-RPC `-32001`).
3. `tenant_id`, `requester_id`, and `reviewer_id` are **derived exclusively** from the authenticated principal record after Unicode `NFKC` normalization.
4. If the request body supplies a `tenant_id`, `requester_id`, or `reviewer_id` that differs from the derived principal identity, return `HTTP 403` (JSON-RPC `-32003`).
5. `POST /v1/plans/{plan_id}/resume` requires `"reviewer"` in `roles`.
6. Every lookup by `plan_id`, `checkpoint_id`, `chunk_id`, or `vendor://` URI executes `WHERE tenant_id = ?`. Cross-tenant IDs return `HTTP 404` (JSON-RPC `-32602`) to prevent existence oracles.
7. **Pre-Ranking Tenant Filtering:** `FTS5` stores `tenant_id UNINDEXED` and constrains `tenant_id = ?` in the same SQL query; `numpy` cosine search applies a boolean tenant mask before `top_k` selection. *(Accepted residual risk: SQLite `FTS5` `bm25()` IDF corpus statistics remain global across tenants.)*

---

## 3. Isolated `pypdf` Worker Contract (`ADV-006`)

| Parameter | Env / Config Key | Confirmed Default | Enforcement Mechanism |
|---|---|---|---|
| **Process Isolation** | — | `multiprocessing.get_context("spawn")` | Short-lived child worker per PDF parse; never parsed in main API process. |
| **Worker Memory Cap** | `PDF_WORKER_MAX_MEMORY_MB` | `512` | Linux container sets `resource.setrlimit(RLIMIT_AS, (512MB, 512MB))`; non-POSIX dev hosts enforce timeout + page/char counters. |
| **Concurrency Pool** | `PDF_MAX_CONCURRENT_WORKERS` | `2` | `asyncio.Semaphore(2)` caps concurrent workers (`2 × 512MB = 1024MB`, safely below `1750MB` watchdog). |
| **Wall-Clock Timeout** | `PDF_PARSE_TIMEOUT_SEC` | `30` | Parent terminates/kills worker if exceeded. |
| **Page Ceiling** | `PDF_MAX_PAGES` | `500` | Checked before/during iteration; immediate abort on `> 500`. |
| **Char Ceiling** | `PDF_MAX_EXTRACTED_CHARS` | `2000000` | Streaming per-page character accumulator; aborts on `> 2,000,000`. |

- **Forbidden PDF Features:** Encrypted/password-protected PDFs and PDFs containing `/JavaScript`, `/Launch`, `/EmbeddedFiles`, or `/XFA` in trailer/catalog/page dictionaries are rejected before text extraction.
- **Sanitization & Normalization:** Strip annotations, document metadata, and invisible control characters; normalize extracted text with `unicodedata.normalize("NFKC", text)` **before** chunking and offset calculation; compute `chunk_sha256` and preserve `page_number`.
- **Fail-Closed Outcome:** Any limit breach, forbidden feature, non-zero exit code, or timeout yields `quarantined=True`, `quarantine_reason="HOSTILE_OR_MALFORMED_DOCUMENT"`.

---

## 4. Mathematical Formulas, RAG & AI Reasoning Contracts

### 4.1 Hybrid RAG Reciprocal Rank Fusion (RRF)
For candidate chunk $d$ retrieved from lexical (`FTS5`) and semantic (`numpy` cosine) branches (both pre-filtered by `tenant_id`):
$$\text{RRF}(d) = \sum_{r \in \{\text{fts5}, \text{vector}\}} \frac{1}{k + \text{rank}_r(d)}, \quad k = 60, \quad \text{rank}_r(d) \ge 1$$
- **Citation Verification:** Every compliance claim must include `chunk_id`, `chunk_sha256`, `page_number`, and `(start_offset, end_offset)` into the post-NFKC `chunk_text`. `len(span_text.strip()) >= 12` for compliance claims (`>= 3` minimum for all spans), and a +/- 40-char negation window must not contain `"not"`, `"no"`, `"planned"`, `"deprecated"`, `"never"`, or `"without"`. Failures quarantine as `UNGROUNDED_CITATION`.

### 4.2 Deterministic Risk Scoring & Safety Floors
Baseline score $R_{\text{base}} \in \{1,2,3,4,5\}$ from `config/tprm_catalog.json` is elevated monotonically by deterministic floors:
$$R_{\text{final}} = \max\left(R_{\text{base}},\; R_{\text{encryption}},\; R_{\text{soc2\_age}},\; R_{\text{bridge}},\; R_{\text{opinion}},\; R_{\text{subprocessor}},\; R_{\text{legal}}\right)$$
- Missing `AES-256` or `TLS 1.2+` for `PII`/`PHI` $\implies R \ge 4$ (`QUARANTINE_VENDOR_ONBOARDING`).
- SOC2 age $> 365\text{ days}$ without valid bridge letter, bridge letter $> 90\text{ days}$, or `Qualified`/`Adverse`/`Disclaimer` opinion $\implies R \ge 4$ (`QUARANTINE_VENDOR_ONBOARDING`).
- Unapproved/high-concentration 4th-party subprocessor $\implies R \ge 4$.
- `PHI` without HIPAA BAA or cross-border `PII` without GDPR SCCs $\implies R \ge 3$ (`REQUEST_SOC2_EVIDENCE` or `APPROVE_WITH_DPA_ADDENDUM`).

### 4.3 Gemini `responseSchema` & Reasoning Cascade
- **Primary:** `GEMINI_MODEL_NAME` (default `gemini-3.8-flash-high`), `thinkingConfig.thinkingBudget = 2048`, `maxOutputTokens = 8192`.
- **OpenAPI 3.0 Sanitization:** Inline `$defs`/`$ref`, collapse `anyOf` nullable types to `{"type": "...", "nullable": true}`, retain only `ALLOWED_GEMINI_FIELDS = {"type", "description", "nullable", "enum", "properties", "items", "required", "title"}`, re-inject `{"type": "object"}` on cleaned dict nodes, and exclude `execution_payload`.
- **Circuit Breakers:** `MAX_SESSION_TOKEN_BUDGET = 500000`, `DAILY_API_COST_LIMIT_USD = 10.00`, RAM watchdog `1750MB` (85% of `2048MB` ceiling). Any breach or exception cascades Primary → Secondary (`OpenRouter`) → Tertiary (`Deterministic TPRM Heuristics`).

---

## 5. Canonical Signing, HITL Checkpointing & Semantic Cache

### 5.1 Canonical JSON & HMAC-SHA256
```python
canonical = json.dumps(
    plan.model_dump(mode="json", exclude={"plan_digest", "plan_signature"}),
    sort_keys=True,
    separators=(",", ":"),
    ensure_ascii=False,
)
```
- `plan_digest = sha256(canonical.encode("utf-8")).hexdigest()`
- `plan_signature = hmac.new(PLAN_SIGNING_SECRET.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()`
- Anti-replay enforces `issued_at`, `expires_at` (`TTL <= 300s`), unique monotonic `plan_id`, and `current_time >= expires_at` fail-closed rejection.

### 5.2 `hitl_checkpoints` & Atomic Resume
- Stores `checkpoint_id`, `plan_id`, `tenant_id`, `requester_id`, `reviewer_id`, `policy_version_hash`, `approval_token_hash` (SHA-256), `checkpoint_signature` (HMAC-SHA256), `expires_at_ms` (`<= 300000ms` TTL), `consumed_at_ms`.
- `POST /v1/plans/{plan_id}/resume` verifies `X-Principal-Key` (`reviewer` role), `NFKC(reviewer_id) != NFKC(requester_id)` (`HTTP 403` on self-approval), `policy_version_hash == current_policy_version_hash`, and executes in one `BEGIN IMMEDIATE` transaction (under per-operation `FileLock` + `asyncio.to_thread()`):
  1. `UPDATE hitl_checkpoints SET consumed_at_ms = ? WHERE plan_id = ? AND checkpoint_id = ? AND tenant_id = ? AND approval_token_hash = ? AND consumed_at_ms IS NULL AND ? < expires_at_ms` (assert `rowcount == 1`; on `0`, record `CAS_CONFLICT` or `EXPIRED` in `decision_ledger`).
  2. `INSERT INTO decision_ledger (...)` with `event_type = 'APPROVED'`.

### 5.3 `semantic_cache`
- Partitioned by `(tenant_id, embedding_model_id, policy_version_hash)` where `policy_version_hash` hashes active `ActionType` allowlist + prompt hash + `SHA-256(config/tprm_catalog.json)`.
- Cosine similarity `>= 0.96` with `math.isfinite()`, equal vector dimensions, and L2 norm `> 1e-12`.
- `SEMANTIC_CACHE_TTL_SEC = 3600`, `SEMANTIC_CACHE_MAX_ENTRIES = 1000` (per tenant), `SEMANTIC_CACHE_GLOBAL_MAX_ENTRIES = 5000`. Strictly bypassed when `risk_score >= 3`.

---

## 6. Tamper-Evident Decision Ledger Contract (`decision_ledger` — `ADV-008`)

### 6.1 SQLite Schema & Immutability Triggers
```sql
CREATE TABLE IF NOT EXISTS decision_ledger (
    seq                  INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id            TEXT NOT NULL,
    principal_id         TEXT NOT NULL,
    event_type           TEXT NOT NULL CHECK (event_type IN (
        'PLAN_CREATED', 'CHECKPOINT_PAUSED', 'APPROVED', 'REJECTED',
        'EXPIRED', 'QUARANTINED', 'CAS_CONFLICT', 'POLICY_INVALIDATED'
    )),
    plan_id              TEXT NOT NULL,
    plan_digest          TEXT NOT NULL,
    policy_version_hash  TEXT NOT NULL,
    payload_json         TEXT NOT NULL, -- IDs, hashes, redacted summaries only (zero raw PII)
    prev_hash            TEXT NOT NULL,
    entry_hash           TEXT NOT NULL, -- SHA-256(prev_hash || canonical_json(entry))
    entry_hmac           TEXT NOT NULL, -- HMAC-SHA256(PLAN_SIGNING_SECRET, "ledger-v1:" || entry_hash)
    created_at_ms        INTEGER NOT NULL
);

CREATE TRIGGER IF NOT EXISTS trg_decision_ledger_no_update
BEFORE UPDATE ON decision_ledger
BEGIN
    SELECT RAISE(ABORT, 'decision_ledger is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_decision_ledger_no_delete
BEFORE DELETE ON decision_ledger
BEGIN
    SELECT RAISE(ABORT, 'decision_ledger is append-only');
END;
```

### 6.2 Integrity & Retention Rules
- **Chain Verification:** Verified at startup and periodically. If any `seq` gap, `prev_hash` mismatch, `entry_hash` mismatch, or `entry_hmac` mismatch is detected, block all new `Risk >= 3` approvals fail-closed (`quarantined=True`, `quarantine_reason="LEDGER_INTEGRITY_VIOLATION"`) and emit a critical alert.
- **Retention Separation:** `DECISION_LEDGER_RETENTION_DAYS = 2555` (7 years), completely independent of `AUDIT_LOG_MAX_RETENTION_DAYS = 30` / `500MB` JSONL pruning. Each day's chain-head hash is anchored into `audit_logs/audit-YYYY-MM-DD.jsonl`.

---

## 7. Non-Functional Requirements (NFRs)

- **Concurrency:** `PRAGMA journal_mode=WAL;`, `PRAGMA busy_timeout=5000;`, per-operation `filelock.FileLock` (`FILELOCK_TIMEOUT_SEC=10.0`) on writes only, lock-free MVCC reads, `asyncio.to_thread()` offloading in FastAPI, `PRAGMA wal_checkpoint(PASSIVE)` periodically, and `PRAGMA wal_checkpoint(TRUNCATE)` on `> 50MB` WAL or `SIGTERM`/`SIGINT` shutdown.
- **Resource & Security Posture:** `2048MB` container RAM ceiling, non-root `sentinel:sentinel` (`UID 10001`), `read_only: true` root filesystem, explicit `encoding="utf-8"` on 100% of file/subprocess I/O.
- **Verification Gate:** `ruff check`, `ruff format --check`, `mypy` strict, `pytest-timeout` (`15s` thread), `0` warnings, `>= 90%` coverage.
