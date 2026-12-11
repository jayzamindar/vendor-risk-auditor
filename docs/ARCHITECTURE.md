# System Architecture (`docs/ARCHITECTURE.md`)

**Project:** Vendor Risk Auditor (`vendor-risk-auditor`)  
**Architecture Style:** Clean Modular Hexagonal (Ports & Adapters), Single-Container Golden Path (`<= 2048MB` RAM)  
**Version:** `v1.0.0` (Phase 12 — Release Synchronized)  
**Related Specs:** [docs/PRD.md](PRD.md) | [docs/TRD.md](TRD.md) | [docs/URD.md](URD.md)

---

## 1. Architectural Overview & Subsystem Boundaries

`vendor-risk-auditor` separates transport handling, hostile-document parsing, AI reasoning, deterministic guardrails, and persistent WAL storage into decoupled hexagonal modules under `src/vendor_risk_auditor/`:

- **`mcp/` (Inbound Transport Adapters):** FastAPI + Uvicorn SSE/REST (`/v1/sse`, `/v1/messages`, `/v1/plans/{plan_id}/resume`, `/v1/health`, optional A2A) and `stdio` JSON-RPC 2.0 loop. Enforces `MCP_API_KEY`, `X-Principal-Key` (`api_principals`), and the dual-layer `10MB` body ceiling.
- **`ingestion/` (Isolated PDF Worker):** `multiprocessing` `spawn` child-process pool (`<= 2` workers, `512MB` `RLIMIT_AS` in Linux, `30s` timeout, `500` pages, `2M` chars) that strips active PDF content and normalizes text via `NFKC` before chunking.
- **`heuristics/` (Deterministic Domain Engine):** Offline TPRM rules, `config/tprm_catalog.json` loader (`CatalogNotFoundError` on corruption), PII/secret redactor, and Hybrid RAG (`SQLite FTS5` + `numpy` cosine RRF `k=60`).
- **`reasoner/` (3-Tier AI Cascade):** Primary Gemini (`gemini-3.8-flash-high`, `thinkingBudget=2048`, `maxOutputTokens=8192`, sanitized OpenAPI 3.0 `responseSchema`) → Secondary OpenRouter → Tertiary Deterministic Heuristics, guarded by token/cost circuit breakers and the `1750MB` RAM watchdog.
- **`guardrails/` (Zero-Hallucination & Crypto Layer):** `ActionType` Enum allowlist, negation-aware `len >= 12` citation verification, deterministic IAM/DLP/rollback overwriting, and canonical JSON HMAC-SHA256 sealing.
- **`ledger/` (SQLite WAL Persistence & MVCC):** `api_principals`, `hitl_checkpoints`, `semantic_cache`, `MemoryService`, `FTS5` lexical index, and append-only hash-chained `decision_ledger` (`2555`-day retention), plus `30`-day / `500MB` JSONL operational logs.

---

## 2. Diagram `0.` — C4 Container & Process Isolation Topology

```mermaid
flowchart TD
    Client["TPRM Analyst / Reviewer / IDE Agent"] -->|"MCP stdio OR HTTPS + MCP_API_KEY + X-Principal-Key"| Gateway["mcp/ FastAPI + Uvicorn OR stdio Loop (10MB Guard)"]
    Gateway -->|"Spawned Worker (<= 2 workers, 512MB, 30s)"| PDFWorker["ingestion/ Isolated pypdf Child Process"]
    Gateway -->|"Tenant-Derived Context"| RAG["heuristics/ Hybrid FTS5 + numpy RRF (k=60)"]
    RAG -->|"Risk < 3 Cache Lookup"| Cache["ledger/ semantic_cache (SQLite WAL)"]
    RAG -->|"Redacted <untrusted_telemetry_data>"| Reasoner["reasoner/ 3-Tier Cascade (Gemini -> OpenRouter -> Heuristics)"]
    Reasoner -->|"Raw Proposal"| Guardrails["guardrails/ GuardrailEngine + Deterministic IAM/DLP + HMAC-SHA256"]
    Guardrails -->|"BEGIN IMMEDIATE + FileLock + asyncio.to_thread()"| Ledger["ledger/ vendor_ledger.db (WAL + MVCC + decision_ledger)"]
    Ledger -->|"Daily Chain-Head Anchor"| JSONL["audit_logs/audit-YYYY-MM-DD.jsonl (30d / 500MB)"]
```

---

## 3. Diagram `1.` — End-to-End Audit & HITL Resume Sequence

```mermaid
sequenceDiagram
    autonumber
    participant Caller as Caller (Requester / Reviewer)
    participant API as mcp/ Gateway
    participant PDF as ingestion/ Spawn Worker
    participant Eng as reasoner/ + guardrails/
    participant DB as ledger/ SQLite WAL

    Caller->>API: POST /v1/messages (MCP_API_KEY + X-Principal-Key)
    API->>DB: MVCC Read api_principals (derive tenant_id, principal_id, roles)
    API->>PDF: Parse PDF in isolated spawn worker (512MB / 30s / 500p / 2M chars)
    PDF-->>API: NFKC chunks + chunk_sha256 + page_number (or HOSTILE_OR_MALFORMED_DOCUMENT)
    API->>DB: Tenant-scoped FTS5 + numpy RRF (k=60)
    API->>Eng: 3-Tier Cascade + Citation Check + Safety Floors + Overwrite + HMAC Seal
    Eng->>DB: BEGIN IMMEDIATE (FileLock + to_thread) -> hitl_checkpoints + decision_ledger
    DB-->>Caller: AuditPlan (Risk 1-2 APPROVED | Risk 3-4 CHECKPOINT_PAUSED | Risk 4-5 QUARANTINED)

    Note over Caller,DB: Asynchronous Reviewer Approval (Separation of Duties)
    Caller->>API: POST /v1/plans/{plan_id}/resume (Reviewer X-Principal-Key + approval_token)
    API->>DB: Verify reviewer != requester + policy_version_hash + BEGIN IMMEDIATE CAS
    DB-->>Caller: 200 OK (APPROVED in decision_ledger) or 403/404/409
```

---

## 4. Diagram `2.` — SQLite WAL Concurrency & MVCC Read-Bypass Architecture

- **Write Path (`INSERT`, `UPDATE`, `DELETE`, `PRAGMA wal_checkpoint`):** Offloaded from FastAPI via `asyncio.to_thread()`, acquires a **per-operation** `filelock.FileLock(..., timeout=FILELOCK_TIMEOUT_SEC)` inside each method, and executes `BEGIN IMMEDIATE` with `PRAGMA busy_timeout = 5000;` and deterministic `try...finally` connection close.
- **Read Path (`SELECT`, `api_principals`, `FTS5`, `decision_ledger` verify):** Completely bypasses `filelock.FileLock`, leveraging SQLite's native WAL Multi-Version Concurrency Control (MVCC) for non-blocking concurrent reads.
- **WAL Bloat Control:** Periodic `PRAGMA wal_checkpoint(PASSIVE);` and `PRAGMA wal_checkpoint(TRUNCATE);` when `*.db-wal > 50MB` or on `SIGTERM`/`SIGINT` graceful shutdown.

```mermaid
flowchart LR
    AsyncRoute["Async FastAPI Route"] -->|"Reads (MVCC Lock-Free)"| SQLiteWAL["data/vendor_ledger.db (WAL Mode)"]
    AsyncRoute -->|"Writes via asyncio.to_thread()"| PerOpLock["Per-Op filelock.FileLock (10.0s)"]
    PerOpLock -->|"BEGIN IMMEDIATE"| SQLiteWAL
    SQLiteWAL -->|"On > 50MB WAL or SIGTERM"| Truncate["PRAGMA wal_checkpoint(TRUNCATE)"]
```

---

## 5. Diagram `3.` — Color-Coded 4-Tier HITL Governance & Decision Matrix

```mermaid
flowchart TD
    Input["Evaluated Action + Risk Score (1-5)"] --> CheckIntegrity{"Ledger Chain & Enum Valid?"}
    CheckIntegrity -->|"Broken Chain / Invalid Enum / Hostile PDF / Ungrounded Citation"| TierQ["QUARANTINE (Fail-Closed): QUARANTINE_VENDOR_ONBOARDING / REVOKE_VENDOR_ACCESS"]
    CheckIntegrity -->|"Valid"| TierCheck{"Risk Score"}
    TierCheck -->|"Risk 1-2"| TierG["GREEN (Auto-Approve): APPROVE_VENDOR_STANDARD"]
    TierCheck -->|"Risk 2-3 (DPA/SCC)"| TierY["YELLOW (Conditional): APPROVE_WITH_DPA_ADDENDUM"]
    TierCheck -->|"Risk 3-4 (HITL Pause)"| TierR["RED (HITL Checkpoint <= 300s): REQUEST_SOC2_EVIDENCE / RESTRICT_VENDOR_DATA_SCOPE"]
    TierCheck -->|"Risk 4-5 (Safety Floor)"| TierQ

    classDef green fill:#1b5e20,color:#ffffff,stroke:#0d3b10
    classDef yellow fill:#b26a00,color:#ffffff,stroke:#7a4800
    classDef red fill:#c62828,color:#ffffff,stroke:#8e0000
    classDef quarantine fill:#4a0007,color:#ffffff,stroke:#260003

    class TierG green
    class TierY yellow
    class TierR red
    class TierQ quarantine
```
