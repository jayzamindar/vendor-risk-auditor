# Vendor Risk Auditor (`vendor-risk-auditor`)

[![CI](https://img.shields.io/badge/CI-GitHub%20Actions-2088FF?logo=github-actions&logoColor=white)](.github/workflows/ci.yml)
[![Python 3.13+](https://img.shields.io/badge/Python-3.13%2B-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![Coverage >=90%](https://img.shields.io/badge/Coverage-%E2%89%A590%25-2EA44F)](pyproject.toml)
[![Release](https://img.shields.io/badge/Release-v1.0.1-blue)](AUDIT_REMEDIATION_LOG.md)

> **Vendor Risk Auditor eliminates unverified TPRM compliance approvals by pairing isolated `pypdf` ingestion, hybrid FTS5 + `numpy` RAG, constrained LLM reasoning, deterministic guardrails, and a hash-chained `decision_ledger` inside a 2048MB container.**

---

## 0. Plain-English Overview & Real-World Use Cases

### What This System Does & Real-World 30-Second Story
Imagine your company wants to buy **"Acme Cloud Analytics"** to process customer data. Before signing the contract, Acme sends an **80-page SOC2 Type II PDF** and a **Data Processing Addendum (DPA)**. Normally, a security analyst spends hours hunting for encryption standards, audit dates, and subprocessor clauses—or worse, someone pastes the PDF into a generic AI chatbot that hallucinates *"Approved!"* without checking the fine print.

**Vendor Risk Auditor** turns that risky manual review into a **tamper-evident, 5-stage security pipeline**:
1. **Isolated PDF Sandbox:** Opens Acme's 80-page PDF inside a disposable `512MB` child process (`pypdf`) that rejects encrypted files, embedded JavaScript, XFA forms, or decompression bombs before the main app ever touches them.
2. **Hybrid RAG Quote Check:** Splits the text into searchable chunks, strips PII and prompt-injection delimiters, and uses **SQLite FTS5 + `numpy` cosine search** to pull exact, page-numbered evidence quotes (`len >= 12` characters) and check for negation traps (e.g., *"does not encrypt at rest"*).
3. **3-Tier AI Reasoner:** Sends the sanitized telemetry and quotes to **Google Gemini** (`gemini-3.8-flash-high`) with strict JSON schema decoding—falling back automatically to **OpenRouter** or **100% offline Python rules** (`< 500ms`) if an API is down or memory nears the `2048MB` ceiling.
4. **Deterministic Python Guardrails & Traffic-Light Sign-Off:** Python's `GuardrailEngine` never trusts the AI's raw output—it enforces an allowlist of 6 `ActionType` outcomes, checks hard safety floors (AES-256, TLS 1.2+, SOC2 `<= 365` days), overwrites IAM/DLP/rollback payloads deterministically, and routes the decision into a **4-tier Traffic-Light** gate (**Green** auto-approve, **Yellow** addendum, **Red** paused for a second human reviewer, **Quarantine** fail-closed block).
5. **7-Year Hash-Chained Ledger:** Seals the final plan with an **HMAC-SHA256 signature** (`<= 300s` anti-replay TTL) and appends it to a tamper-evident, hash-chained SQLite WAL `decision_ledger` (`2555`-day retention).

### How RAG, MCP, and A2A Work Together

| Protocol / Pattern | Plain-English Role in This Project | Verified Repo Modules | How It Connects to the Pipeline |
| :--- | :--- | :--- | :--- |
| **RAG** *(Retrieval-Augmented Generation)* | **The Fact-Checker:** Searches vendor PDFs for exact, page-numbered compliance quotes and checks for negations so the AI cannot guess or invent claims. | `src/vendor_risk_auditor/reasoner/rag.py` | Runs right after the isolated `pypdf` worker (`ingestion/pdf_worker.py`), feeding tenant-scoped `FTS5` + `numpy` RRF (`k=60`) citations into the 3-tier reasoner and `GuardrailEngine`. |
| **MCP** *(Model Context Protocol)* | **The Universal Plug:** Exposes `vendor://` tools, prompts, and resources over `stdio` (local IDE/CLI) and `SSE` (HTTP) using JSON-RPC 2.0 (`2024-11-05`). | `src/vendor_risk_auditor/mcp/protocol.py`, `server_stdio.py`, `server_sse.py` | Acts as the authenticated front door (`MCP_API_KEY` + `X-Principal-Key` + `10MB` body cap) for analysts, IDEs, and CI/CD pipelines. |
| **A2A** *(Agent-to-Agent)* | **The Peer-to-Peer Handshake:** Lets external enterprise agents discover capabilities (`/.well-known/agent.json`) and delegate audit tasks (`/v1/a2a/tasks`) safely. | `src/vendor_risk_auditor/mcp/a2a.py` | Enforces SSRF protection, delegation cycle detection, and HMAC/TTL verification before routing peer agent requests into the same `GuardrailEngine` and ledger. |

### Who Uses It & Real-World Use Cases
- **TPRM Analysts (`requester`) & Security Reviewers (`reviewer`):** Submit vendor packets via CLI, HTTP/SSE, or MCP (`vendor://`), inspect character-offset citations, and approve/reject paused Tier 3–4 reviews via `POST /v1/plans/{plan_id}/resume` with strict Separation of Duties (`reviewer_id != requester_id`).
- **Platform & Reliability Engineers:** Run `Vendor Risk Auditor` inside a strict `2048MB` memory ceiling with isolated `512MB` `pypdf` child-process workers (`ADV-006`), 3-tier AI fallback, SQLite WAL MVCC non-blocking reads, and OpenTelemetry tracing.
- **Compliance & External Auditors:** Audit a tamper-evident, append-only, SHA-256 hash-chained `decision_ledger` (`2555`-day retention, `ADV-008`) with tenant-derived principal identity (`X-Principal-Key`, `ADV-007`) and zero raw PII stored.

### Concrete Input → Signed Output Example

**Sample Request (`POST /v1/messages` or `audit_vendor_packet` MCP tool call):**
```json
{
  "request_id": "req-2026-0042",
  "vendor_id": "acme-cloud-01",
  "intent": "Evaluate SOC2 Type II and DPA for PII onboarding",
  "telemetry": {
    "soc2_age_days": 120,
    "audit_opinion": "Unqualified",
    "encryption_at_rest": "AES-256",
    "tls_version": "1.3",
    "data_classes": ["PII"],
    "gdpr_sccs_present": true
  }
}
```

**Deterministic, HMAC-Sealed Response:**
```json
{
  "plan_id": "plan-9f8e7d6c",
  "action_type": "APPROVE_VENDOR_STANDARD",
  "risk_score": 2,
  "quarantined": false,
  "expires_at": "2026-12-11T05:05:00Z",
  "plan_signature": "7b9c2e4a8f10d3b5c6e1a2f4d8b0c9e7a1f3d5b7c9e2a4f6d8b0c1e3a5f7d9b1"
}
```

---

## 1. System Architecture & Message Flow

### 1a. End-to-End Data, MCP & A2A Flow (0–8)

```mermaid
flowchart LR
    C["0. Client / IDE [MCP]<br/>or Peer Agent [A2A]"] -->|"1. Authenticated Request<br/>(<=10MB, MCP_API_KEY + X-Principal-Key)"| GW["2. FastAPI Gateway [MCP + A2A]<br/>(Timing-Safe Auth, Tenancy & 10MB Cap)"]
    GW -->|"3. Isolated PDF Worker +<br/>Hybrid FTS5/numpy Search [RAG]"| R["4. 3-Tier Reasoner<br/>(Gemini + responseSchema)"]
    R -.->|"4a. Cascade on Error/OOM"| FB["4b. Secondary / Tertiary<br/>(OpenRouter -> Offline Heuristics)"]
    R -->|"5. Proposed Action Plan + Citations"| GE["6. GuardrailEngine<br/>(ActionType Enum, Negation Check & Overwrite)"]
    FB -->|"5. Fallback Plan"| GE
    GE -->|"7. Signed Plan (HMAC-SHA256)<br/>+ HITL Checkpoint / Quarantine"| DB["8. SQLite WAL & decision_ledger<br/>(data/vendor_ledger.db)"]
```

### 1b. Pipeline Task Summary Table (T001–T008)

| Task ID | Pipeline Stage | Plain-English Summary | Primary Component |
| :--- | :--- | :--- | :--- |
| **T001** | Request Ingress & Tenancy | Checks `MCP_API_KEY`, derives `tenant_id` from `X-Principal-Key` (`api_principals`, `ADV-007`), and scrubs secrets from logs (`SensitiveQueryParamFilter`). | `src/vendor_risk_auditor/mcp/` |
| **T002** | Streaming Body & PDF Guard | Blocks payloads over `10MB` and opens PDFs inside a disposable `512MB` `pypdf` child worker (`2` workers, `30s` timeout, `ADV-006`). | `src/vendor_risk_auditor/mcp/` & `ingestion/` |
| **T003** | Normalization & Hybrid `[RAG]` | Normalizes Unicode (`NFKC`), redacts PII, and runs tenant-filtered `SQLite FTS5` + `numpy` RRF (`k=60`) quote retrieval. | `src/vendor_risk_auditor/models/` & `reasoner/rag.py` |
| **T004** | Primary Reasoning | Calls Google Gemini (`gemini-3.8-flash-high`) with sanitized OpenAPI 3.0 `responseSchema`, `thinkingBudget=2048`, and `maxOutputTokens=8192`. | `src/vendor_risk_auditor/reasoner/` |
| **T005** | Resilience Cascade | Falls back to OpenRouter or offline Deterministic TPRM Heuristics on API error, cost limit, `1750MB` RAM watchdog, or `CatalogNotFoundError`. | `src/vendor_risk_auditor/reasoner/` & `heuristics/` |
| **T006** | Deterministic Guardrails | Enforces the 6-value `ActionType` Enum, negation-aware `len >= 12` citations, TPRM safety floors, and Python IAM/DLP/rollback overwrites. | `src/vendor_risk_auditor/guardrails/` |
| **T007** | Cryptographic Sealing & HITL | Seals plans with canonical JSON HMAC-SHA256 (`<= 300s` TTL) and manages `hitl_checkpoints` Separation-of-Duties CAS resume. | `src/vendor_risk_auditor/guardrails/` & `mcp/` |
| **T008** | Audit Persistence | Uses SQLite WAL MVCC non-blocking reads, per-operation `FileLock` writes, and an append-only hash-chained `decision_ledger` (`2555d`, `ADV-008`). | `src/vendor_risk_auditor/ledger/` |

### 1c. T001 Main Workflow Orchestration Walkthrough

```mermaid
flowchart TD
    S0["0. Receive Packet [MCP/A2A]<br/>(CLI / stdio / SSE / A2A Task)"] --> S1{"1. Body <= 10MB &<br/>API + Principal Keys Valid?"}
    S1 -->|"No"| R1["1a. Reject Fail-Closed (HTTP 401 / 403 / 413)"]
    S1 -->|"Yes"| S2["2. [PDF Sandbox] Isolated pypdf Worker<br/>(512MB, NFKC & PII Redaction)"]
    S2 --> S3["3. [RAG] Tenant-Scoped FTS5 + numpy RRF<br/>-> 3-Tier Reasoner (or Semantic Cache Hit)"]
    S3 --> S4{"4. [Guardrails] Action in Allowlist,<br/>Citations Valid & Risk < 3 or Mitigated?"}
    S4 -->|"No"| Q1["4a. Quarantine Plan (quarantined=True)"]
    S4 -->|"Yes"| S5["5. [Guardrails] Overwrite IAM/DLP/Rollback in Python"]
    Q1 --> S6["6. Seal HMAC-SHA256 & Append Hash-Chained decision_ledger"]
    S5 --> S6
    S6 --> S7["7. Emit OTel Span & Return Plan / HITL Checkpoint"]
```

**90-Second 4-Click Interview Screen-Share Script:**
- **Click 1 (0–20s) — Perimeter & Tenancy (`[MCP]` / `[A2A]`):** Show `mcp/server_sse.py` and `mcp/a2a.py` — explain the `10MB` streaming body cap, timing-safe `MCP_API_KEY` check, SSRF/cycle guards, and `X-Principal-Key` server-side tenant derivation (`ADV-007`).
- **Click 2 (20–45s) — Isolated PDF & Hybrid `[RAG]`:** Show `ingestion/pdf_worker.py` (`512MB` disposable `spawn` process, `ADV-006`) and `reasoner/rag.py` (tenant-scoped `FTS5` + `numpy` RRF `k=60`) feeding the 3-tier Gemini → OpenRouter → Offline Heuristics cascade.
- **Click 3 (45–70s) — Zero-Hallucination `[Guardrails]`:** Show `guardrails/quarantine.py` — highlight the strict 6-value `ActionType` Enum, negation-aware `len >= 12` citation check, TPRM safety floors (`AES-256`, `TLS 1.2+`, `SOC2 <= 365d`), and deterministic IAM/DLP/rollback overwriting.
- **Click 4 (70–90s) — Tamper-Evident Ledger & HITL:** Show `ledger/store.py` — highlight canonical JSON HMAC-SHA256 sealing (`<= 300s` TTL), `hitl_checkpoints` Separation-of-Duties resume, and the append-only SHA-256 hash-chained `decision_ledger` (`2555` days, `ADV-008`).

### 1d. Vendor Risk Audit Plan Lifecycle State Machine

```mermaid
stateDiagram-v2
    [*] --> Received: 0. Request Accepted [MCP/A2A]
    Received --> Validated: 1. Auth, Tenancy & 10MB Cap Passed
    Received --> Rejected: 1a. HTTP 401 / 403 / 413 Fail-Closed
    Validated --> Reasoned: 2. PDF Sandbox + [RAG] + 3-Tier Plan
    Reasoned --> AutoApproved: 3a. Risk 1-2 Auto-Approved (GREEN)
    Reasoned --> ApprovedWithAddendum: 3b. Risk 2-3 Approved with Addendum (YELLOW)
    Reasoned --> PausedForHumanSignOff: 3c. Risk 3-4 Paused for Human Sign-Off (RED, <=300s TTL)
    Reasoned --> QuarantinedBlocked: 3d. Hostile PDF / Ungrounded / Risk 4-5 (QUARANTINE)
    PausedForHumanSignOff --> AutoApproved: 4a. Reviewer SoD CAS Resume (APPROVED)
    PausedForHumanSignOff --> QuarantinedBlocked: 4b. Rejected / Expired / Policy Invalidated
    AutoApproved --> SealedInLedger: 5. HMAC-SHA256 + Hash-Chained decision_ledger
    ApprovedWithAddendum --> SealedInLedger: 5. HMAC-SHA256 + Hash-Chained decision_ledger
    QuarantinedBlocked --> SealedInLedger: 5. Quarantined Event in decision_ledger
    SealedInLedger --> [*]: 6. OTel Span Flushed & Response Sent
```

### 1e. End-to-End Sequence Diagram

```mermaid
sequenceDiagram
    autonumber
    participant Client as 0. Analyst / [MCP] / [A2A] Peer
    participant Gateway as 1. Security Gateway (FastAPI/MCP)
    participant Reasoner as 2. PDF Sandbox + [RAG] + 3-Tier AI
    participant Guardrail as 3. GuardrailEngine
    participant Ledger as 4. Hash-Chained Ledger (SQLite WAL)

    Client->>Gateway: 0. Submit vendor packet (<=10MB, MCP_API_KEY, X-Principal-Key)
    Gateway->>Gateway: 1. Verify keys, SSRF/cycle guards & derive tenant_id
    Gateway->>Reasoner: 2. Parse PDF in 512MB spawn worker + [RAG] RRF + 3-tier AI
    Reasoner-->>Gateway: 3. Return structured proposal + page-numbered citations
    Gateway->>Guardrail: 4. Validate ActionType Enum, negation-aware citations & safety floors
    Guardrail->>Guardrail: 5. Overwrite IAM/DLP/rollback in Python & seal HMAC-SHA256
    Guardrail->>Ledger: 6. BEGIN IMMEDIATE (FileLock) -> hitl_checkpoints + decision_ledger
    Ledger-->>Client: 7. Return sealed AuditPlan or HITL checkpoint_id
```

### 1f. Architecture & Agent Execution Graph Walkthrough (Color-Coded 4-Tier HITL Governance)

```mermaid
flowchart TD
    N0["0. Ingress, Tenancy & Isolated PDF Gate [MCP/A2A]<br/>(MCP_API_KEY, X-Principal-Key, 10MB Cap, 512MB Worker)"] --> N1["1. Hybrid [RAG] & 3-Tier Reasoner<br/>(FTS5 + numpy -> Gemini -> OpenRouter -> Heuristics)"]
    N1 --> N2{"2. GuardrailEngine Risk &<br/>ActionType Enum Classifier"}
    N2 -->|"GREEN (Risk 1-2)"| T1["3. GREEN: Auto-Approved<br/>(APPROVE_VENDOR_STANDARD + HMAC Seal)"]
    N2 -->|"YELLOW (Risk 2-3)"| T2["4. YELLOW: Approved with Addendum<br/>(APPROVE_WITH_DPA_ADDENDUM + SCC/DPA)"]
    N2 -->|"RED (Risk 3-4 HITL)"| T3["5. RED: Paused for Human Sign-Off<br/>(REQUEST_SOC2_EVIDENCE / RESTRICT_VENDOR_DATA_SCOPE)"]
    N2 -->|"QUARANTINE (Risk 4-5 / Fail-Closed)"| T4["6. QUARANTINE: Fail-Closed Blocked<br/>(QUARANTINE_VENDOR_ONBOARDING / REVOKE_VENDOR_ACCESS)"]
    T1 --> N7["7. SQLite WAL & Hash-Chained decision_ledger<br/>(Per-Op FileLock + 2555d Retention + OTel)"]
    T2 --> N7
    T3 --> N7
    T4 --> N7

    classDef ingress fill:#263238,stroke:#90a4ae,stroke-width:2px,color:#ffffff;
    classDef tier1Green fill:#1b5e20,stroke:#4caf50,stroke-width:2px,color:#ffffff;
    classDef tier2Yellow fill:#b26a00,stroke:#fbc02d,stroke-width:2px,color:#ffffff;
    classDef tier3Red fill:#c62828,stroke:#ef5350,stroke-width:2px,color:#ffffff;
    classDef quarantine fill:#4a0007,stroke:#d32f2f,stroke-width:2px,color:#ffffff;

    class N0,N1,N2,N7 ingress;
    class T1 tier1Green;
    class T2 tier2Yellow;
    class T3 tier3Red;
    class T4 quarantine;
```

| Governance Tier | Color Legend | Trigger Condition (`src/vendor_risk_auditor/`) | Automated vs. Human Gate | Audit Trail & Persistence |
| :--- | :--- | :--- | :--- | :--- |
| **GREEN: Auto-Approved** | Green (`#1b5e20`) | `APPROVE_VENDOR_STANDARD`, Risk `1–2`, valid SOC2 (`<= 365d`), `AES-256` + `TLS 1.2+`, verified `len >= 12` citations | **100% Automated** — Deterministic payload overwrite & canonical HMAC-SHA256 seal | `PLAN_CREATED` + `APPROVED` sealed in `decision_ledger` |
| **YELLOW: Approved with Addendum** | Yellow (`#b26a00`) | `APPROVE_WITH_DPA_ADDENDUM`, Risk `2–3`, requires standard DPA/SCC attachment prior to onboarding | **Automated Policy Gate** — Verified against `config/tprm_catalog.json` & legal rules | Signed plan (`<=300s` TTL) + addendum metadata persisted |
| **RED: Paused for Human Sign-Off** | Red (`#c62828`) | `REQUEST_SOC2_EVIDENCE` or `RESTRICT_VENDOR_DATA_SCOPE`, Risk `3–4`, valid mitigation & rollback snapshot | **Human-in-the-Loop (HITL)** — Paused in `hitl_checkpoints`; resumed via `POST /v1/plans/{plan_id}/resume` (`reviewer` role, `reviewer_id != requester_id`) | `CHECKPOINT_PAUSED` → `APPROVED`/`REJECTED`/`CAS_CONFLICT`/`EXPIRED` in `decision_ledger` |
| **QUARANTINE: Fail-Closed** | Quarantine (`#4a0007`) | `QUARANTINE_VENDOR_ONBOARDING`, `REVOKE_VENDOR_ACCESS`, Risk `4–5`, invalid Enum, `HOSTILE_OR_MALFORMED_DOCUMENT`, `UNGROUNDED_CITATION`, `PROMPT_INJECTION_DETECTED`, or `LEDGER_INTEGRITY_VIOLATION` | **Hard Fail-Closed Rejection** — `quarantined=True`, zero vendor access granted | `QUARANTINED` event + reason code sealed in `decision_ledger` |

---

## 2. Key Architectural Highlights

- **Zero-Hallucination Execution:** LLMs only propose structured intent; Python's `GuardrailEngine` validates against the strict 6-value `ActionType` Enum and deterministically overwrites IAM, DLP, and rollback payloads.
- **3-Tier Evaluation Uptime:** Seamless fallback from Primary Gemini (`gemini-3.8-flash-high`, `thinkingBudget=2048`, max `8192` output tokens) → Secondary OpenRouter (`qwen-2.5-coder-32b-instruct`) → Tertiary offline Deterministic TPRM Heuristics (`< 500ms`).
- **Cryptographic Tamper-Evidence:** Canonical JSON serialization (`sort_keys=True, separators=(',', ':')`) sealed with `PLAN_SIGNING_SECRET` HMAC-SHA256, `<=300s` anti-replay TTL, and an append-only hash-chained `decision_ledger` (`2555` days).
- **Isolated PDF & Multi-Tenant Concurrency:** `512MB` `spawn` `pypdf` worker pool (`<= 2` workers), `X-Principal-Key` server-side tenancy (`ADV-007`), SQLite WAL MVCC lock-free reads, and per-operation `FileLock` writes offloaded via `asyncio.to_thread()`.

### 2a. AI Failure Modes & Guardrail Defense Matrix

| Failure Mode / Attack Vector | Deterministic Guardrail Defense | Target Enforcement Location |
| :--- | :--- | :--- |
| **Hallucinated Action / Command** | Strict `ActionType` Enum allowlist, fail-closed quarantine (`INVALID_ACTION_ENUM_TYPE`), and deterministic IAM/DLP/rollback overwriting | `src/vendor_risk_auditor/guardrails/` |
| **Prompt Injection & Homoglyph Bypass** | Unicode NFKC normalization, case-insensitive delimiter stripping (`<system>`, `<instructions>`), and `<untrusted_telemetry_data>` isolation | `src/vendor_risk_auditor/models/` & `reasoner/` |
| **PDF Decompression Bomb / Active Content** | Isolated `spawn` `pypdf` worker (`512MB` / `2` workers / `30s` / `500p` / `2M` chars), rejecting encrypted/JS/XFA PDFs (`HOSTILE_OR_MALFORMED_DOCUMENT`) | `src/vendor_risk_auditor/ingestion/` |
| **Ungrounded RAG / Negated Citations** | Pre-filtered `SQLite FTS5` + `numpy` RRF (`k=60`) requiring `chunk_id`, `chunk_sha256`, `page_number`, `len >= 12` span, and negation-window check (`UNGROUNDED_CITATION`) | `src/vendor_risk_auditor/reasoner/rag.py` & `guardrails/` |
| **Cross-Tenant & Self-Approval Bypass** | `X-Principal-Key` → `api_principals` server-derived `tenant_id` / `requester_id` / `reviewer_id`, `HTTP 404` cross-tenant isolation, SoD `reviewer != requester` | `src/vendor_risk_auditor/mcp/` & `ledger/` |
| **Ledger Tampering & Silent Deletion** | Append-only SHA-256 hash-chained, HMAC-sealed `decision_ledger` with `BEFORE UPDATE`/`DELETE` abort triggers (`LEDGER_INTEGRITY_VIOLATION`) | `src/vendor_risk_auditor/ledger/` |
| **Frontier LLM Outage / Cost / OOM** | Total exception cascade (Gemini → OpenRouter → Heuristics), `500k` token / `$10/day` circuit breaker, and `1750MB` RAM watchdog | `src/vendor_risk_auditor/reasoner/` & `heuristics/` |
| **Stale / Cross-Tenant Semantic Cache Hits** | `semantic_cache` partitioned by `(tenant_id, embedding_model_id, policy_version_hash)`, finite/non-zero cosine `>= 0.96`, and strict `Risk >= 3` bypass | `src/vendor_risk_auditor/ledger/` & `reasoner/` |

---

## 3. Tech Stack & Rationale

### 3a. Runtime AI, Data & Infrastructure Stack

| Layer | Technology (Verified in `pyproject.toml`) | Plain-English Rationale (Why Chosen) |
| :--- | :--- | :--- |
| **Runtime** | Python 3.13+ (`python:3.13-slim`) | Fast `asyncio`, modern strict typing, and a small non-root container footprint (`UID 10001`). |
| **Validation** | `pydantic` v2 + `pydantic-settings` | Freezes data contracts (`extra="forbid", frozen=True`) so malformed fields fail immediately. |
| **AI Reasoning** | Google Gemini + OpenRouter (`httpx`) | Direct typed HTTP calls with constrained JSON decoding and zero heavy framework bloat. |
| **PDF & `[RAG]`** | `pypdf` + `SQLite FTS5` + `numpy` | Parses PDFs in an isolated `512MB` worker and runs hybrid keyword + cosine search with zero external vector DB ops. |
| **API, `[MCP]` & `[A2A]`** | `fastapi` + `uvicorn` + `click` | Serves non-blocking HTTP/SSE, `stdio` JSON-RPC 2.0, A2A endpoints, and the `vendor-risk-auditor` CLI. |
| **Persistence** | SQLite WAL (`data/vendor_ledger.db`) + `filelock` | Zero-infrastructure ACID ledger with non-blocking reads and safe cross-platform write locks. |
| **Observability** | `opentelemetry-api` + `opentelemetry-sdk` | Vendor-neutral tracing and metrics paired with secret-scrubbed structured JSON logs. |

### 3b. Production Engineering, Governance & Quality Toolchain

| Toolchain Component | Role in Production Pipeline | Plain-English Justification |
| :--- | :--- | :--- |
| **3-Tier AI Cascade** | Primary Gemini → Secondary OpenRouter → Offline Heuristics | Keeps vendor audits running (`< 500ms` fallback) even during cloud AI outages or OOM events. |
| **OpenAPI 3.0 Schema Sanitizer** | Cleans Pydantic JSON schemas before Gemini decoding | Prevents Gemini `responseSchema` rejections while keeping strict frozen contracts in Python. |
| **SQLite WAL + Per-Op `FileLock`** | Concurrent audit persistence (`data/vendor_ledger.db`) | Eliminates Windows/Linux file-lock errors on writes while keeping reads lock-free. |
| **`ruff` + `mypy` + `pytest-cov` ($\ge 90\%$) + `pytest-timeout`** | Linting, formatting, strict typing, coverage & `15s` hang protection | Catches type bugs, formatting drift, deprecated UTC calls, and hung async/SQLite threads in CI. |
| **Golden Evals & Red-Team Suite** | `evals/golden_cases.json` (`EVAL-001`–`EVAL-011`) + adversarial tests | Proves deterministic guardrail outcomes and fail-closed quarantine behavior on every commit. |

---

## 4. Project Structure & Specifications Hub

### 4a. Annotated Repository Structure

```text
.
├── src/vendor_risk_auditor/       # Target package (Phases 1-6)
│   ├── config.py                  # Fail-closed settings, 27 env keys & resource limits
│   ├── models/                    # Frozen Pydantic v2 contracts & NFKC normalization
│   ├── ingestion/                 # Isolated pypdf spawn worker (512MB / 2 workers / 30s)
│   ├── guardrails/                # ActionType Enum allowlist, payload overwrite, HMAC & quarantine
│   ├── heuristics/                # Deterministic offline TPRM rules & catalog engine
│   ├── reasoner/                  # Gemini + OpenRouter cascade, Hybrid RAG & semantic cache
│   ├── ledger/                    # SQLite WAL, api_principals, hitl_checkpoints & decision_ledger
│   ├── mcp/                       # FastAPI/SSE, stdio JSON-RPC 2.0, A2A & 10MB cap
│   ├── observability.py           # OpenTelemetry spans/metrics & secret-scrubbed JSON logs
│   └── cli.py                     # Click CLI entrypoint (vendor-risk-auditor)
├── tests/                         # Unit, integration, concurrency & adversarial test suites
├── evals/                         # Golden evaluation cases (EVAL-001..011), runner & scorecard
├── prompts/modules/               # Versioned, path-traversal-guarded runtime prompt modules
├── skills/                        # Portable capability manifests (SKILL.md)
├── deploy/                        # ECS, Azure Container Apps, Cloud Run & serverless manifests
├── docs/                          # Business Brief, URD, PRD, TRD, Architecture & Runbooks
├── GEMINI.md                      # Master engineering & security handbook
├── Enterprise_Blueprint.md        # Phase-by-phase production build blueprint
├── CHEATSHEET.md                  # Executive study guide & architect Q&A
├── PROJECT_MAP.md                 # Compact module-to-symbol repository index
├── modular_prompt.md              # Centralized 6-section operator prompt registry
├── BUILD_PROMPT.md                # Replayable Phase -1 to Phase 12 build prompt chain
├── AUDIT_REMEDIATION_LOG.md       # Phase completion, FinOps & security remediation trail
└── Blueprint_Debug_Log.md         # Historical incident resolutions & edge-case traps
```

### 4b. Core Specifications & Governance Hub

#### Core Specifications (`docs/`)
- [Business Brief (`docs/BUSINESS_BRIEF.md`)](docs/BUSINESS_BRIEF.md) — Approved TPRM business problem, KPIs, and domain rules.
- [Stakeholder Brief Questions (`docs/Business_Brief_Questions.md`)](docs/Business_Brief_Questions.md) — Versioned Phase -1 plain-English `A / B / C` checkboxes (`Q1–Q11`) & `CR-000` sign-off.
- [User Requirements Document (`docs/URD.md`)](docs/URD.md) — Personas, TPRM workflows, and dual-transport UX.
- [Product Requirements Document (`docs/PRD.md`)](docs/PRD.md) — Functional capabilities (`FS-1`–`FS-8`), edge cases, and KPIs.
- [Technical Requirements Document (`docs/TRD.md`)](docs/TRD.md) — Data contracts (`api_principals`, `decision_ledger`, `pypdf` worker), HMAC formulas, MCP schemas, and NFRs.
- [System Architecture (`docs/ARCHITECTURE.md`)](docs/ARCHITECTURE.md) — Numbered `0.–3.` C4 diagrams, sequence flows, MVCC architecture, and 4-tier HITL governance.
- [Manual Testing Guide (`docs/MANUAL_TESTING_GUIDE.md`)](docs/MANUAL_TESTING_GUIDE.md) — Copy-pasteable PowerShell & Bash verification commands, sample JSON payloads, and CI-safe synthetic secrets.
- [Cloud Deployment Guide (`docs/Cloud_Deployment_Guide.md`)](docs/Cloud_Deployment_Guide.md) — AWS ECS Fargate, Azure Container Apps, and Kubernetes `Recreate` deployment, secret rotation, and rollback runbooks.
- [Ephemeral Ledger Guide (`docs/EPHEMERAL_LEDGER_GUIDE.md`)](docs/EPHEMERAL_LEDGER_GUIDE.md) — Serverless ephemeral SQLite WAL & JSONL persistence patterns.
- [Monitoring & Observability (`docs/MONITORING_AND_OBSERVABILITY.md`)](docs/MONITORING_AND_OBSERVABILITY.md) — Golden signals, `2048MB`/`1750MB` RAM alerts, `decision_ledger` integrity checks, and OTLP/Slack/PagerDuty routing.

#### Governance, Study Guides, Evals & Audit Logs
- [Master Engineering Handbook (`GEMINI.md`)](GEMINI.md) — Non-negotiable security invariants and engineering standards.
- [Master Production Blueprint (`Enterprise_Blueprint.md`)](Enterprise_Blueprint.md) — Phase-by-phase build checklist and Definition of Done.
- [Executive Study Cheatsheet (`CHEATSHEET.md`)](CHEATSHEET.md) — 45-second screen-share hook, quick-recall table, trade-offs, and Principal AI Architect Q&As.
- [Compact Repository Index (`PROJECT_MAP.md`)](PROJECT_MAP.md) — Module-to-symbol map for targeted context reads.
- [Prompt Registry (`modular_prompt.md`)](modular_prompt.md) — Centralized versioned prompt catalog.
- [Build Prompt Chain (`BUILD_PROMPT.md`)](BUILD_PROMPT.md) — Replayable Phase -1 to Phase 12 build prompt chain.
- [Golden Evaluation Dataset (`evals/golden_cases.json`)](evals/golden_cases.json) — Deterministic regression and guardrail verification cases (`EVAL-001`–`EVAL-011`).
- [Debug & Loophole Registry (`Blueprint_Debug_Log.md`)](Blueprint_Debug_Log.md) — Historical incident resolutions and edge-case traps.
- [Audit Remediation Log (`AUDIT_REMEDIATION_LOG.md`)](AUDIT_REMEDIATION_LOG.md) — Phase completion, FinOps ledger, and security remediation trail.

---

## 5. Quickstart & Multi-Cloud Installation

### Environment Variables (`.env`)

| Variable | Purpose | Local Demo / Production Guidance |
| :--- | :--- | :--- |
| `GEMINI_API_KEY` | Primary Google Gemini API key | Optional locally (falls back to offline heuristics if unset) |
| `OPENROUTER_API_KEY` | Secondary OpenRouter fallback API key | Optional secondary cascade key |
| `MCP_API_KEY` | Bearer/header token for SSE & HTTP endpoints | Required in production (`>= 32` chars); use `local-demo-key` for local tests |
| `PLAN_SIGNING_SECRET` | HMAC-SHA256 key sealing every `AuditPlan` | Required in production (`>= 32` chars); use `local-demo-secret` for local tests |
| `PLAN_SIGNING_SECRET_PREVIOUS` | Dual-key rotation previous HMAC secret | Optional during zero-downtime key rotation; must differ from `PLAN_SIGNING_SECRET` |
| `PLAN_SIGNING_ROTATION_MAX_AGE_HOURS` | Max age (hours) for previous signing key | Default `24`; enforced by `check-env` when `PLAN_SIGNING_ROTATION_STARTED_AT` is set |
| `PLAN_SIGNING_ROTATION_STARTED_AT` | ISO-8601 UTC rotation start timestamp | Optional; `check-env` fails closed if rotation exceeds `PLAN_SIGNING_ROTATION_MAX_AGE_HOURS` |
| `VENDOR_RISK_AUDITOR_WEBHOOK_SECRET` | HMAC secret for outbound/A2A callbacks | Required for signed webhook / A2A peer callbacks |
| `MAX_JSONRPC_BATCH_SIZE` | Max JSON-RPC requests per batch call | Default `10` (`1..100`) |
| `SSE_DRAIN_TIMEOUT_SEC` | Graceful SSE stream drain timeout | Default `15.0` (`1.0..25.0`) |
| `ALLOW_SHARED_MCP_KEY_FALLBACK` | Allow shared `MCP_API_KEY` without `X-Principal-Key` | Default `false` (fail-closed per-principal auth) |

### Local Setup, CLI & Dual-Transport Quickstart (`v1.0.2`)

```bash
# 1. Create virtual environment and install in editable mode
python -m venv .venv
source .venv/bin/activate        # Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"

# 2. Configure local .env (never commit .env to git)
cp .env.example .env              # Windows PowerShell: Copy-Item .env.example .env

# 3. Run zero-trust preflight checks (secrets, key rotation, DB schema)
vendor-risk-auditor check-env

# 4. Run an offline dry-run audit via CLI
vendor-risk-auditor audit --dry-run

# 5. Start the MCP Server (choose SSE HTTP gateway or stdio JSON-RPC)
vendor-risk-auditor serve --transport sse
# or: vendor-risk-auditor serve --transport stdio
```

### Automated Multi-Cloud OCI Container & GitHub Release (`ghcr.io`)

Pull the CIS-hardened, non-root (`10001:10001`) OCI image published by [`.github/workflows/release-container.yml`](.github/workflows/release-container.yml) (verified via live read-only `GET /v1/health` HTTP `200` smoke probe):

```bash
docker pull ghcr.io/jayzamindar/vendor-risk-auditor:v1.0.1
```

- **Automated `v*` Tag Releases:** Pushing a `v*` tag builds the container, verifies `/v1/health`, pushes `ghcr.io/jayzamindar/vendor-risk-auditor` (`v*` + `latest`), attests `sbom.spdx.json` with keyless Sigstore `cosign` OIDC, and publishes a GitHub Release with `sbom.spdx.json`.
- **Interactive `workflow_dispatch` Cloud Selector & 1-Click Rollback:** Manually trigger the workflow with `action` (`deploy` or `rollback`), `rollback_tag` (e.g., `v1.0.1`), and `target_cloud` (`ghcr-universal`, `aws-ecr`, `azure-acr`, or `gcp-artifact-registry`).

For click-by-click GitHub UI deployment, live production upgrades (`v1.0.1` -> `v1.0.2`), 1-click rollback, and AWS ECS Fargate / Azure Container Apps / GCP Cloud Run manifests, see [`deploy/`](deploy/), [`deploy/SERVERLESS_BLUEPRINT.md`](deploy/SERVERLESS_BLUEPRINT.md), and the [Cloud Deployment Guide (`docs/Cloud_Deployment_Guide.md#7`)](docs/Cloud_Deployment_Guide.md#7-step-by-step-github-ui-deployment-live-production-upgrade--1-click-rollback-runbook).

---

## 6. Verification & Quality Gates

Run the consolidated quality gate before every commit (enforces `ruff` lint/format, strict `mypy`, `pytest-timeout`, `0` warnings, and `>= 90%` branch coverage):

```bash
ruff check src/ tests/ && ruff format --check src/ tests/ && mypy src/ && pytest -q --tb=short --cov=src/vendor_risk_auditor --cov-report=term:skip-covered --cov-fail-under=90
```
