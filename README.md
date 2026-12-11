# Vendor Risk Auditor (`vendor-risk-auditor`)

[![CI](https://img.shields.io/badge/CI-GitHub%20Actions-2088FF?logo=github-actions&logoColor=white)](Enterprise_Blueprint.md)
[![Python 3.13+](https://img.shields.io/badge/Python-3.13%2B-3776AB?logo=python&logoColor=white)](Enterprise_Blueprint.md)
[![Coverage >=90%](https://img.shields.io/badge/Coverage-%E2%89%A590%25-2EA44F)](Enterprise_Blueprint.md)
[![Release](https://img.shields.io/badge/Release-v1.0.0-blue)](Enterprise_Blueprint.md)

> **Vendor Risk Auditor eliminates unverified TPRM compliance approvals by pairing isolated `pypdf` ingestion, hybrid FTS5 + `numpy` RAG, constrained LLM reasoning, deterministic guardrails, and a hash-chained `decision_ledger` inside a 2048MB container.**

---

## 0. Plain-English Overview & Real-World Use Cases

### What This System Does
`Vendor Risk Auditor` is an enterprise Third-Party Risk Management (TPRM) decision-and-audit service that evaluates vendor security packets (SOC2 Type II reports, DPAs, SIG questionnaires, and IAM JSON policies). Instead of letting an AI model approve vendors or generate IAM/DLP rules unchecked, every proposal passes through deterministic safety floors, negation-aware citation verification, Separation-of-Duties Human-in-the-Loop (HITL) checkpoints, and canonical HMAC-SHA256 sealing—falling back to 100% offline deterministic heuristics if external AI APIs are unavailable.

### Who It Is Built For & Real-World Use Cases
- **TPRM Analysts (`requester`) & Security Reviewers (`reviewer`):** Submit vendor packets via CLI, HTTP, or MCP (`vendor://`), inspect character-offset citations, and approve/reject paused Tier 3–4 reviews via `POST /v1/plans/{plan_id}/resume` with strict Separation of Duties.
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

### 1a. Numbered End-to-End Data & MCP Flow (0–8)

```mermaid
flowchart LR
    C["0. Client / MCP Host<br/>(CLI / stdio / SSE)"] -->|"1. Authenticated Request<br/>(<=10MB, MCP_API_KEY + X-Principal-Key)"| GW["2. FastAPI / MCP Gateway<br/>(Timing-Safe Auth, Tenancy & 10MB Cap)"]
    GW -->|"3. Isolated PDF Worker +<br/>Hybrid FTS5/numpy RRF"| R["4. Primary LLM Reasoner<br/>(Gemini + responseSchema)"]
    R -.->|"4a. Cascade on Error/OOM"| FB["4b. Secondary / Tertiary<br/>(OpenRouter -> Heuristics)"]
    R -->|"5. Proposed Action Plan"| GE["6. GuardrailEngine<br/>(ActionType Enum, Citations & Overwrite)"]
    FB -->|"5. Fallback Plan"| GE
    GE -->|"7. Signed Plan (HMAC-SHA256)<br/>+ HITL Checkpoint / Quarantine"| DB["8. SQLite WAL & decision_ledger<br/>(data/vendor_ledger.db)"]
```

### 1b. Pipeline Task Summary Table (T001–T008)

| Task ID | Pipeline Stage | Primary Component | Security / Reliability Invariant |
| :--- | :--- | :--- | :--- |
| **T001** | Request Ingress & Tenancy | `src/vendor_risk_auditor/mcp/` | `MCP_API_KEY` + `X-Principal-Key` (`api_principals`, `ADV-007`) + `SensitiveQueryParamFilter` |
| **T002** | Streaming Body & PDF Guard | `src/vendor_risk_auditor/mcp/` & `ingestion/` | Dual-layer 10MB cap + isolated `pypdf` child worker (`512MB` / `2` workers / `30s`, `ADV-006`) |
| **T003** | Normalization & Hybrid RAG | `src/vendor_risk_auditor/models/` & `heuristics/` | Ingestion-time NFKC, PII redaction, tenant-filtered `FTS5` + `numpy` RRF (`k=60`) |
| **T004** | Primary Reasoning | `src/vendor_risk_auditor/reasoner/` | OpenAPI 3.0 sanitized `responseSchema`, `thinkingBudget=2048`, `maxOutputTokens=8192` |
| **T005** | Resilience Cascade | `src/vendor_risk_auditor/reasoner/` | Total exception cascade + `1750MB` RAM watchdog + `CatalogNotFoundError` offline fallback |
| **T006** | Deterministic Guardrails | `src/vendor_risk_auditor/guardrails/` | Canonical `ActionType` Enum, negation-aware `len >= 12` citations, IAM/DLP/rollback overwrite |
| **T007** | Cryptographic Sealing & HITL | `src/vendor_risk_auditor/guardrails/` & `mcp/` | Canonical JSON HMAC-SHA256 (`<=300s` TTL) + `hitl_checkpoints` SoD CAS resume |
| **T008** | Audit Persistence | `src/vendor_risk_auditor/ledger/` | SQLite WAL MVCC read-bypass, per-op `FileLock` writes, hash-chained `decision_ledger` (`2555d`, `ADV-008`) |

### 1c. T001 Main Workflow Orchestration Walkthrough (Vendor Risk & TPRM Audit)

```mermaid
flowchart TD
    S0["0. Receive Packet via CLI / stdio / SSE"] --> S1{"1. Body <= 10MB &<br/>API + Principal Keys Valid?"}
    S1 -->|"No"| R1["1a. Reject Fail-Closed (HTTP 401 / 403 / 413)"]
    S1 -->|"Yes"| S2["2. Isolated pypdf Worker, NFKC & PII Redaction"]
    S2 --> S3["3. Tenant-Scoped RRF + 3-Tier Reasoner (or Cache Hit)"]
    S3 --> S4{"4. Action in Allowlist, Citations Valid<br/>& Risk < 3 or Mitigated?"}
    S4 -->|"No"| Q1["4a. Quarantine Plan (quarantined=True)"]
    S4 -->|"Yes"| S5["5. Deterministically Overwrite IAM/DLP/Rollback"]
    Q1 --> S6["6. Seal HMAC-SHA256 & Append Hash-Chained decision_ledger"]
    S5 --> S6
    S6 --> S7["7. Emit OTel Span & Return Plan / HITL Checkpoint"]
```

**Screen-Share Guide (4-Step Walkthrough):**
- **Step 0–1 (Perimeter & Tenancy Defense):** Point to the 10MB streaming byte counter, `hmac.compare_digest()` `MCP_API_KEY` gate, and `X-Principal-Key` server-side tenant derivation (`ADV-007`).
- **Step 2–3 (Isolated Ingestion & Resilient Reasoning):** Highlight the disposable `512MB` `pypdf` child worker (`ADV-006`), tenant-scoped FTS5 + `numpy` RRF (`k=60`), and 3-tier Gemini → OpenRouter → Deterministic Heuristics cascade.
- **Step 4–5 (Zero-Hallucination Guardrails):** Emphasize negation-aware `len >= 12` citation verification, TPRM safety floors (AES-256/TLS 1.2+, SOC2 <= 365d, bridge <= 90d, BAA/SCCs), and deterministic IAM/DLP/rollback overwriting.
- **Step 6–7 (Tamper-Evident Ledger & HITL):** Show canonical JSON HMAC-SHA256 sealing (`<=300s` TTL), `hitl_checkpoints` SoD resume, and the append-only SHA-256 hash-chained `decision_ledger` (`ADV-008`).

### 1d. Vendor Risk Audit Plan Lifecycle State Machine

```mermaid
stateDiagram-v2
    [*] --> Received: 0. Request Accepted
    Received --> Validated: 1. Auth, Tenancy & 10MB Cap Passed
    Received --> Rejected: 1a. HTTP 401 / 403 / 413 Fail-Closed
    Validated --> Reasoned: 2. Isolated PDF + RRF + 3-Tier Plan
    Reasoned --> Quarantined: 3a. Hostile PDF / Invalid Enum / Ungrounded / Risk >= 4
    Reasoned --> CheckpointPaused: 3b. Risk 3-4 HITL Pause (<=300s TTL)
    Reasoned --> Sealed: 3c. Risk 1-2 Deterministic Overwrite + HMAC-SHA256
    CheckpointPaused --> Sealed: 4a. Reviewer SoD CAS Resume (APPROVED)
    CheckpointPaused --> Quarantined: 4b. Rejected / Expired / Policy Invalidated
    Quarantined --> Persisted: 5. Hash-Chained in decision_ledger
    Sealed --> Persisted: 5. Hash-Chained in decision_ledger
    Persisted --> [*]: 6. OTel Span Flushed & Response Sent
```

### 1e. End-to-End Sequence Diagram

```mermaid
sequenceDiagram
    autonumber
    participant Client as 0. Client / MCP Host
    participant Gateway as 1. FastAPI / MCP Gateway
    participant Reasoner as 2. Worker + RRF + Reasoner
    participant Guardrail as 3. GuardrailEngine
    participant Ledger as 4. SQLite WAL & decision_ledger

    Client->>Gateway: 0. Submit vendor packet (<=10MB, MCP_API_KEY, X-Principal-Key)
    Gateway->>Gateway: 1. Verify keys & derive tenant_id / principal_id
    Gateway->>Reasoner: 2. Parse PDF in spawn worker + RRF + 3-tier inference
    Reasoner-->>Gateway: 3. Return structured proposal + citations
    Gateway->>Guardrail: 4. Validate ActionType, citations & TPRM safety floors
    Guardrail->>Guardrail: 5. Overwrite IAM/DLP/rollback & seal HMAC-SHA256
    Guardrail->>Ledger: 6. BEGIN IMMEDIATE (FileLock) -> checkpoint + decision_ledger
    Ledger-->>Client: 7. Return sealed AuditPlan or HITL checkpoint_id
```

### 1f. Architecture & Agent Execution Graph Walkthrough (Color-Coded 4-Tier HITL Governance)

```mermaid
flowchart TD
    N0["0. Ingress, Tenancy & Isolated PDF Gate<br/>(MCP_API_KEY, X-Principal-Key, 10MB Cap, 512MB Worker)"] --> N1["1. Hybrid RRF & 3-Tier Reasoner<br/>(FTS5 + numpy -> Gemini -> OpenRouter -> Heuristics)"]
    N1 --> N2{"2. GuardrailEngine Risk &<br/>ActionType Enum Classifier"}
    N2 -->|"GREEN (Risk 1-2)"| T1["3. GREEN: Auto-Approved<br/>(APPROVE_VENDOR_STANDARD + HMAC Seal)"]
    N2 -->|"YELLOW (Risk 2-3)"| T2["4. YELLOW: Conditional Addendum<br/>(APPROVE_WITH_DPA_ADDENDUM + SCC/DPA)"]
    N2 -->|"RED (Risk 3-4 HITL)"| T3["5. RED: HITL Sign-Off Required<br/>(REQUEST_SOC2_EVIDENCE / RESTRICT_VENDOR_DATA_SCOPE)"]
    N2 -->|"QUARANTINE (Risk 4-5 / Fail-Closed)"| T4["6. QUARANTINE: Fail-Closed Reject<br/>(QUARANTINE_VENDOR_ONBOARDING / REVOKE_VENDOR_ACCESS)"]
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
| **YELLOW: Conditional Addendum** | Yellow (`#b26a00`) | `APPROVE_WITH_DPA_ADDENDUM`, Risk `2–3`, requires standard DPA/SCC attachment prior to onboarding | **Automated Policy Gate** — Verified against `config/tprm_catalog.json` & legal rules | Signed plan (`<=300s` TTL) + addendum metadata persisted |
| **RED: HITL Sign-Off** | Red (`#c62828`) | `REQUEST_SOC2_EVIDENCE` or `RESTRICT_VENDOR_DATA_SCOPE`, Risk `3–4`, valid mitigation & rollback snapshot | **Human-in-the-Loop (HITL)** — Paused in `hitl_checkpoints`; resumed via `POST /v1/plans/{plan_id}/resume` (`reviewer` role, `reviewer_id != requester_id`) | `CHECKPOINT_PAUSED` → `APPROVED`/`REJECTED`/`CAS_CONFLICT`/`EXPIRED` in `decision_ledger` |
| **QUARANTINE: Fail-Closed** | Quarantine (`#4a0007`) | `QUARANTINE_VENDOR_ONBOARDING`, `REVOKE_VENDOR_ACCESS`, Risk `4–5`, invalid Enum, `HOSTILE_OR_MALFORMED_DOCUMENT`, `UNGROUNDED_CITATION`, `PROMPT_INJECTION_DETECTED`, or `LEDGER_INTEGRITY_VIOLATION` | **Hard Fail-Closed Rejection** — `quarantined=True`, zero vendor access granted | `QUARANTINED` event + reason code sealed in `decision_ledger` |

---

## 2. Key Architectural Highlights

- **Zero-Hallucination Execution:** LLMs propose structured intent; `GuardrailEngine` validates against the strict `ActionType` Enum and deterministically overwrites IAM, DLP, and rollback payloads in Python.
- **3-Tier Evaluation Uptime:** Seamless fallback from Primary Gemini (`gemini-3.8-flash-high`, `thinkingBudget=2048`, max `8192` output tokens) → Secondary OpenRouter (`qwen-2.5-coder-32b-instruct`) → Tertiary offline Deterministic TPRM Heuristics (`< 500ms`).
- **Cryptographic Tamper-Evidence:** Canonical JSON serialization (`sort_keys=True, separators=(',', ':')`) sealed with `PLAN_SIGNING_SECRET` HMAC-SHA256, `<=300s` anti-replay TTL, and an append-only hash-chained `decision_ledger` (`2555` days).
- **Isolated PDF & Multi-Tenant Concurrency:** `512MB` `spawn` `pypdf` worker pool (`<= 2` workers), `X-Principal-Key` server-side tenancy (`ADV-007`), SQLite WAL MVCC lock-free reads, and per-operation `FileLock` writes offloaded via `asyncio.to_thread()`.

### 2a. AI Failure Modes & Guardrail Defense Matrix

| Failure Mode / Attack Vector | Deterministic Guardrail Defense | Target Enforcement Location |
| :--- | :--- | :--- |
| **Hallucinated Action / Command** | Strict `ActionType` Enum allowlist, fail-closed quarantine (`INVALID_ACTION_ENUM_TYPE`), and deterministic IAM/DLP/rollback overwriting | `src/vendor_risk_auditor/guardrails/` |
| **Prompt Injection & Homoglyph Bypass** | Unicode NFKC normalization, case-insensitive delimiter stripping (`<system>`, `<instructions>`), and `<untrusted_telemetry_data>` isolation | `src/vendor_risk_auditor/models/` & `reasoner/` |
| **PDF Decompression Bomb / Active Content** | Isolated `spawn` `pypdf` worker (`512MB` / `2` workers / `30s` / `500p` / `2M` chars), rejecting encrypted/JS/XFA PDFs (`HOSTILE_OR_MALFORMED_DOCUMENT`) | `src/vendor_risk_auditor/ingestion/` |
| **Ungrounded RAG / Negated Citations** | Pre-filtered `SQLite FTS5` + `numpy` RRF (`k=60`) requiring `chunk_id`, `chunk_sha256`, `page_number`, `len >= 12` span, and negation-window check (`UNGROUNDED_CITATION`) | `src/vendor_risk_auditor/heuristics/` & `guardrails/` |
| **Cross-Tenant & Self-Approval Bypass** | `X-Principal-Key` → `api_principals` server-derived `tenant_id` / `requester_id` / `reviewer_id`, `HTTP 404` cross-tenant isolation, SoD `reviewer != requester` | `src/vendor_risk_auditor/mcp/` & `ledger/` |
| **Ledger Tampering & Silent Deletion** | Append-only SHA-256 hash-chained, HMAC-sealed `decision_ledger` with `BEFORE UPDATE`/`DELETE` abort triggers (`LEDGER_INTEGRITY_VIOLATION`) | `src/vendor_risk_auditor/ledger/` |
| **Frontier LLM Outage / Cost / OOM** | Total exception cascade (Gemini → OpenRouter → Heuristics), `500k` token / `$10/day` circuit breaker, and `1750MB` RAM watchdog | `src/vendor_risk_auditor/reasoner/` & `heuristics/` |
| **Stale / Cross-Tenant Semantic Cache Hits** | `semantic_cache` partitioned by `(tenant_id, embedding_model_id, policy_version_hash)`, finite/non-zero cosine `>= 0.96`, and strict `Risk >= 3` bypass | `src/vendor_risk_auditor/ledger/` & `reasoner/` |

---

## 3. Tech Stack & Rationale

### 3a. Runtime AI, Data & Infrastructure Stack

| Layer | Technology (Target Architecture) | Architectural Rationale (Why Chosen Over Alternatives) |
| :--- | :--- | :--- |
| **Runtime** | Python 3.13+ (`python:3.13-slim`) | Modern typing, `asyncio` performance, minimal non-root container footprint (`UID 10001`) |
| **Validation** | Pydantic v2 (`extra="forbid", frozen=True`) | Immutable data contracts and strict OpenAPI 3.0 `responseSchema` generation |
| **AI Reasoning** | Google Gemini (`gemini-3.8-flash-high`) + OpenRouter (`qwen-2.5-coder-32b-instruct`) | Direct typed SDKs with constrained decoding, `thinkingBudget=2048`, and zero orchestration bloat |
| **PDF & RAG** | `pypdf` (isolated `spawn` worker) + `SQLite FTS5` + `numpy` cosine RRF (`k=60`) | Single-container Golden Path with zero external vector DB ops overhead |
| **API & MCP** | FastAPI + Uvicorn + Starlette SSE + `stdio` | Dual-transport MCP (`vendor://`) with streaming 10MB body guard and `X-Principal-Key` tenancy |
| **Persistence** | SQLite WAL (`data/vendor_ledger.db`) + `filelock` + JSONL | Zero-infrastructure ACID audit ledger with MVCC reads and hash-chained `decision_ledger` |
| **Observability** | OpenTelemetry API/SDK + JSON logs | Vendor-neutral tracing, metrics, and secret-scrubbed access logs (`SensitiveQueryParamFilter`) |
| **Quality Gates** | `ruff`, `mypy`, `pytest-cov`, `pytest-timeout` | Enforces $\ge 90\%$ coverage, strict typing, `0` warnings, and deadlock prevention |

### 3b. Production Engineering, Governance & Quality Toolchain

| Toolchain Component | Role in Production Pipeline | Engineering Justification |
| :--- | :--- | :--- |
| **Gemini 3.8 Flash + OpenRouter Cascade** | Primary constrained reasoner + secondary/tertiary fallback | Prevents single-provider outages, rate limits, and OOMs with `< 500ms` deterministic offline heuristics |
| **Pydantic v2 + OpenAPI 3.0 Sanitizer** | Schema enforcement & `responseSchema` normalization | Strips unsupported JSON Schema keywords before Gemini decoding while keeping frozen contracts |
| **SQLite WAL + Per-Op FileLock** | Concurrent audit persistence (`data/vendor_ledger.db`) | Eliminates Windows/Linux FD lock conflicts on writes while allowing lock-free MVCC reads |
| **OpenTelemetry API/SDK** | Distributed spans, golden metrics, and structured JSON logs | Provides vendor-neutral observability with deterministic `.shutdown()` teardown in tests |
| **`ruff` + `mypy` + `pytest-cov` ($\ge 90\%$) + `pytest-timeout`** | Static analysis, strict typing, coverage & hang protection (`asyncio_mode="auto"`, `datetime.now(timezone.utc)`) | Catches type regressions, formatting drift, deprecated UTC calls, and hung async/SQLite threads in CI/CD |
| **Cross-Model Red-Team & Golden Evals** | Adversarial prompt/bypass testing & `evals/golden_cases.json` | Verifies guardrail determinism, zero regressions, and fail-closed quarantine behavior |

---

## 4. Project Structure & Specifications Hub

### 4a. Annotated Repository Structure

```text
.
├── src/vendor_risk_auditor/       # Target package (Phases 1-6)
│   ├── config.py                  # Fail-closed settings, secrets & resource limits
│   ├── models/                    # Frozen Pydantic v2 contracts & NFKC normalization
│   ├── ingestion/                 # Isolated pypdf spawn worker (512MB / 2 workers / 30s)
│   ├── guardrails/                # ActionType Enum allowlist, payload overwrite, HMAC & quarantine
│   ├── heuristics/                # Deterministic offline TPRM rules & Hybrid FTS5+numpy RRF
│   ├── reasoner/                  # Primary Gemini + OpenRouter cascade & RAM watchdog
│   ├── ledger/                    # SQLite WAL, api_principals, hitl_checkpoints & decision_ledger
│   ├── mcp/                       # FastAPI/SSE + stdio JSON-RPC 2.0 gateway & 10MB cap
│   ├── observability.py           # OpenTelemetry spans/metrics & secret-scrubbed JSON logs
│   └── cli.py                     # Click CLI entrypoint (vendor-risk-auditor)
├── tests/                         # Unit, integration, concurrency & security test suites
├── evals/
│   └── golden_cases.json          # Deterministic golden evaluation & regression cases
├── prompts/
│   └── modules/                   # Versioned, path-traversal-guarded prompt modules
├── skills/                        # Portable capability manifests (SKILL.md)
├── docs/                          # URD, PRD, TRD, Architecture & Stakeholder Briefs
├── GEMINI.md                      # Master engineering & security handbook
├── Enterprise_Blueprint.md        # Phase-by-phase production build blueprint
├── CHEATSHEET.md                  # Executive study guide & architect Q&A
├── PROJECT_MAP.md                 # Compact module-to-symbol repository index
├── modular_prompt.md              # Centralized prompt registry
├── BUILD_PROMPT.md                # Replayable Phase -1 to Phase 12 build prompt chain
├── AUDIT_REMEDIATION_LOG.md       # Phase completion, FinOps & security remediation trail
├── Blueprint_Repo_Baseline_AuditReport.md # Phase 0.1 pre-code baseline scorecard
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
- [Monitoring & Observability (`docs/MONITORING_AND_OBSERVABILITY.md`)](docs/MONITORING_AND_OBSERVABILITY.md) — Golden signals, `2048MB`/`1750MB` RAM alerts, `decision_ledger` integrity checks, and CloudWatch/OTLP/Slack/PagerDuty routing.

#### Governance, Study Guides, Evals & Audit Logs
- [Master Engineering Handbook (`GEMINI.md`)](GEMINI.md) — Non-negotiable security invariants and engineering standards.
- [Master Production Blueprint (`Enterprise_Blueprint.md`)](Enterprise_Blueprint.md) — Phase-by-phase build checklist and Definition of Done.
- [Forensic Baseline Audit (`Blueprint_Repo_Baseline_AuditReport.md`)](Blueprint_Repo_Baseline_AuditReport.md) — Phase 0.1 10-dimension baseline scorecard.
- [Executive Study Cheatsheet (`CHEATSHEET.md`)](CHEATSHEET.md) — 45-second screen-share hook, quick-recall table, trade-offs, and Principal AI Architect Q&As.
- [Compact Repository Index (`PROJECT_MAP.md`)](PROJECT_MAP.md) — Module-to-symbol map for targeted context reads.
- [Prompt Registry (`modular_prompt.md`)](modular_prompt.md) — Centralized versioned prompt catalog.
- [Build Prompt Chain (`BUILD_PROMPT.md`)](BUILD_PROMPT.md) — Replayable Phase -1 to Phase 12 build prompt chain.
- [Golden Evaluation Dataset (`evals/golden_cases.json`)](evals/golden_cases.json) — Deterministic regression and guardrail verification cases.
- [Debug & Loophole Registry (`Blueprint_Debug_Log.md`)](Blueprint_Debug_Log.md) — Historical incident resolutions and edge-case traps.
- [Audit Remediation Log (`AUDIT_REMEDIATION_LOG.md`)](AUDIT_REMEDIATION_LOG.md) — Phase completion, FinOps ledger, and security remediation trail.

---

## 5. Quickstart & Verification Gates

Once Phase 1 (`pyproject.toml`, `.env.example`, `config/tprm_catalog.json`) is installed:

```bash
# 1. Create virtual environment and install in editable mode
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -e ".[dev]"

# 2. Configure local .env (never commit .env to git)
cp .env.example .env        # Windows PowerShell: Copy-Item .env.example .env

# 3. Run consolidated verification gate (Phase 1+)
ruff check src/ tests/ && ruff format --check src/ tests/ && mypy src/ && pytest -q --tb=short --cov=src/vendor_risk_auditor --cov-report=term:skip-covered --cov-fail-under=90
```
