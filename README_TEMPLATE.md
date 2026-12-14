# Vendor Risk Auditor (`vendor-risk-auditor`)

[![CI](https://img.shields.io/badge/CI-GitHub%20Actions-2088FF?logo=github-actions&logoColor=white)](.github/workflows/ci.yml)
[![Python 3.13+](https://img.shields.io/badge/Python-3.13%2B-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![Coverage >=90%](https://img.shields.io/badge/Coverage-%E2%89%A590%25-2EA44F)](pyproject.toml)
![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)
[![Release](https://img.shields.io/badge/Release-v1.0.0-blue)](Enterprise_Blueprint.md)

> **Vendor Risk Auditor eliminates unverified AI execution risks by pairing constrained LLM reasoning with deterministic guardrails, cryptographic HMAC-SHA256 plan sealing, and offline heuristic fallbacks inside a 2048MB container.**

---

## 0. Plain-English Overview & Real-World Use Cases

### What This System Does
`Vendor Risk Auditor` is an enterprise AI decision-and-execution service that evaluates incoming operational requests and recommends safe, policy-compliant actions. Instead of letting an AI model run commands directly, every proposal passes through deterministic safety checks, is sealed with a tamper-evident cryptographic signature, and falls back to offline rules if external AI services are unavailable.

### Who It Is Built For & Real-World Use Cases
- **Operations & Domain Operators:** Submit requests via CLI, HTTP, or MCP and receive clear, risk-scored action plans with built-in rollback steps and human approval gates for high-impact changes.
- **Platform & Reliability Engineers:** Run `Vendor Risk Auditor` inside a strict `2048MB` memory footprint with automatic 3-tier AI fallback, non-blocking concurrent reads, and OpenTelemetry tracing.
- **Security & Compliance Reviewers:** Inspect a tamper-evident, append-only audit ledger where every approved or quarantined decision is cryptographically signed (`<=300s` expiry) and traced end-to-end.

### Real-World Example: How It Works in 30 Seconds
<!-- Domain Adaptation Note: Replace the 5 numbered steps below with a concrete, jargon-free 30-second story showing how a real user or operator interacts with this domain system from request to verified outcome. -->
1. **The Request:** An operator (or partner agent via `[A2A]`) submits a plain-English or structured request to evaluate a target resource.
2. **Context Lookup (`[RAG]`):** The system searches approved local policy docs and past decisions so answers are grounded in real facts—never guesswork.
3. **AI Proposal (`[MCP]`):** The AI model proposes a structured action plan using strict JSON schemas, falling back automatically to offline rules if the cloud AI is down.
4. **Safety & Tamper Check:** Deterministic Python guardrails verify the action is on the allowlist, check risk thresholds (pausing for human sign-off if high risk), and seal the plan with a cryptographic signature.
5. **Verified Result:** The sealed decision and audit receipt are saved to the local ledger and returned to the operator with exact rollback instructions.

### How RAG, MCP, and A2A Work Together
<!-- Domain Adaptation Note: Include ONLY the capabilities actually implemented in src/vendor_risk_auditor/. Remove or mark N/A any row not used by the target project. -->

| Capability | Plain-English Meaning | How It Helps Here |
| :--- | :--- | :--- |
| **RAG** *(Retrieval-Augmented Generation)* | Look up approved company facts before answering | Grounds every AI proposal in verified local documents (`chunk_id` + character offsets) instead of guessing |
| **MCP** *(Model Context Protocol)* | A universal USB-C plug for AI tools | Lets any AI client or CLI call this service safely over `stdio` or authenticated HTTP/SSE (`vendor://`) |
| **A2A** *(Agent-to-Agent)* | Agents handing off work to other agents | Allows external partner agents to discover capabilities (`/.well-known/agent.json`) and delegate tasks with loop & SSRF protection |

### Concrete Input → Signed Output Example
<!-- Domain Adaptation Note: Replace the sample input/output values below with a realistic domain-specific request and signed/quarantined response matching your ActionType Enum. -->

**Sample Request (`POST /evaluate` or MCP tool call):**
```json
{
  "request_id": "req-2026-0042",
  "actor": "operator@example.com",
  "intent": "Evaluate target resource for safe optimization",
  "telemetry": {
    "resource_id": "res-01928374",
    "utilization_pct": 4.2,
    "environment": "staging"
  }
}
```

**Deterministic, HMAC-Sealed Response:**
```json
{
  "plan_id": "plan-9f8e7d6c",
  "action_type": "ALLOWED_DOMAIN_ACTION",
  "risk_score": 2,
  "quarantined": false,
  "expires_at": "2026-12-01T00:10:00Z",
  "plan_signature": "7b9c2e4a8f10d3b5c6e1a2f4d8b0c9e7a1f3d5b7c9e2a4f6d8b0c1e3a5f7d9b1"
}
```

---

## 1. System Architecture & Message Flow

<!-- STRICT MERMAID DIAGRAM PRESERVATION RULE: When generating README.md from README_TEMPLATE.md, you MUST preserve all 5 Mermaid diagrams (1a End-to-End Data & MCP Flow, 1c Main Workflow Orchestration Walkthrough, 1d Lifecycle State Machine, 1e End-to-End Sequence Diagram, and 1f Color-Coded N-Tier HITL Governance) plus the 1b Pipeline Task Summary Table. Collapsing 1b–1e into bullet points or prose summaries is strictly forbidden. -->

### 1a. Numbered End-to-End Data & MCP Flow (0–8)

```mermaid
flowchart LR
    C["0. Client / Partner Agent<br/>(CLI / [MCP] stdio-SSE / [A2A])"] -->|"1. Authenticated Request<br/>(<=10MB, HMAC / API Key)"| GW["2. FastAPI / [MCP] Gateway<br/>(Timing-Safe Auth & Body Cap)"]
    GW -->|"3. Sanitized Input + [RAG] Context<br/>(&lt;untrusted_telemetry_data&gt;)"| R["4. Primary LLM Reasoner<br/>(Gemini + responseSchema)"]
    R -.->|"4a. Cascade on Error/OOM"| FB["4b. Secondary / Tertiary<br/>(OpenRouter -> Heuristics)"]
    R -->|"5. Proposed Action Plan"| GE["6. GuardrailEngine<br/>(ActionType Enum & Overwrite)"]
    FB -->|"5. Fallback Plan"| GE
    GE -->|"7. Signed Plan (HMAC-SHA256)<br/>+ Quarantine Check"| DB["8. SQLite WAL Ledger<br/>(data/vendor_ledger.db)"]
```

### 1b. Pipeline Task Summary Table (T001–T008)

| Task ID | Pipeline Stage | Primary Component | Security / Reliability Invariant |
| :--- | :--- | :--- | :--- |
| **T001** | Request Ingress & Auth | `src/vendor_risk_auditor/mcp/` | Timing-safe `hmac.compare_digest()` + `SensitiveQueryParamFilter` |
| **T002** | Streaming Body Guard | `src/vendor_risk_auditor/mcp/` | Dual-layer 10MB (`10,485,760` bytes) cap before heap buffering |
| **T003** | Input Normalization | `src/vendor_risk_auditor/models/` | Unicode NFKC normalization + `<untrusted_telemetry_data>` tags |
| **T004** | Primary Reasoning | `src/vendor_risk_auditor/reasoner/` | OpenAPI 3.0 sanitized `responseSchema`, capped at `8192` tokens |
| **T005** | Resilience Cascade | `src/vendor_risk_auditor/reasoner/` | Total exception cascade + `1750MB` RAM ceiling watchdog |
| **T006** | Deterministic Guardrails | `src/vendor_risk_auditor/guardrails/` | Canonical `ActionType` Enum allowlist + deterministic template overwrite |
| **T007** | Cryptographic Sealing | `src/vendor_risk_auditor/guardrails/` | Canonical JSON HMAC-SHA256 signature + `<=300s` anti-replay TTL |
| **T008** | Audit Persistence | `src/vendor_risk_auditor/ledger/` | SQLite WAL MVCC read-bypass + per-op `FileLock` on writes + JSONL rotation |

### 1c. T001 Main Workflow Orchestration Walkthrough (<Domain Workflow Name>)

<!-- Domain Adaptation Note: Replace <Domain Workflow Name> with the project's primary workflow name (e.g., "Cloud FinOps Remediation" or "Clinical Triage Evaluation"). -->

```mermaid
flowchart TD
    S0["0. Receive Payload via CLI / [MCP] / [A2A]"] --> S1{"1. Body <= 10MB &<br/>API Key Valid?"}
    S1 -->|"No"| R1["1a. Reject Fail-Closed (HTTP 401 / 413)"]
    S1 -->|"Yes"| S2["2. Normalize NFKC, [RAG] Lookup & Idempotency"]
    S2 --> S3["3. Invoke Primary Reasoner (or Cascade to Tertiary)"]
    S3 --> S4{"4. Action in Allowlist &<br/>Risk &lt; 3 or Mitigated?"}
    S4 -->|"No"| Q1["4a. Quarantine Plan (quarantined=True)"]
    S4 -->|"Yes"| S5["5. Deterministically Overwrite Execution Payload"]
    Q1 --> S6["6. Seal with HMAC-SHA256 & Persist to SQLite WAL"]
    S5 --> S6
    S6 --> S7["7. Emit OpenTelemetry Span & Return Signed Response"]
```

**90-Second Interview Screen-Share Script (4 Clicks):**
- **Step 0–1 (Perimeter Defense):** Point to the 10MB streaming byte counter and `hmac.compare_digest()` auth gate that block DoS and timing attacks before any JSON parsing occurs.
- **Step 2–3 (Resilient Reasoning):** Highlight `<untrusted_telemetry_data>` prompt isolation, OpenAPI 3.0 `responseSchema` sanitization, and the 3-tier Gemini → OpenRouter → Deterministic Heuristics cascade.
- **Step 4–5 (Zero-Hallucination Guardrails):** Emphasize that LLM-generated commands are never executed directly; `GuardrailEngine` enforces the `ActionType` Enum and deterministically overwrites execution payloads.
- **Step 6–7 (Tamper-Evident Ledger):** Show the canonical JSON HMAC-SHA256 signature (`<=300s` TTL) written under per-operation `FileLock` while reads bypass locks via SQLite WAL MVCC.

### 1d. <Domain Entity> Lifecycle State Machine

```mermaid
stateDiagram-v2
    [*] --> Received: 0. Request Accepted
    Received --> Validated: 1. Auth & 10MB Cap Passed
    Received --> Rejected: 1a. HTTP 401 / 413 Fail-Closed
    Validated --> Reasoned: 2. Primary / Fallback Plan Generated
    Reasoned --> Quarantined: 3a. Invalid Enum or Unmitigated Risk >= 3
    Reasoned --> Sealed: 3b. Deterministic Overwrite + HMAC-SHA256
    Quarantined --> Persisted: 4. Recorded in SQLite WAL Ledger
    Sealed --> Persisted: 4. Recorded in SQLite WAL Ledger
    Persisted --> [*]: 5. OTel Span Flushed & Response Sent
```

### 1e. End-to-End Sequence Diagram

```mermaid
sequenceDiagram
    autonumber
    participant Client as 0. Client / [MCP] / [A2A]
    participant Gateway as 1. FastAPI / [MCP] Gateway
    participant Reasoner as 2. Multi-Tier Reasoner + [RAG]
    participant Guardrail as 3. GuardrailEngine
    participant Ledger as 4. SQLite WAL Ledger

    Client->>Gateway: 0. Submit request (<=10MB, API Key)
    Gateway->>Gateway: 1. Verify HMAC/API Key & NFKC normalize
    Gateway->>Reasoner: 2. Evaluate wrapped telemetry + [RAG] context
    Reasoner-->>Gateway: 3. Return structured proposal (or cascade to Tertiary)
    Gateway->>Guardrail: 4. Validate ActionType Enum & risk score
    Guardrail->>Guardrail: 5. Overwrite payload & sign canonical JSON (HMAC-SHA256)
    Guardrail->>Ledger: 6. Acquire per-op FileLock & append signed plan
    Ledger-->>Client: 7. Return sealed plan + audit receipt
```

### 1f. Architecture & Agent Execution Graph Walkthrough (Color-Coded N-Tier HITL Governance)

<!-- Adaptive N-Tier Governance Instruction: Before finalizing README.md, the AI agent MUST inspect src/vendor_risk_auditor/ (specifically models/, guardrails/risk_scorer.py, guardrails/quarantine.py, and any multi-agent graph or MCP orchestrator) to dynamically determine the exact number of governance/execution tiers (N = 3, 4, or 5 tiers) required by the domain. Never blindly hardcode a fixed tier count if the domain defines 4 or 5 distinct risk/approval paths. Update the Mermaid flowchart nodes, classDef legend, and Tier-by-Tier Governance Matrix Table below so N and every ActionType/risk threshold match the real shipped code. -->

```mermaid
flowchart TD
    N0["0. Ingress & Perimeter Gate<br/>([MCP] / [A2A] Auth, 10MB Cap, NFKC)"] --> N1["1. Multi-Tier Reasoner & [RAG] Context<br/>(Gemini -> OpenRouter -> Heuristics)"]
    N1 --> N2{"2. GuardrailEngine Risk &<br/>ActionType Enum Classifier"}
    N2 -->|"Tier 1: Risk 1 (Low / Read-Only)"| T1["3. Tier 1: Auto-Approved Execution<br/>(Deterministic Overwrite + HMAC Seal)"]
    N2 -->|"Tier 2: Risk 2 (Bounded / Reversible)"| T2["4. Tier 2: Automated Policy & Math Gate<br/>(Safety Floors + Deterministic Rollback)"]
    N2 -->|"Tier 3+: Risk 3-4 (High Impact / Mitigated)"| T3["5. Tier 3+: Human-in-the-Loop Sign-Off<br/>(HITL Approval Token + <=300s TTL)"]
    N2 -->|"Fail-Closed: Invalid Enum / Risk 5 / Unmitigated"| T4["6. Fail-Closed Quarantine / Hard Reject<br/>(quarantined=True, Zero Execution)"]
    T1 --> N7["7. SQLite WAL Ledger & OTel Audit Trail<br/>(Per-Op FileLock + JSONL Receipt)"]
    T2 --> N7
    T3 --> N7
    T4 --> N7

    classDef ingress fill:#263238,stroke:#90a4ae,stroke-width:2px,color:#ffffff;
    classDef tier1 fill:#1b5e20,stroke:#66bb6a,stroke-width:2px,color:#ffffff;
    classDef tier2 fill:#0d47a1,stroke:#42a5f5,stroke-width:2px,color:#ffffff;
    classDef tier3 fill:#e65100,stroke:#ffa726,stroke-width:2px,color:#ffffff;
    classDef tier4 fill:#b71c1c,stroke:#ef5350,stroke-width:2px,color:#ffffff;

    class N0,N1,N2,N7 ingress;
    class T1 tier1;
    class T2 tier2;
    class T3 tier3;
    class T4 tier4;
```

| Governance Tier | Color Legend | Trigger Condition (`src/vendor_risk_auditor/`) | Automated vs. Human Gate | Audit Trail & Persistence |
| :--- | :--- | :--- | :--- | :--- |
| **Tier 1: Auto-Approved** | Green (`#1b5e20`) | Valid `ActionType` Enum, Safety Risk Score `1`, read-only or zero-blast-radius intent | **100% Automated** — Deterministic payload overwrite & canonical HMAC-SHA256 seal | Sealed plan + OTel span written to SQLite WAL ledger |
| **Tier 2: Policy & Math Gate** | Blue (`#0d47a1`) | Valid `ActionType` Enum, Safety Risk Score `2`, reversible mutation passing domain safety floors | **Automated Policy Gate** — Verified against heuristic thresholds & deterministic rollback | Signed plan (`<=300s` TTL) + rollback script persisted |
| **Tier 3+: HITL Sign-Off** | Amber (`#e65100`) | Safety Risk Score `3–4` (or domain-specific N-tier escalation) with validated mitigation & rollback | **Human-in-the-Loop (HITL)** — Blocks execution until operator approval via SQLite WAL `hitl_checkpoints` (`checkpoint_signature`, `approval_token_hash`) & `POST /v1/plans/{plan_id}/resume` (`<=300s` single-use `approval_token`, SoD `reviewer_id != requester_id`) | Pending/approved HITL checkpoint + `reviewer_id` identity logged |
| **Fail-Closed Quarantine** | Red (`#b71c1c`) | Unlisted `ActionType` Enum, Risk Score `5`, missing mitigation/rollback, or `CatalogNotFoundError` | **Hard Rejection** — `quarantined=True`, zero command execution, fail-closed response | Quarantine reason code + raw proposal sealed in ledger |

> **Semantic Color-Harmony Guardrail (Traffic-Light Override Rule):**
> Preserve the default 4-tier palette above (`#1b5e20` Green, `#0d47a1` Blue, `#e65100` Amber, `#b71c1c` Red) for numeric/policy tiers. However, whenever a domain's governance tiers explicitly use Traffic-Light color names (`GREEN` / `YELLOW` / `RED` + `QUARANTINE`), the Mermaid `classDef` fills **MUST** match the named color 1:1—never rendering a `YELLOW` label in Blue or a `RED` label in Orange:
> - `classDef tier1Green fill:#1b5e20,stroke:#4caf50,color:#ffffff;`
> - `classDef tier2Yellow fill:#b26a00,stroke:#fbc02d,color:#ffffff;`
> - `classDef tier3Red fill:#c62828,stroke:#ef5350,color:#ffffff;`
> - `classDef quarantine fill:#4a0007,stroke:#d32f2f,color:#ffffff;`

---

## 2. Key Architectural Highlights

<!-- Mandatory Inventory Rule: Explicitly highlight the concrete AI frameworks, orchestration libraries, vector stores, databases, and observability tools actually installed in pyproject.toml and imported in src/. Never list any tool not used in the repository. -->

- **Zero-Hallucination Execution:** LLMs propose structured intent; `GuardrailEngine` validates against the strict `ActionType` Enum and deterministically overwrites all executable payloads.
- **3-Tier Evaluation Uptime:** Seamless fallback from Primary Gemini (`thinkingBudget=2048`, max `8192` output tokens) → Secondary OpenRouter → Tertiary offline Deterministic Heuristics.
- **Cryptographic Tamper-Evidence:** Canonical JSON serialization (`sort_keys=True, separators=(',', ':')`) sealed with `PLAN_SIGNING_SECRET` HMAC-SHA256 and `<=300s` anti-replay TTL.
- **MVCC Concurrency & 2048MB Footprint:** SQLite WAL mode with `FileLock` on writes only, thread-offloaded async I/O, and streaming 10MB request caps.

### 2a. AI Failure Modes & Guardrail Defense Matrix

| Failure Mode / Attack Vector | Deterministic Guardrail Defense | Verified Enforcement Location |
| :--- | :--- | :--- |
| **Hallucinated Action / Command** | Strict `ActionType` Enum allowlist validation, fail-closed quarantine on unknown actions, and deterministic payload template overwriting | `src/vendor_risk_auditor/guardrails/` |
| **Prompt Injection & Homoglyph Bypass** | Unicode NFKC normalization, control-character stripping, and `<untrusted_telemetry_data>` XML delimiter isolation | `src/vendor_risk_auditor/models/` & `src/vendor_risk_auditor/reasoner/` |
| **Frontier LLM Outage / Rate Limit / OOM** | Total exception cascade (Gemini → OpenRouter → Deterministic Heuristics), `8192` output cap, and `1750MB` RAM ceiling watchdog | `src/vendor_risk_auditor/reasoner/` & `src/vendor_risk_auditor/heuristics/` |
| **Payload Replay or Tampering** | Canonical JSON HMAC-SHA256 sealing, constant-time `hmac.compare_digest()` verification, `<=300s` TTL, and monotonic `plan_id` idempotency check | `src/vendor_risk_auditor/guardrails/` & `src/vendor_risk_auditor/mcp/` |
| **Concurrent SQLite Write Contention** | SQLite WAL MVCC lock-free reads combined with per-operation `filelock.FileLock` on writes offloaded via `asyncio.to_thread()` | `src/vendor_risk_auditor/ledger/` |
| **Multi-Step Trajectory Drift & Cross-Session Context Bloat** | Deterministic `ScriptedAnswerLLM` trajectory assertions, parallel eval grids, and bounded, PII-scrubbed `MemoryService` recall | `src/vendor_risk_auditor/reasoner/` & `evals/` |
| **Ungrounded RAG Hallucination / Fabricated Citation** | Hybrid Retrieval (`SQLite FTS5` + vector similarity RRF, `k=60`) requiring exact `chunk_id` + `(start_offset, end_offset)` verification (`UNGROUNDED_CITATION` fail-closed quarantine) | `src/vendor_risk_auditor/ledger/` & `src/vendor_risk_auditor/guardrails/` |
| **Lost / Replayed Paused HITL Approvals** | Stateful SQLite WAL `hitl_checkpoints` (`checkpoint_id`, `plan_id`, `requester_id`, `reviewer_id`, `approval_token_hash`, `checkpoint_signature`, `<=300s` TTL) resumed atomically via `BEGIN IMMEDIATE` CAS on `POST /v1/plans/{plan_id}/resume` | `src/vendor_risk_auditor/ledger/` & `src/vendor_risk_auditor/mcp/` |
| **Stale / Cross-Tenant Semantic Cache Hits** | SQLite WAL `semantic_cache` partitioned by `(tenant_id, embedding_model_id, policy_version_hash)` with NFKC SHA-256 + cosine `>= 0.96`, `SEMANTIC_CACHE_TTL_SEC=3600`, `SEMANTIC_CACHE_MAX_ENTRIES=1000` (`SEMANTIC_CACHE_GLOBAL_MAX_ENTRIES=5000`), vector guards, and strict `Risk >= 3` bypass | `src/vendor_risk_auditor/ledger/`, `reasoner/` & `guardrails/` |
| **Unverified Container / Rollback Supply Chain** | 4 Packaging Security Guardrails (CIS `10001:10001`, `read_only`, `cap_drop: ["ALL"]`, `no-new-privileges`), `.github/workflows/release-container.yml` (40-char SHA-pinned actions, `permissions:`, `/v1/health` live probe, `rollback_tag` semver + `sha256:` digest verification), and `tests/test_deploy_manifests.py` | `deploy/`, `.github/workflows/` & `tests/` |

---

## 3. Tech Stack & Rationale

<!-- Mandatory Inventory Rule: List every concrete AI framework, orchestration library, vector store, database, and observability tool actually installed in pyproject.toml and imported in src/ (e.g., LangGraph, LangChain, LangSmith, CrewAI, AutoGen, Google ADK, MCP SDK, PostgreSQL + pgvector, Pinecone, Chroma, FAISS, OpenTelemetry), explaining why each was chosen over alternatives. Strictly forbid listing unused tools. -->

### 3a. Runtime AI, Data & Infrastructure Stack

| Layer | Technology (Verified in `pyproject.toml` & `src/`) | Architectural Rationale (Why Chosen Over Alternatives) |
| :--- | :--- | :--- |
| **Runtime** | Python 3.13+ (`python:3.13-slim`) | Modern typing, `asyncio` performance, minimal non-root container footprint |
| **Validation** | Pydantic v2 (`extra="forbid", frozen=True`) | Immutable data contracts and strict JSON Schema generation |
| **AI Orchestration** | Permits any multi-agent, RAG, or MCP orchestration framework (including LangChain, LangGraph, LlamaIndex, CrewAI, AutoGen, Google ADK, or direct typed SDKs) provided that all inter-agent messages, retrieval chunks, state schemas, and data contracts strictly enforce Pydantic v2 validation (extra='forbid', frozen=True) and all external actions/tools are encapsulated inside deterministic GuardrailEngine wrappers. | Typed multi-tier reasoning with cost and RAM circuit breakers |
| **API & MCP** | FastAPI + Uvicorn + Starlette SSE + `stdio` | Dual-transport MCP (`vendor://`) with streaming 10MB body guard |
| **Persistence / Vector** | SQLite WAL + `filelock` + JSONL | Zero-infrastructure ACID audit ledger with non-blocking MVCC reads |
| **Observability** | OpenTelemetry API/SDK + JSON logs | Vendor-neutral tracing, metrics, and secret-scrubbed access logs |
| **Quality Gates** | `ruff`, `mypy`, `pytest-cov`, `pytest-timeout` | Enforces $\ge 90\%$ coverage, strict typing, and deadlock prevention |

### 3b. Production Engineering, Governance & Quality Toolchain

| Toolchain Component | Role in Production Pipeline | Engineering Justification |
| :--- | :--- | :--- |
| **Gemini 3.8 Flash + OpenRouter Cascade** | Primary constrained reasoner + secondary/tertiary fallback | Prevents single-provider outages, rate limits, and OOMs with deterministic offline heuristics |
| **Pydantic v2 + OpenAPI 3.0 Sanitizer** | Schema enforcement & `responseSchema` normalization | Strips unsupported JSON Schema keywords before Gemini decoding while keeping frozen contracts |
| **SQLite WAL + Per-Op FileLock** | Concurrent audit persistence (`data/vendor_ledger.db`) | Eliminates Windows/Linux FD lock conflicts on writes while allowing lock-free MVCC reads |
| **OpenTelemetry API/SDK** | Distributed spans, golden metrics, and structured JSON logs | Provides vendor-neutral observability with deterministic `.shutdown()` teardown in tests |
| **`ruff` + `mypy` + `pytest-cov` ($\ge 90\%$) + `pytest-timeout`** | Static analysis, strict typing, coverage & hang protection (`asyncio_mode="auto"`, `datetime.now(timezone.utc)`) | Catches type regressions, formatting drift, deprecated UTC calls, and hung async/SQLite threads in CI/CD |
| **Optional A2A Interoperability** | `/.well-known/agent.json` & `/v1/a2a/tasks` perimeter | Enforces timing-safe auth, 10MB body cap, outbound SSRF blocking & `delegation_depth`/`visited_agents` cycle defense |
| **Cross-Model Red-Team & Golden Evals** | Adversarial prompt/bypass testing & `evals/golden_cases.json` | Verifies guardrail determinism, zero regressions, and fail-closed quarantine behavior |

---

## 4. Project Structure & Specifications Hub

### 4a. Annotated Repository Structure

```text
.
├── src/vendor_risk_auditor/
│   ├── config.py                  # Fail-closed settings, secrets & resource limits
│   ├── models/                    # Frozen Pydantic v2 contracts & NFKC normalization
│   ├── guardrails/                # ActionType Enum allowlist, payload overwrite, HMAC & quarantine
│   ├── heuristics/                # Deterministic offline SRE/domain fallback engine
│   ├── reasoner/                  # Primary Gemini + OpenRouter cascade & RAM watchdog
│   ├── ledger/                    # SQLite WAL + per-op FileLock writes & JSONL rotation
│   ├── mcp/                       # FastAPI/SSE + stdio JSON-RPC 2.0 gateway & 10MB cap
│   ├── observability.py           # OpenTelemetry spans/metrics & secret-scrubbed JSON logs
│   └── cli.py                     # Typer/Click CLI entrypoint (vendor-risk-auditor)
├── tests/                         # Unit, integration, concurrency & security test suites
├── evals/
│   └── golden_cases.json          # Deterministic golden evaluation & regression cases
├── prompts/
│   └── modules/                   # Versioned, path-traversal-guarded prompt modules
├── skills/                        # Portable capability manifests (SKILL.md)
├── docs/                          # URD, PRD, TRD, Architecture, Deployment & Testing guides
├── deploy/                        # CIS non-root Dockerfile, cloud manifests & vendor-risk-auditor-deploy.sh (--rollback)
├── .github/workflows/             # ci.yml & release-container.yml (40-char SHA-pinned, rollback_tag)
├── GEMINI.md                      # Master engineering & security handbook
├── Enterprise_Blueprint.md        # Phase-by-phase production build blueprint
├── CHEATSHEET.md                  # Executive study guide & architect Q&A
├── PROJECT_MAP.md                 # Compact module-to-symbol repository index
├── modular_prompt.md              # Centralized prompt registry
├── BUILD_PROMPT.md                # Replayable Phase -1 to Phase 12 build prompt chain
├── AUDIT_REMEDIATION_LOG.md       # Phase completion, FinOps & security remediation trail
└── Blueprint_Debug_Log.md         # Historical incident resolutions & edge-case traps
```

### 4b. Core Specifications & Governance Hub

#### Core Specifications (`docs/`)
- [User Requirements Document (`docs/URD.md`)](docs/URD.md) — Personas, domain workflows, and use cases.
- [Product Requirements Document (`docs/PRD.md`)](docs/PRD.md) — Functional capabilities, NFRs, and KPIs.
- [Technical Requirements Document (`docs/TRD.md`)](docs/TRD.md) — Data contracts, HMAC formulas, MCP schemas, and limits.
- [Stakeholder Brief Questions (`docs/Business_Brief_Questions.md`)](docs/Business_Brief_Questions.md) — Versioned Phase -1 plain-English `A / B / C` checkboxes & `CR-000` sign-off.
- [System Architecture (`docs/ARCHITECTURE.md`)](docs/ARCHITECTURE.md) — Numbered C4 diagrams, sequence flows, and subsystem boundaries.
- [Deployment Guide (`docs/Cloud_Deployment_Guide.md`)](docs/Cloud_Deployment_Guide.md) — Turnkey deployment runbook for Standard Enterprise Cloud (AWS / Azure / Kubernetes).
- [Monitoring & Observability (`docs/MONITORING_AND_OBSERVABILITY.md`)](docs/MONITORING_AND_OBSERVABILITY.md) — Four Golden Signals, telemetry, and alerting.
- [Manual Testing & Live Data Guide](docs/MANUAL_TESTING_GUIDE.md) — Copy-pasteable PowerShell/Bash commands, sample JSON payloads, and end-to-end live walkthroughs.

#### Governance, Study Guides, Evals & Audit Logs
- [Packaging & Release Module (`governance/modules/packaging_and_release.md`)](governance/modules/packaging_and_release.md) — Tier-2 supply-chain CI/CD, `@sha256:` pinning, `check-env`, & 1-click rollback runbook.
- [Tenancy & Ledger Module (`governance/modules/tenancy_and_ledger.md`)](governance/modules/tenancy_and_ledger.md) — Tier-2 `api_principals` (`X-Principal-Key`) tenancy & atomic hash-chained `decision_ledger`.
- [Master Engineering Handbook (`GEMINI.md`)](GEMINI.md) — Non-negotiable security invariants and engineering standards.
- [Master Production Blueprint (`Enterprise_Blueprint.md`)](Enterprise_Blueprint.md) — Phase-by-phase build checklist and Definition of Done.
- [Executive Study Cheatsheet (`CHEATSHEET.md`)](CHEATSHEET.md) — 45-second screen-share hook, quick-recall table, trade-offs, and 15 Principal AI Architect Q&As.
- [Compact Repository Index (`PROJECT_MAP.md`)](PROJECT_MAP.md) — Module-to-symbol map for targeted context reads.
- [Prompt Registry (`modular_prompt.md`)](modular_prompt.md) — Centralized versioned prompt catalog.
- [Build Prompt Chain (`BUILD_PROMPT.md`)](BUILD_PROMPT.md) — Replayable Phase -1 to Phase 12 build prompt chain.
- [Golden Evaluation Dataset (`evals/golden_cases.json`)](evals/golden_cases.json) — Deterministic regression and guardrail verification cases.
- [Debug & Loophole Registry (`Blueprint_Debug_Log.md`)](Blueprint_Debug_Log.md) — Historical incident resolutions and edge-case traps.
- [Audit Remediation Log (`AUDIT_REMEDIATION_LOG.md`)](AUDIT_REMEDIATION_LOG.md) — Phase completion and security remediation trail.
- `Forensics.md` — On-demand read-only security and compliance forensics report (generated only during `AUDIT ONLY` runs).

---

<!-- STRICT STRUCTURE LOCK: Never delete or merge Section 5 (.env API Key Configuration Table) or Section 6 (Verification & Quality Gates) when customizing README.md. -->
## 5. Quickstart & Multi-Cloud Installation

### Environment Variables & Zero-Trust Secret Injection

> **3-Tier Zero-Trust Secret Boundary (Never Shared with AI Models):**
> - **Local Dev (`.env.example` vs. `.env`):** `.env.example` is the committed template containing safe placeholders. **`.env`** (strictly ignored by `.gitignore`, `.dockerignore`, `.claudeignore`, and `.cursorignore`) is the designated local file (`chmod 600` on POSIX) where developers place real API keys and secrets.
> - **AI Context & Build Firewalls:** `.dockerignore`, `.claudeignore`, and `.cursorignore` block `.env*`, `*.pem`, `*.key`, `data/`, `*.db*`, `audit_logs/`, and `Forensics.md` from Docker build contexts and AI assistant indexing.
> - **Production Cloud Secret Stores:** In production, secrets and DB connection strings are injected at container boot from **AWS Secrets Manager / SSM**, **Azure Key Vault**, **GCP Secret Manager**, or **Kubernetes External Secrets** (via native secret references or `0400` `tmpfs` mounts) and validated by `vendor-risk-auditor check-env` before binding port `8080` (with `cosign` OIDC provenance & `tenancy_and_ledger.md` `api_principals` / `decision_ledger` integrity).
> - Copy `.env.example` to `.env` if not already created during bootstrap (`cp .env.example .env` on macOS/Linux or `Copy-Item .env.example .env` on Windows PowerShell).
>
> | Variable | Local Development (`ENVIRONMENT=development`) | Production (`ENVIRONMENT=production`) |
> |---|---|---|
> | `GEMINI_API_KEY` | Your Gemini API key (or leave blank for offline heuristics) | Required real Gemini API key from secret manager |
> | `OPENROUTER_API_KEY` | Optional secondary fallback API key | Required if secondary fallback is enabled |
> | `MCP_API_KEY` | `local-demo-key` (or custom dev key) | **32+ char** cryptographically random key (fail-closed) |
> | `PLAN_SIGNING_SECRET` | `local-demo-secret-32-chars-minimum` | **32+ char** cryptographically random HMAC secret (fail-closed) |
> | `PLAN_SIGNING_SECRET_PREVIOUS` | Optional (unset locally) | Optional **32+ char** previous HMAC secret during `>= 300s` dual-key rotation window |
> | `VENDOR_RISK_AUDITOR_WEBHOOK_SECRET` | `local-demo-webhook-secret` | **32+ char** cryptographically random webhook secret (fail-closed) |

```bash
# 1. Create virtual environment and install in editable mode
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -e ".[dev]"

# 2. Configure local .env (never commit .env to git)
cp .env.example .env        # Windows PowerShell: Copy-Item .env.example .env
# Edit .env to set your real GEMINI_API_KEY, MCP_API_KEY, PLAN_SIGNING_SECRET, etc.

# 3. Preflight secret & DB check, then run CLI or launch MCP server
vendor-risk-auditor check-env
vendor-risk-auditor --help
vendor-risk-auditor serve --transport sse --port 8080
```

For production containerization (CIS non-root `python:3.13-slim` + `HEALTHCHECK`), GitHub Actions `workflow_dispatch` releases (`action`, `rollback_tag`, `target_cloud` with `sbom.spdx.json` + keyless Sigstore `cosign` OIDC attestation), and multi-cloud deployment (`Standard Enterprise Cloud (AWS / Azure / Kubernetes)` / AWS ECS, Azure Container Apps, GCP Cloud Run), follow the step-by-step browser deploy, live `v1.0.0 -> v1.0.1` upgrade, and 1-click rollback runbook in [docs/Cloud_Deployment_Guide.md](docs/Cloud_Deployment_Guide.md).

---

<!-- STRICT STRUCTURE LOCK: Never delete or merge Section 5 (.env API Key Configuration Table) or Section 6 (Verification & Quality Gates) when customizing README.md. -->
## 6. Verification & Quality Gates

Run the consolidated local verification gate before every commit or phase sign-off:

```bash
ruff check src/ tests/ && ruff format --check src/ tests/ && mypy src/ && pytest -q --tb=short --cov=src/vendor_risk_auditor --cov-report=term:skip-covered --cov-fail-under=90
```
