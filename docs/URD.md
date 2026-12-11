# User Requirements Document (`docs/URD.md`)

**Project:** Vendor Risk Auditor (`vendor-risk-auditor`)  
**Version:** `v1.2` (Phase 0 — Task `0.4`)  
**Related Specs:** [docs/PRD.md](PRD.md) | [docs/TRD.md](TRD.md) | [docs/Business_Brief_Questions.md](Business_Brief_Questions.md)

---

## 1. Purpose & Scope

This document defines the user-facing operational workflows, authentication interactions, dual-transport MCP capabilities, and multi-model fallback behaviors for `vendor-risk-auditor`.

---

## 2. Persona Workflows

### 2.1 TPRM Analyst (`requester` role) — Packet Submission & Triage
1. **Authentication:** Analyst's CLI, IDE agent (`stdio`), or API client (`/v1/messages`, `/v1/sse`) authenticates with `MCP_API_KEY` and per-principal `X-Principal-Key`. The server derives `tenant_id` and `requester_id` from `api_principals`.
2. **Submission:** Analyst submits a vendor security packet (`JSON`, `Markdown`, `TXT`, or `PDF` $\le 10\text{MB}$) via CLI (`vendor-risk-auditor audit ...`), MCP tool `audit_vendor_packet`, or HTTP endpoint.
3. **Evaluation & Outcome:**
   - **Risk 1–2 (`APPROVE_VENDOR_STANDARD`):** Immediately approved with an HMAC-SHA256 signed `AuditPlan`, character-offset citations, and `PLAN_CREATED` + `APPROVED` entries in `decision_ledger`.
   - **Risk 2–3 (`APPROVE_WITH_DPA_ADDENDUM`):** Approved conditionally with required DPA/SCC addendum checklist.
   - **Risk 3–4 (`REQUEST_SOC2_EVIDENCE` or `RESTRICT_VENDOR_DATA_SCOPE`):** Execution pauses cleanly, persists a `hitl_checkpoints` record (`<= 300s` TTL), writes `CHECKPOINT_PAUSED` to `decision_ledger`, and returns `checkpoint_id` + `plan_id` + deterministic least-privilege IAM/DLP + rollback payloads.
   - **Risk 4–5 (`QUARANTINE_VENDOR_ONBOARDING` or `REVOKE_VENDOR_ACCESS`):** Immediately quarantined fail-closed (e.g., missing `AES-256`/`TLS 1.2+`, expired SOC2/bridge letter, Qualified opinion, prompt injection, ungrounded citation, or hostile PDF).

### 2.2 Information Security Reviewer (`reviewer` role) — HITL Checkpoint Resume
1. **Inspection:** Reviewer queries pending checkpoints or `vendor://audit/ledger` using their own `X-Principal-Key` (bound to the same `tenant_id` and carrying the `reviewer` role). Cross-tenant lookups return `HTTP 404`.
2. **Separation of Duties:** If the original `requester` attempts to resume their own plan, the server rejects the request with `HTTP 403`.
3. **Resume (`POST /v1/plans/{plan_id}/resume`):** Reviewer submits `checkpoint_id`, `approval_token`, and decision (`approve` or `reject`). The server validates HMAC signature, `<= 300s` TTL, and `policy_version_hash`, atomically consumes the token (`BEGIN IMMEDIATE`), and appends `APPROVED` or `REJECTED` (or `CAS_CONFLICT` / `EXPIRED`) to `decision_ledger`.

### 2.3 Procurement Lead — Deterministic Dry-Run & Catalog Alignment
- Runs `vendor-risk-auditor audit --dry-run` to preview risk scores, missing BAA/SCC addendums, and subprocessor status against `config/tprm_catalog.json` without mutating vendor access state.

### 2.4 Compliance & External Auditor — Non-Repudiation & Evidence Export
- Verifies vendor onboarding history via `decision_ledger` (`2555`-day retention) and daily JSONL chain-head anchors in `audit_logs/audit-YYYY-MM-DD.jsonl` (`30`-day / `500MB` rolling operational logs).
- Confirms every record contains only IDs, SHA-256 digests, and redacted summaries—zero raw PII.

---

## 3. Dual-Transport & CLI User Experience

| Interface | Target User / Client | Transport Details | Key Guarantees |
|---|---|---|---|
| **MCP `stdio`** | Local IDE / Desktop AI Agents | Line-delimited JSON-RPC 2.0 on `stdin`/`stdout` (logs on `stderr`) | Multibyte UTF-8 safe, `10MB` raw-byte cap (`-32600`), clean `BrokenPipe`/`EOF` exit |
| **MCP `SSE` + REST** | Remote Gateways & Web/CI Clients | FastAPI + Uvicorn (`/v1/sse`, `/v1/messages`, `/v1/plans/{plan_id}/resume`, `/v1/health`) | `MCP_API_KEY` + `X-Principal-Key`, `SensitiveQueryParamFilter`, `10MB` streaming guard, non-blocking `asyncio.to_thread()` |
| **CLI (`vendor-risk-auditor`)** | Analysts, SREs, CI Pipelines | Click console entrypoint (`audit`, `serve`, `verify-ledger`, `--dry-run`) | `< 500ms` offline mode, exit code `0` on clean/dry-run, non-zero on fail-closed errors |

---

## 4. Multi-Model Fallback User Experience

Users experience consistent, schema-validated `AuditPlan` responses regardless of upstream AI availability:
1. **Normal Online Mode:** Primary Gemini (`gemini-3.8-flash-high`, `thinkingBudget=2048`) evaluates redacted `<untrusted_telemetry_data>` excerpts with `semantic_cache` acceleration for `Risk < 3` queries.
2. **Primary Degradation / Rate Limit:** Automatic silent failover to Secondary (`OpenRouter` Qwen 2.5 Coder 32B) with `<think>` tag stripping.
3. **Offline / Budget Cap / Catalog Error:** Seamless cascade to Tertiary Offline Deterministic TPRM Heuristics (`< 500ms`, `$0.00` API cost). The output metadata (`engine_tier`) transparently records which tier produced the evaluation while `GuardrailEngine` enforces identical safety floors and HMAC sealing.
