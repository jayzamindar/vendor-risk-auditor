# Business Brief — Vendor Risk Auditor (`vendor-risk-auditor`)

## 1. Business Problem
- **Problem Statement:** Enterprise security and procurement teams spend days manually reviewing third-party vendor SOC2 Type II reports, Data Processing Addendums (DPAs), SIG security questionnaires, and IAM access scopes. Manual reviews miss buried subprocessor risks, expired compliance attestations, and weak encryption controls, while unguarded LLMs risk hallucinating compliance approvals without verifiable evidence.
- **Target Personas:** Third-Party Risk Management (TPRM) Analysts, Information Security Reviewers (HITL Approvers), Procurement Leads, and Compliance Auditors.
- **Success Metrics (KPIs):** < 3.5s p95 AI audit latency, < 500ms deterministic heuristic triage, 100% character-offset citation grounding on RAG claims, zero unapproved Risk >= 3 vendor onboardings, and >= 90% automated test coverage.

## 2. Core Workflows
1. **Ingestion & Validation:** Ingest vendor security packets (SOC2 summaries, DPAs, SIG questionnaires, IAM JSON policies) with bounded chunking (< 4,000 tokens/batch), Unicode NFKC normalization, and PII/secret redaction.
2. **Hybrid RAG & AI Reasoning with Fallback:** Fuse SQLite FTS5 lexical search and vector similarity via Reciprocal Rank Fusion (RRF k=60) with exact character-span citations (`start_offset`, `end_offset`), running Gemini 3.8 Flash High -> OpenRouter fallback -> 100% offline Deterministic TPRM Heuristics.
3. **Guardrail, HITL Quarantine & Canonical Signing:** Score vendor risk (1-5), enforce deterministic safety floors, pause Risk 3-4 decisions in SQLite WAL (`hitl_checkpoints`) for Separation-of-Duties reviewer approval (`POST /v1/plans/{plan_id}/resume`), overwrite IAM/DLP remediation payloads via deterministic Python templates, and seal plans with canonical JSON HMAC-SHA256 signatures.

## 3. Domain Action Enums (`ActionType`)
- `APPROVE_VENDOR_STANDARD` — Low-risk vendor (Risk 1-2) with valid SOC2 Type II and encryption controls; auto-approved with signed audit receipt.
- `APPROVE_WITH_DPA_ADDENDUM` — Moderate-risk vendor (Risk 2-3) requiring standard DPA/SCC addendum attachment prior to onboarding.
- `REQUEST_SOC2_EVIDENCE` — Risk 3 action pausing onboarding when SOC2 bridge letter, pen-test summary, or subprocessor list is incomplete.
- `RESTRICT_VENDOR_DATA_SCOPE` — Risk 3-4 action requiring HITL security reviewer approval and deterministic least-privilege IAM/DLP policy generation.
- `QUARANTINE_VENDOR_ONBOARDING` — Risk 4-5 fail-closed quarantine triggered by expired SOC2 (> 12 months), unencrypted PII/PHI, or critical unpatched CVEs.
- `REVOKE_VENDOR_ACCESS` — Risk 5 immediate access revocation and credential rotation for active vendors breaching security SLAs.

## 4. Domain Rules & Thresholds
- **Safety Floors:**
  - Any vendor handling `PII` or `PHI` without `AES-256` at-rest AND `TLS 1.2+` in-transit encryption MUST be forced to `Risk >= 4` (`QUARANTINE_VENDOR_ONBOARDING`).
  - Any SOC2 Type II attestation older than `365 days` without a valid bridge letter MUST be forced to `Risk >= 4` (`QUARANTINE_VENDOR_ONBOARDING`).
  - Any RAG compliance claim lacking a verified `chunk_id` and NFKC character span (`len >= 3`) MUST fail closed (`quarantined=True`, `quarantine_reason="UNGROUNDED_CITATION"`). *(Tightened by approved Q6 (`v1.1`): compliance claims also need `chunk_sha256` + `page_number` and a negation-aware full-clause span with `len >= 12`. See `GEMINI.md` §3.1.)*
  - **PDF Decompression-Bomb Isolation (Q9 / `ADV-006`, `v1.2`):** `pypdf` extraction runs in an isolated `spawn` child process with `PDF_WORKER_MAX_MEMORY_MB=512` (`RLIMIT_AS` in the Linux container), `PDF_MAX_CONCURRENT_WORKERS=2`, `PDF_PARSE_TIMEOUT_SEC=30`, `PDF_MAX_PAGES=500`, and `PDF_MAX_EXTRACTED_CHARS=2000000`. Encrypted PDFs and PDFs containing `/JavaScript`, `/Launch`, `/EmbeddedFiles`, or `/XFA` are rejected. Any breach, crash, or timeout MUST fail closed (`quarantine_reason="HOSTILE_OR_MALFORMED_DOCUMENT"`).
  - **Hash-Chained Decision Ledger (Q11 / `ADV-008`, `v1.2`):** Every terminal decision/HITL event (`PLAN_CREATED`, `CHECKPOINT_PAUSED`, `APPROVED`, `REJECTED`, `EXPIRED`, `QUARANTINED`, `CAS_CONFLICT`, `POLICY_INVALIDATED`) is appended to a SHA-256 hash-chained, HMAC-sealed, append-only `decision_ledger` retained for `DECISION_LEDGER_RETENTION_DAYS=2555` (7 years). A broken chain blocks new Risk >= 3 approvals (`quarantine_reason="LEDGER_INTEGRITY_VIOLATION"`).
- **Deterministic Execution Templates:** Python templates deterministically generate vendor least-privilege IAM trust/access policies, DLP boundary rules, and rollback revocation payloads (never synthesized by the LLM).
- **Protected Identifiers:** NFKC-normalized vendor IDs, tenant IDs, and requester/reviewer principals enforcing Separation of Duties (`NFKC(reviewer_id) != NFKC(requester_id)`).
- **Principal-Derived Tenancy (Q10 / `ADV-007`, `v1.2`):** In addition to `MCP_API_KEY`, each caller presents a per-principal `X-Principal-Key` (stored only as a SHA-256 hash in `api_principals`), which maps to an immutable `(principal_id, tenant_id, roles)`. `tenant_id`, `requester_id`, and `reviewer_id` are always derived server-side, never taken from the request. Cross-tenant ID lookups return HTTP 404, and tenant filtering is applied before FTS5/vector ranking.

## 5. Target Cloud & Database
- **Deployment Target:** `Standard Enterprise Cloud (AWS / Azure / Kubernetes)` (`docs/Cloud_Deployment_Guide.md`, 2048MB RAM ceiling, CIS non-root container).
- **Relational / Audit Store:** SQLite WAL (`data/vendor_ledger.db`) with FTS5 lexical index, `hitl_checkpoints`, and `semantic_cache`.
- **Vector / Knowledge Store:** Local hybrid SQLite FTS5 + `numpy` cosine similarity index (`rag-mcp` zero-bloat single-container Golden Path).
- **MCP URI Prefix:** `vendor://`