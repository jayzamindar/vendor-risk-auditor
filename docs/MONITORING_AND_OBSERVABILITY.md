# Post-Deployment Monitoring & Observability Manual (`vendor-risk-auditor`)

**Service:** `vendor-risk-auditor` (Vendor Risk Auditor MCP & HTTP Gateway)  
**Runtime:** Python 3.13+ | FastAPI + Starlette SSE (`PORT=8080`) | SQLite WAL (`data/vendor_ledger.db`)  
**Memory Ceiling:** `2048MB` (OOM Watch: `1750MB`) | **Ledger Retention:** `DECISION_LEDGER_RETENTION_DAYS=2555`  
**Owner:** Principal AI Systems Architect, Lead SRE & Staff Security Engineer

---

## 1. Purpose & Telemetry Architecture (`11.1`)

This manual defines the production monitoring, alerting thresholds, and incident runbooks for **Vendor Risk Auditor** across the **Four Golden Signals** (Latency, Traffic, Errors, Saturation), **AI & Model Governance**, and **Security & Audit Integrity**.

### Code-Verified Telemetry Inventory
All instrumentation references in this manual map directly to shipped modules:

| Component | Source Module | Exported Instruments / Metrics |
|---|---|---|
| **OpenTelemetry Manager** | [`observability.py`](../src/vendor_risk_auditor/observability.py) (`ObservabilityManager`) | `TracerProvider` + `MeterProvider` (`service.name="vendor-risk-auditor"`), `trace_span()` context manager, `get_finished_spans()`, idempotent `.shutdown()`; Counters: `tprm.packets.processed`, `tprm.plans.quarantined`, `tprm.remediations.high_risk`, `tprm.ledger.integrity_failures`; Histogram: `tprm.operation.latency_ms` (`ms`). |
| **In-Memory Audit Metrics** | [`metrics.py`](../src/vendor_risk_auditor/ledger/metrics.py) (`InMemoryAuditMetrics`) | Thread-safe `record()` and `snapshot(tenant_id=...)` returning `packets_processed`, `vendors_audited`, `quarantined_onboardings`, `high_risk_remediations`. |
| **HTTP / SSE Gateway Probes** | [`server_sse.py`](../src/vendor_risk_auditor/mcp/server_sse.py) (`create_app`) | `GET /v1/health` (`/health`), `GET /v1/ready` (`/ready`), `active_sse_streams` gauge, `PayloadSizeLimitMiddleware` (`10MB`), `SensitiveQueryParamFilter` (`?apiKey=***` redaction). |
| **Configuration Ceilings** | [`config.py`](../src/vendor_risk_auditor/config.py) (`Settings`) | All 27+ runtime thresholds, TTLs, and retention ceilings loaded from environment variables / `.env`. |

> **OTLP Export Note:** `ObservabilityManager` initializes in-memory OpenTelemetry readers (`InMemorySpanExporter`, `InMemoryMetricReader`) for zero-dependency local/CI verification. In production, configure an OpenTelemetry Collector sidecar or gateway (OTLP gRPC `:4317` / HTTP `:4318`) attached to the same `service.name="vendor-risk-auditor"` resource.

---

## 2. Infrastructure & Container Health Monitoring (`11.2`)

| Signal | Probe / Source | Warning Threshold | Critical / Page Threshold | Automated / SRE Action |
|---|---|---|---|---|
| **CPU Utilization** | Container cgroup / CloudWatch ECS / Azure / GKE CPU | `> 80%` sustained for `5m` | `> 95%` sustained for `2m` | Inspect `pypdf` worker concurrency (`PDF_MAX_CONCURRENT_WORKERS=2`); scale task replicas if stateless or shed batch load. |
| **Memory Ceiling** | `GET /v1/health` (`memory_mb` via `get_process_rss_mb()`) | `> 1600MB` (`78%` of `2048MB`) | `>= 1750MB` (`85–88%` OOM watch; hard limit `2048MB`) | `check_ram_watchdog()` proactively drops active Gemini reasoning round and routes to Secondary/Tertiary engines; verify `PDF_WORKER_MAX_MEMORY_MB=512` child limits. |
| **SQLite WAL Size** | `data/vendor_ledger.db-wal` (`DB_PATH`) | `> 35MB` | `> 50MB` (`WAL_CHECKPOINT_MAX_MB=50`) | Execute `PRAGMA wal_checkpoint(TRUNCATE);` (`wal_checkpoint_truncate()`); check for long-running read transactions blocking WAL reset. |
| **JSONL Audit Disk** | `audit_logs/audit-YYYY-MM-DD.jsonl` (`AUDIT_LOG_DIR`) | `> 400MB` or file age `> 25d` | `> 500MB` (`AUDIT_LOG_MAX_SIZE_MB=500`) or file age `> 30d` (`AUDIT_LOG_MAX_RETENTION_DAYS=30`) | Verify `AUDIT_LOG_MAX_FILE_MB=50` daily rotation and automated retention pruning. **Do not** prune SQLite `decision_ledger` (`DECISION_LEDGER_RETENTION_DAYS=2555`). |
| **Liveness Probe** | `GET /v1/health` (alias `/health`) | Non-200 or latency `> 500ms` | 3 consecutive failures / container restart loop | Restart container; inspect startup fail-closed secret checks (`MCP_API_KEY`, `PLAN_SIGNING_SECRET`, `VENDOR_RISK_AUDITOR_WEBHOOK_SECRET` when `ENVIRONMENT=production`). |
| **Readiness Probe** | `GET /v1/ready` (alias `/ready`) | `active_sse_streams` near limit | HTTP `503` (`status="draining"`, `db_connected=false`) | Remove instance from load-balancer target group during `SIGTERM`/`SIGINT` drain; confirm `PRAGMA wal_checkpoint(TRUNCATE);` completes on exit. |

---

## 3. API & MCP Transport Telemetry (`11.3`)

| Signal | Endpoint / Transport | Target / SLO | Alert Trigger | Runbook Action |
|---|---|---|---|---|
| **Request Latency** | `tprm.operation.latency_ms` (`p50`, `p95`, `p99`) | `< 500ms` (Heuristics), `< 3500ms` (Gemini) | `p99 > 500ms` (rules) or `> 3500ms` (AI) over `5m` | Check Gemini `429`/`503` backoff delays, SQLite `FILELOCK_TIMEOUT_SEC=10.0` contention, and `asyncio.to_thread()` queue depth. |
| **Throughput & Streams** | RPS on `/v1/messages` + `active_sse_streams` on `/v1/sse` | Baseline RPS | Sudden `10x` traffic surge or SSE stream spike | Enforce upstream WAF/rate limiting; verify `once=true` short-lived SSE clients disconnect cleanly. |
| **HTTP Error Budget** | HTTP `4xx` / `5xx` across `/v1/*` | `< 0.1%` error rate | `> 0.1%` over `5m` rolling window | Inspect structured JSON logs; verify `503` is not caused by `LEDGER_INTEGRITY_VIOLATION` or shutdown drain. |
| **Payload Ceiling** | `PayloadSizeLimitMiddleware` & `stdio` frame reader | `<= 10MB` (`MAX_PAYLOAD_SIZE_BYTES=10485760`) | Any spike in HTTP `413` / JSON-RPC `-32600` | Identify oversized PDF or telemetry batch caller; enforce client-side chunking (`< 4,000` tokens/50-resource batch). |
| **Auth Failure Spike** | `MCP_API_KEY` & `X-Principal-Key` (`401` / `-32001`) | `< 5` failures/min | `> 5` HTTP `401` failures/min | Investigate potential brute-force or revoked principal replay; confirm `SensitiveQueryParamFilter` redacts `?apiKey=***` in `uvicorn.access`. |
| **HITL Resume CAS** | `POST /v1/plans/{plan_id}/resume` | `< 500ms` `p99` | Any `409 CAS_CONFLICT`, `409 POLICY_INVALIDATED`, `410 EXPIRED`, or `503 LEDGER_INTEGRITY_VIOLATION` | `409 CAS_CONFLICT`: verify duplicate reviewer click vs. replay attempt; `409 POLICY_INVALIDATED`: expected after `config/tprm_catalog.json` update; `410 EXPIRED`: re-issue plan (`<= 300s` TTL). |

---

## 4. AI & Model Governance Telemetry (`11.4`)

| Governance Control | Configuration / Metric | Alert Trigger | Mitigation / Runbook |
|---|---|---|---|
| **Gemini Token & Budget Caps** | `GEMINI_MODEL_NAME` (`gemini-3.8-flash-high`), `MAX_OUTPUT_TOKENS=8192`, `GEMINI_THINKING_BUDGET=2048`, `MAX_SESSION_TOKEN_BUDGET=500000`, `DAILY_API_COST_LIMIT_USD=10.00` | Output approaching `8192` tokens/req or `CostCircuitBreaker` trip | Circuit breaker automatically halts Gemini calls and routes to Tertiary Deterministic Heuristics (100% offline uptime); audit prompt compaction (`< 4,000` tokens/batch). |
| **`responseSchema` Validation** | `clean_gemini_schema()`, `validate_gemini_schema_structure()`, `preflight_response_schema()` | Validation/preflight failure rate `> 0.5%` | Inspect `ALLOWED_GEMINI_FIELDS` and `anyOf` nullable collapse; verify `execution_payload` remains excluded from LLM `responseSchema`. |
| **Rate Limits & Cascade** | Gemini HTTP `429`/`503` retries (3 attempts, exponential backoff + jitter) & fallback to OpenRouter (`openrouter/qwen-2.5-coder-32b-instruct`) / Tertiary Heuristics | Fallback cascade rate `> 2.0%` | Check upstream Gemini quota/status; verify `OpenRouterFallbackClient` `<think>` stripping and Tertiary Heuristic parity. |
| **Quarantine & Catalog Health** | `tprm.plans.quarantined`, `tprm.remediations.high_risk` (`Risk >= 4`), `CatalogNotFoundError` | Any `CatalogNotFoundError` or `INVALID_ACTION_ENUM_TYPE` spike | `CatalogNotFoundError` routes automatically to Tertiary fallback—restore/verify `config/tprm_catalog.json` (`CATALOG_PATH`) immediately. |
| **PDF Worker Isolation (`ADV-006`)** | `HOSTILE_OR_MALFORMED_DOCUMENT` (`PDF_WORKER_MAX_MEMORY_MB=512`, `PDF_MAX_CONCURRENT_WORKERS=2`, `PDF_PARSE_TIMEOUT_SEC=30`, `PDF_MAX_PAGES=500`, `PDF_MAX_EXTRACTED_CHARS=2000000`) | Repeated timeouts, OOM kills, or `/JavaScript`/`/Launch`/`/EmbeddedFiles`/`/XFA` rejections | Quarantine document; escalate hostile PDFs to SecOps; never bypass isolated `spawn` worker. |
| **RAG Grounding & FTS5** | `UNGROUNDED_CITATION` quarantine rate (`k=60` RRF, NFKC `len >= 12` span + negation window) & `sanitize_fts5_query` triggers | `UNGROUNDED_CITATION > 5%` or sudden spike in FTS5 operator stripping | Verify `rag_chunks_fts` index population and chunk NFKC normalization at ingestion; inspect query inputs for malformed `NEAR`/`AND`/`OR` operators. |
| **HITL Separation of Duties** | `SOD_OR_PRINCIPAL_MISMATCH` (`403`) & missing `reviewer` role (`403`) on `/v1/plans/{plan_id}/resume` | Any repeated `403` from internal principal | Audit principal roles in `api_principals`; verify requester and reviewer are distinct principals. |
| **Semantic Cache Hit / Bypass** | `SemanticCacheStore` (`SEMANTIC_CACHE_TTL_SEC=3600`, `SEMANTIC_CACHE_SIMILARITY_THRESHOLD=0.96`, `SEMANTIC_CACHE_MAX_ENTRIES=1000`, `SEMANTIC_CACHE_GLOBAL_MAX_ENTRIES=5000`) | Sudden drop in hit rate or unexpected bypass surge | Confirm `Risk >= 3` mutations always bypass cache; check `policy_version_hash` invalidation after catalog updates and non-zero L2 vector norm guards. |

---

## 5. Security & Audit Integrity Telemetry (`11.5`)

### Critical Integrity & Injection Signals
1. **HMAC-SHA256 & Ledger Chain Integrity (`ADV-008`):**
   - `tprm.ledger.integrity_failures` (`record_ledger_integrity_failure(reason=...)`) and `LEDGER_INTEGRITY_VIOLATION` (`503` on `/v1/plans/{plan_id}/resume`, fail-closed block on all new `Risk >= 3` approvals).
   - `verify_plan_signature()` canonical JSON HMAC-SHA256 failures or `/v1/a2a/tasks` signature/anti-replay (`<= 300s`) failures.
   - **Policy:** Alert **immediately (Sev-1 PagerDuty)** on any single failure as a potential tampering or secret-mismatch incident. Verify daily `CHAIN_HEAD_ANCHOR` entries in `audit-YYYY-MM-DD.jsonl`.
2. **Prompt-Injection & Active-Content Triggers:**
   - `PROMPT_INJECTION_DETECTED` quarantines (`<untrusted_telemetry_data>`, `<system>`, `<instructions>` delimiter stripping/escaping), `MemoryService` write-time sanitization (`LONG_TERM_MEMORY_TTL_DAYS=90`), and `HOSTILE_OR_MALFORMED_DOCUMENT` active PDF rejections.
   - **Policy:** Alert **Sev-2 Slack** on single events; escalate to **Sev-1 PagerDuty** if `>= 3` triggers occur for the same `tenant_id` within `5m`.

### Alert Routing & Escalation Matrix

| Severity | Destination | Trigger Conditions | Response SLA |
|---|---|---|---|
| **Sev-1 (Page)** | **PagerDuty Webhook** (`VENDOR_RISK_AUDITOR_WEBHOOK_SECRET`) + **CloudWatch Alarm** | Any `tprm.ledger.integrity_failures > 0`, any HMAC-SHA256 verification failure, `memory_mb >= 1750MB`, `HTTP 5xx > 0.1%` (`5m`), `/v1/health` down `> 1m`, `CatalogNotFoundError` | Acknowledge `< 5m` |
| **Sev-2 (Warn)** | **Slack (`#secops-tprm-alerts`)** + **OTLP Collector** (`4317`/`4318`) | `CPU > 80%`, `vendor_ledger.db-wal > 50MB`, `audit_logs/ > 500MB` or `> 30d`, `HTTP 401 > 5/min`, `responseSchema > 0.5%`, fallback cascade `> 2.0%`, `PROMPT_INJECTION_DETECTED` | Triage `< 30m` |
| **Sev-3 (Info)** | **OTLP Collector** + **CloudWatch Logs Insights** | `HTTP 413` single breach, `409 CAS_CONFLICT`, `410 EXPIRED`, `Risk >= 3` semantic cache bypass | Review in daily SRE digest |

---

## 6. Related Runbooks & References
- Deployment & IAM/Secret Rotation: [`Cloud_Deployment_Guide.md`](Cloud_Deployment_Guide.md)
- Ephemeral vs. Persistent Ledger Operations: [`EPHEMERAL_LEDGER_GUIDE.md`](EPHEMERAL_LEDGER_GUIDE.md)
- Manual API & CLI Verification: [`MANUAL_TESTING_GUIDE.md`](MANUAL_TESTING_GUIDE.md)
- Production Readiness Sign-Off: [`Blueprint_Production_Readiness_Report.md`](../Blueprint_Production_Readiness_Report.md)
- Master Architecture & Constitutional Invariants: [`README.md`](../README.md) | [`GEMINI.md`](../GEMINI.md)
