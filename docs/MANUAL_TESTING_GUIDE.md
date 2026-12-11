# Manual Testing & Live Data Demo Runbook

This runbook provides copy-pasteable verification commands for **Vendor Risk Auditor (`vendor-risk-auditor`)** across both **Windows PowerShell** and **POSIX Bash**. Every command, CLI flag, JSON payload field, and HTTP route is grounded directly in `src/vendor_risk_auditor/`.

> **CI-Safe Secret Placeholders:** Development examples use `local-demo-key` and `local-demo-secret`. Production-mode examples use synthetic 32-character placeholders (`local-demo-secret-32-chars-minimum-0000 # pragma: allowlist secret`) so secret-length validators pass without tripping automated secret scanners.

---

## 1. Local CLI Dry-Run & Live Audit

### 1.1 Clean Happy-Path Fixture (`APPROVE_VENDOR_STANDARD`, Risk 1)

Create `clean_vendor.json` with a compliant vendor packet:

```json
{
  "vendor_id": "vendor_acme_cloud",
  "tenant_id": "tenant_alpha",
  "requester_id": "analyst_01",
  "data_classifications": ["INTERNAL"],
  "encryption_at_rest": "AES-256",
  "encryption_in_transit": "TLS 1.3",
  "soc2_age_days": 60,
  "audit_opinion": "UNQUALIFIED",
  "hipaa_baa_signed": false,
  "gdpr_scc_signed": false,
  "cross_border_transfer": false,
  "raw_text": "Vendor maintains SOC2 Type II controls with AES-256 at rest and TLS 1.3 in transit.",
  "source_format": "json"
}
```

**Windows PowerShell:**
```powershell
$env:PLAN_SIGNING_SECRET = "local-demo-secret-32-chars-minimum-0000" # pragma: allowlist secret
$env:VENDOR_RISK_AUDITOR_WEBHOOK_SECRET = "local-demo-secret-32-chars-minimum-0000" # pragma: allowlist secret
.venv\Scripts\vendor-risk-auditor.exe audit .\clean_vendor.json --dry-run
```

**POSIX Bash:**
```bash
export PLAN_SIGNING_SECRET="local-demo-secret-32-chars-minimum-0000" # pragma: allowlist secret
export VENDOR_RISK_AUDITOR_WEBHOOK_SECRET="local-demo-secret-32-chars-minimum-0000" # pragma: allowlist secret
.venv/bin/vendor-risk-auditor audit ./clean_vendor.json --dry-run
```

**Expected Response Summary:**
- `action_type`: `"APPROVE_VENDOR_STANDARD"`
- `risk_score`: `1`
- `quarantined`: `false`
- `dry_run`: `true`
- Non-empty `plan_digest` and HMAC-SHA256 `plan_signature`.

---

## 2. Domain Policy / Math Rejection Payload (Deterministic Safety Floor)

Submit a `PHI` / `PII` vendor packet lacking `AES-256` encryption and with an expired SOC2 attestation (`> 365` days, no bridge letter) to verify deterministic Risk >= 4 quarantine:

```json
{
  "vendor_id": "vendor_risky_health",
  "tenant_id": "tenant_alpha",
  "requester_id": "analyst_01",
  "data_classifications": ["PHI", "PII"],
  "encryption_at_rest": "NONE",
  "encryption_in_transit": "TLS 1.0",
  "soc2_age_days": 420,
  "audit_opinion": "QUALIFIED",
  "hipaa_baa_signed": false,
  "gdpr_scc_signed": false,
  "cross_border_transfer": true,
  "raw_text": "Vendor handles PHI without AES-256 and has a qualified SOC2 report older than 365 days.",
  "source_format": "json"
}
```

**Windows PowerShell:**
```powershell
.venv\Scripts\vendor-risk-auditor.exe audit .\risky_vendor.json
```

**POSIX Bash:**
```bash
.venv/bin/vendor-risk-auditor audit ./risky_vendor.json
```

**Expected Response Summary:**
- `action_type`: `"QUARANTINE_VENDOR_ONBOARDING"`
- `risk_score`: `4` (or `5` if critical CVEs / injection present)
- `requires_hitl`: `true`
- Persisted to SQLite WAL ledger (`data/vendor_ledger.db`) and daily JSONL (`audit_logs/audit-YYYY-MM-DD.jsonl`).

---

## 3. End-to-End Live Pipeline Walkthrough (Start Service -> MCP Audit -> Verify Ledger)

### 3.1 Start the MCP SSE Server

**Windows PowerShell:**
```powershell
$env:ENVIRONMENT = "development"
$env:REQUIRE_AUTH = "true"
$env:MCP_API_KEY = "local-demo-key"
$env:PLAN_SIGNING_SECRET = "local-demo-secret-32-chars-minimum-0000" # pragma: allowlist secret
$env:VENDOR_RISK_AUDITOR_WEBHOOK_SECRET = "local-demo-secret-32-chars-minimum-0000" # pragma: allowlist secret
.venv\Scripts\vendor-risk-auditor.exe serve --transport sse
```

**POSIX Bash:**
```bash
export ENVIRONMENT="development"
export REQUIRE_AUTH="true"
export MCP_API_KEY="local-demo-key"
export PLAN_SIGNING_SECRET="local-demo-secret-32-chars-minimum-0000" # pragma: allowlist secret
export VENDOR_RISK_AUDITOR_WEBHOOK_SECRET="local-demo-secret-32-chars-minimum-0000" # pragma: allowlist secret
.venv/bin/vendor-risk-auditor serve --transport sse
```

### 3.2 Execute JSON-RPC `initialize` and `tools/call` over `/v1/messages`

**Windows PowerShell:**
```powershell
$headers = @{
  "Authorization" = "Bearer local-demo-key"
  "Content-Type"  = "application/json"
}
$initBody = '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}'
Invoke-RestMethod -Uri "http://127.0.0.1:8080/v1/messages" -Method Post -Headers $headers -Body $initBody
```

**POSIX Bash:**
```bash
curl -sS -X POST "http://127.0.0.1:8080/v1/messages" \
  -H "Authorization: Bearer local-demo-key" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}'
```

### 3.3 Verify SQLite WAL & JSONL Persistence

**Windows PowerShell:**
```powershell
.venv\Scripts\python.exe -c "import sqlite3; c=sqlite3.connect('data/vendor_ledger.db'); print(c.execute('PRAGMA journal_mode;').fetchone(), c.execute('SELECT COUNT(*) FROM decision_ledger').fetchone())"
```

**POSIX Bash:**
```bash
.venv/bin/python -c "import sqlite3; c=sqlite3.connect('data/vendor_ledger.db'); print(c.execute('PRAGMA journal_mode;').fetchone(), c.execute('SELECT COUNT(*) FROM decision_ledger').fetchone())"
```

---

## 4. Security & Transport Boundary Probes

### 4.1 Health & Readiness Probes (`HTTP 200`)

**Windows PowerShell:**
```powershell
Invoke-WebRequest -Uri "http://127.0.0.1:8080/health" -UseBasicParsing | Select-Object StatusCode, Content
Invoke-WebRequest -Uri "http://127.0.0.1:8080/ready" -UseBasicParsing | Select-Object StatusCode, Content
```

**POSIX Bash:**
```bash
curl -i -sS http://127.0.0.1:8080/health
curl -i -sS http://127.0.0.1:8080/ready
```

### 4.2 Missing / Invalid API Key (`HTTP 401`)

**Windows PowerShell:**
```powershell
try {
  Invoke-WebRequest -Uri "http://127.0.0.1:8080/v1/messages" -Method Post -ContentType "application/json" -Body '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
} catch {
  $_.Exception.Response.StatusCode.Value__
}
```

**POSIX Bash:**
```bash
curl -sS -o /dev/null -w "%{http_code}\n" -X POST "http://127.0.0.1:8080/v1/messages" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```
Expected: `401`

### 4.3 Oversized Payload > 10MB (`HTTP 413`)

**Windows PowerShell:**
```powershell
$bigBody = '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"pad":"' + ('A' * 10486000) + '"}}'
try {
  Invoke-WebRequest -Uri "http://127.0.0.1:8080/v1/messages" -Method Post -Headers @{"Authorization"="Bearer local-demo-key";"Content-Type"="application/json"} -Body $bigBody
} catch {
  $_.Exception.Response.StatusCode.Value__
}
```

**POSIX Bash:**
```bash
python3 -c 'import sys; sys.stdout.write("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{\"pad\":\"" + "A"*10486000 + "\"}}")' | \
  curl -sS -o /dev/null -w "%{http_code}\n" -X POST "http://127.0.0.1:8080/v1/messages" \
    -H "Authorization: Bearer local-demo-key" \
    -H "Content-Type: application/json" \
    --data-binary @-
```
Expected: `413`

> **SecOps Advisory — Query Parameter API Key Plaintext Exposure (`?apiKey=...`):**
> Although `SensitiveQueryParamFilter` masks `apiKey=***` in `uvicorn.access` logs, upstream reverse proxies, load balancers, CDNs, and browser histories often record full URLs in plaintext. Always prefer `Authorization: Bearer <key>` or `X-API-Key: <key>` headers in production and automated integrations, reserving `?apiKey=` strictly for constrained SSE clients that cannot set custom headers.

### 4.4 `stdio` JSON-RPC 2.0 Probe

**Windows PowerShell:**
```powershell
'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}' | .venv\Scripts\vendor-risk-auditor.exe serve --transport stdio
```

**POSIX Bash:**
```bash
printf '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}\n' | .venv/bin/vendor-risk-auditor serve --transport stdio
```
Expected: Single-line JSON-RPC 2.0 response with `"protocolVersion":"2024-11-05"`.

---

## 5. Hardened Container Verification (`docker-compose.yml`)

**Windows PowerShell & POSIX Bash:**
```bash
docker compose up -d --build
curl -sS http://127.0.0.1:8080/health
docker compose down
```
Expected: `{"status":"ok"}` (`HTTP 200`) running under UID `10001:10001` with `read_only: true`, `cap_drop: ["ALL"]`, and `no-new-privileges:true`.
