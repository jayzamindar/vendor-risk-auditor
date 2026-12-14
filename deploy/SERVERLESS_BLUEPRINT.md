# Serverless Container Blueprint (`vendor-risk-auditor`)

This blueprint defines zero-server, pay-per-request container execution for **Vendor Risk Auditor** across **AWS ECS Fargate**, **Azure Container Apps**, and **Google Cloud Run** using [`deploy/Dockerfile.serverless`](file:///c:/WWORKING_folder/ProjectFolders/vendor-risk-auditor/deploy/Dockerfile.serverless).

## 1. Non-Negotiable Runtime & CIS Hardening Profile

| Control | Value | Purpose |
| :--- | :--- | :--- |
| Container User | `10001:10001` (`sentinel`) | Non-root execution (CIS Docker Benchmark) |
| Root Filesystem | `readOnlyRootFilesystem: true` | Immutable code/config layer; `/tmp` mounted `noexec,nosuid,size=64m` |
| Capabilities | `cap_drop: ["ALL"]`, `allowPrivilegeEscalation: false` | Zero Linux privilege escalation |
| Memory Ceiling | `2048MB` (`2048Mi` / `2Gi`) | Protects `pypdf` isolated worker (`512MB` x `2`) + LLM reasoning buffers |
| Health / Ready Probes | `GET /v1/health` (liveness), `GET /v1/ready` (readiness) | Zero-auth probe endpoints on `${PORT:-8080}` |
| Fail-Closed Auth | `ENVIRONMENT=production`, `REQUIRE_AUTH=true` | Rejects startup if `MCP_API_KEY`, `PLAN_SIGNING_SECRET`, or `VENDOR_RISK_AUDITOR_WEBHOOK_SECRET` are missing or placeholder-prefixed |
| Ledger Retention | `DECISION_LEDGER_RETENTION_DAYS=2555` | 7-year immutable hash-chained audit retention |
| Encoding | `PYTHONIOENCODING=utf-8` | Cross-platform UTF-8 I/O invariant |

## 2. Serverless Provider Matrix

| Provider | Manifest | Scale-to-Zero | Secret Store | Persistent Ledger Volume |
| :--- | :--- | :--- | :--- | :--- |
| **AWS ECS Fargate** | [`deploy/aws-ecs-task-definition.json`](file:///c:/WWORKING_folder/ProjectFolders/vendor-risk-auditor/deploy/aws-ecs-task-definition.json) | Service Auto Scaling (`minCapacity=0` or `1`) | AWS Secrets Manager (`secrets[].valueFrom`) | Amazon EFS (`transitEncryption: ENABLED`) |
| **Azure Container Apps** | [`deploy/azure-container-app.yaml`](file:///c:/WWORKING_folder/ProjectFolders/vendor-risk-auditor/deploy/azure-container-app.yaml) | `minReplicas: 0`, `maxReplicas: 1` | Azure Key Vault (`keyVaultUrl` + System Managed Identity) | Azure Files (`AzureFile`) |
| **Google Cloud Run** | [`deploy/gcp-cloud-run.yaml`](file:///c:/WWORKING_folder/ProjectFolders/vendor-risk-auditor/deploy/gcp-cloud-run.yaml) | `minScale: "0"`, `maxScale: "1"` | GCP Secret Manager (`secretKeyRef`) | Cloud Storage FUSE (`gcsfuse.run.googleapis.com`) or Filestore PVC |

## 3. Cold-Start & Graceful Shutdown Lifecycle

1. **Cold Start (`< 2s` target):** `Dockerfile.serverless` pre-compiles `.pyc` bytecode in `/opt/venv` during image build so Python 3.13 imports `FastAPI`, `Pydantic`, and `vendor_risk_auditor` without runtime compilation overhead.
2. **Concurrency & Single-Writer Guard:** `maxReplicas: 1` / `maxScale: "1"` with `containerConcurrency: 20` keeps `SQLite WAL` single-writer semantics deterministic while serving concurrent async requests via `uvicorn` + `asyncio.to_thread()`.
3. **Graceful `SIGTERM` Drain (`--timeout-graceful-shutdown 15`):** Before the serverless orchestrator reclaims an idle container, `server_sse.py` lifespan shutdown runs `PRAGMA wal_checkpoint(TRUNCATE)` and `observability.shutdown()` so zero WAL frames or telemetry spans are lost. See [`docs/EPHEMERAL_LEDGER_GUIDE.md`](../docs/EPHEMERAL_LEDGER_GUIDE.md) and [`docs/Cloud_Deployment_Guide.md`](../docs/Cloud_Deployment_Guide.md#7-step-by-step-github-ui-deployment-live-production-upgrade--1-click-rollback-runbook) for step-by-step GitHub UI deployment, live upgrade, and 1-click rollback procedures.
