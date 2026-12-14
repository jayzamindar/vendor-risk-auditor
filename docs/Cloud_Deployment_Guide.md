# Cloud Deployment Guide (`vendor-risk-auditor`)

> **Target Standard:** Standard Enterprise Cloud (AWS ECS Fargate, Azure Container Apps, Kubernetes) with CIS Docker Benchmark Hardening (`10001:10001`), `2048MB` Memory Ceiling, and Fail-Closed Cryptographic Governance.

---

## 1. Deployment Architecture & Runtime Profile

`vendor-risk-auditor` is packaged as a Python 3.13+ FastAPI + Starlette SSE + MCP server (`vendor_risk_auditor.mcp.server_sse:create_app`) and CLI (`vendor-risk-auditor`). Production deployments enforce a strict non-root, read-only container posture:

| Control | Production Value | Verified Source |
| :--- | :--- | :--- |
| Base Runtime | `python:3.13-slim` (multi-stage build) | [`Dockerfile`](../Dockerfile), [`deploy/Dockerfile.serverless`](../deploy/Dockerfile.serverless) |
| Non-Root UID/GID | `10001:10001` (`sentinel:sentinel`) | [`Dockerfile`](../Dockerfile), [`docker-compose.prod.yml`](../docker-compose.prod.yml) |
| Root Filesystem | `readOnlyRootFilesystem: true` (`/tmp` `noexec,nosuid,size=64m`) | [`docker-compose.prod.yml`](../docker-compose.prod.yml), [`deploy/SERVERLESS_BLUEPRINT.md`](../deploy/SERVERLESS_BLUEPRINT.md) |
| Linux Capabilities | `cap_drop: ["ALL"]`, `allowPrivilegeEscalation: false` | [`deploy/aws-ecs-task-definition.json`](../deploy/aws-ecs-task-definition.json), [`deploy/azure-container-app.yaml`](../deploy/azure-container-app.yaml) |
| Memory Ceiling | `2048MB` (`2048Mi` / `2Gi`; `1750MB` RAM watchdog) | [`GEMINI.md`](../GEMINI.md), [`docker-compose.prod.yml`](../docker-compose.prod.yml) |
| Isolated PDF Worker | `512MB` `RLIMIT_DATA` + physical RSS, max `2` workers, `30s` timeout (`os.killpg`), `500` pages, `2M` chars | [`.env.example`](../.env.example), [`PROJECT_MAP.md`](../PROJECT_MAP.md) |
| Incoming Body Cap | `10MB` (`MAX_PAYLOAD_SIZE_BYTES=10485760`, HTTP `413` / `-32600`) | [`deploy/aws-ecs-task-definition.json`](../deploy/aws-ecs-task-definition.json), [`GEMINI.md`](../GEMINI.md) |
| Probes | `GET /v1/health` (liveness), `GET /v1/ready` (readiness) on port `8080` | [`deploy/azure-container-app.yaml`](../deploy/azure-container-app.yaml) |
| Audit Retention | `DECISION_LEDGER_RETENTION_DAYS=2555` (7-year SQLite WAL) + `30d`/`500MB` JSONL | [`.env.example`](../.env.example), [`GEMINI.md`](../GEMINI.md) |
| Graceful Shutdown | `SIGTERM` / `SIGINT` -> `PRAGMA wal_checkpoint(TRUNCATE);` + OTel `.shutdown()` | [`deploy/SERVERLESS_BLUEPRINT.md`](../deploy/SERVERLESS_BLUEPRINT.md) |

### Single-Writer SQLite WAL Topology
`AuditLedgerStore` uses SQLite in WAL mode (`PRAGMA journal_mode=WAL;`) with per-operation `filelock.FileLock` on writes and lock-free MVCC reads. Because SQLite WAL shared-memory (`-shm`) requires single-host POSIX file locking:
- Run **exactly 1 active replica** (`maxReplicas: 1`, `replicas: 1` with `strategy.type: Recreate` in Kubernetes) per persistent ledger volume (`/app/data` and `/app/audit_logs`).
- Handle concurrent HTTP/SSE traffic vertically inside that single container (`--workers 1`, `asyncio.to_thread()` offloading, `containerConcurrency: 20`).
- See [`docs/EPHEMERAL_LEDGER_GUIDE.md`](./EPHEMERAL_LEDGER_GUIDE.md) for backup, snapshot, and ephemeral storage safeguards.

---

## 2. IAM Least-Privilege Policies

### 2.1 AWS ECS Fargate (`ecsTaskExecutionRole` & `vendorRiskAuditorTaskRole`)
The task definition [`deploy/aws-ecs-task-definition.json`](../deploy/aws-ecs-task-definition.json) separates image/secret bootstrap (`executionRoleArn`) from runtime permissions (`taskRoleArn`):

1. **Execution Role (`ecsTaskExecutionRole`):** Grant only ECR pull, CloudWatch Logs stream creation, and `secretsmanager:GetSecretValue` scoped to the exact 5 secret ARNs under `vendor-risk-auditor/*`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadVendorRiskAuditorSecretsOnly",
      "Effect": "Allow",
      "Action": [
        "secretsmanager:GetSecretValue"
      ],
      "Resource": [
        "arn:aws:secretsmanager:<AWS_REGION>:<ACCOUNT_ID>:secret:vendor-risk-auditor/mcp-api-key-*",
        "arn:aws:secretsmanager:<AWS_REGION>:<ACCOUNT_ID>:secret:vendor-risk-auditor/plan-signing-secret-*",
        "arn:aws:secretsmanager:<AWS_REGION>:<ACCOUNT_ID>:secret:vendor-risk-auditor/webhook-secret-*",
        "arn:aws:secretsmanager:<AWS_REGION>:<ACCOUNT_ID>:secret:vendor-risk-auditor/gemini-api-key-*",
        "arn:aws:secretsmanager:<AWS_REGION>:<ACCOUNT_ID>:secret:vendor-risk-auditor/openrouter-api-key-*"
      ]
    }
  ]
}
```

2. **Task Role (`vendorRiskAuditorTaskRole`):** Deny wildcard actions (`"*"`). Grant only EFS client mount/write on the dedicated `/vendor-risk-auditor` access point with `elasticfilesystem:ClientMount` and `elasticfilesystem:ClientWrite` conditioned on `aws:SecureTransport: true`.

### 2.2 Azure Container Apps (System-Assigned Managed Identity)
[`deploy/azure-container-app.yaml`](../deploy/azure-container-app.yaml) enables `identity.type: SystemAssigned` and binds each secret via `keyVaultUrl` + `identity: system`:
- Assign the **Key Vault Secrets User** (`4633458b-17de-408a-b874-0445c86b69e6`) RBAC role to the Container App's principal ID, scoped strictly to the target Key Vault.
- Do **not** grant `Key Vault Administrator` or `Secrets Officer` to the runtime identity.

### 2.3 Kubernetes RBAC & Pod Identity
For EKS/AKS/GKE deployments:
- Set `automountServiceAccountToken: false` on the `vendor-risk-auditor` PodSpec because the application does not call the Kubernetes API.
- Bind cloud secret stores (AWS IRSA / Azure Workload Identity / GCP Workload Identity) to a dedicated `ServiceAccount` with read-only access to the 5 runtime secrets.

---

## 3. Secrets Management & Rotation

When `ENVIRONMENT=production` and `REQUIRE_AUTH=true`, [`src/vendor_risk_auditor/config.py`](../src/vendor_risk_auditor/config.py) fails closed at startup if any required secret is unset, empty, or starts with a placeholder prefix (`replace-with-`, `changeme`, `default`, `insecure`).

| Secret Env Var | Purpose | Cloud Secret Name Convention |
| :--- | :--- | :--- |
| `MCP_API_KEY` | Transport authentication (`Bearer`, `X-API-Key`, `?apiKey=`) | `vendor-risk-auditor/mcp-api-key` |
| `PLAN_SIGNING_SECRET` | HMAC-SHA256 for `AuditPlan`, `hitl_checkpoints`, `decision_ledger` | `vendor-risk-auditor/plan-signing-secret` |
| `VENDOR_RISK_AUDITOR_WEBHOOK_SECRET` | Outbound/inbound webhook & A2A HMAC-SHA256 verification | `vendor-risk-auditor/webhook-secret` |
| `GEMINI_API_KEY` | Primary Google Gemini 3.8 Flash High API credential | `vendor-risk-auditor/gemini-api-key` |
| `OPENROUTER_API_KEY` | Secondary OpenRouter Qwen 2.5 Coder 32B fallback credential | `vendor-risk-auditor/openrouter-api-key` |

### Secret Rotation Protocol
1. **API & Webhook Keys (`MCP_API_KEY`, `VENDOR_RISK_AUDITOR_WEBHOOK_SECRET`, LLM keys):** Update the secret version in AWS Secrets Manager / Azure Key Vault / GCP Secret Manager and trigger a rolling single-replica replacement.
2. **`PLAN_SIGNING_SECRET` (Zero-Downtime Dual-Key Rotation):** Set `PLAN_SIGNING_SECRET_PREVIOUS` to the retiring key alongside the new `PLAN_SIGNING_SECRET` during a `>= 300s` (max `24h`) rotation window (`PLAN_SIGNING_ROTATION_MAX_AGE_HOURS=24`), run `vendor-risk-auditor check-env`, and deploy. `decision_ledger` rows store `hmac_key_id` + unkeyed `entry_hash` so retiring `PLAN_SIGNING_SECRET_PREVIOUS` never triggers `LEDGER_INTEGRITY_VIOLATION` on historical rows.
3. **1-Click Verified Rollback:** Use `.github/workflows/release-container.yml` (`action=rollback`, `rollback_tag=vX.Y.Z`) or `./deploy/vendor-risk-auditor-deploy.sh --rollback --tag vX.Y.Z` to resolve the immutable `@sha256:` digest, verify Sigstore `cosign` OIDC attestation, and assert `/v1/health` HTTP `200`.

---

## 4. Container Build Pipelines & Multi-Cloud Deployment

### 4.1 Local / VM Production Stack (Turnkey Script)
Use [`deploy/vendor-risk-auditor-deploy.sh`](../deploy/vendor-risk-auditor-deploy.sh) with [`docker-compose.prod.yml`](../docker-compose.prod.yml):

```bash
# 1. Validate prerequisites, secrets, and Compose YAML without starting containers
./deploy/vendor-risk-auditor-deploy.sh --dry-run

# 2. Build and start the CIS-hardened production stack (10001:10001, 2048MB, /v1/health)
./deploy/vendor-risk-auditor-deploy.sh --deploy

# 3. Check container status and /v1/health
./deploy/vendor-risk-auditor-deploy.sh --status

# 4. Print cloud-specific deployment commands
./deploy/vendor-risk-auditor-deploy.sh --cloud aws
./deploy/vendor-risk-auditor-deploy.sh --cloud azure
./deploy/vendor-risk-auditor-deploy.sh --cloud gcp
```

### 4.2 AWS ECS Fargate
1. Build and push [`deploy/Dockerfile.serverless`](../deploy/Dockerfile.serverless) to Amazon ECR using an immutable SHA tag (`sha-<git_sha>`).
2. Provision an Amazon EFS filesystem with `transitEncryption: ENABLED` and access points `/vendor-risk-auditor/data` and `/vendor-risk-auditor/audit_logs` owned by UID/GID `10001:10001`.
3. Replace `<ACCOUNT_ID>`, `<AWS_REGION>`, and `<EFS_FILESYSTEM_ID>` in [`deploy/aws-ecs-task-definition.json`](../deploy/aws-ecs-task-definition.json) and register:
   ```bash
   aws ecs register-task-definition --cli-input-json file://deploy/aws-ecs-task-definition.json
   aws ecs update-service --cluster <CLUSTER> --service vendor-risk-auditor --task-definition vendor-risk-auditor --force-new-deployment
   ```

### 4.3 Azure Container Apps
1. Push the image to Azure Container Registry (`<ACR_NAME>.azurecr.io/vendor-risk-auditor:<TAG>`).
2. Provision Azure Files shares `vendor-risk-data` and `vendor-risk-audit-logs` inside the Container Apps Managed Environment.
3. Update [`deploy/azure-container-app.yaml`](../deploy/azure-container-app.yaml) and deploy:
   ```bash
   az containerapp create --resource-group <RESOURCE_GROUP> --name vendor-risk-auditor --yaml deploy/azure-container-app.yaml
   ```

### 4.4 Kubernetes (EKS / AKS / GKE) Production Deployment
For standard Kubernetes clusters, apply a `Deployment` with `replicas: 1`, `strategy.type: Recreate` (preventing concurrent SQLite WAL writers during rollouts), and CIS security context matching [`deploy/azure-container-app.yaml`](../deploy/azure-container-app.yaml):

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: vendor-risk-auditor
spec:
  replicas: 1
  strategy:
    type: Recreate
  selector:
    matchLabels:
      app: vendor-risk-auditor
  template:
    metadata:
      labels:
        app: vendor-risk-auditor
    spec:
      automountServiceAccountToken: false
      terminationGracePeriodSeconds: 20
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        runAsGroup: 10001
        fsGroup: 10001
      containers:
        - name: vendor-risk-auditor
          image: <REGISTRY>/vendor-risk-auditor:<IMMUTABLE_TAG>
          ports:
            - containerPort: 8080
          resources:
            requests:
              cpu: "500m"
              memory: "1024Mi"
            limits:
              cpu: "1000m"
              memory: "2048Mi"
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          envFrom:
            - secretRef:
                name: vendor-risk-auditor-secrets
          env:
            - name: ENVIRONMENT
              value: "production"
            - name: REQUIRE_AUTH
              value: "true"
            - name: DB_PATH
              value: "/app/data/vendor_ledger.db"
            - name: AUDIT_LOG_DIR
              value: "/app/audit_logs"
            - name: DECISION_LEDGER_RETENTION_DAYS
              value: "2555"
          livenessProbe:
            httpGet:
              path: /v1/health
              port: 8080
            initialDelaySeconds: 10
            periodSeconds: 30
          readinessProbe:
            httpGet:
              path: /v1/ready
              port: 8080
            initialDelaySeconds: 5
            periodSeconds: 10
          volumeMounts:
            - name: vendor-data
              mountPath: /app/data
            - name: vendor-audit-logs
              mountPath: /app/audit_logs
            - name: tmp-ephemeral
              mountPath: /tmp
      volumes:
        - name: vendor-data
          persistentVolumeClaim:
            claimName: vendor-risk-data-pvc
        - name: vendor-audit-logs
          persistentVolumeClaim:
            claimName: vendor-risk-audit-logs-pvc
        - name: tmp-ephemeral
          emptyDir:
            medium: Memory
            sizeLimit: 64Mi
```

---

## 5. GitHub Actions OIDC CI/CD Pipeline

The repository's existing CI gate in [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) enforces:
- Python `3.13` (blocking) and `3.14` (`continue-on-error: true` early-warning)
- `uv lock --check` + `uv sync --frozen --extra dev`
- `ruff check src/ tests/` and `ruff format --check src/ tests/`
- `mypy src/` (strict mode)
- `pytest -q --tb=short --cov=src/vendor_risk_auditor --cov-report=term:skip-covered --cov-fail-under=90`
- `uvx pip-audit --strict --skip-editable`
- PEP 639 license compliance audit & scoped secret scan

### Keyless OIDC Release Job (AWS / Azure / Kubernetes)
Extend [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) with a `needs: verify` release job that authenticates via short-lived OIDC tokens (`id-token: write`) instead of static cloud access keys:

```yaml
  release:
    needs: verify
    if: github.event_name == 'push' && github.ref == 'refs/heads/main'
    runs-on: ubuntu-latest
    permissions:
      id-token: write
      contents: read
    steps:
      - uses: actions/checkout@v4
      - name: Configure AWS Credentials via OIDC
        uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: ${{ secrets.AWS_OIDC_DEPLOY_ROLE_ARN }}
          aws-region: ${{ vars.AWS_REGION }}
      - name: Login to Amazon ECR
        id: login-ecr
        uses: aws-actions/amazon-ecr-login@v2
      - name: Build and push immutable image
        env:
          IMAGE_TAG: sha-${{ github.sha }}
        run: |
          docker build -f deploy/Dockerfile.serverless -t "${{ steps.login-ecr.outputs.registry }}/vendor-risk-auditor:${IMAGE_TAG}" .
          docker push "${{ steps.login-ecr.outputs.registry }}/vendor-risk-auditor:${IMAGE_TAG}"
```

For Azure OIDC, substitute `azure/login@v2` (`client-id`, `tenant-id`, `subscription-id` with Federated Identity Credential) and `az acr login`.

---

## 6. Rollback & Incident Runbooks

### 6.1 Docker Compose Rollback
```bash
# Stop the degraded stack cleanly (triggers SIGTERM -> WAL TRUNCATE checkpoint)
./deploy/vendor-risk-auditor-deploy.sh --down
# Check out previous release tag and redeploy
git checkout <PREVIOUS_RELEASE_TAG>
./deploy/vendor-risk-auditor-deploy.sh --deploy
```

### 6.2 AWS ECS Fargate Rollback
```bash
# Identify last known-good revision
aws ecs list-task-definitions --family-prefix vendor-risk-auditor --sort DESC --max-items 5
# Roll back service to revision N-1
aws ecs update-service --cluster <CLUSTER> --service vendor-risk-auditor --task-definition vendor-risk-auditor:<PREVIOUS_REV> --force-new-deployment
```

### 6.3 Azure Container Apps Rollback
```bash
az containerapp revision list --name vendor-risk-auditor --resource-group <RESOURCE_GROUP> -o table
az containerapp revision activate --name vendor-risk-auditor --resource-group <RESOURCE_GROUP> --revision <PREVIOUS_REVISION>
```

### 6.4 Kubernetes Rollback
```bash
kubectl rollout undo deployment/vendor-risk-auditor
kubectl rollout status deployment/vendor-risk-auditor --timeout=60s
```

### 6.5 Ledger Integrity & WAL Recovery Runbook
If `/v1/ready` reports degraded or `LEDGER_INTEGRITY_VIOLATION` is logged:
1. **Do not delete** `data/vendor_ledger.db` or `audit_logs/audit-YYYY-MM-DD.jsonl`.
2. Inspect the latest `CHAIN_HEAD_ANCHOR` entry in `audit_logs/audit-YYYY-MM-DD.jsonl` and compare `seq` / `entry_hash` against `decision_ledger` in SQLite.
3. Because `decision_ledger` enforces `BEFORE UPDATE` / `BEFORE DELETE` `RAISE(ABORT)` triggers, a chain break indicates either a corrupted storage volume or an unapproved `PLAN_SIGNING_SECRET` mismatch; restore the last verified EFS/AzureFile/PVC snapshot and confirm `PLAN_SIGNING_SECRET` matches the deployment that sealed the ledger.
4. For manual CLI smoke verification inside a maintenance shell:
   ```bash
   vendor-risk-auditor audit --dry-run
   ```
