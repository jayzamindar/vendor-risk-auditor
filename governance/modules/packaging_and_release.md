# Tier-2 Module: Packaging Security, Supply-Chain CI/CD & Rollback (`packaging_and_release.md`)

> **Loaded on Demand For:** Phases `1.2`, `7.2`, `7.4`, `8.1`, `8.4`, and `10.1` (keeps `GEMINI.md < 380` and `Enterprise_Blueprint.md < 440` lines).

## 1. GitHub Actions Supply-Chain Pinning & Least-Privilege OIDC (`FOR-169-01`)
1. **Immutable 40-Char Commit SHA Pinning:** Every third-party action in `.github/workflows/ci.yml` and `.github/workflows/release-container.yml` (`actions/checkout`, `actions/setup-python`, `astral-sh/setup-uv`, `docker/login-action`, `docker/setup-buildx-action`, `docker/build-push-action`, `aws-actions/configure-aws-credentials`, `azure/login`, `google-github-actions/auth`) **MUST** be pinned to a full 40-hex commit SHA with a human-readable version comment (e.g., `uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2`). Mutable `@v4` or `@main` tags are strictly forbidden.
2. **Least-Privilege `permissions:` Blocks:** Declare `permissions: contents: read` at the workflow or job level by default. Escalate `packages: write` or `id-token: write` (for cloud OIDC federation) **only** on the specific publish/deploy job that requires it.

## 2. 1-Click Automated Rollback & `sha256:` Digest Verification (`FOR-169-02`)
1. **Strict Semver Tag Validation:** Both `.github/workflows/release-container.yml` (`workflow_dispatch` `rollback_tag` input) and `deploy/{{PROJECT_ID}}-deploy.sh --rollback --tag <v*>` **MUST** validate the tag against `^v[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.]+)?$` before any registry or shell operation.
2. **Immutable `sha256:` Digest Resolution:** Before re-tagging or deploying a rollback target, resolve and verify the target image's immutable `sha256:` manifest digest from the registry (`docker buildx imagetools inspect` / `crane digest` / `az acr` / `aws ecr`) and deploy/re-tag by `@sha256:...` digest.
3. **Mandatory Post-Rollback `/v1/health` Probe:** Every rollback execution must run a live HTTP `200` `/v1/health` smoke probe against the restored container/service and fail closed on non-200 responses.

## 3. Automated Manifest & Workflow Validation (`tests/test_deploy_manifests.py`)
Every project implementing Phase `8.1` must include `tests/test_deploy_manifests.py` asserting:
- CIS non-root `10001:10001`, `read_only: true` / `readOnlyRootFilesystem: true`, `cap_drop: ["ALL"]`, `no-new-privileges`, and `{{MAX_MEMORY_MB}}MB` ceiling across `Dockerfile`, `docker-compose.prod.yml`, and cloud manifests (`aws-ecs-task-definition.json`, `azure-container-app.yaml`, `gcp-cloud-run.yaml`).
- Zero hardcoded secrets in manifests/workflows.
- 40-char SHA-pinned `uses:` actions and explicit `permissions:` blocks in `.github/workflows/*.yml`.
- `rollback_tag` semver regex validation, `sha256:` digest verification, `cosign attest --type spdxjson`, `--certificate-oidc-issuer https://token.actions.githubusercontent.com`, `--certificate-identity-regexp`, and `/v1/health` smoke probes in `.github/workflows/release-container.yml` and `deploy/{{PROJECT_ID}}-deploy.sh`, plus `stop_grace_period` in `docker-compose.prod.yml`.


## 4. Zero-Trust Runtime Secret & DB Connection Injection (Never Shared with AI Models) (`v1.7.1`)
1. **3-Tier Secret Boundary:**
   - **Tier 1 — Local Development:** Untracked `.env` (`chmod 600` on POSIX) copied from `.env.example` (never committed to Git).
   - **Tier 2 — CI/CD:** Encrypted GitHub Environment Secrets + keyless OIDC federation (`aws-actions/configure-aws-credentials`, `azure/login`, `google-github-actions/auth`) with zero long-lived static cloud credentials.
   - **Tier 3 — Production:** Cloud secret stores (AWS Secrets Manager / SSM Parameter Store, Azure Key Vault, GCP Secret Manager, Kubernetes External Secrets) injected at container boot via native secret references or `0400` `tmpfs` mounts—never hardcoded in Docker images, deployment manifests, or AI model context/prompts/telemetry.
2. **AI Context & Build Firewalls (`.dockerignore`, `.claudeignore`, `.cursorignore`):**
   - Every repository **MUST** ship `.dockerignore`, `.claudeignore`, and `.cursorignore` blocking `.env*`, `*.pem`, `*.key`, `data/`, `*.db*`, `audit_logs/`, and `Forensics.md` from Docker build contexts and AI coding assistant indexing.
3. **`{{PROJECT_ID}} check-env` Container Entrypoint Preflight:**
   - Container entrypoints **MUST** execute `{{PROJECT_ID}} check-env` before binding port `8080` (or configured `PORT`).
   - Preflight validates: (a) all required secrets are present and non-placeholder in `ENVIRONMENT=production` (rejecting synthetic prefixes `local-demo-`, `changeme`, `placeholder` and low-uniqueness strings `len(set(val)) < 10`), (b) `>= 32`-char entropy for `MCP_API_KEY`, `PLAN_SIGNING_SECRET`, optional `PLAN_SIGNING_SECRET_PREVIOUS` (forbidding `PLAN_SIGNING_SECRET_PREVIOUS == PLAN_SIGNING_SECRET` and warning if set beyond `PLAN_SIGNING_ROTATION_MAX_AGE_HOURS=24`), and `{{ENV_PREFIX}}_WEBHOOK_SECRET` when `ENVIRONMENT=production` (fail-closed), (c) active `api_principals` count `>= 1` (or explicit bootstrap principal) when `REQUIRE_AUTH=true`, and (d) database connectivity + `PRAGMA user_version` compatibility (`0` = uninitialized/needs migration, `MIN_SUPPORTED <= v <= EXPECTED` = pass, `v > EXPECTED` = fail-closed `exit 1`).

## 5. Hermetic Packaging, SBOM/Cosign Provenance & Dual-Key Secret Rotation (`v1.7.1`)
1. **CycloneDX/SPDX SBOM & Sigstore `cosign` Keyless Provenance:**
   - `.github/workflows/release-container.yml` **MUST** generate an SPDX/CycloneDX SBOM (`sbom.spdx.json`) for every released container image and attach/attest it directly to the pushed `@sha256:` OCI manifest (`cosign attest --yes --type spdxjson --predicate sbom.spdx.json "${IMAGE}@${DIGEST}"`) using keyless OIDC Sigstore `cosign` (with `cosign` / SBOM actions pinned to 40-char commit SHAs and `id-token: write` scoped strictly to the publish/attest job). Every `cosign verify` and `cosign verify-attestation` step in `release-container.yml` and `deploy/{{PROJECT_ID}}-deploy.sh` **MUST** enforce both `--certificate-oidc-issuer https://token.actions.githubusercontent.com` and `--certificate-identity-regexp` scoped to the exact repository `release-container.yml` workflow.
2. **Dual-Key HMAC Secret Rotation (`PLAN_SIGNING_SECRET` + `PLAN_SIGNING_SECRET_PREVIOUS`):**
   - Support an active `PLAN_SIGNING_SECRET` alongside an optional `PLAN_SIGNING_SECRET_PREVIOUS` during a `>= 300s` rotation window (matching the maximum HITL checkpoint / anti-replay TTL).
   - `sign_plan()` always signs with `PLAN_SIGNING_SECRET`; `verify_plan_signature()` verifies against `PLAN_SIGNING_SECRET` first and falls back to `PLAN_SIGNING_SECRET_PREVIOUS` using constant-time `hmac.compare_digest` on both, ensuring key rotation never invalidates active HITL checkpoints mid-flight. Historical `decision_ledger` rows use unkeyed `entry_hash` + `hmac_key_id` key-epoch verification per [`governance/modules/tenancy_and_ledger.md`](tenancy_and_ledger.md) so retiring `PLAN_SIGNING_SECRET_PREVIOUS` never breaks chain verification.

## 6. Zero-Downtime Production Upgrade Lifecycle (`v1.0.0` -> `v1.x.y`) & Automated Rollback (`v1.7.1`)
Every production deployment guide (`docs/{{CLOUD_DEPLOYMENT_GUIDE}}`) **MUST** document and enforce this 6-step upgrade & rollback runbook:
1. **Pre-Upgrade Backup & WAL Checkpoint:** Execute `PRAGMA wal_checkpoint(TRUNCATE);` and snapshot `data/{{DB_PREFIX}}_ledger.db` (or the managed Postgres database) prior to cutover.
2. **Expand-and-Contract Backward-Compatible `PRAGMA user_version` Migrations:** Maintain `N` and `N-1` schema compatibility (additive tables/columns first; never drop or rename in-use columns in the same release) so rollback to `N-1` never fails on DB drift.
3. **`check-env` Secret & Config Diff Verification:** Run `{{PROJECT_ID}} check-env` against the target environment's injected secret store to verify rotated keys (`PLAN_SIGNING_SECRET_PREVIOUS`, etc.) and schema compatibility before shifting traffic.
4. **Immutable `@sha256:` Digest Promotion:**
   - **Single-Writer SQLite WAL:** Use `Recreate` strategy with `stop_grace_period: 30s` and bounded `SSE_DRAIN_TIMEOUT_SEC` (`15s`, strictly `<= stop_grace_period - 10s`) on `SIGTERM` so stalled `/sse` streams are cancelled and `PRAGMA wal_checkpoint(TRUNCATE);` always completes before `SIGKILL` and before booting the new `@sha256:` digest container.
   - **Multi-Replica Stateless / Managed Postgres:** Shift `10%` Canary traffic to the new `@sha256:` digest and observe error/latency budgets before `100%` promotion.
5. **Post-Cutover Health & Ledger Verification:** Confirm HTTP `200` on `/v1/health` and `/v1/ready`, and verify `decision_ledger` cryptographic chain integrity.
6. **Automated Rollback on Breach:** On `/v1/health` or `/v1/ready` failure, elevated `5xx` rate, or `decision_ledger` chain mismatch, automatically roll back to the prior `v*` `@sha256:` digest via `.github/workflows/release-container.yml` (`action=rollback`, `rollback_tag`) or `deploy/{{PROJECT_ID}}-deploy.sh --rollback --tag <v*>` and assert `/v1/health` HTTP `200`.
