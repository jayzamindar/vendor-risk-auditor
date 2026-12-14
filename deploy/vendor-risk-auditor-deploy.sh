#!/usr/bin/env bash
# ==============================================================================
# Vendor Risk Auditor — Turnkey Production Deployment Script
# ==============================================================================
# Supports:
#   - Local/VM CIS-hardened Docker Compose production stack (docker-compose.prod.yml)
#   - Dry-run validation (--dry-run)
#   - Multi-cloud deployment command emission (--cloud aws|azure|gcp)
# ==============================================================================
set -euo pipefail
export LC_ALL=C.UTF-8
export LANG=C.UTF-8

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
COMPOSE_FILE="${PROJECT_ROOT}/docker-compose.prod.yml"
ENV_FILE="${PROJECT_ROOT}/.env"

ACTION="deploy"
CLOUD_TARGET=""
ROLLBACK_TAG=""
IMAGE_REPO="${IMAGE_REPO:-ghcr.io/jayzamindar/vendor-risk-auditor}"
DRY_RUN=false

usage() {
  cat <<'EOF'
Usage: deploy/vendor-risk-auditor-deploy.sh [OPTIONS]

Options:
  --deploy             Build and start docker-compose.prod.yml (default)
  --rollback           Roll back to a verified @sha256: image digest for --tag <v*>
  --tag <vX.Y.Z>       Semver release tag for --rollback (e.g. v1.0.0)
  --down               Stop and remove the production Compose stack
  --status             Show container status and /v1/health probe
  --dry-run            Validate prerequisites, secrets, and Compose config without starting
  --cloud <target>     Print turnkey deployment steps for: aws | azure | gcp
  -h, --help           Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --deploy)
      ACTION="deploy"
      shift
      ;;
    --rollback)
      ACTION="rollback"
      shift
      ;;
    --tag)
      if [[ $# -lt 2 ]]; then
        echo "ERROR: --tag requires a semver tag argument (e.g. v1.0.0)." >&2
        exit 1
      fi
      ROLLBACK_TAG="$2"
      shift 2
      ;;
    --down)
      ACTION="down"
      shift
      ;;
    --status)
      ACTION="status"
      shift
      ;;
    --dry-run)
      DRY_RUN=true
      shift
      ;;
    --cloud)
      if [[ $# -lt 2 ]]; then
        echo "ERROR: --cloud requires an argument (aws|azure|gcp)." >&2
        exit 1
      fi
      CLOUD_TARGET="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: Unknown option: $1" >&2
      usage
      exit 1
      ;;
  esac
done

require_cmd() {
  local cmd="$1"
  if ! command -v "${cmd}" >/dev/null 2>&1; then
    echo "ERROR: Required command '${cmd}' not found in PATH." >&2
    exit 1
  fi
}

load_env_if_present() {
  if [[ -f "${ENV_FILE}" ]]; then
    set -a
    # shellcheck disable=SC1090
    source "${ENV_FILE}"
    set +a
  fi
}

validate_production_secrets() {
  local missing=0
  for var_name in MCP_API_KEY PLAN_SIGNING_SECRET VENDOR_RISK_AUDITOR_WEBHOOK_SECRET; do
    local val="${!var_name:-}"
    if [[ -z "${val}" ]]; then
      echo "ERROR: ${var_name} is unset or empty." >&2
      missing=1
      continue
    fi
    case "${val,,}" in
      replace-with-*|changeme*|default*|insecure*|local-demo-*|placeholder*)
        echo "ERROR: ${var_name} uses a placeholder prefix and is rejected in production." >&2
        missing=1
        continue
        ;;
    esac
    if [[ "${#val}" -lt 32 ]]; then
      echo "ERROR: ${var_name} must be at least 32 characters in production." >&2
      missing=1
    fi
  done
  if [[ "${missing}" -ne 0 ]]; then
    exit 1
  fi
}

ensure_persistent_dirs() {
  mkdir -p "${PROJECT_ROOT}/data" "${PROJECT_ROOT}/audit_logs"
  if [[ "$(id -u)" -eq 0 ]]; then
    chown -R 10001:10001 "${PROJECT_ROOT}/data" "${PROJECT_ROOT}/audit_logs"
  fi
}

print_cloud_instructions() {
  local target="$1"
  case "${target}" in
    aws)
      cat <<EOF
[AWS ECS Fargate]
1. Store secrets in AWS Secrets Manager (GEMINI_API_KEY, OPENROUTER_API_KEY, MCP_API_KEY, PLAN_SIGNING_SECRET, VENDOR_RISK_AUDITOR_WEBHOOK_SECRET).
2. Update image & secret ARNs in: deploy/aws-ecs-task-definition.json
3. Register task definition:
   aws ecs register-task-definition --cli-input-json file://deploy/aws-ecs-task-definition.json
EOF
      ;;
    azure)
      cat <<EOF
[Azure Container Apps]
1. Store secrets in Azure Key Vault and grant the Container App managed identity 'Key Vault Secrets User'.
2. Update image & Key Vault URLs in: deploy/azure-container-app.yaml
3. Deploy Container App:
   az containerapp create --resource-group <rg> --name vendor-risk-auditor --yaml deploy/azure-container-app.yaml
EOF
      ;;
    gcp)
      cat <<EOF
[Google Cloud Run]
1. Create secrets in GCP Secret Manager (mcp-api-key, plan-signing-secret, vendor-risk-auditor-webhook-secret, gemini-api-key, openrouter-api-key).
2. Update image & project ID in: deploy/gcp-cloud-run.yaml
3. Deploy Cloud Run service:
   gcloud run services replace deploy/gcp-cloud-run.yaml --region <region>
EOF
      ;;
    *)
      echo "ERROR: Unsupported cloud target '${target}'. Use aws, azure, or gcp." >&2
      exit 1
      ;;
  esac
}

if [[ -n "${CLOUD_TARGET}" ]]; then
  print_cloud_instructions "${CLOUD_TARGET}"
  exit 0
fi

require_cmd docker
if ! docker compose version >/dev/null 2>&1; then
  echo "ERROR: 'docker compose' plugin is required." >&2
  exit 1
fi

if [[ "${ACTION}" == "down" ]]; then
  if [[ "${DRY_RUN}" == "true" ]]; then
    echo "[DRY-RUN] Would run: docker compose -f ${COMPOSE_FILE} down"
    exit 0
  fi
  docker compose -f "${COMPOSE_FILE}" down
  exit 0
fi

if [[ "${ACTION}" == "status" ]]; then
  docker compose -f "${COMPOSE_FILE}" ps
  if command -v curl >/dev/null 2>&1; then
    curl -fsS "http://127.0.0.1:8080/v1/health" && echo ""
  fi
  exit 0
fi

if [[ "${ACTION}" == "rollback" ]]; then
  if [[ ! "${ROLLBACK_TAG}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.]+)?$ ]]; then
    echo "ERROR: --rollback requires a valid semver --tag matching ^v[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.]+)?$." >&2
    exit 1
  fi
  if [[ "${DRY_RUN}" == "true" ]]; then
    echo "[DRY-RUN] Would resolve @sha256: digest for ${IMAGE_REPO}:${ROLLBACK_TAG}, verify cosign OIDC attestation, and probe /v1/health."
    exit 0
  fi
  TARGET_REF="${IMAGE_REPO}:${ROLLBACK_TAG}"
  DIGEST="$(docker buildx imagetools inspect "${TARGET_REF}" --format '{{json .Manifest.Digest}}' | tr -d '"')"
  if [[ ! "${DIGEST}" =~ ^sha256:[a-f0-9]{64}$ ]]; then
    echo "ERROR: Failed to resolve immutable sha256 digest for ${TARGET_REF}." >&2
    exit 1
  fi
  PINNED_REF="${IMAGE_REPO}@${DIGEST}"
  if command -v cosign >/dev/null 2>&1; then
    cosign verify-attestation \
      --type spdxjson \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com \
      --certificate-identity-regexp "^https://github\.com/jayzamindar/vendor-risk-auditor/\.github/workflows/release-container\.yml@" \
      "${PINNED_REF}" >/dev/null
  fi
  docker pull "${PINNED_REF}"
  docker tag "${PINNED_REF}" vendor-risk-auditor:prod
  docker compose -f "${COMPOSE_FILE}" up -d --no-build
  for _ in $(seq 1 20); do
    if command -v curl >/dev/null 2>&1 && curl -fsS "http://127.0.0.1:8080/v1/health" >/dev/null 2>&1; then
      echo "Rollback to ${PINNED_REF} healthy on /v1/health"
      exit 0
    fi
    sleep 2
  done
  echo "ERROR: Post-rollback /v1/health probe failed." >&2
  exit 1
fi

load_env_if_present
validate_production_secrets
ensure_persistent_dirs

echo "Validating docker-compose.prod.yml..."
docker compose -f "${COMPOSE_FILE}" config >/dev/null

if [[ "${DRY_RUN}" == "true" ]]; then
  echo "[DRY-RUN] Validation passed. Skipping container build and startup."
  exit 0
fi

echo "Building and starting Vendor Risk Auditor (production, 2048MB ceiling, UID 10001)..."
docker compose -f "${COMPOSE_FILE}" up -d --build

echo "Waiting for /v1/health readiness..."
for _ in $(seq 1 20); do
  if command -v curl >/dev/null 2>&1 && curl -fsS "http://127.0.0.1:8080/v1/health" >/dev/null 2>&1; then
    echo "Vendor Risk Auditor is healthy on http://127.0.0.1:8080/v1/health"
    exit 0
  fi
  sleep 2
done

echo "WARNING: Health check did not return 200 within 40s; inspect 'docker compose -f ${COMPOSE_FILE} logs'." >&2
exit 1
