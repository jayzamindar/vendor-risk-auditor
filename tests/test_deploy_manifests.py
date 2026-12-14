"""Phase 8 deployment manifest, CIS Docker hardening, and retention verification tests."""

from __future__ import annotations

import json
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_docker_compose_prod_cis_hardening() -> None:
    """Verify docker-compose.prod.yml enforces CIS hardening, 2048m RAM, and /v1/health."""
    compose_path = REPO_ROOT / "docker-compose.prod.yml"
    data = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
    svc = data["services"]["vendor-risk-auditor"]

    assert svc["user"] == "10001:10001"
    assert svc["read_only"] is True
    assert svc["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in svc["security_opt"]
    assert "/tmp:rw,noexec,nosuid,size=64m,uid=10001,gid=10001" in svc["tmpfs"]
    assert svc["mem_limit"] == "2048m"

    env = svc["environment"]
    assert env["ENVIRONMENT"] == "production"
    assert env["REQUIRE_AUTH"] == "true"
    assert env["DECISION_LEDGER_RETENTION_DAYS"] == "2555"
    assert "${MCP_API_KEY:?" in env["MCP_API_KEY"]
    assert "${PLAN_SIGNING_SECRET:?" in env["PLAN_SIGNING_SECRET"]
    assert "${VENDOR_RISK_AUDITOR_WEBHOOK_SECRET:?" in env["VENDOR_RISK_AUDITOR_WEBHOOK_SECRET"]

    health_cmd = " ".join(svc["healthcheck"]["test"])
    assert "/v1/health" in health_cmd


def test_aws_ecs_task_definition_hardening() -> None:
    """Verify AWS ECS Fargate task definition enforces UID 10001, RO root, 2048MB, and secrets."""
    ecs_path = REPO_ROOT / "deploy" / "aws-ecs-task-definition.json"
    data = json.loads(ecs_path.read_text(encoding="utf-8"))

    assert data["memory"] == "2048"
    assert "FARGATE" in data["requiresCompatibilities"]
    container = data["containerDefinitions"][0]
    assert container["user"] == "10001:10001"
    assert container["readonlyRootFilesystem"] is True
    assert container["memory"] == 2048
    assert container["linuxParameters"]["capabilities"]["drop"] == ["ALL"]

    env_map = {item["name"]: item["value"] for item in container["environment"]}
    assert env_map["ENVIRONMENT"] == "production"
    assert env_map["REQUIRE_AUTH"] == "true"
    assert env_map["DECISION_LEDGER_RETENTION_DAYS"] == "2555"

    secret_names = {item["name"]: item["valueFrom"] for item in container["secrets"]}
    for key in ("MCP_API_KEY", "PLAN_SIGNING_SECRET", "VENDOR_RISK_AUDITOR_WEBHOOK_SECRET"):
        assert secret_names[key].startswith("arn:aws:secretsmanager:")

    assert "/v1/health" in " ".join(container["healthCheck"]["command"])


def test_azure_container_app_hardening() -> None:
    """Verify Azure Container App manifest enforces UID 10001, RO root, 2Gi, and Key Vault."""
    aca_path = REPO_ROOT / "deploy" / "azure-container-app.yaml"
    data = yaml.safe_load(aca_path.read_text(encoding="utf-8"))

    props = data["properties"]
    secrets = {s["name"]: s for s in props["configuration"]["secrets"]}
    assert secrets["mcp-api-key"]["keyVaultUrl"].startswith("https://")

    container = props["template"]["containers"][0]
    assert container["resources"]["memory"] == "2Gi"
    sec = container["securityContext"]
    assert sec["runAsNonRoot"] is True
    assert sec["runAsUser"] == 10001
    assert sec["readOnlyRootFilesystem"] is True
    assert sec["allowPrivilegeEscalation"] is False
    assert sec["capabilities"]["drop"] == ["ALL"]

    env_map = {item["name"]: item for item in container["env"]}
    assert env_map["DECISION_LEDGER_RETENTION_DAYS"]["value"] == "2555"
    assert env_map["MCP_API_KEY"]["secretRef"] == "mcp-api-key"

    probe_paths = {p["httpGet"]["path"] for p in container["probes"]}
    assert "/v1/health" in probe_paths


def test_gcp_cloud_run_hardening() -> None:
    """Verify GCP Cloud Run manifest enforces UID 10001, RO root, 2048Mi, and Secret Manager."""
    gcp_path = REPO_ROOT / "deploy" / "gcp-cloud-run.yaml"
    data = yaml.safe_load(gcp_path.read_text(encoding="utf-8"))

    container = data["spec"]["template"]["spec"]["containers"][0]
    assert container["resources"]["limits"]["memory"] == "2048Mi"
    sec = container["securityContext"]
    assert sec["runAsNonRoot"] is True
    assert sec["runAsUser"] == 10001
    assert sec["readOnlyRootFilesystem"] is True
    assert sec["allowPrivilegeEscalation"] is False
    assert sec["capabilities"]["drop"] == ["ALL"]

    env_map = {item["name"]: item for item in container["env"]}
    assert env_map["DECISION_LEDGER_RETENTION_DAYS"]["value"] == "2555"
    assert "secretKeyRef" in env_map["MCP_API_KEY"]["valueFrom"]
    assert container["livenessProbe"]["httpGet"]["path"] == "/v1/health"


def test_deploy_script_and_serverless_dockerfile() -> None:
    """Verify deploy script and serverless Dockerfile enforce UTF-8, UID 10001, and /v1/health."""
    script_text = (REPO_ROOT / "deploy" / "vendor-risk-auditor-deploy.sh").read_text(
        encoding="utf-8"
    )
    assert "set -euo pipefail" in script_text
    assert "LC_ALL=C.UTF-8" in script_text
    assert "docker-compose.prod.yml" in script_text
    assert "/v1/health" in script_text

    df_text = (REPO_ROOT / "deploy" / "Dockerfile.serverless").read_text(encoding="utf-8")
    assert "USER 10001:10001" in df_text
    assert 'DECISION_LEDGER_RETENTION_DAYS="2555"' in df_text
    assert 'PYTHONIOENCODING="utf-8"' in df_text
    assert "/v1/health" in df_text


def test_release_container_workflow_manifest() -> None:
    """Verify release-container.yml defines multi-cloud choices, /v1/health, and packages: write."""
    wf_path = REPO_ROOT / ".github" / "workflows" / "release-container.yml"
    data = yaml.safe_load(wf_path.read_text(encoding="utf-8"))

    assert data["permissions"]["contents"] == "read"
    job = data["jobs"]["build-smoke-and-release"]
    assert job["permissions"]["contents"] == "write"
    assert job["permissions"]["packages"] == "write"
    assert job["permissions"]["id-token"] == "write"

    triggers = data.get("on") or data.get(True)
    assert triggers["push"]["tags"] == ["v*"]

    target_cloud = triggers["workflow_dispatch"]["inputs"]["target_cloud"]
    assert target_cloud["type"] == "choice"
    assert target_cloud["default"] == "ghcr-universal"
    assert target_cloud["options"] == [
        "ghcr-universal",
        "aws-ecr",
        "azure-acr",
        "gcp-artifact-registry",
    ]

    steps_text = "\n".join(str(step) for step in job["steps"])
    assert "/v1/health" in steps_text
    assert "/tmp:rw,noexec,nosuid,size=64m,uid=10001,gid=10001" in steps_text
    assert "/app/data:rw,noexec,nosuid,size=64m,uid=10001,gid=10001" in steps_text
    assert "/app/audit_logs:rw,noexec,nosuid,size=64m,uid=10001,gid=10001" in steps_text
    assert "ghcr.io" in data["env"]["REGISTRY"]
    assert "jayzamindar/vendor-risk-auditor" in data["env"]["IMAGE_NAME"]
    assert "softprops/action-gh-release@" in steps_text
    assert "Blueprint_Production_Readiness_Report.md" not in steps_text


def test_workflows_enforce_sha_pinning_rollback_and_cosign_oidc() -> None:
    """Verify 40-char SHA pinning, rollback_tag validation, SBOM, and cosign OIDC."""
    import re

    sha_re = re.compile(r"^[a-zA-Z0-9_-]+/[a-zA-Z0-9_.-]+@[a-f0-9]{40}$")
    for wf_name in ("ci.yml", "release-container.yml"):
        wf_path = REPO_ROOT / ".github" / "workflows" / wf_name
        raw = wf_path.read_text(encoding="utf-8")
        data = yaml.safe_load(raw)
        assert "permissions" in data
        for job in data["jobs"].values():
            for step in job["steps"]:
                uses = step.get("uses")
                if uses:
                    assert sha_re.match(uses), f"{wf_name} has unpinned action: {uses}"

    rel_raw = (REPO_ROOT / ".github" / "workflows" / "release-container.yml").read_text(
        encoding="utf-8"
    )
    assert "rollback_tag" in rel_raw
    assert "sbom.spdx.json" in rel_raw
    assert "cosign attest --yes --type spdxjson" in rel_raw
    assert "--certificate-oidc-issuer https://token.actions.githubusercontent.com" in rel_raw
    assert "--certificate-identity-regexp" in rel_raw

    compose_prod = (REPO_ROOT / "docker-compose.prod.yml").read_text(encoding="utf-8")
    assert "stop_grace_period: 30s" in compose_prod
    assert "SSE_DRAIN_TIMEOUT_SEC" in compose_prod

    for manifest in (
        REPO_ROOT / "deploy" / "aws-ecs-task-definition.json",
        REPO_ROOT / "deploy" / "azure-container-app.yaml",
        REPO_ROOT / "deploy" / "gcp-cloud-run.yaml",
    ):
        text = manifest.read_text(encoding="utf-8")
        assert "@sha256:" in text
        assert ":latest" not in text


def test_deploy_script_supports_semver_rollback_and_health_probe() -> None:
    """Verify deploy script supports --rollback --tag, semver regex, and /v1/health."""
    script_text = (REPO_ROOT / "deploy" / "vendor-risk-auditor-deploy.sh").read_text(
        encoding="utf-8"
    )
    assert "--rollback" in script_text
    assert "--tag" in script_text
    assert "cosign verify-attestation" in script_text
    assert "/v1/health" in script_text


def test_context_firewalls_block_secrets_db_and_forensics() -> None:
    """Verify .dockerignore, .claudeignore, and .cursorignore block secrets & DB files."""
    for name in (".dockerignore", ".claudeignore", ".cursorignore"):
        text = (REPO_ROOT / name).read_text(encoding="utf-8")
        for pattern in (".env*", "*.pem", "*.key", "data/", "*.db*", "audit_logs/", "Forensics.md"):
            assert pattern in text, f"{name} missing {pattern}"


def test_k8s_deployment_hardening() -> None:
    """Verify deploy/k8s-deployment.yaml enforces Recreate, 10001, RO root, 2048Mi, and probes."""
    k8s_path = REPO_ROOT / "deploy" / "k8s-deployment.yaml"
    data = yaml.safe_load(k8s_path.read_text(encoding="utf-8"))

    assert data["spec"]["strategy"]["type"] == "Recreate"
    pod_sec = data["spec"]["template"]["spec"]["securityContext"]
    assert pod_sec["runAsNonRoot"] is True
    assert pod_sec["runAsUser"] == 10001
    assert pod_sec["runAsGroup"] == 10001
    assert pod_sec["fsGroup"] == 10001

    container = data["spec"]["template"]["spec"]["containers"][0]
    assert "@sha256:" in container["image"]
    assert container["resources"]["limits"]["memory"] == "2048Mi"

    c_sec = container["securityContext"]
    assert c_sec["runAsNonRoot"] is True
    assert c_sec["runAsUser"] == 10001
    assert c_sec["readOnlyRootFilesystem"] is True
    assert c_sec["allowPrivilegeEscalation"] is False
    assert c_sec["capabilities"]["drop"] == ["ALL"]

    assert container["livenessProbe"]["httpGet"]["path"] == "/v1/health"
    assert container["readinessProbe"]["httpGet"]["path"] == "/v1/ready"

    env_map = {item["name"]: item for item in container["env"]}
    for secret_key in (
        "MCP_API_KEY",
        "PLAN_SIGNING_SECRET",
        "VENDOR_RISK_AUDITOR_WEBHOOK_SECRET",
    ):
        assert env_map[secret_key]["valueFrom"]["secretKeyRef"]["key"] == secret_key


def test_dockerfiles_pin_sha256_base_images() -> None:
    """Verify Dockerfile and deploy/Dockerfile.serverless pin immutable @sha256 base images."""
    import re

    from_re = re.compile(r"^FROM\s+\S+@sha256:[a-f0-9]{64}(\s+AS\s+\w+)?$")
    for rel in ("Dockerfile", "deploy/Dockerfile.serverless"):
        lines = (REPO_ROOT / rel).read_text(encoding="utf-8").splitlines()
        from_lines = [line.strip() for line in lines if line.strip().startswith("FROM ")]
        assert len(from_lines) >= 2
        for line in from_lines:
            assert from_re.match(line), f"{rel} has unpinned FROM: {line}"


def test_docker_compose_prod_tmpfs_uid_gid() -> None:
    """Verify docker-compose.prod.yml /tmp tmpfs specifies uid=10001,gid=10001."""
    compose_path = REPO_ROOT / "docker-compose.prod.yml"
    data = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
    svc = data["services"]["vendor-risk-auditor"]
    assert "/tmp:rw,noexec,nosuid,size=64m,uid=10001,gid=10001" in svc["tmpfs"]


def test_markdown_relative_links_exist() -> None:
    """Verify README.md, CHEATSHEET.md, and docs/*.md contain zero broken relative links."""
    import re

    link_re = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
    md_files = [
        REPO_ROOT / "README.md",
        REPO_ROOT / "CHEATSHEET.md",
        *sorted((REPO_ROOT / "docs").glob("*.md")),
    ]
    for md_path in md_files:
        text = md_path.read_text(encoding="utf-8")
        for raw_target in link_re.findall(text):
            target = raw_target.strip().split("#", 1)[0]
            if not target or target.startswith(
                ("http://", "https://", "mailto:", "vendor://", "file://")
            ):
                continue
            resolved = (md_path.parent / target).resolve()
            assert resolved.exists(), f"{md_path.name} has broken relative link: {raw_target}"
