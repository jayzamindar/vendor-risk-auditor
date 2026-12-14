"""Shared MCP JSON-RPC 2.0 protocol dispatcher for stdio and SSE transports."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from vendor_risk_auditor.config import Settings
from vendor_risk_auditor.heuristics.engine import CatalogNotFoundError, HeuristicEngine
from vendor_risk_auditor.ledger.store import AuditLedgerStore
from vendor_risk_auditor.models.audit import PrincipalRecord
from vendor_risk_auditor.models.telemetry import VendorSecurityPacket, normalize_nfkc
from vendor_risk_auditor.reasoner.semantic_cache import compute_policy_version_hash

PROTOCOL_VERSION = "2024-11-05"
SUPPORTED_PROTOCOL_VERSIONS = frozenset({PROTOCOL_VERSION})

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "audit_vendor_packet",
        "description": "Analyze vendor security telemetry and produce a signed TPRM AuditPlan.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "vendor_id": {"type": "string"},
                "data_classification": {"type": "string"},
                "dry_run": {"type": "boolean"},
            },
            "required": ["vendor_id"],
        },
    },
    {
        "name": "generate_remediation_plan",
        "description": "Generate or retrieve a signed TPRM remediation plan with rollback.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "plan_id": {"type": "string"},
                "vendor_id": {"type": "string"},
                "dry_run": {"type": "boolean"},
            },
        },
    },
    {
        "name": "get_tprm_audit_summary",
        "description": "Return tenant-scoped cumulative TPRM audit ledger metrics.",
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
    },
]

MCP_PROMPTS: list[dict[str, Any]] = [
    {
        "name": "vendor_risk_audit_runbook",
        "description": "Step-by-step TPRM vendor audit runbook for autonomous agents.",
        "arguments": [
            {"name": "vendor_id", "description": "Target vendor identifier", "required": True},
            {
                "name": "data_classification",
                "description": "Data sensitivity (PUBLIC, INTERNAL, CONFIDENTIAL, PII, PHI)",
                "required": False,
            },
        ],
    },
    {
        "name": "remediation_rollback_procedure",
        "description": "Emergency access-revocation and rollback execution procedure.",
        "arguments": [
            {"name": "plan_id", "description": "Signed AuditPlan identifier", "required": True},
            {"name": "vendor_id", "description": "Target vendor identifier", "required": True},
        ],
    },
]

MCP_RESOURCES: list[dict[str, Any]] = [
    {
        "uri": "vendor://audit/ledger",
        "name": "Tenant Audit Ledger Summary",
        "description": "Real-time tenant-scoped cumulative audit metrics in JSON format.",
        "mimeType": "application/json",
    },
    {
        "uri": "vendor://policies/risk-matrix",
        "name": "TPRM Risk Scoring Matrix",
        "description": "Deterministic 1-5 safety scoring rules and mandatory mitigation floors.",
        "mimeType": "application/json",
    },
    {
        "uri": "vendor://config/tprm-catalog",
        "name": "TPRM Baseline Catalog",
        "description": "Active versioned TPRM baseline catalog (subprocessors, encryption, CVEs).",
        "mimeType": "application/json",
    },
    {
        "uri": "vendor://runbooks/vendor-audit",
        "name": "Vendor Audit Operational Runbook",
        "description": "Markdown-formatted operational TPRM audit runbook.",
        "mimeType": "text/markdown",
    },
]

_RISK_MATRIX_POLICY: dict[str, Any] = {
    "scale": {"min": 1, "max": 5},
    "floors": {
        "pii_phi_missing_encryption": {"min_risk": 4, "action": "QUARANTINE_VENDOR_ONBOARDING"},
        "soc2_expired_or_adverse": {"min_risk": 4, "action": "QUARANTINE_VENDOR_ONBOARDING"},
        "unapproved_subprocessor": {"min_risk": 4, "action": "QUARANTINE_VENDOR_ONBOARDING"},
        "missing_hipaa_baa_or_gdpr_scc": {"min_risk": 3, "action": "APPROVE_WITH_DPA_ADDENDUM"},
    },
    "hitl_checkpoint_required_min_risk": 3,
    "plan_ttl_max_seconds": 300,
}

_DEFAULT_RUNBOOK_MD = (
    "# Vendor Risk Audit Runbook\n\n"
    "1. Authenticate transport (`MCP_API_KEY`) and principal (`X-Principal-Key`).\n"
    "2. Validate vendor telemetry via `audit_vendor_packet`.\n"
    "3. Quarantine Risk >= 4 or ungrounded citations fail-closed.\n"
    "4. Require independent reviewer (`POST /v1/plans/{plan_id}/resume`) for Risk >= 3.\n"
)


def jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    """Build a JSON-RPC 2.0 error response."""
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _extract_principal_key(payload: dict[str, Any], params: dict[str, Any]) -> str | None:
    for container in (params.get("_meta"), params.get("meta"), payload.get("meta")):
        if isinstance(container, dict):
            key = container.get("principal_key") or container.get("x_principal_key")
            if isinstance(key, str) and key.strip():
                return key.strip()
    return None


def _resolve_principal(
    payload: dict[str, Any],
    params: dict[str, Any],
    settings: Settings,
    store: AuditLedgerStore,
    principal: PrincipalRecord | None,
) -> tuple[PrincipalRecord | None, dict[str, Any] | None]:
    req_id = payload.get("id")
    if principal is not None:
        return principal, None

    raw_key = _extract_principal_key(payload, params)
    if raw_key:
        resolved = store.authenticate_principal(raw_key)
        if resolved is None:
            return None, jsonrpc_error(req_id, -32001, "Invalid or revoked X-Principal-Key.")
        return resolved, None

    if settings.require_auth or settings.environment == "production":
        return None, jsonrpc_error(req_id, -32001, "Missing X-Principal-Key credential.")

    return (
        PrincipalRecord(
            principal_id="dev-local-principal",
            tenant_id="dev-local-tenant",
            roles=("requester", "reviewer"),
            key_hash="0" * 64,
            created_at_ms=0,
            revoked_at_ms=None,
        ),
        None,
    )


def _check_principal_binding(
    req_id: Any,
    arguments: dict[str, Any],
    principal: PrincipalRecord,
) -> dict[str, Any] | None:
    supplied_tenant = arguments.get("tenant_id")
    if (
        isinstance(supplied_tenant, str)
        and normalize_nfkc(supplied_tenant).casefold() != principal.tenant_id.casefold()
    ):
        return jsonrpc_error(
            req_id, -32003, "Supplied tenant_id does not match authenticated principal."
        )

    supplied_requester = arguments.get("requester_id")
    if (
        isinstance(supplied_requester, str)
        and normalize_nfkc(supplied_requester).casefold() != principal.principal_id.casefold()
    ):
        return jsonrpc_error(
            req_id, -32003, "Supplied requester_id does not match authenticated principal."
        )

    supplied_reviewer = arguments.get("reviewer_id")
    if (
        isinstance(supplied_reviewer, str)
        and normalize_nfkc(supplied_reviewer).casefold() != principal.principal_id.casefold()
    ):
        return jsonrpc_error(
            req_id, -32003, "Supplied reviewer_id does not match authenticated principal."
        )
    return None


def _read_runbook_markdown() -> str:
    base_dir = Path("prompts/modules").resolve()
    runbook_path = base_dir / "MCP_Runbooks.md"
    if (
        runbook_path.exists()
        and not runbook_path.is_symlink()
        and runbook_path.resolve().is_relative_to(base_dir)
    ):
        return runbook_path.read_text(encoding="utf-8")
    return _DEFAULT_RUNBOOK_MD


def _load_catalog_json(catalog_path: Path) -> str:
    if not catalog_path.exists() or catalog_path.is_symlink():
        raise CatalogNotFoundError(f"TPRM catalog missing: {catalog_path}")
    raw = catalog_path.read_text(encoding="utf-8")
    parsed = json.loads(raw)
    return json.dumps(parsed, indent=2, ensure_ascii=False)


def dispatch_jsonrpc(
    payload: dict[str, Any],
    *,
    settings: Settings,
    store: AuditLedgerStore,
    principal: PrincipalRecord | None = None,
) -> dict[str, Any]:
    """Dispatch a validated JSON-RPC 2.0 MCP request."""
    req_id = payload.get("id")
    method = payload.get("method")
    params_raw = payload.get("params")
    params: dict[str, Any] = params_raw if isinstance(params_raw, dict) else {}

    if method == "initialize":
        requested_version = params.get("protocolVersion")
        if requested_version is not None and requested_version not in SUPPORTED_PROTOCOL_VERSIONS:
            return jsonrpc_error(
                req_id,
                -32602,
                f"Incompatible protocolVersion '{requested_version}'. "
                f"Supported: {sorted(SUPPORTED_PROTOCOL_VERSIONS)}",
            )
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}, "prompts": {}, "resources": {}},
                "serverInfo": {"name": "vendor-risk-auditor", "version": "0.1.0"},
            },
        }

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}

    if method == "prompts/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"prompts": MCP_PROMPTS}}

    if method == "prompts/get":
        prompt_name = params.get("name")
        args = params.get("arguments") or {}
        if prompt_name == "vendor_risk_audit_runbook":
            vendor_id = str(args.get("vendor_id", "unknown-vendor"))
            data_cls = str(args.get("data_classification", "CONFIDENTIAL"))
            text = (
                f"Execute TPRM audit for vendor '{vendor_id}' ({data_cls}):\n"
                "1. Call audit_vendor_packet with verified telemetry.\n"
                "2. Inspect risk_score, quarantined flag, and citations.\n"
                "3. Route Risk >= 3 plans to independent reviewer HITL approval."
            )
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "description": "Step-by-step TPRM vendor audit runbook",
                    "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
                },
            }
        if prompt_name == "remediation_rollback_procedure":
            plan_id = str(args.get("plan_id", "unknown-plan"))
            vendor_id = str(args.get("vendor_id", "unknown-vendor"))
            text = (
                f"Emergency rollback for plan '{plan_id}' (vendor '{vendor_id}'):\n"
                "1. Verify rollback_snapshot in AuditPlan.\n"
                "2. Revoke temporary vendor IAM/OAuth grants.\n"
                "3. Record terminal outcome in decision_ledger."
            )
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "description": "Emergency access-revocation rollback procedure",
                    "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
                },
            }
        return jsonrpc_error(req_id, -32602, f"Unknown prompt: {prompt_name}")

    if method == "resources/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"resources": MCP_RESOURCES}}

    if method == "resources/read":
        resolved_principal, auth_err = _resolve_principal(
            payload, params, settings, store, principal
        )
        if auth_err is not None or resolved_principal is None:
            return auth_err or jsonrpc_error(req_id, -32001, "Unauthorized.")

        uri = str(params.get("uri") or "")
        if not uri or ".." in uri or "\\" in uri or normalize_nfkc(uri) != uri:
            return jsonrpc_error(req_id, -32602, f"Invalid resource URI: {uri}")
        if uri == "vendor://audit/ledger":
            summary = store.get_audit_summary(resolved_principal.tenant_id)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "contents": [
                        {
                            "uri": uri,
                            "mimeType": "application/json",
                            "text": json.dumps(summary, ensure_ascii=False),
                        }
                    ]
                },
            }
        if uri == "vendor://policies/risk-matrix":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "contents": [
                        {
                            "uri": uri,
                            "mimeType": "application/json",
                            "text": json.dumps(_RISK_MATRIX_POLICY, ensure_ascii=False),
                        }
                    ]
                },
            }
        if uri == "vendor://config/tprm-catalog":
            try:
                catalog_text = _load_catalog_json(settings.catalog_path)
            except (CatalogNotFoundError, OSError, json.JSONDecodeError) as exc:
                return jsonrpc_error(req_id, -32603, f"TPRM catalog error: {exc}")
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "contents": [{"uri": uri, "mimeType": "application/json", "text": catalog_text}]
                },
            }
        if uri == "vendor://runbooks/vendor-audit":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "contents": [
                        {
                            "uri": uri,
                            "mimeType": "text/markdown",
                            "text": _read_runbook_markdown(),
                        }
                    ]
                },
            }
        if uri.startswith("vendor://plans/"):
            plan_id = uri.removeprefix("vendor://plans/").strip()
            plan_data = store.get_plan(plan_id, resolved_principal.tenant_id)
            if plan_data is None:
                return jsonrpc_error(req_id, -32602, f"Resource not found: {uri}")
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "contents": [
                        {
                            "uri": uri,
                            "mimeType": "application/json",
                            "text": json.dumps(plan_data, ensure_ascii=False),
                        }
                    ]
                },
            }
        return jsonrpc_error(req_id, -32602, f"Unknown resource URI: {uri}")

    if method == "tools/call":
        resolved_principal, auth_err = _resolve_principal(
            payload, params, settings, store, principal
        )
        if auth_err is not None or resolved_principal is None:
            return auth_err or jsonrpc_error(req_id, -32001, "Unauthorized.")

        tool_name = params.get("name")
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            return jsonrpc_error(req_id, -32602, "Tool arguments must be a JSON object.")

        binding_err = _check_principal_binding(req_id, arguments, resolved_principal)
        if binding_err is not None:
            return binding_err

        if tool_name in ("audit_vendor_packet", "generate_remediation_plan"):
            if tool_name == "generate_remediation_plan" and "plan_id" in arguments:
                plan_id = str(arguments["plan_id"])
                stored = store.get_plan(plan_id, resolved_principal.tenant_id)
                if stored is None:
                    return jsonrpc_error(req_id, -32602, f"Plan not found: {plan_id}")
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {"type": "text", "text": json.dumps(stored, ensure_ascii=False)}
                        ]
                    },
                }

            packet_dict = dict(arguments)
            dry_run = bool(packet_dict.pop("dry_run", False))
            packet_dict["tenant_id"] = resolved_principal.tenant_id
            packet_dict["requester_id"] = resolved_principal.principal_id
            try:
                packet = VendorSecurityPacket.model_validate(packet_dict)
            except ValidationError as exc:
                return jsonrpc_error(req_id, -32602, f"Invalid vendor packet: {exc}")

            engine = HeuristicEngine(
                signing_secret=settings.plan_signing_secret,
                catalog_path=settings.catalog_path,
            )
            plan = engine.evaluate(packet, dry_run=dry_run)
            if not dry_run:
                policy_hash = compute_policy_version_hash(settings.catalog_path)
                store.record_plan(plan, policy_version_hash=policy_hash)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": plan.model_dump_json()}]},
            }

        if tool_name == "get_tprm_audit_summary":
            summary = store.get_audit_summary(resolved_principal.tenant_id)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(summary, ensure_ascii=False)}]
                },
            }

        return jsonrpc_error(req_id, -32601, f"Unknown tool: {tool_name}")

    return jsonrpc_error(req_id, -32601, f"Method not found: {method}")


def dispatch_jsonrpc_batch(
    payload: list[Any],
    *,
    settings: Settings,
    store: AuditLedgerStore,
    principal: PrincipalRecord | None = None,
    max_batch_size: int = 10,
) -> list[dict[str, Any]] | dict[str, Any]:
    """Dispatch a bounded JSON-RPC 2.0 batch array enforcing MAX_JSONRPC_BATCH_SIZE."""
    if not payload:
        return jsonrpc_error(None, -32600, "Empty JSON-RPC batch request.")
    if len(payload) > max_batch_size:
        return jsonrpc_error(
            None,
            -32600,
            f"JSON-RPC batch size {len(payload)} exceeds ceiling {max_batch_size}.",
        )
    responses: list[dict[str, Any]] = []
    for item in payload:
        if not isinstance(item, dict):
            responses.append(jsonrpc_error(None, -32600, "Invalid JSON-RPC request object."))
        else:
            responses.append(
                dispatch_jsonrpc(item, settings=settings, store=store, principal=principal)
            )
    return responses
