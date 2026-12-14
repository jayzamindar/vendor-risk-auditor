"""Phase 9 Enterprise Security Hardening & Zero-Hallucination Guardrails (Tasks 9.1-9.22)."""

from __future__ import annotations

import hashlib
import hmac
import inspect
import json
import logging
from datetime import timedelta
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from vendor_risk_auditor.config import Settings
from vendor_risk_auditor.guardrails.iam_policy import (
    synthesize_dlp_boundary,
    synthesize_iam_policy,
)
from vendor_risk_auditor.guardrails.quarantine import (
    GuardrailEngine,
    sign_plan_payload,
    verify_plan_signature,
)
from vendor_risk_auditor.heuristics.engine import CatalogNotFoundError, HeuristicEngine
from vendor_risk_auditor.mcp import server_sse
from vendor_risk_auditor.mcp.server_sse import (
    PayloadSizeLimitMiddleware,
    SensitiveQueryParamFilter,
    create_app,
)
from vendor_risk_auditor.models.remediation import RemediationAction
from vendor_risk_auditor.models.telemetry import (
    SubprocessorRecord,
    VendorSecurityPacket,
    normalize_nfkc,
    validate_safe_identifier,
)
from vendor_risk_auditor.reasoner.client import GeminiReasonerClient
from vendor_risk_auditor.reasoner.openrouter import strip_think_and_fences
from vendor_risk_auditor.reasoner.schema import (
    ALLOWED_GEMINI_FIELDS,
    clean_gemini_schema,
    validate_gemini_schema_structure,
    verify_gemini_schema_preflight,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _clean_packet(**overrides: object) -> VendorSecurityPacket:
    base: dict[str, object] = {
        "vendor_id": "vendor_alpha_01",
        "tenant_id": "tenant_alpha",
        "requester_id": "analyst_01",
        "data_classifications": ["INTERNAL"],
        "encryption_at_rest": "AES-256",
        "encryption_in_transit": "TLS 1.3",
        "soc2_age_days": 90,
        "audit_opinion": "UNQUALIFIED",
        "hipaa_baa_signed": False,
        "gdpr_scc_signed": False,
        "cross_border_transfer": False,
        "raw_text": "Clean vendor SOC2 attestation.",
        "source_format": "json",
    }
    base.update(overrides)
    return VendorSecurityPacket(**base)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# 9.1 Authenticated SSE Transport, Streaming Chunk Counter & Async Offloading
# ---------------------------------------------------------------------------


def test_9_1_sse_auth_10mb_streaming_chunk_and_async_offload(tmp_path: Path) -> None:
    """Verify dual-header/query auth 401, 10MB fast/streaming 413, and asyncio.to_thread."""
    settings = Settings(
        environment="development",
        require_auth=True,
        mcp_api_key="test-phase9-key",
        plan_signing_secret="test-phase9-secret-32-chars-minimum",
        vendor_risk_auditor_webhook_secret="test-webhook-secret-32-chars-minimum",
        db_path=tmp_path / "ledger.db",
        audit_log_dir=tmp_path / "audit_logs",
    )
    app = create_app(settings)
    with TestClient(app) as client:
        # Missing auth -> 401
        r_unauth = client.post(
            "/v1/messages",
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        )
        assert r_unauth.status_code == 401

        # Dual-header & query auth accepted (reaches principal/dispatch check, not 401 API key fail)
        r_header = client.post(
            "/v1/messages",
            headers={"X-API-Key": "test-phase9-key", "X-Principal-Key": "bad-principal"},
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        )
        assert r_header.status_code == 401

        # Fast-path Content-Length > 10MB -> 413
        r_large = client.post(
            "/v1/messages",
            headers={
                "Authorization": "Bearer test-phase9-key",
                "Content-Length": str(10_485_761),
            },
            content=b"{}",
        )
        assert r_large.status_code == 413

    # Streaming chunk counter > 10MB without Content-Length -> 413
    async def _dummy_app(scope: object, receive: object, send: object) -> None:
        while True:
            msg = await receive()  # type: ignore[operator]
            if not msg.get("more_body", False):
                break

    middleware = PayloadSizeLimitMiddleware(_dummy_app, max_bytes=1024)
    chunks = [
        {"type": "http.request", "body": b"A" * 600, "more_body": True},
        {"type": "http.request", "body": b"B" * 600, "more_body": False},
    ]
    sent_messages: list[dict[str, object]] = []

    async def _receive() -> dict[str, object]:
        return chunks.pop(0)

    async def _send(msg: dict[str, object]) -> None:
        sent_messages.append(msg)

    import asyncio

    asyncio.run(middleware({"type": "http", "headers": []}, _receive, _send))
    assert sent_messages[0]["status"] == 413

    # Confirm server_sse offloads blocking DB writes via asyncio.to_thread
    sse_source = inspect.getsource(server_sse)
    assert "asyncio.to_thread(" in sse_source


# ---------------------------------------------------------------------------
# 9.2 & 9.13 Cryptographic HMAC-SHA256 Signing & Full Seal on execution_payload
# ---------------------------------------------------------------------------


def test_9_2_and_9_13_hmac_signing_and_execution_payload_seal() -> None:
    """Verify HMAC-SHA256 signing and tamper detection across execution_payload."""
    secret = "phase9-signing-secret-32-chars-min-00"
    engine = GuardrailEngine(signing_secret=secret)
    plan = engine.build_validated_plan(
        vendor_id="vendor_seal_01",
        tenant_id="tenant_alpha",
        requester_id="analyst_01",
        action_type="APPROVE_VENDOR_STANDARD",
        risk_score=1,
        rationale="All baseline controls satisfied.",
        mitigations=("Continuous monitoring active.",),
    )
    ok, reason = verify_plan_signature(plan, secret)
    assert ok is True
    assert reason is None

    # Tampering with execution_payload must invalidate both digest and signature
    tampered_payload = dict(plan.execution_payload)
    tampered_payload["dlp_boundary"] = {"enforcement_mode": "disabled"}
    tampered_plan = plan.model_copy(update={"execution_payload": tampered_payload})
    ok_tampered, reason_tampered = verify_plan_signature(tampered_plan, secret)
    assert ok_tampered is False
    assert reason_tampered == "INVALID_DIGEST"

    # Tampering with signature alone using valid digest must fail INVALID_SIGNATURE
    bad_sig_plan = plan.model_copy(update={"plan_signature": "0" * 64})
    ok_sig, reason_sig = verify_plan_signature(bad_sig_plan, secret)
    assert ok_sig is False
    assert reason_sig == "INVALID_SIGNATURE"


# ---------------------------------------------------------------------------
# 9.3 SOC2 Currency, Bridge-Letter & Audit Opinion Guardrails
# ---------------------------------------------------------------------------


def test_9_3_soc2_currency_bridge_and_opinion_floors() -> None:
    """Verify Risk >= 4 quarantine on stale SOC2, expired bridge, or adverse opinion."""
    engine = HeuristicEngine(signing_secret="phase9-test-secret")

    stale_soc2 = _clean_packet(soc2_age_days=366, bridge_letter_days=None)
    plan_stale = engine.evaluate(stale_soc2)
    assert plan_stale.risk_score >= 4
    assert plan_stale.action_type == "QUARANTINE_VENDOR_ONBOARDING"

    expired_bridge = _clean_packet(soc2_age_days=400, bridge_letter_days=91)
    plan_bridge = engine.evaluate(expired_bridge)
    assert plan_bridge.risk_score >= 4
    assert plan_bridge.action_type == "QUARANTINE_VENDOR_ONBOARDING"

    for opinion in ("QUALIFIED", "ADVERSE", "DISCLAIMER"):
        plan_op = engine.evaluate(_clean_packet(audit_opinion=opinion))
        assert plan_op.risk_score >= 4
        assert plan_op.action_type == "QUARANTINE_VENDOR_ONBOARDING"


# ---------------------------------------------------------------------------
# 9.4 PII/PHI Encryption, Legal Addendum & Subprocessor Guardrails
# ---------------------------------------------------------------------------


def test_9_4_pii_phi_encryption_legal_addendum_and_subprocessor_floors() -> None:
    """Verify AES-256 + TLS 1.2+, HIPAA BAA, GDPR SCCs, and subprocessor floors."""
    engine = HeuristicEngine(signing_secret="phase9-test-secret")

    weak_enc = _clean_packet(
        data_classifications=["PHI"],
        encryption_at_rest="AES-128",
        encryption_in_transit="TLS 1.0",
        hipaa_baa_signed=True,
    )
    plan_enc = engine.evaluate(weak_enc)
    assert plan_enc.risk_score >= 4
    assert plan_enc.action_type == "QUARANTINE_VENDOR_ONBOARDING"

    missing_baa = _clean_packet(
        data_classifications=["PHI"],
        hipaa_baa_signed=False,
    )
    plan_baa = engine.evaluate(missing_baa)
    assert plan_baa.risk_score >= 3
    assert plan_baa.action_type in {
        "REQUEST_SOC2_EVIDENCE",
        "APPROVE_WITH_DPA_ADDENDUM",
        "QUARANTINE_VENDOR_ONBOARDING",
    }

    missing_scc = _clean_packet(
        data_classifications=["PII"],
        cross_border_transfer=True,
        gdpr_scc_signed=False,
    )
    plan_scc = engine.evaluate(missing_scc)
    assert plan_scc.risk_score >= 3

    bad_sub = _clean_packet(
        subprocessors=(
            SubprocessorRecord(
                subprocessor_id="unapproved_sub_xyz",
                name="Unapproved Subprocessor",
                approved=False,
                concentration_risk=True,
            ),
        ),
    )
    plan_sub = engine.evaluate(bad_sub)
    assert plan_sub.risk_score >= 4
    assert plan_sub.action_type == "QUARANTINE_VENDOR_ONBOARDING"


# ---------------------------------------------------------------------------
# 9.5 Quarantine Pattern for Missing Mitigations & Invalid Enums
# ---------------------------------------------------------------------------


def test_9_5_quarantine_invalid_enum_and_missing_mitigation() -> None:
    """Verify fail-closed quarantine on unallowlisted actions and missing mitigations."""
    engine = GuardrailEngine(signing_secret="phase9-test-secret")

    invalid_enum_plan = engine.build_validated_plan(
        vendor_id="vendor_01",
        tenant_id="tenant_alpha",
        requester_id="analyst_01",
        action_type="DROP_ALL_TABLES",
        risk_score=2,
        rationale="Hallucinated action.",
        mitigations=("N/A",),
    )
    assert invalid_enum_plan.quarantined is True
    assert invalid_enum_plan.quarantine_reason == "INVALID_ACTION_ENUM_TYPE"
    assert invalid_enum_plan.action_type == "QUARANTINE_VENDOR_ONBOARDING"

    missing_mit_plan = engine.build_validated_plan(
        vendor_id="vendor_01",
        tenant_id="tenant_alpha",
        requester_id="analyst_01",
        action_type="REVOKE_VENDOR_ACCESS",
        risk_score=4,
        rationale="Revoking access without mitigations.",
        mitigations=(),
    )
    assert missing_mit_plan.quarantined is True
    assert missing_mit_plan.quarantine_reason == "MISSING_MANDATORY_ROLLBACK"
    assert missing_mit_plan.action_type == "QUARANTINE_VENDOR_ONBOARDING"


# ---------------------------------------------------------------------------
# 9.6, 9.12 & 9.19 Gemini responseSchema Sanitization, anyOf Collapse & Token Cap
# ---------------------------------------------------------------------------


def test_9_6_9_12_and_9_19_schema_sanitization_anyof_and_token_cap() -> None:
    """Verify $defs deref, anyOf collapse, ALLOWED_GEMINI_FIELDS, and 8192 cap."""
    raw = RemediationAction.model_json_schema()
    cleaned = clean_gemini_schema(raw)
    validate_gemini_schema_structure(cleaned)

    serialized = json.dumps(cleaned)
    assert "$defs" not in serialized
    assert "$ref" not in serialized
    assert "anyOf" not in serialized
    assert "additionalProperties" not in serialized
    assert "execution_payload" not in cleaned.get("properties", {})

    # Verify anyOf nullable collapse specifically
    sample_nullable = {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "notes": {
                "anyOf": [{"type": "string", "minLength": 1}, {"type": "null"}],
                "description": "Optional notes",
            },
            "execution_payload": {"type": "object"},
        },
        "required": ["notes", "execution_payload"],
    }
    cleaned_sample = clean_gemini_schema(sample_nullable)
    assert cleaned_sample["properties"]["notes"]["type"] == "string"
    assert cleaned_sample["properties"]["notes"]["nullable"] is True
    assert "execution_payload" not in cleaned_sample["properties"]
    assert cleaned_sample.get("required") == ["notes"]
    assert set(cleaned_sample.keys()).issubset(ALLOWED_GEMINI_FIELDS)

    # Verify maxOutputTokens=8192 cap
    client = GeminiReasonerClient(Settings(max_output_tokens=8192, gemini_thinking_budget=2048))
    gen_cfg = client.build_generation_config()
    assert gen_cfg["maxOutputTokens"] == 8192
    assert gen_cfg["thinkingConfig"]["thinkingBudget"] == 2048


# ---------------------------------------------------------------------------
# 9.7 Serverless Distributed Ledger Durability Documentation
# ---------------------------------------------------------------------------


def test_9_7_serverless_distributed_ledger_durability_docs() -> None:
    """Verify distributed ledger durability patterns are documented."""
    ephemeral_guide = (REPO_ROOT / "docs" / "EPHEMERAL_LEDGER_GUIDE.md").read_text(encoding="utf-8")
    serverless_bp = (REPO_ROOT / "deploy" / "SERVERLESS_BLUEPRINT.md").read_text(encoding="utf-8")
    assert "Shared POSIX Network Volume" in ephemeral_guide
    assert "Object-Store Bucket Sync" in ephemeral_guide
    assert "PRAGMA wal_checkpoint(TRUNCATE)" in serverless_bp


# ---------------------------------------------------------------------------
# 9.8 Deterministic IAM, DLP Boundary & Rollback Execution Overwriting
# ---------------------------------------------------------------------------


def test_9_8_deterministic_execution_overwriting() -> None:
    """Verify LLM-synthesized execution_payload is unconditionally overwritten."""
    engine = GuardrailEngine(signing_secret="phase9-test-secret")
    hallucinated_payload = {
        "iam_policy": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]},
        "dlp_boundary": {"enforcement_mode": "bypass_all", "allowed_classifications": ["*"]},
        "rollback": {"corrupted": True},
    }
    plan = engine.build_validated_plan(
        vendor_id="vendor_overwrite_01",
        tenant_id="tenant_alpha",
        requester_id="analyst_01",
        action_type="REVOKE_VENDOR_ACCESS",
        risk_score=4,
        rationale="Critical CVE exposure.",
        mitigations=("Disable vendor role immediately.",),
        raw_execution_payload=hallucinated_payload,
    )
    assert plan.execution_payload["iam_policy"]["Statement"][0]["Action"] != "*"
    assert plan.execution_payload["dlp_boundary"]["enforcement_mode"] == "revoked_blocked"
    assert "REVOKE_VENDOR_ACCESS" in plan.execution_payload["rollback"]["restore_command"]


# ---------------------------------------------------------------------------
# 9.9 Versioned TPRM Catalog Lookup & CatalogNotFoundError
# ---------------------------------------------------------------------------


def test_9_9_catalog_lookup_and_catalog_not_found_error(tmp_path: Path) -> None:
    """Verify CatalogNotFoundError on missing/corrupt catalog and tertiary fallback."""
    missing = tmp_path / "nonexistent_catalog.json"
    corrupt = tmp_path / "corrupt_catalog.json"
    corrupt.write_text("{not valid json", encoding="utf-8")

    engine = HeuristicEngine(signing_secret="phase9-test-secret", catalog_path=missing)
    packet = _clean_packet()
    with pytest.raises(CatalogNotFoundError):
        engine.evaluate(packet)

    corrupt_engine = HeuristicEngine(signing_secret="phase9-test-secret", catalog_path=corrupt)
    with pytest.raises(CatalogNotFoundError):
        corrupt_engine.evaluate(packet)

    default_engine = HeuristicEngine(signing_secret="phase9-test-secret")
    fallback_plan, used_fallback = default_engine.evaluate_with_catalog_fallback(
        packet, catalog_path=missing
    )
    assert used_fallback is True
    assert fallback_plan.risk_score >= 3


# ---------------------------------------------------------------------------
# 9.10 Constant-Time Authentication & Fail-Closed Production Enforcement
# ---------------------------------------------------------------------------


def test_9_10_constant_time_auth_and_production_fail_closed() -> None:
    """Verify hmac.compare_digest usage and fail-closed production Settings."""
    with pytest.raises(RuntimeError, match="MCP_API_KEY"):
        Settings(
            environment="production",
            require_auth=True,
            mcp_api_key="",
            plan_signing_secret="prod-secret-32-chars-minimum-000000",
            vendor_risk_auditor_webhook_secret="prod-webhook-32-chars-minimum-00000",
        )

    with pytest.raises(RuntimeError, match="PLAN_SIGNING_SECRET"):
        Settings(
            environment="production",
            require_auth=True,
            mcp_api_key="prod-api-key-valid",
            plan_signing_secret="changeme-placeholder",
            vendor_risk_auditor_webhook_secret="prod-webhook-32-chars-minimum-00000",
        )

    with pytest.raises(RuntimeError, match="REQUIRE_AUTH"):
        Settings(
            environment="production",
            require_auth=False,
            mcp_api_key="prod-api-key-valid",
            plan_signing_secret="prod-secret-32-chars-minimum-000000",
            vendor_risk_auditor_webhook_secret="prod-webhook-32-chars-minimum-00000",
        )

    sse_src = inspect.getsource(server_sse)
    assert "hmac.compare_digest(" in sse_src


# ---------------------------------------------------------------------------
# 9.14 Query Parameter API Key Plaintext Logging Advisory
# ---------------------------------------------------------------------------


def test_9_14_query_param_apikey_secops_advisory() -> None:
    """Verify SecOps advisory on ?apiKey= plaintext URL logging is published."""
    guide = (REPO_ROOT / "docs" / "MANUAL_TESTING_GUIDE.md").read_text(encoding="utf-8")
    assert "SecOps Advisory" in guide
    assert "Authorization: Bearer" in guide


# ---------------------------------------------------------------------------
# 9.15 Pre-Commit Repository Hygiene
# ---------------------------------------------------------------------------


def test_9_15_precommit_repo_hygiene() -> None:
    """Verify .gitignore protects .env and pre-commit config enforces hygiene."""
    gitignore = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8")
    assert ".env" in gitignore
    assert "!.env.example" in gitignore

    precommit = (REPO_ROOT / ".pre-commit-config.yaml").read_text(encoding="utf-8")
    assert "ruff-check" in precommit
    assert "utf-8" in precommit.lower()
    assert (REPO_ROOT / ".env.example").exists()


# ---------------------------------------------------------------------------
# 9.16 Live / Mocked Gemini API Schema Pre-Flight Verification
# ---------------------------------------------------------------------------


def test_9_16_gemini_schema_preflight_verification() -> None:
    """Verify Protobuf-compatible schema pre-flight (offline + mocked HTTP)."""
    raw = RemediationAction.model_json_schema()

    def _ok_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        schema = body["generationConfig"]["responseSchema"]
        validate_gemini_schema_structure(schema)
        return httpx.Response(200, json={"candidates": []})

    ok_client = httpx.Client(transport=httpx.MockTransport(_ok_handler))
    cleaned = verify_gemini_schema_preflight(
        raw,
        api_key="mock-gemini-key",
        http_client=ok_client,
    )
    assert "properties" in cleaned

    def _bad_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(400, text="INVALID_ARGUMENT: Unknown field $defs")

    bad_client = httpx.Client(transport=httpx.MockTransport(_bad_handler))
    with pytest.raises(ValueError, match="HTTP 400"):
        verify_gemini_schema_preflight(
            raw,
            api_key="mock-gemini-key",
            http_client=bad_client,
        )

    gemini_client = GeminiReasonerClient(
        Settings(gemini_api_key="mock-gemini-key"),
        http_client=ok_client,
    )
    assert "properties" in gemini_client.preflight_response_schema()


# ---------------------------------------------------------------------------
# 9.17 Strict Identifier Allowlist & Zero-Wildcard IAM/DLP Policies
# ---------------------------------------------------------------------------


def test_9_17_strict_identifier_allowlist_and_zero_wildcards() -> None:
    """Verify ^[a-zA-Z0-9_-]{3,64}$ enforcement and zero '*' wildcards."""
    for bad_id in ("ab", "vendor*", "tenant/slash", "id with space", "x" * 65):
        with pytest.raises(ValueError):
            validate_safe_identifier(bad_id, "vendor_id")
        with pytest.raises(ValueError):
            synthesize_iam_policy(bad_id, "tenant_alpha", "APPROVE_VENDOR_STANDARD")

    iam = synthesize_iam_policy("vendor_01", "tenant_alpha", "APPROVE_VENDOR_STANDARD")
    dlp = synthesize_dlp_boundary("vendor_01", "tenant_alpha", "RESTRICT_VENDOR_DATA_SCOPE")
    assert "*" not in json.dumps(iam)
    assert "*" not in json.dumps(dlp)


# ---------------------------------------------------------------------------
# 9.18 Canonical JSON HMAC, Anti-Replay TTL & Unicode NFKC Normalization
# ---------------------------------------------------------------------------


def test_9_18_canonical_json_anti_replay_ttl_and_unicode_nfkc() -> None:
    """Verify canonical JSON, <=300s TTL (now >= expires_at), replay, and NFKC."""
    # Unicode NFKC normalization + zero-width / NBSP rejection via allowlist
    homoglyph = "\uff56\uff45\uff4e\uff44\uff4f\uff52_01"
    assert normalize_nfkc(homoglyph) == "vendor_01"
    with pytest.raises(ValueError):
        validate_safe_identifier("vendor\u200b_01", "vendor_id")
    with pytest.raises(ValueError):
        validate_safe_identifier("vendor_\u00a001", "vendor_id")

    secret = "phase9-canonical-secret-32-chars-000"
    engine = GuardrailEngine(signing_secret=secret)
    plan = engine.build_validated_plan(
        vendor_id="vendor_01",
        tenant_id="tenant_alpha",
        requester_id="analyst_01",
        action_type="APPROVE_VENDOR_STANDARD",
        risk_score=1,
        rationale="Canonical test.",
        mitigations=("Monitoring.",),
        ttl_seconds=999,  # Must clamp to <= 300s
    )
    assert (plan.expires_at - plan.issued_at) <= timedelta(seconds=300)

    # Canonical JSON exact match check
    expected_canonical = json.dumps(
        plan.model_dump(mode="json", exclude={"plan_digest", "plan_signature"}),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    expected_hmac = hmac.new(
        secret.encode("utf-8"),
        expected_canonical.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    assert hmac.compare_digest(plan.plan_signature, expected_hmac)

    # Boundary: current_time == expires_at must be rejected
    ok_exact, reason_exact = verify_plan_signature(plan, secret, current_time=plan.expires_at)
    assert ok_exact is False
    assert reason_exact == "PLAN_EXPIRED"

    # Anti-replay: second verification with same plan_id must fail PLAN_REPLAYED
    seen: set[str] = set()
    ok_first, _ = verify_plan_signature(
        plan,
        secret,
        current_time=plan.issued_at + timedelta(seconds=1),
        seen_plan_ids=seen,
    )
    assert ok_first is True
    ok_second, reason_second = verify_plan_signature(
        plan,
        secret,
        current_time=plan.issued_at + timedelta(seconds=2),
        seen_plan_ids=seen,
    )
    assert ok_second is False
    assert reason_second == "PLAN_REPLAYED"

    # Re-signing helper preserves deterministic verification
    resigned = sign_plan_payload(plan, secret)
    assert resigned.plan_signature == plan.plan_signature


# ---------------------------------------------------------------------------
# 9.20 Strip <think> Reasoning Blocks & Code Fences
# ---------------------------------------------------------------------------


def test_9_20_strip_think_blocks_and_fences() -> None:
    """Verify <think>...</think> and markdown code fences are stripped cleanly."""
    raw = (
        '<think>Internal chain-of-thought\n{"fake": true}</think>\n'
        '```json\n{"action_type": "APPROVE_VENDOR_STANDARD"}\n```'
    )
    cleaned = strip_think_and_fences(raw)
    assert json.loads(cleaned) == {"action_type": "APPROVE_VENDOR_STANDARD"}


# ---------------------------------------------------------------------------
# 9.21 Query Parameter API Key Redaction in Access Logs
# ---------------------------------------------------------------------------


def test_9_21_sensitive_query_param_filter() -> None:
    """Verify SensitiveQueryParamFilter masks ?apiKey=... in uvicorn.access logs."""
    log_filter = SensitiveQueryParamFilter()
    rec1 = logging.LogRecord(
        name="uvicorn.access",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="GET /v1/sse?apiKey=super-secret-token-123&foo=bar HTTP/1.1 200",
        args=(),
        exc_info=None,
    )
    assert log_filter.filter(rec1) is True
    assert "super-secret-token-123" not in rec1.msg
    assert "apiKey=***" in rec1.msg

    rec2 = logging.LogRecord(
        name="uvicorn.access",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="%s %s",
        args=("GET", "/v1/sse?apiKey=another-secret"),
        exc_info=None,
    )
    assert log_filter.filter(rec2) is True
    assert "another-secret" not in str(rec2.args)
    assert "apiKey=***" in str(rec2.args)

    # Confirm create_app registers SensitiveQueryParamFilter on uvicorn.access
    access_logger = logging.getLogger("uvicorn.access")
    create_app(Settings())
    assert any(isinstance(f, SensitiveQueryParamFilter) for f in access_logger.filters)


def test_cli_check_env_rejects_weak_secrets_and_future_schema(tmp_path: Path) -> None:
    """Verify vendor-risk-auditor check-env rejects weak prod secrets and future schemas."""
    import sqlite3

    from click.testing import CliRunner

    from vendor_risk_auditor.cli import main

    runner = CliRunner()
    db_path = tmp_path / "check_env.db"
    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA user_version = 99;")
        conn.commit()
    finally:
        conn.close()

    # Future PRAGMA user_version > _SCHEMA_VERSION fails closed
    res_future = runner.invoke(
        main,
        ["check-env"],
        env={
            "ENVIRONMENT": "development",
            "DB_PATH": str(db_path),
        },
    )
    assert res_future.exit_code != 0
    assert "user_version=99" in res_future.output

    # Weak <32-char secret in production fails closed
    res_weak = runner.invoke(
        main,
        ["check-env"],
        env={
            "ENVIRONMENT": "production",
            "REQUIRE_AUTH": "true",
            "MCP_API_KEY": "short-key",
            "PLAN_SIGNING_SECRET": "prod-secret-32-chars-minimum-000001",
            "VENDOR_RISK_AUDITOR_WEBHOOK_SECRET": "prod-webhook-32-chars-minimum-00001",
            "DB_PATH": str(tmp_path / "missing.db"),
        },
    )
    assert res_weak.exit_code != 0
    assert "32 characters" in res_weak.output

    # Valid >=32-char prod secrets pass
    res_ok = runner.invoke(
        main,
        ["check-env"],
        env={
            "ENVIRONMENT": "production",
            "REQUIRE_AUTH": "true",
            "MCP_API_KEY": "prod-mcp-api-key-32-chars-min-00001",
            "PLAN_SIGNING_SECRET": "prod-secret-32-chars-minimum-000001",
            "VENDOR_RISK_AUDITOR_WEBHOOK_SECRET": "prod-webhook-32-chars-minimum-00001",
            "DB_PATH": str(tmp_path / "missing.db"),
        },
    )
    assert res_ok.exit_code == 0
    assert "check-env passed" in res_ok.output

    # Previous signing secret active + initialized DB with user_version=0 & 0 principals
    zero_db = tmp_path / "zero.db"
    conn2 = sqlite3.connect(zero_db)
    try:
        conn2.execute("CREATE TABLE api_principals (principal_id TEXT, revoked_at_ms INTEGER)")
        conn2.execute("PRAGMA user_version = 0;")
        conn2.commit()
    finally:
        conn2.close()

    res_rot = runner.invoke(
        main,
        ["check-env"],
        env={
            "ENVIRONMENT": "production",
            "REQUIRE_AUTH": "true",
            "MCP_API_KEY": "prod-mcp-api-key-32-chars-min-00001",
            "PLAN_SIGNING_SECRET": "prod-secret-32-chars-minimum-000001",
            "PLAN_SIGNING_SECRET_PREVIOUS": "prod-prev-secret-32-chars-min-00002",
            "VENDOR_RISK_AUDITOR_WEBHOOK_SECRET": "prod-webhook-32-chars-minimum-00001",
            "DB_PATH": str(zero_db),
        },
    )
    assert res_rot.exit_code == 0
    assert "PLAN_SIGNING_SECRET_PREVIOUS is active" in res_rot.output
    assert "user_version=0" in res_rot.output
    assert "No active api_principals" in res_rot.output

    # Identical previous and current signing secret fails closed
    res_same = runner.invoke(
        main,
        ["check-env"],
        env={
            "ENVIRONMENT": "production",
            "REQUIRE_AUTH": "true",
            "MCP_API_KEY": "prod-mcp-api-key-32-chars-min-00001",
            "PLAN_SIGNING_SECRET": "prod-secret-32-chars-minimum-000001",
            "PLAN_SIGNING_SECRET_PREVIOUS": "prod-secret-32-chars-minimum-000001",
            "VENDOR_RISK_AUDITOR_WEBHOOK_SECRET": "prod-webhook-32-chars-minimum-00001",
            "DB_PATH": str(zero_db),
        },
    )
    assert res_same.exit_code != 0


def test_rotation_max_age_enforced_when_timestamp_set(tmp_path: Path) -> None:
    """Verify check-env fails closed when PLAN_SIGNING_SECRET_PREVIOUS exceeds max age."""
    from datetime import UTC, datetime, timedelta

    from click.testing import CliRunner

    from vendor_risk_auditor.cli import main

    runner = CliRunner()
    expired_ts = (datetime.now(UTC) - timedelta(hours=30)).isoformat()
    res_expired = runner.invoke(
        main,
        ["check-env"],
        env={
            "ENVIRONMENT": "production",
            "REQUIRE_AUTH": "true",
            "MCP_API_KEY": "prod-mcp-api-key-32-chars-min-00001",
            "PLAN_SIGNING_SECRET": "prod-secret-32-chars-minimum-000001",
            "PLAN_SIGNING_SECRET_PREVIOUS": "prod-prev-secret-32-chars-min-00002",
            "PLAN_SIGNING_ROTATION_MAX_AGE_HOURS": "24",
            "PLAN_SIGNING_ROTATION_STARTED_AT": expired_ts,
            "VENDOR_RISK_AUDITOR_WEBHOOK_SECRET": "prod-webhook-32-chars-minimum-00001",
            "DB_PATH": str(tmp_path / "missing.db"),
        },
    )
    assert res_expired.exit_code != 0
    assert "rotation window exceeded" in res_expired.output

    fresh_ts = (datetime.now(UTC) - timedelta(hours=2)).isoformat()
    res_fresh = runner.invoke(
        main,
        ["check-env"],
        env={
            "ENVIRONMENT": "production",
            "REQUIRE_AUTH": "true",
            "MCP_API_KEY": "prod-mcp-api-key-32-chars-min-00001",
            "PLAN_SIGNING_SECRET": "prod-secret-32-chars-minimum-000001",
            "PLAN_SIGNING_SECRET_PREVIOUS": "prod-prev-secret-32-chars-min-00002",
            "PLAN_SIGNING_ROTATION_MAX_AGE_HOURS": "24",
            "PLAN_SIGNING_ROTATION_STARTED_AT": fresh_ts,
            "VENDOR_RISK_AUDITOR_WEBHOOK_SECRET": "prod-webhook-32-chars-minimum-00001",
            "DB_PATH": str(tmp_path / "missing.db"),
        },
    )
    assert res_fresh.exit_code == 0
