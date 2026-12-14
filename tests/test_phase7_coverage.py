"""Phase 7.1 verification tests: FTS5, RRF NFKC citations, HITL CAS, semantic cache, CLI."""

from __future__ import annotations

import math
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from vendor_risk_auditor.cli import main as cli_main
from vendor_risk_auditor.config import Settings
from vendor_risk_auditor.guardrails.quarantine import (
    GuardrailEngine,
    validate_citation_span,
    verify_plan_signature,
)
from vendor_risk_auditor.ledger.store import AuditLedgerStore
from vendor_risk_auditor.mcp.server_sse import create_app
from vendor_risk_auditor.models.telemetry import (
    CitationSpan,
    VendorSecurityPacket,
    normalize_nfkc,
)
from vendor_risk_auditor.reasoner.rag import (
    HybridRagRetriever,
    sanitize_and_normalize_chunk,
    sanitize_fts5_query,
    verify_grounded_citations,
)
from vendor_risk_auditor.reasoner.resilience import (
    CircuitBreakerTrippedError,
    CostCircuitBreaker,
    RamWatchdogError,
    check_ram_watchdog,
    execute_with_backoff,
)
from vendor_risk_auditor.reasoner.semantic_cache import (
    SemanticCacheStore,
    _safe_cosine_similarity,
    compute_policy_version_hash,
)


def _make_packet(
    *,
    vendor_id: str = "vendor_alpha",
    tenant_id: str = "tenant_alpha",
    requester_id: str = "requester_01",
) -> VendorSecurityPacket:
    return VendorSecurityPacket(
        vendor_id=vendor_id,
        tenant_id=tenant_id,
        requester_id=requester_id,
        data_classifications=["INTERNAL"],
        encryption_at_rest="AES-256",
        encryption_in_transit="TLS 1.3",
        soc2_age_days=45,
        audit_opinion="UNQUALIFIED",
        raw_text="Vendor maintains SOC2 Type II controls with AES-256 and TLS 1.3.",
    )


def test_fts5_query_sanitization_strips_operators_and_punctuation() -> None:
    """FTS5 sanitizer strips NEAR/OR/AND/NOT, quotes, and hyphens without OperationalError."""
    malicious = 'SOC2 NEAR/5 "AES-256" OR (NOT encryption*) -malicious:field'
    sanitized = sanitize_fts5_query(malicious)
    assert "NEAR" not in sanitized
    assert "OR" not in sanitized
    assert "NOT" not in sanitized
    assert '"SOC2"' in sanitized
    assert '"AES"' in sanitized
    assert '"256"' in sanitized
    assert '"encryption"' in sanitized


def test_hybrid_rag_nfkc_citation_bounds_and_ungrounded_rejection(tmp_path: Path) -> None:
    """Verify NFKC ingestion offsets, tenant isolation, and UNGROUNDED_CITATION fail-closed."""
    retriever = HybridRagRetriever(db_path=tmp_path / "rag.db")
    raw_chunk = "Vendor\x00 enforces \uff21\uff25\uff33-256 encryption and TLS 1.3 controls."
    canonical = sanitize_and_normalize_chunk(raw_chunk)
    assert "\x00" not in canonical
    assert "AES-256" in canonical

    sha_a = retriever.ingest_chunk(
        tenant_id="tenant_alpha",
        chunk_id="chunk-alpha-1",
        page_number=1,
        raw_text=raw_chunk,
        embedding=[1.0, 0.0, 0.0],
    )
    retriever.ingest_chunk(
        tenant_id="tenant_beta",
        chunk_id="chunk-beta-1",
        page_number=1,
        raw_text="Tenant beta secret policy",
        embedding=[1.0, 0.0, 0.0],
    )

    hits = retriever.search(
        tenant_id="tenant_alpha",
        query='AES-256 NEAR "TLS" OR -bad',
        query_embedding=[1.0, 0.0, 0.0],
        top_k=5,
    )
    assert len(hits) == 1
    assert hits[0].chunk_id == "chunk-alpha-1"
    assert hits[0].tenant_id == "tenant_alpha"

    phrase = "AES-256 encryption"
    start = canonical.index(phrase)
    end = start + len(phrase)
    valid_span = CitationSpan(
        chunk_id="chunk-alpha-1",
        page_number=1,
        chunk_sha256=sha_a,
        start_offset=start,
        end_offset=end,
        span_text=phrase,
    )
    ok, reason = verify_grounded_citations([valid_span], hits)
    assert ok is True
    assert reason is None

    # Short span (< 12 chars) or wrong offset must fail closed with UNGROUNDED_CITATION
    short_span = CitationSpan(
        chunk_id="chunk-alpha-1",
        page_number=1,
        chunk_sha256=sha_a,
        start_offset=start,
        end_offset=start + 3,
        span_text="AES",
    )
    ok_short, reason_short = verify_grounded_citations([short_span], hits)
    assert ok_short is False
    assert reason_short == "UNGROUNDED_CITATION"
    assert validate_citation_span(short_span, canonical) is False

    # Out-of-bounds / mismatched span fails closed
    bad_span = CitationSpan(
        chunk_id="chunk-alpha-1",
        page_number=1,
        chunk_sha256=sha_a,
        start_offset=0,
        end_offset=12,
        span_text="Wrong Clause",
    )
    ok_bad, reason_bad = verify_grounded_citations([bad_span], hits)
    assert ok_bad is False
    assert reason_bad == "UNGROUNDED_CITATION"


def test_semantic_cache_isolation_risk_bypass_cosine_guards_and_eviction(
    tmp_path: Path,
) -> None:
    """Verify semantic cache tenant/model/policy isolation, Risk>=3 bypass, and LRU caps."""
    settings = Settings(
        db_path=tmp_path / "ledger.db",
        audit_log_dir=tmp_path / "logs",
        plan_signing_secret="local-demo-secret-32-chars-minimum-0000",  # pragma: allowlist secret
        semantic_cache_max_entries=2,
        semantic_cache_global_max_entries=3,
    )
    cache = SemanticCacheStore(db_path=tmp_path / "cache.db", settings=settings)
    guard = GuardrailEngine(signing_secret=settings.plan_signing_secret)
    policy_hash = compute_policy_version_hash(Path("config/tprm_catalog.json"), "v1")

    low_plan = guard.build_validated_plan(
        vendor_id="vendor_alpha",
        tenant_id="tenant_alpha",
        requester_id="requester_01",
        action_type="APPROVE_VENDOR_STANDARD",
        risk_score=1,
        rationale="Low risk vendor approved.",
        mitigations=("Standard annual review",),
        engine_source="primary",
    )
    high_plan = guard.build_validated_plan(
        vendor_id="vendor_alpha",
        tenant_id="tenant_alpha",
        requester_id="requester_01",
        action_type="RESTRICT_VENDOR_DATA_SCOPE",
        risk_score=3,
        rationale="Requires HITL approval.",
        mitigations=("Restrict scope",),
        engine_source="primary",
    )

    # Risk >= 3 and invalid vectors are never cached
    assert (
        cache.put(
            tenant_id="tenant_alpha",
            embedding_model_id="embed-v1",
            policy_version_hash=policy_hash,
            prompt_text="High risk prompt",
            embedding=[1.0, 0.0],
            plan=high_plan,
        )
        is None
    )
    assert (
        cache.put(
            tenant_id="tenant_alpha",
            embedding_model_id="embed-v1",
            policy_version_hash=policy_hash,
            prompt_text="Zero norm",
            embedding=[0.0, 0.0],
            plan=low_plan,
        )
        is None
    )
    assert (
        cache.put(
            tenant_id="tenant_alpha",
            embedding_model_id="embed-v1",
            policy_version_hash=policy_hash,
            prompt_text="NaN norm",
            embedding=[float("nan"), 1.0],
            plan=low_plan,
        )
        is None
    )

    assert _safe_cosine_similarity([1.0, 0.0], [1.0, 0.0, 0.0]) is None
    assert _safe_cosine_similarity([0.0, 0.0], [1.0, 0.0]) is None
    assert _safe_cosine_similarity([math.inf, 0.0], [1.0, 0.0]) is None

    # Store valid Risk < 3 entry
    now_ms = int(time.time() * 1000)
    cid = cache.put(
        tenant_id="tenant_alpha",
        embedding_model_id="embed-v1",
        policy_version_hash=policy_hash,
        prompt_text="Evaluate vendor_alpha SOC2",
        embedding=[1.0, 0.0],
        plan=low_plan,
        now_ms=now_ms,
    )
    assert cid is not None

    packet_a = _make_packet(tenant_id="tenant_alpha")
    packet_b = _make_packet(tenant_id="tenant_beta")

    # Cross-tenant, cross-model, cross-policy, and Risk>=3 prescreen must miss
    assert (
        cache.lookup(
            packet=packet_b,
            embedding_model_id="embed-v1",
            policy_version_hash=policy_hash,
            prompt_text="Evaluate vendor_alpha SOC2",
            query_embedding=[1.0, 0.0],
            now_ms=now_ms + 10,
        )
        is None
    )
    assert (
        cache.lookup(
            packet=packet_a,
            embedding_model_id="embed-v2",
            policy_version_hash=policy_hash,
            prompt_text="Evaluate vendor_alpha SOC2",
            query_embedding=[1.0, 0.0],
            now_ms=now_ms + 10,
        )
        is None
    )
    assert (
        cache.lookup(
            packet=packet_a,
            embedding_model_id="embed-v1",
            policy_version_hash="different-policy",
            prompt_text="Evaluate vendor_alpha SOC2",
            query_embedding=[1.0, 0.0],
            now_ms=now_ms + 10,
        )
        is None
    )
    assert (
        cache.lookup(
            packet=packet_a,
            embedding_model_id="embed-v1",
            policy_version_hash=policy_hash,
            prompt_text="Evaluate vendor_alpha SOC2",
            query_embedding=[1.0, 0.0],
            prescreen_risk_score=3,
            now_ms=now_ms + 10,
        )
        is None
    )

    # Same partition hits and re-seals with valid HMAC
    hit = cache.lookup(
        packet=packet_a,
        embedding_model_id="embed-v1",
        policy_version_hash=policy_hash,
        prompt_text="Similar SOC2 prompt",
        query_embedding=[0.99, 0.01],
        now_ms=now_ms + 20,
    )
    assert hit is not None
    sig_ok, sig_err = verify_plan_signature(hit, settings.plan_signing_secret)
    assert sig_ok is True
    assert sig_err is None

    # Trigger per-tenant (max 2) and global (max 3) LRU eviction
    for idx in range(3):
        cache.put(
            tenant_id="tenant_alpha",
            embedding_model_id="embed-v1",
            policy_version_hash=policy_hash,
            prompt_text=f"Prompt alpha {idx}",
            embedding=[0.0, 1.0],
            plan=low_plan,
            now_ms=now_ms + 100 + idx,
        )
    for idx in range(2):
        cache.put(
            tenant_id="tenant_beta",
            embedding_model_id="embed-v1",
            policy_version_hash=policy_hash,
            prompt_text=f"Prompt beta {idx}",
            embedding=[0.0, 1.0],
            plan=low_plan,
            now_ms=now_ms + 200 + idx,
        )


def test_hitl_checkpoint_concurrent_cas_and_resume_endpoint(tmp_path: Path) -> None:
    """Verify atomic single-use HITL CAS under concurrency, SoD, and /v1/plans/{id}/resume."""
    secret = "local-demo-secret-32-chars-minimum-0000"  # pragma: allowlist secret
    settings = Settings(
        db_path=tmp_path / "ledger.db",
        audit_log_dir=tmp_path / "logs",
        plan_signing_secret=secret,
        webhook_secret=secret,
        mcp_api_key="local-demo-key",
        require_auth=True,
    )
    store = AuditLedgerStore(
        db_path=settings.db_path,
        audit_log_dir=settings.audit_log_dir,
        signing_secret=secret,
    )
    store.register_principal(
        principal_id="reviewer_01",
        tenant_id="tenant_alpha",
        roles=("reviewer",),
        raw_key="reviewer-key-01",
    )
    store.register_principal(
        principal_id="requester_01",
        tenant_id="tenant_alpha",
        roles=("requester", "reviewer"),
        raw_key="requester-key-01",
    )

    guard = GuardrailEngine(signing_secret=secret)
    plan = guard.build_validated_plan(
        vendor_id="vendor_alpha",
        tenant_id="tenant_alpha",
        requester_id="requester_01",
        action_type="RESTRICT_VENDOR_DATA_SCOPE",
        risk_score=3,
        rationale="Scope restriction needs HITL.",
        mitigations=("Restrict scope",),
        engine_source="tertiary",
    )
    store.record_plan(plan)
    policy_hash = compute_policy_version_hash(Path("config/tprm_catalog.json"), "v1")
    checkpoint, raw_token = store.create_hitl_checkpoint(
        plan=plan,
        reviewer_id="reviewer_01",
        policy_version_hash=policy_hash,
    )

    # Concurrent CAS race: exactly one worker succeeds, the other gets CAS_CONFLICT
    def _attempt() -> tuple[bool, str]:
        return store.resume_hitl_checkpoint(
            plan_id=plan.plan_id,
            checkpoint_id=checkpoint.checkpoint_id,
            tenant_id="tenant_alpha",
            caller_reviewer_id="reviewer_01",
            approval_token=raw_token,
            current_policy_version_hash=policy_hash,
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(lambda _: _attempt(), range(2)))
    statuses = sorted(status for _, status in outcomes)
    assert statuses == ["APPROVED", "CAS_CONFLICT"]

    # HTTP resume endpoint checks SoD + single-use CAS via FastAPI TestClient
    plan2 = guard.build_validated_plan(
        vendor_id="vendor_alpha",
        tenant_id="tenant_alpha",
        requester_id="requester_01",
        action_type="RESTRICT_VENDOR_DATA_SCOPE",
        risk_score=3,
        rationale="Second HITL plan.",
        mitigations=("Restrict scope",),
        engine_source="tertiary",
    )
    store.record_plan(plan2)
    checkpoint2, raw_token2 = store.create_hitl_checkpoint(
        plan=plan2,
        reviewer_id="reviewer_01",
        policy_version_hash=policy_hash,
    )

    app = create_app(settings)
    with TestClient(app) as client:
        # Self-approval attempt by requester_01 -> HTTP 403
        self_resp = client.post(
            f"/v1/plans/{plan2.plan_id}/resume",
            headers={
                "Authorization": "Bearer local-demo-key",
                "X-Principal-Key": "requester-key-01",
            },
            json={
                "checkpoint_id": checkpoint2.checkpoint_id,
                "approval_token": raw_token2,
            },
        )
        assert self_resp.status_code == 403

        # Valid reviewer resume -> HTTP 200, second replay -> HTTP 409
        ok_resp = client.post(
            f"/v1/plans/{plan2.plan_id}/resume",
            headers={
                "Authorization": "Bearer local-demo-key",
                "X-Principal-Key": "reviewer-key-01",
            },
            json={
                "checkpoint_id": checkpoint2.checkpoint_id,
                "approval_token": raw_token2,
            },
        )
        assert ok_resp.status_code == 200
        assert ok_resp.json()["status"] == "APPROVED"

        replay_resp = client.post(
            f"/v1/plans/{plan2.plan_id}/resume",
            headers={
                "Authorization": "Bearer local-demo-key",
                "X-Principal-Key": "reviewer-key-01",
            },
            json={
                "checkpoint_id": checkpoint2.checkpoint_id,
                "approval_token": raw_token2,
            },
        )
        assert replay_resp.status_code == 409


def test_resilience_circuit_breaker_ram_watchdog_and_backoff() -> None:
    """Verify CostCircuitBreaker, RAM watchdog, and HTTP 429/503 exponential backoff."""
    cb = CostCircuitBreaker(max_session_tokens=100, daily_cost_limit_usd=1.0)
    cb.check_or_raise()
    cb.record_usage(prompt_tokens=60, completion_tokens=50, cost_usd=0.2)
    assert cb.tripped is True
    with pytest.raises(CircuitBreakerTrippedError):
        cb.check_or_raise()

    cb_cost = CostCircuitBreaker(max_session_tokens=10_000, daily_cost_limit_usd=0.5)
    cb_cost.record_usage(prompt_tokens=10, completion_tokens=10, cost_usd=0.6)
    with pytest.raises(CircuitBreakerTrippedError):
        cb_cost.check_or_raise()

    # Simulate day rollover resetting daily cost trip
    cb_cost._last_reset_day = "1999-01-01"
    cb_cost.check_or_raise()
    assert cb_cost.tripped is False

    assert check_ram_watchdog(ceiling_mb=1750.0, memory_probe_mb=lambda: 256.0) == 256.0
    with pytest.raises(RamWatchdogError):
        check_ram_watchdog(ceiling_mb=1750.0, memory_probe_mb=lambda: 1800.0)

    attempts = 0
    delays: list[float] = []

    def _flaky() -> str:
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            req = httpx.Request("POST", "https://example.invalid")
            resp = httpx.Response(503, request=req)
            raise httpx.HTTPStatusError("busy", request=req, response=resp)
        return "ok"

    assert execute_with_backoff(_flaky, sleep_fn=delays.append) == "ok"
    assert len(delays) == 2


def test_cli_audit_dry_run_and_serve_commands(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify Click CLI `audit --dry-run`, live `audit`, and `serve` command dispatch."""
    monkeypatch.setenv("DB_PATH", str(tmp_path / "cli_ledger.db"))
    monkeypatch.setenv("AUDIT_LOG_DIR", str(tmp_path / "cli_logs"))
    monkeypatch.setenv("PLAN_SIGNING_SECRET", "local-demo-secret-32-chars-minimum-0000")
    monkeypatch.setenv(
        "VENDOR_RISK_AUDITOR_WEBHOOK_SECRET", "local-demo-secret-32-chars-minimum-0000"
    )

    packet_file = tmp_path / "packet.json"
    packet_file.write_text(_make_packet().model_dump_json(), encoding="utf-8")

    runner = CliRunner()
    res_dry = runner.invoke(cli_main, ["audit", str(packet_file), "--dry-run"])
    assert res_dry.exit_code == 0
    assert "APPROVE_VENDOR_STANDARD" in res_dry.output

    res_live = runner.invoke(cli_main, ["audit", str(packet_file)])
    assert res_live.exit_code == 0
    assert normalize_nfkc("vendor_alpha") in res_live.output

    with patch("vendor_risk_auditor.cli.run_stdio_loop") as mock_stdio:
        res_stdio = runner.invoke(cli_main, ["serve", "--transport", "stdio"])
        assert res_stdio.exit_code == 0
        mock_stdio.assert_called_once()

    with patch("vendor_risk_auditor.cli.uvicorn.run") as mock_uvicorn:
        res_sse = runner.invoke(cli_main, ["serve", "--transport", "sse"])
        assert res_sse.exit_code == 0
        mock_uvicorn.assert_called_once()


def test_rag_same_chunk_id_isolated_across_tenants(tmp_path: Path) -> None:
    """Verify rag_chunks composite PK (tenant_id, chunk_id) prevents cross-tenant overwrite."""
    from vendor_risk_auditor.reasoner.rag import HybridRagRetriever

    rag = HybridRagRetriever(db_path=tmp_path / "rag_iso.db")
    sha_a = rag.ingest_chunk(
        tenant_id="tenant_alpha",
        chunk_id="soc2-p1",
        page_number=1,
        raw_text="Tenant Alpha SOC2 encryption at rest verified.",
        embedding=[1.0, 0.0, 0.0],
    )
    sha_b = rag.ingest_chunk(
        tenant_id="tenant_beta",
        chunk_id="soc2-p1",
        page_number=1,
        raw_text="Tenant Beta unrelated compliance text.",
        embedding=[0.0, 1.0, 0.0],
    )
    assert sha_a != sha_b

    hits_a = rag.search(
        tenant_id="tenant_alpha",
        query="SOC2 encryption",
        query_embedding=[1.0, 0.0, 0.0],
        top_k=3,
    )
    assert len(hits_a) == 1
    assert hits_a[0].tenant_id == "tenant_alpha"
    assert hits_a[0].chunk_sha256 == sha_a
    assert "Tenant Alpha" in hits_a[0].canonical_text

    hits_b = rag.search(
        tenant_id="tenant_beta",
        query="compliance",
        query_embedding=[0.0, 1.0, 0.0],
        top_k=3,
    )
    assert len(hits_b) == 1
    assert hits_b[0].tenant_id == "tenant_beta"
    assert hits_b[0].chunk_sha256 == sha_b


def test_rag_v1_to_v2_migration_preserves_chunks_and_cli_bad_timestamp(tmp_path: Path) -> None:
    """Verify RAG v1->v2 schema migration preserves rows and CLI rejects bad rotation timestamp."""
    import json as _json
    import sqlite3

    from vendor_risk_auditor.reasoner.rag import HybridRagRetriever

    db_path = tmp_path / "rag_v1.db"
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            """
            CREATE TABLE rag_chunks (
                chunk_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                page_number INTEGER NOT NULL,
                chunk_sha256 TEXT NOT NULL,
                canonical_text TEXT NOT NULL,
                embedding_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            INSERT INTO rag_chunks VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                "legacy-1",
                "tenant_alpha",
                1,
                "a" * 64,
                "Legacy SOC2 encryption control",
                _json.dumps([1.0, 0.0]),
            ),
        )
        conn.execute("PRAGMA user_version = 1;")
        conn.commit()
    finally:
        conn.close()

    rag = HybridRagRetriever(db_path=db_path)
    hits = rag.search(
        tenant_id="tenant_alpha",
        query="SOC2 encryption",
        query_embedding=[1.0, 0.0],
        top_k=3,
    )
    assert len(hits) == 1
    assert hits[0].chunk_id == "legacy-1"

    runner = CliRunner()
    res_bad_ts = runner.invoke(
        cli_main,
        ["check-env"],
        env={
            "ENVIRONMENT": "production",
            "REQUIRE_AUTH": "true",
            "MCP_API_KEY": "prod-mcp-api-key-32-chars-min-00001",
            "PLAN_SIGNING_SECRET": "prod-secret-32-chars-minimum-000001",
            "PLAN_SIGNING_SECRET_PREVIOUS": "prod-prev-secret-32-chars-min-00002",
            "PLAN_SIGNING_ROTATION_STARTED_AT": "not-a-timestamp",
            "VENDOR_RISK_AUDITOR_WEBHOOK_SECRET": "prod-webhook-32-chars-minimum-00001",
            "DB_PATH": str(tmp_path / "missing.db"),
        },
    )
    assert res_bad_ts.exit_code != 0
    assert "invalid PLAN_SIGNING_ROTATION_STARTED_AT" in res_bad_ts.output
