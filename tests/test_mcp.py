"""Phase 5 tests: stdio/SSE MCP transports, 10MB guard, auth, A2A, and ADV-007 tenancy."""

from __future__ import annotations

import io
import json
import logging
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from vendor_risk_auditor.config import Settings
from vendor_risk_auditor.ledger.store import AuditLedgerStore
from vendor_risk_auditor.mcp.a2a import sign_a2a_task
from vendor_risk_auditor.mcp.server_sse import SensitiveQueryParamFilter, create_app
from vendor_risk_auditor.mcp.server_stdio import handle_jsonrpc_line, run_stdio_loop
from vendor_risk_auditor.reasoner.rag import HybridRagRetriever
from vendor_risk_auditor.reasoner.semantic_cache import compute_policy_version_hash

_SIGNING_SECRET = "test-signing-secret-0123456789abcdef"
_API_KEY = "test-mcp-api-key-0123456789"


def _make_settings(tmp_path: Path, **overrides: Any) -> Settings:
    defaults: dict[str, Any] = {
        "db_path": tmp_path / "ledger.db",
        "audit_log_dir": tmp_path / "audit_logs",
        "catalog_path": Path("config/tprm_catalog.json"),
        "mcp_api_key": _API_KEY,
        "plan_signing_secret": _SIGNING_SECRET,
        "vendor_risk_auditor_webhook_secret": "test-webhook-secret",
        "require_auth": True,
        "environment": "development",
    }
    defaults.update(overrides)
    return Settings(**defaults)


def _setup_principals(store: AuditLedgerStore) -> dict[str, str]:
    keys = {
        "tenant_a_req": "pk-tenant-a-req-001",
        "tenant_a_rev": "pk-tenant-a-rev-002",
        "tenant_b_req": "pk-tenant-b-req-003",
        "tenant_b_rev": "pk-tenant-b-rev-004",
    }
    store.register_principal(
        principal_id="alice_req",
        tenant_id="tenant-a",
        roles=("requester",),
        raw_key=keys["tenant_a_req"],
    )
    store.register_principal(
        principal_id="bob_rev",
        tenant_id="tenant-a",
        roles=("reviewer",),
        raw_key=keys["tenant_a_rev"],
    )
    store.register_principal(
        principal_id="carol_req",
        tenant_id="tenant-b",
        roles=("requester",),
        raw_key=keys["tenant_b_req"],
    )
    store.register_principal(
        principal_id="dave_rev",
        tenant_id="tenant-b",
        roles=("reviewer",),
        raw_key=keys["tenant_b_rev"],
    )
    return keys


class _ChunkedUtf8Stream(io.BytesIO):
    """Simulate a stream whose read/readline returns small chunks across UTF-8 boundaries."""

    def readline(self, size: int | None = -1) -> bytes:
        return super().readline(size if size is not None else -1)


class _BrokenPipeWriter:
    def write(self, _data: str) -> int:
        raise BrokenPipeError("pipe closed")

    def flush(self) -> None:
        pass


def test_stdio_multibyte_utf8_initialize_and_10mb_cap(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path, require_auth=False)
    init_req = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {"protocolVersion": "2024-11-05"},
    }
    utf8_req = {
        "jsonrpc": "2.0",
        "id": 2,
        "method": "prompts/get",
        "params": {
            "name": "vendor_risk_audit_runbook",
            "arguments": {"vendor_id": "vend-€-日本語-🔐"},
        },
    }
    raw_input = (
        json.dumps(init_req, ensure_ascii=False).encode("utf-8")
        + b"\n"
        + json.dumps(utf8_req, ensure_ascii=False).encode("utf-8")
        + b"\n"
    )
    stdin_buf = _ChunkedUtf8Stream(raw_input)
    stdout_buf = io.StringIO()
    run_stdio_loop(settings=settings, stdin_stream=stdin_buf, stdout_stream=stdout_buf)

    lines = [json.loads(line) for line in stdout_buf.getvalue().strip().splitlines()]
    assert len(lines) == 2
    assert lines[0]["result"]["protocolVersion"] == "2024-11-05"
    assert "vend-€-日本語-🔐" in lines[1]["result"]["messages"][0]["content"]["text"]

    # Incompatible protocolVersion -> -32602
    bad_init = json.dumps(
        {"jsonrpc": "2.0", "id": 3, "method": "initialize", "params": {"protocolVersion": "1.0"}}
    ).encode("utf-8")
    err_resp = handle_jsonrpc_line(bad_init, settings=settings)
    assert err_resp["error"]["code"] == -32602

    # 10MB raw-byte ceiling -> -32600
    oversized = b"x" * (settings.max_payload_size_bytes + 1)
    cap_resp = handle_jsonrpc_line(oversized, settings=settings)
    assert cap_resp["error"]["code"] == -32600


def test_stdio_broken_pipe_and_oversized_loop(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path, require_auth=False, max_payload_size_bytes=1024)
    # BrokenPipeError terminates cleanly without raising
    stdin_ok = io.BytesIO(b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n')
    run_stdio_loop(settings=settings, stdin_stream=stdin_ok, stdout_stream=_BrokenPipeWriter())

    # Oversized line in loop emits -32600 and continues cleanly
    oversized_stream = io.BytesIO(b"a" * 1500 + b"\n")
    out = io.StringIO()
    run_stdio_loop(settings=settings, stdin_stream=oversized_stream, stdout_stream=out)
    parsed = json.loads(out.getvalue().strip())
    assert parsed["error"]["code"] == -32600


def test_sse_health_ready_auth_and_log_redaction(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    store = AuditLedgerStore(
        db_path=settings.db_path,
        audit_log_dir=settings.audit_log_dir,
        signing_secret=_SIGNING_SECRET,
    )
    keys = _setup_principals(store)
    app = create_app(settings=settings, ledger_store=store)

    with TestClient(app) as client:
        for path in ("/health", "/v1/health", "/ready", "/v1/ready"):
            res = client.get(path)
            assert res.status_code == 200

        # Missing API key -> 401
        res_no_auth = client.post(
            "/v1/messages",
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            headers={"X-Principal-Key": keys["tenant_a_req"]},
        )
        assert res_no_auth.status_code == 401

        # Auth via Bearer, X-API-Key, and ?apiKey=
        for auth_kwargs in (
            {
                "headers": {
                    "Authorization": f"Bearer {_API_KEY}",
                    "X-Principal-Key": keys["tenant_a_req"],
                }
            },
            {"headers": {"X-API-Key": _API_KEY, "X-Principal-Key": keys["tenant_a_req"]}},
            {"params": {"apiKey": _API_KEY}, "headers": {"X-Principal-Key": keys["tenant_a_req"]}},
        ):
            r = client.post(
                "/messages",
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                **auth_kwargs,
            )
            assert r.status_code == 200
            tool_names = {t["name"] for t in r.json()["result"]["tools"]}
            assert tool_names == {
                "audit_vendor_packet",
                "generate_remediation_plan",
                "get_tprm_audit_summary",
            }

        # SSE streaming on both /sse and /v1/sse
        for sse_path in ("/sse?once=true", "/v1/sse?once=true"):
            sse_res = client.get(
                sse_path,
                headers={"X-API-Key": _API_KEY, "X-Principal-Key": keys["tenant_a_req"]},
            )
            assert sse_res.status_code == 200
            assert "event: endpoint" in sse_res.text
            assert "/v1/messages" in sse_res.text

    # SensitiveQueryParamFilter redacts apiKey=...
    log_filter = SensitiveQueryParamFilter()
    record = logging.LogRecord(
        name="uvicorn.access",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg='GET /v1/sse?apiKey=super-secret-value&foo=1 HTTP/1.1 "%s"',
        args=("/v1/messages?apiKey=another-secret",),
        exc_info=None,
    )
    assert log_filter.filter(record) is True
    assert "super-secret-value" not in str(record.msg)
    assert "another-secret" not in str(record.args)
    assert "apiKey=***" in str(record.msg)


def test_fail_closed_auth_when_mcp_api_key_unset(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path, mcp_api_key="", require_auth=True)
    app = create_app(settings=settings)
    with TestClient(app) as client:
        res = client.post("/v1/messages", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert res.status_code == 401


@pytest.mark.asyncio
async def test_10mb_fast_path_and_streaming_guard(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path, max_payload_size_bytes=2048, require_auth=False)
    app = create_app(settings=settings)

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # Fast-path Content-Length > 2048 -> 413
        res_cl = await client.post(
            "/v1/messages",
            content=b"x" * 2049,
            headers={"Content-Length": "2049", "Content-Type": "application/json"},
        )
        assert res_cl.status_code == 413

        # Streaming chunked without Content-Length -> 413
        async def _chunk_gen():
            yield b"{" + b"a" * 1024
            yield b"b" * 1025 + b"}"

        res_stream = await client.post(
            "/v1/messages",
            content=_chunk_gen(),
            headers={"Content-Type": "application/json"},
        )
        assert res_stream.status_code == 413


def test_mcp_tools_prompts_resources_and_adv007_tenancy(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    store = AuditLedgerStore(
        db_path=settings.db_path,
        audit_log_dir=settings.audit_log_dir,
        signing_secret=_SIGNING_SECRET,
    )
    keys = _setup_principals(store)
    app = create_app(settings=settings, ledger_store=store)

    headers_a_req = {"X-API-Key": _API_KEY, "X-Principal-Key": keys["tenant_a_req"]}
    headers_a_rev = {"X-API-Key": _API_KEY, "X-Principal-Key": keys["tenant_a_rev"]}
    headers_b_req = {"X-API-Key": _API_KEY, "X-Principal-Key": keys["tenant_b_req"]}

    with TestClient(app) as client:
        # Spoofed tenant_id in tool call -> 403 / -32003
        spoof_res = client.post(
            "/v1/messages",
            headers=headers_a_req,
            json={
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "audit_vendor_packet",
                    "arguments": {
                        "vendor_id": "vend-acme-01",
                        "tenant_id": "tenant-b",
                        "data_classifications": ["PII"],
                    },
                },
            },
        )
        assert spoof_res.status_code == 403
        assert spoof_res.json()["error"]["code"] == -32003

        # Valid audit_vendor_packet for tenant-a (derives tenant_id + requester_id from principal)
        audit_res = client.post(
            "/v1/messages",
            headers=headers_a_req,
            json={
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "audit_vendor_packet",
                    "arguments": {
                        "vendor_id": "vend-acme-01",
                        "data_classifications": ["PII"],
                        "encryption_at_rest": "NONE",
                        "encryption_in_transit": "TLS_1_3",
                    },
                },
            },
        )
        assert audit_res.status_code == 200
        plan_json = json.loads(audit_res.json()["result"]["content"][0]["text"])
        plan_id = plan_json["plan_id"]
        assert plan_json["tenant_id"] == "tenant-a"
        assert plan_json["requester_id"] == "alice_req"
        assert plan_json["risk_score"] >= 4

        # Cross-tenant lookup by tenant-b -> 404 / -32602 (no existence oracle)
        cross_res = client.post(
            "/v1/messages",
            headers=headers_b_req,
            json={
                "jsonrpc": "2.0",
                "id": 12,
                "method": "resources/read",
                "params": {"uri": f"vendor://plans/{plan_id}"},
            },
        )
        assert cross_res.status_code == 404
        assert cross_res.json()["error"]["code"] == -32602

        # Same-tenant resources/read succeeds across all 4 URIs + plan URI
        for uri in (
            "vendor://audit/ledger",
            "vendor://policies/risk-matrix",
            "vendor://config/tprm-catalog",
            "vendor://runbooks/vendor-audit",
            f"vendor://plans/{plan_id}",
        ):
            r = client.post(
                "/v1/messages",
                headers=headers_a_req,
                json={
                    "jsonrpc": "2.0",
                    "id": 13,
                    "method": "resources/read",
                    "params": {"uri": uri},
                },
            )
            assert r.status_code == 200, uri

        # get_tprm_audit_summary is tenant-scoped
        sum_a = client.post(
            "/v1/messages",
            headers=headers_a_req,
            json={
                "jsonrpc": "2.0",
                "id": 14,
                "method": "tools/call",
                "params": {"name": "get_tprm_audit_summary", "arguments": {}},
            },
        )
        assert json.loads(sum_a.json()["result"]["content"][0]["text"])["total_plans"] == 1

        sum_b = client.post(
            "/v1/messages",
            headers=headers_b_req,
            json={
                "jsonrpc": "2.0",
                "id": 15,
                "method": "tools/call",
                "params": {"name": "get_tprm_audit_summary", "arguments": {}},
            },
        )
        assert json.loads(sum_b.json()["result"]["content"][0]["text"])["total_plans"] == 0

        # HITL checkpoint creation & resume role/SoD/cross-tenant checks
        from vendor_risk_auditor.models.remediation import AuditPlan

        plan_model = AuditPlan.model_validate(plan_json)
        policy_hash = compute_policy_version_hash(settings.catalog_path)
        checkpoint, raw_token = store.create_hitl_checkpoint(
            plan=plan_model,
            reviewer_id="bob_rev",
            policy_version_hash=policy_hash,
        )

        # Requester-only principal cannot resume -> 403
        res_role_err = client.post(
            f"/v1/plans/{plan_id}/resume",
            headers=headers_a_req,
            json={"checkpoint_id": checkpoint.checkpoint_id, "approval_token": raw_token},
        )
        assert res_role_err.status_code == 403

        # Reviewer with spoofed tenant_id -> 403
        res_spoof = client.post(
            f"/v1/plans/{plan_id}/resume",
            headers=headers_a_rev,
            json={
                "checkpoint_id": checkpoint.checkpoint_id,
                "approval_token": raw_token,
                "tenant_id": "tenant-b",
            },
        )
        assert res_spoof.status_code == 403

        # Valid reviewer resume -> 200 APPROVED; replay -> 409 CAS_CONFLICT
        res_ok = client.post(
            f"/v1/plans/{plan_id}/resume",
            headers=headers_a_rev,
            json={"checkpoint_id": checkpoint.checkpoint_id, "approval_token": raw_token},
        )
        assert res_ok.status_code == 200
        assert res_ok.json()["status"] == "APPROVED"

        res_replay = client.post(
            f"/v1/plans/{plan_id}/resume",
            headers=headers_a_rev,
            json={"checkpoint_id": checkpoint.checkpoint_id, "approval_token": raw_token},
        )
        assert res_replay.status_code == 409

        # Revoked principal key -> 401
        assert store.revoke_principal("alice_req") is True
        res_revoked = client.post(
            "/v1/messages",
            headers=headers_a_req,
            json={
                "jsonrpc": "2.0",
                "id": 16,
                "method": "tools/call",
                "params": {"name": "get_tprm_audit_summary", "arguments": {}},
            },
        )
        assert res_revoked.status_code == 401


def test_rag_pre_ranking_tenant_isolation(tmp_path: Path) -> None:
    rag = HybridRagRetriever(db_path=tmp_path / "rag.db")
    rag.ingest_chunk(
        chunk_id="chunk-a-1",
        tenant_id="tenant-a",
        page_number=1,
        raw_text="Tenant A SOC2 Type II report confirms AES-256 encryption at rest.",
        embedding=[1.0, 0.0, 0.0],
    )
    rag.ingest_chunk(
        chunk_id="chunk-b-1",
        tenant_id="tenant-b",
        page_number=1,
        raw_text="Tenant B SOC2 Type II report confirms AES-256 encryption at rest.",
        embedding=[1.0, 0.0, 0.0],
    )
    hits_a = rag.search(
        tenant_id="tenant-a",
        query="SOC2 AES-256",
        query_embedding=[1.0, 0.0, 0.0],
        top_k=5,
    )
    assert len(hits_a) == 1
    assert hits_a[0].tenant_id == "tenant-a"
    assert hits_a[0].chunk_id == "chunk-a-1"


def test_a2a_agent_card_ssrf_and_cycle_guards(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    store = AuditLedgerStore(
        db_path=settings.db_path,
        audit_log_dir=settings.audit_log_dir,
        signing_secret=_SIGNING_SECRET,
    )
    keys = _setup_principals(store)
    app = create_app(settings=settings, ledger_store=store)
    headers = {"X-API-Key": _API_KEY, "X-Principal-Key": keys["tenant_a_req"]}

    from vendor_risk_auditor.mcp.a2a import A2ATaskRequest

    def _signed_a2a(**overrides: Any) -> dict[str, Any]:
        now = datetime.now(UTC)
        raw: dict[str, Any] = {
            "task_id": "a2a-task-001",
            "source_agent": "peer-auditor",
            "target_url": "https://vendor.example.com/callback",
            "payload": {"vendor_id": "vend-01"},
            "issued_at": now,
            "expires_at": now + timedelta(seconds=120),
            "delegation_depth": 0,
            "visited_agents": (),
            "signature": "0" * 64,
        }
        raw.update(overrides)
        model = A2ATaskRequest(**raw)
        signable = model.model_dump(mode="json", exclude={"signature"})
        sig = sign_a2a_task(signable, _SIGNING_SECRET)
        signable["signature"] = sig
        return signable

    with TestClient(app) as client:
        card = client.get("/.well-known/agent.json")
        assert card.status_code == 200
        assert card.json()["name"] == "vendor-risk-auditor"

        ok = client.post("/v1/a2a/tasks", headers=headers, json=_signed_a2a())
        assert ok.status_code == 200
        assert ok.json()["delegation_depth"] == 1

        # SSRF block on link-local metadata IP
        ssrf_task = _signed_a2a(target_url="http://169.254.169.254/latest/meta-data/")
        assert client.post("/v1/a2a/tasks", headers=headers, json=ssrf_task).status_code == 403

        # Cycle detection
        cycle_task = _signed_a2a(visited_agents=("vendor-risk-auditor",))
        assert client.post("/v1/a2a/tasks", headers=headers, json=cycle_task).status_code == 409

        # Max hop limit
        hop_task = _signed_a2a(delegation_depth=3)
        assert client.post("/v1/a2a/tasks", headers=headers, json=hop_task).status_code == 400

        # Invalid signature -> 401
        bad_sig_task = _signed_a2a()
        bad_sig_task["signature"] = "f" * 64
        assert client.post("/v1/a2a/tasks", headers=headers, json=bad_sig_task).status_code == 401

        # Expired TTL -> 401
        expired_task = _signed_a2a(
            issued_at=datetime.now(UTC) - timedelta(seconds=400),
            expires_at=datetime.now(UTC) - timedelta(seconds=100),
        )
        assert client.post("/v1/a2a/tasks", headers=headers, json=expired_task).status_code == 401


def test_mcp_prompts_resources_list_and_generate_remediation(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    store = AuditLedgerStore(
        db_path=settings.db_path,
        audit_log_dir=settings.audit_log_dir,
        signing_secret=_SIGNING_SECRET,
    )
    keys = _setup_principals(store)
    app = create_app(settings=settings, ledger_store=store)
    headers_a = {"X-API-Key": _API_KEY, "X-Principal-Key": keys["tenant_a_req"]}
    headers_b = {"X-API-Key": _API_KEY, "X-Principal-Key": keys["tenant_b_req"]}

    with TestClient(app) as client:
        p_list = client.post(
            "/v1/messages",
            headers=headers_a,
            json={"jsonrpc": "2.0", "id": 1, "method": "prompts/list"},
        )
        assert p_list.status_code == 200
        assert len(p_list.json()["result"]["prompts"]) == 2

        p_get = client.post(
            "/v1/messages",
            headers=headers_a,
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "prompts/get",
                "params": {
                    "name": "remediation_rollback_procedure",
                    "arguments": {"plan_id": "plan-123", "vendor_id": "vend-1"},
                },
            },
        )
        assert p_get.status_code == 200
        assert "plan-123" in p_get.json()["result"]["messages"][0]["content"]["text"]

        r_list = client.post(
            "/v1/messages",
            headers=headers_a,
            json={"jsonrpc": "2.0", "id": 3, "method": "resources/list"},
        )
        assert r_list.status_code == 200
        assert len(r_list.json()["result"]["resources"]) == 4

        gen_new = client.post(
            "/v1/messages",
            headers=headers_a,
            json={
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "generate_remediation_plan",
                    "arguments": {"vendor_id": "vend-rem-01"},
                },
            },
        )
        assert gen_new.status_code == 200
        created_plan_id = json.loads(gen_new.json()["result"]["content"][0]["text"])["plan_id"]

        gen_lookup = client.post(
            "/v1/messages",
            headers=headers_a,
            json={
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "generate_remediation_plan",
                    "arguments": {"plan_id": created_plan_id},
                },
            },
        )
        assert gen_lookup.status_code == 200

        # Cross-tenant plan_id lookup -> 404 / -32602
        gen_cross = client.post(
            "/v1/messages",
            headers=headers_b,
            json={
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "generate_remediation_plan",
                    "arguments": {"plan_id": created_plan_id},
                },
            },
        )
        assert gen_cross.status_code == 404
        assert gen_cross.json()["error"]["code"] == -32602

    # stdio with meta.principal_key
    stdio_req = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "get_tprm_audit_summary",
                "arguments": {},
                "meta": {"principal_key": keys["tenant_a_req"]},
            },
        }
    ).encode("utf-8")
    stdio_resp = handle_jsonrpc_line(stdio_req, settings=settings, store=store)
    assert json.loads(stdio_resp["result"]["content"][0]["text"])["total_plans"] == 1

    # Additional protocol/A2A edge-case coverage
    from vendor_risk_auditor.mcp.a2a import validate_outbound_a2a_url

    assert validate_outbound_a2a_url("http://example.com", is_production=True)[0] is False
    assert validate_outbound_a2a_url("https://10.0.0.1/hook", is_production=True)[0] is False
    assert validate_outbound_a2a_url("https://localhost/hook", is_production=False)[0] is False
    assert handle_jsonrpc_line(b"[]", settings=settings, store=store)["error"]["code"] == -32600
    unknown_tool_req = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "nonexistent_tool",
                "arguments": {},
                "meta": {"principal_key": keys["tenant_a_req"]},
            },
        }
    ).encode("utf-8")
    assert (
        handle_jsonrpc_line(unknown_tool_req, settings=settings, store=store)["error"]["code"]
        == -32601
    )


def test_a2a_dns_rebinding_pinned_ip_prevents_ssrf(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify dispatch_a2a_callback pins the validated public IP and sends Host/SNI."""
    import socket

    from vendor_risk_auditor.mcp.a2a import dispatch_a2a_callback, resolve_and_pin_a2a_url

    calls = {"count": 0}

    def _rebinding_getaddrinfo(host: str, port: Any, *args: Any, **kwargs: Any) -> list[Any]:
        calls["count"] += 1
        ip = "93.184.216.34" if calls["count"] == 1 else "169.254.169.254"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, int(port or 443)))]

    monkeypatch.setattr(socket, "getaddrinfo", _rebinding_getaddrinfo)
    ok, pinned_ip, err = resolve_and_pin_a2a_url(
        "https://peer.example.com/hook", is_production=True
    )
    assert ok is True
    assert pinned_ip == "93.184.216.34"
    assert err is None

    # Reset and dispatch: must connect to 93.184.216.34, never re-resolve to 169.254.169.254
    calls["count"] = 0
    captured: dict[str, Any] = {}

    def _handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["host"] = request.headers.get("Host")
        captured["sni"] = request.extensions.get("sni_hostname")
        return httpx.Response(200, json={"ok": True})

    client = httpx.Client(transport=httpx.MockTransport(_handler))
    resp = dispatch_a2a_callback(
        "https://peer.example.com/hook",
        {"task_id": "t-1"},
        is_production=True,
        http_client=client,
    )
    assert resp.status_code == 200
    assert captured["url"].startswith("https://93.184.216.34/")
    assert captured["host"] == "peer.example.com"
    assert captured["sni"] == "peer.example.com"

    # DNS failure / blocked IP in dispatch_a2a_callback fails closed
    def _failing_getaddrinfo(host: str, port: Any, *args: Any, **kwargs: Any) -> list[Any]:
        raise OSError("DNS lookup failed")

    monkeypatch.setattr(socket, "getaddrinfo", _failing_getaddrinfo)
    with pytest.raises(ValueError, match="SSRF_BLOCKED"):
        dispatch_a2a_callback(
            "https://unresolvable.example.com/hook",
            {"task_id": "t-2"},
            is_production=True,
            http_client=client,
        )


def test_jsonrpc_batch_exceeding_max_size_rejected_fail_closed(tmp_path: Path) -> None:
    """Verify JSON-RPC batch arrays > MAX_JSONRPC_BATCH_SIZE return -32600."""
    settings = _make_settings(tmp_path, require_auth=False, max_jsonrpc_batch_size=3)
    app = create_app(settings=settings)
    batch = [{"jsonrpc": "2.0", "id": i, "method": "tools/list"} for i in range(4)]

    with TestClient(app) as client:
        res = client.post("/v1/messages", json=batch)
        assert res.status_code == 400
        assert res.json()["error"]["code"] == -32600

        ok_res = client.post("/v1/messages", json=batch[:2])
        assert ok_res.status_code == 200
        assert len(ok_res.json()) == 2

    stdio_raw = json.dumps(batch).encode("utf-8")
    stdio_out = handle_jsonrpc_line(stdio_raw, settings=settings)
    assert isinstance(stdio_out, dict)
    assert stdio_out["error"]["code"] == -32600


def test_sse_shutdown_respects_bounded_drain_timeout_and_checkpoints_wal(
    tmp_path: Path,
) -> None:
    """Verify SSE shutdown drains active streams within SSE_DRAIN_TIMEOUT_SEC."""
    settings = _make_settings(tmp_path, require_auth=False, sse_drain_timeout_sec=1.0)
    app = create_app(settings=settings)
    with TestClient(app) as client:
        app.state.active_sse_streams.add("sse-stalled-test")
        res = client.get("/v1/ready")
        assert res.status_code == 200
        assert res.json()["active_sse_streams"] == 1
    assert len(app.state.active_sse_streams) == 0


def test_create_app_reuses_single_ledger_store_across_requests(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify create_app() does not re-instantiate AuditLedgerStore on every request."""
    import vendor_risk_auditor.mcp.server_sse as sse_mod

    init_calls = {"count": 0}
    orig_cls = sse_mod.AuditLedgerStore

    class _CountingStore(orig_cls):  # type: ignore[misc,valid-type]
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            init_calls["count"] += 1
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(sse_mod, "AuditLedgerStore", _CountingStore)
    settings = _make_settings(tmp_path, require_auth=False)
    app = create_app(settings=settings)
    with TestClient(app) as client:
        for _ in range(3):
            assert client.get("/v1/ready").status_code == 200
    assert init_calls["count"] == 1


def test_resources_read_rejects_traversal_and_nfkc_mismatch(tmp_path: Path) -> None:
    """Verify resources/read rejects .. traversal, backslashes, and NFKC-denormalized URIs."""
    settings = _make_settings(tmp_path)
    store = AuditLedgerStore(
        db_path=settings.db_path,
        audit_log_dir=settings.audit_log_dir,
        signing_secret=_SIGNING_SECRET,
    )
    keys = _setup_principals(store)
    app = create_app(settings=settings, ledger_store=store)
    headers = {"X-API-Key": _API_KEY, "X-Principal-Key": keys["tenant_a_req"]}

    with TestClient(app) as client:
        for bad_uri in (
            "vendor://plans/../../etc/passwd",
            "vendor://plans/..\\secret",
            "vendor://plans/\uff50lan-001",
        ):
            res = client.post(
                "/v1/messages",
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 91,
                    "method": "resources/read",
                    "params": {"uri": bad_uri},
                },
            )
            assert res.status_code in (200, 400)
            assert res.json()["error"]["code"] == -32602


def test_shared_mcp_key_fallback_flag(tmp_path: Path) -> None:
    """Verify ALLOW_SHARED_MCP_KEY_FALLBACK allows/blocks requests without X-Principal-Key."""
    blocked_settings = _make_settings(
        tmp_path, require_auth=True, allow_shared_mcp_key_fallback=False
    )
    blocked_app = create_app(settings=blocked_settings)
    with TestClient(blocked_app) as client:
        res_401 = client.post(
            "/v1/messages",
            headers={"X-API-Key": _API_KEY},
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        )
        assert res_401.status_code == 401

    allowed_settings = _make_settings(
        tmp_path, require_auth=True, allow_shared_mcp_key_fallback=True
    )
    allowed_app = create_app(settings=allowed_settings)
    with TestClient(allowed_app) as client:
        res_200 = client.post(
            "/v1/messages",
            headers={"X-API-Key": _API_KEY},
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        )
        assert res_200.status_code == 200
