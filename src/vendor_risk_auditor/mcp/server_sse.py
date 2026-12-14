"""FastAPI + Starlette SSE MCP gateway with 10MB body guard & timing-safe auth."""

from __future__ import annotations

import asyncio
import hmac
import json
import logging
import re
import signal
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from vendor_risk_auditor.config import Settings
from vendor_risk_auditor.ledger.store import AuditLedgerStore
from vendor_risk_auditor.mcp.a2a import A2ATaskRequest, build_agent_card, verify_a2a_task
from vendor_risk_auditor.mcp.protocol import (
    dispatch_jsonrpc,
    dispatch_jsonrpc_batch,
    jsonrpc_error,
)
from vendor_risk_auditor.models.audit import PrincipalRecord
from vendor_risk_auditor.models.telemetry import normalize_nfkc
from vendor_risk_auditor.reasoner.resilience import get_process_rss_mb
from vendor_risk_auditor.reasoner.semantic_cache import compute_policy_version_hash

_API_KEY_QUERY_RE = re.compile(r"(apiKey=)[^&\s\"']+", re.IGNORECASE)


class _PayloadTooLargeError(Exception):
    """Internal sentinel raised when streaming request bytes exceed 10MB."""


class SensitiveQueryParamFilter(logging.Filter):
    """Sanitize ?apiKey=... query parameters in server access logs."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = _API_KEY_QUERY_RE.sub(r"\1***", record.msg)
        if record.args:
            if isinstance(record.args, tuple):
                record.args = tuple(
                    _API_KEY_QUERY_RE.sub(r"\1***", arg) if isinstance(arg, str) else arg
                    for arg in record.args
                )
            elif isinstance(record.args, dict):
                record.args = {
                    k: _API_KEY_QUERY_RE.sub(r"\1***", v) if isinstance(v, str) else v
                    for k, v in record.args.items()
                }
        return True


class PayloadSizeLimitMiddleware:
    """Dual-layer 10MB payload defense (Content-Length + streaming chunk counter)."""

    def __init__(self, app: ASGIApp, max_bytes: int = 10_485_760) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = {k.lower(): v for k, v in scope.get("headers", ())}
        content_length_raw = headers.get(b"content-length")
        if content_length_raw is not None:
            try:
                if int(content_length_raw.decode("ascii")) > self.max_bytes:
                    response = JSONResponse(
                        {"detail": "Payload exceeds 10MB ceiling."},
                        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    )
                    await response(scope, receive, send)
                    return
            except ValueError:
                pass

        total_bytes = 0
        response_started = False

        async def _tracking_send(message: Message) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        async def _counting_receive() -> Message:
            nonlocal total_bytes
            message = await receive()
            if message["type"] == "http.request":
                body = message.get("body", b"")
                total_bytes += len(body)
                if total_bytes > self.max_bytes:
                    raise _PayloadTooLargeError("Streaming payload exceeds 10MB ceiling.")
            return message

        try:
            await self.app(scope, _counting_receive, _tracking_send)
        except _PayloadTooLargeError:
            if not response_started:
                response = JSONResponse(
                    {"detail": "Streaming payload exceeds 10MB ceiling."},
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                )
                await response(scope, receive, send)


def _verify_api_key(
    settings: Settings,
    authorization: str | None,
    x_api_key: str | None,
    api_key_query: str | None,
) -> None:
    if not settings.require_auth and settings.environment != "production":
        return
    expected = settings.mcp_api_key
    if not expected:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="MCP_API_KEY is not configured.",
        )

    presented = ""
    if authorization and authorization.lower().startswith("bearer "):
        presented = authorization[7:].strip()
    elif x_api_key:
        presented = x_api_key.strip()
    elif api_key_query:
        presented = api_key_query.strip()

    if not presented or not hmac.compare_digest(presented, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key.",
        )


async def _resolve_http_principal(
    settings: Settings,
    store: AuditLedgerStore,
    x_principal_key: str | None,
) -> PrincipalRecord | None:
    if not x_principal_key:
        if settings.allow_shared_mcp_key_fallback:
            return PrincipalRecord(
                principal_id="shared-mcp-fallback",
                tenant_id="default-tenant",
                roles=("requester", "reviewer"),
                key_hash="0" * 64,
                created_at_ms=0,
                revoked_at_ms=None,
            )
        if settings.require_auth or settings.environment == "production":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing X-Principal-Key header.",
            )
        return None

    principal = await asyncio.to_thread(store.authenticate_principal, x_principal_key)
    if principal is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or revoked X-Principal-Key.",
        )
    return principal


class ResumeCheckpointRequest(BaseModel):
    """Request payload for POST /v1/plans/{plan_id}/resume."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    checkpoint_id: str = Field(min_length=8, max_length=128)
    approval_token: str = Field(min_length=8, max_length=256)
    tenant_id: str | None = None
    reviewer_id: str | None = None


def create_app(
    settings: Settings | None = None,
    ledger_store: AuditLedgerStore | None = None,
) -> FastAPI:
    """Create configured FastAPI application for MCP SSE, A2A, and health endpoints."""
    cfg = settings or Settings()
    default_store = ledger_store or AuditLedgerStore(
        db_path=cfg.db_path,
        audit_log_dir=cfg.audit_log_dir,
        filelock_timeout_sec=cfg.filelock_timeout_sec,
        signing_secret=cfg.plan_signing_secret,
        previous_signing_secret=cfg.plan_signing_secret_previous,
    )

    def _get_store() -> AuditLedgerStore:
        return default_store

    shutdown_event = asyncio.Event()
    active_sse_streams: set[str] = set()

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        loop = asyncio.get_running_loop()

        def _trigger_drain() -> None:
            shutdown_event.set()

        for sig in (signal.SIGTERM, signal.SIGINT):
            with suppress(NotImplementedError, ValueError, RuntimeError):
                loop.add_signal_handler(sig, _trigger_drain)

        try:
            yield
        finally:
            shutdown_event.set()
            deadline = time.monotonic() + cfg.sse_drain_timeout_sec
            while active_sse_streams and time.monotonic() < deadline:
                await asyncio.sleep(0.1)
            active_sse_streams.clear()
            await asyncio.to_thread(_get_store().wal_checkpoint_truncate)

    app = FastAPI(title="Vendor Risk Auditor MCP Gateway", version="0.1.0", lifespan=lifespan)
    app.state.shutdown_event = shutdown_event
    app.state.active_sse_streams = active_sse_streams
    app.add_middleware(PayloadSizeLimitMiddleware, max_bytes=cfg.max_payload_size_bytes)

    access_logger = logging.getLogger("uvicorn.access")
    if not any(isinstance(f, SensitiveQueryParamFilter) for f in access_logger.filters):
        access_logger.addFilter(SensitiveQueryParamFilter())

    @app.get("/health")
    @app.get("/v1/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "vendor-risk-auditor",
            "memory_mb": round(get_process_rss_mb(), 2),
            "model_provider": cfg.gemini_model_name,
        }

    @app.get("/ready")
    @app.get("/v1/ready")
    async def ready() -> JSONResponse:
        if shutdown_event.is_set():
            return JSONResponse(
                {"status": "draining", "db_connected": False},
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            )
        store = _get_store()
        await asyncio.to_thread(store.count_plans, "healthcheck")
        return JSONResponse(
            {
                "status": "ready",
                "db_connected": True,
                "active_sse_streams": len(active_sse_streams),
            },
            status_code=status.HTTP_200_OK,
        )

    @app.get("/sse")
    @app.get("/v1/sse")
    async def sse_stream(
        once: bool = Query(default=False),
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None),
        x_principal_key: str | None = Header(default=None, alias="X-Principal-Key"),
        api_key: str | None = Query(default=None, alias="apiKey"),
    ) -> StreamingResponse:
        _verify_api_key(cfg, authorization, x_api_key, api_key)
        store = _get_store()
        await _resolve_http_principal(cfg, store, x_principal_key)

        stream_id = f"sse-{uuid.uuid4().hex}"

        async def _event_generator() -> AsyncIterator[str]:
            active_sse_streams.add(stream_id)
            try:
                yield "event: endpoint\ndata: /v1/messages\n\n"
                if once:
                    return
                while not shutdown_event.is_set():
                    try:
                        await asyncio.wait_for(shutdown_event.wait(), timeout=1.0)
                    except TimeoutError:
                        yield ": keepalive\n\n"
            finally:
                active_sse_streams.discard(stream_id)

        return StreamingResponse(
            _event_generator(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "Connection": "keep-alive"},
        )

    @app.post("/messages")
    @app.post("/v1/messages")
    async def post_messages(
        request: Request,
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None),
        x_principal_key: str | None = Header(default=None, alias="X-Principal-Key"),
        api_key: str | None = Query(default=None, alias="apiKey"),
    ) -> JSONResponse:
        _verify_api_key(cfg, authorization, x_api_key, api_key)
        store = _get_store()
        principal = await _resolve_http_principal(cfg, store, x_principal_key)

        try:
            payload = await request.json()
        except json.JSONDecodeError as exc:
            return JSONResponse(
                jsonrpc_error(None, -32700, f"Parse error: {exc}"),
                status_code=status.HTTP_400_BAD_REQUEST,
            )

        if isinstance(payload, list):
            batch_response = await asyncio.to_thread(
                dispatch_jsonrpc_batch,
                payload,
                settings=cfg,
                store=store,
                principal=principal,
                max_batch_size=cfg.max_jsonrpc_batch_size,
            )
            batch_status = (
                status.HTTP_400_BAD_REQUEST
                if isinstance(batch_response, dict) and "error" in batch_response
                else status.HTTP_200_OK
            )
            return JSONResponse(batch_response, status_code=batch_status)

        if not isinstance(payload, dict):
            return JSONResponse(
                jsonrpc_error(None, -32600, "Invalid JSON-RPC request object."),
                status_code=status.HTTP_400_BAD_REQUEST,
            )

        response = await asyncio.to_thread(
            dispatch_jsonrpc,
            payload,
            settings=cfg,
            store=store,
            principal=principal,
        )

        http_status = status.HTTP_200_OK
        if "error" in response:
            err_code = response["error"].get("code")
            err_msg = str(response["error"].get("message", "")).lower()
            if err_code == -32001:
                http_status = status.HTTP_401_UNAUTHORIZED
            elif err_code == -32003:
                http_status = status.HTTP_403_FORBIDDEN
            elif err_code == -32602 and "not found" in err_msg:
                http_status = status.HTTP_404_NOT_FOUND
        return JSONResponse(response, status_code=http_status)

    @app.get("/.well-known/agent.json")
    async def get_agent_card() -> dict[str, Any]:
        return build_agent_card()

    @app.post("/v1/a2a/tasks")
    async def post_a2a_task(
        task: A2ATaskRequest,
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None),
        x_principal_key: str | None = Header(default=None, alias="X-Principal-Key"),
        api_key: str | None = Query(default=None, alias="apiKey"),
    ) -> dict[str, Any]:
        _verify_api_key(cfg, authorization, x_api_key, api_key)
        store = _get_store()
        principal = await _resolve_http_principal(cfg, store, x_principal_key)

        ok, err_status, err_reason = verify_a2a_task(
            task,
            signing_secret=cfg.plan_signing_secret,
            previous_signing_secret=cfg.plan_signing_secret_previous,
            is_production=(cfg.environment == "production"),
        )
        if not ok:
            raise HTTPException(status_code=err_status, detail=err_reason)

        return {
            "accepted": True,
            "task_id": task.task_id,
            "delegation_depth": task.delegation_depth + 1,
            "tenant_id": principal.tenant_id if principal is not None else "dev-local-tenant",
        }

    @app.post("/v1/plans/{plan_id}/resume")
    async def resume_plan(
        plan_id: str,
        body: ResumeCheckpointRequest,
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None),
        x_principal_key: str | None = Header(default=None, alias="X-Principal-Key"),
        api_key: str | None = Query(default=None, alias="apiKey"),
    ) -> dict[str, Any]:
        _verify_api_key(cfg, authorization, x_api_key, api_key)
        if not x_principal_key:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing X-Principal-Key header.",
            )

        store = _get_store()
        principal = await asyncio.to_thread(store.authenticate_principal, x_principal_key)
        if principal is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or revoked X-Principal-Key.",
            )
        if "reviewer" not in principal.roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Caller principal lacks 'reviewer' role.",
            )

        if (
            body.tenant_id is not None
            and normalize_nfkc(body.tenant_id).casefold() != principal.tenant_id.casefold()
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Supplied tenant_id does not match authenticated principal.",
            )
        if (
            body.reviewer_id is not None
            and normalize_nfkc(body.reviewer_id).casefold() != principal.principal_id.casefold()
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Supplied reviewer_id does not match authenticated principal.",
            )

        policy_hash = compute_policy_version_hash(cfg.catalog_path)
        ok, reason = await asyncio.to_thread(
            store.resume_hitl_checkpoint,
            plan_id=plan_id,
            checkpoint_id=body.checkpoint_id,
            tenant_id=principal.tenant_id,
            caller_reviewer_id=principal.principal_id,
            approval_token=body.approval_token,
            current_policy_version_hash=policy_hash,
        )
        if not ok:
            status_map = {
                "NOT_FOUND": status.HTTP_404_NOT_FOUND,
                "SOD_OR_PRINCIPAL_MISMATCH": status.HTTP_403_FORBIDDEN,
                "CAS_CONFLICT": status.HTTP_409_CONFLICT,
                "POLICY_INVALIDATED": status.HTTP_409_CONFLICT,
                "EXPIRED": status.HTTP_410_GONE,
                "LEDGER_INTEGRITY_VIOLATION": status.HTTP_503_SERVICE_UNAVAILABLE,
            }
            raise HTTPException(
                status_code=status_map.get(reason, status.HTTP_400_BAD_REQUEST),
                detail=reason,
            )

        return {
            "status": "APPROVED",
            "plan_id": plan_id,
            "checkpoint_id": body.checkpoint_id,
            "tenant_id": principal.tenant_id,
            "reviewer_id": principal.principal_id,
        }

    return app
