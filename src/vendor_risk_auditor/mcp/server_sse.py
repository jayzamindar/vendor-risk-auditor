"""FastAPI + Starlette SSE MCP gateway with 10MB body guard & timing-safe auth."""

from __future__ import annotations

import asyncio
import hmac
import logging
import re
from collections.abc import Callable
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from vendor_risk_auditor.config import Settings
from vendor_risk_auditor.ledger.store import AuditLedgerStore
from vendor_risk_auditor.models.telemetry import normalize_nfkc
from vendor_risk_auditor.reasoner.semantic_cache import compute_policy_version_hash

_API_KEY_QUERY_RE = re.compile(r"(apiKey=)[^&\s\"']+", re.IGNORECASE)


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

        async def _counting_receive() -> Message:
            nonlocal total_bytes
            message = await receive()
            if message["type"] == "http.request":
                body = message.get("body", b"")
                total_bytes += len(body)
                if total_bytes > self.max_bytes:
                    raise HTTPException(
                        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                        detail="Streaming payload exceeds 10MB ceiling.",
                    )
            return message

        await self.app(scope, _counting_receive, send)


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
    """Create configured FastAPI application for MCP SSE and health endpoints."""
    cfg = settings or Settings()
    app = FastAPI(title="Vendor Risk Auditor MCP Gateway", version="0.1.0")
    app.add_middleware(PayloadSizeLimitMiddleware, max_bytes=cfg.max_payload_size_bytes)

    def _get_store() -> AuditLedgerStore:
        if ledger_store is not None:
            return ledger_store
        return AuditLedgerStore(
            db_path=cfg.db_path,
            audit_log_dir=cfg.audit_log_dir,
            filelock_timeout_sec=cfg.filelock_timeout_sec,
            signing_secret=cfg.plan_signing_secret,
        )

    access_logger = logging.getLogger("uvicorn.access")
    if not any(isinstance(f, SensitiveQueryParamFilter) for f in access_logger.filters):
        access_logger.addFilter(SensitiveQueryParamFilter())

    @app.get("/health")
    @app.get("/v1/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "service": "vendor-risk-auditor"}

    @app.get("/ready")
    @app.get("/v1/ready")
    async def ready() -> dict[str, str]:
        return {"status": "ready"}

    @app.post("/messages")
    @app.post("/v1/messages")
    async def post_messages(
        request: Request,
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None),
        api_key: str | None = Query(default=None, alias="apiKey"),
    ) -> dict[str, Any]:
        _verify_api_key(cfg, authorization, x_api_key, api_key)
        payload = await request.json()
        return {"accepted": True, "echo": payload}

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


app_factory: Callable[[Settings | None], FastAPI] = create_app
