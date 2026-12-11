"""FastAPI + Starlette SSE MCP gateway with 10MB body guard & timing-safe auth."""

from __future__ import annotations

import hmac
import logging
import re
from collections.abc import Callable
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from vendor_risk_auditor.config import Settings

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


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create configured FastAPI application for MCP SSE and health endpoints."""
    cfg = settings or Settings()
    app = FastAPI(title="Vendor Risk Auditor MCP Gateway", version="0.1.0")
    app.add_middleware(PayloadSizeLimitMiddleware, max_bytes=cfg.max_payload_size_bytes)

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

    return app


app_factory: Callable[[Settings | None], FastAPI] = create_app
